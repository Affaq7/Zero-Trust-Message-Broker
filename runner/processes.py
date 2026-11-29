"""Start and stop the testbed processes for one repetition.

The mock services and every agent of a scenario run as separate uvicorn
processes on free local ports. Each gets a clean environment set by the
runner (MODE=direct, AGENT_*, LLM_*, LOG_DIR ...): inherited values for
these names are removed and every one is set explicitly, so nothing from
the runner's shell or a .env file leaks in. Testbed is a context manager:
all processes are stopped on normal exit, on an exception and on Ctrl+C.
"""

import atexit
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from agents.telemetry import OFF as TELEMETRY_OFF

CONTROLLED_PREFIXES = ("MODE", "AGENT_", "LLM_", "LOG_DIR", "MOCKS_", "PLANNER_", "RESEARCH_", "MALICIOUS_",
                       "BROKER_", "REQUIRE_BROKER_")
REPO_ROOT = Path(__file__).resolve().parents[1]
ISSUE_CREDENTIALS = REPO_ROOT / "scripts" / "issue_credentials.py"
# BROKER_REAL for a broker-mode run: the modules on main, plus validate, defence and audit when
# their modules exist (they are all on main now; the check keeps older checkouts working).
BROKER_REAL_BASE = ("identity", "policy", "risk", "trust", "burst")
BROKER_REAL_OPTIONAL = {"validate": "broker.intercept.validate", "defence": "broker.defence.quarantine",
                        "audit": "broker.audit.log", "content": "broker.content"}
# The broker's audit signing key (A4) lives in the repo's keys/ (gitignored). The runner creates
# it once, only when keys/broker_signing.pub does not exist, with A4's own command, which refuses
# to overwrite. Nothing else in keys/ is ever written by the runner.
SIGNING_KEY = REPO_ROOT / "keys" / "broker_signing.key"
SIGNING_PUB = REPO_ROOT / "keys" / "broker_signing.pub"


def default_broker_real() -> list[str]:
    """The real broker modules for a broker-mode run (stubs for everything else)."""
    from broker.pipeline import _module_exists
    return [*BROKER_REAL_BASE, *(name for name, path in BROKER_REAL_OPTIONAL.items() if _module_exists(path))]


def issue_run_credentials(python: str, out_dir: Path) -> None:
    """One run's credential files, written by scripts/issue_credentials.py into ``out_dir``.

    ``out_dir`` must be new: the script refuses to overwrite, so no existing key is replaced.
    The real keys/ folder is never touched.
    """
    if Path(out_dir).resolve() == (REPO_ROOT / "keys").resolve():
        raise RuntimeError("a run's credentials must not go into keys/")
    result = subprocess.run([python, str(ISSUE_CREDENTIALS), "--out", str(out_dir)], cwd=REPO_ROOT,
                            capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(f"issue_credentials.py failed: {result.stderr.strip()[-300:]}")


def ensure_signing_key(python: str, pub_path: Path = SIGNING_PUB) -> bool:
    """Create the broker signing key pair with `python -m broker.audit.signing_key create`, only
    if the public key does not exist yet. The command itself refuses to overwrite either file.
    Returns True when a key pair was created now."""
    if Path(pub_path).exists():
        return False
    result = subprocess.run([python, "-m", "broker.audit.signing_key", "create"], cwd=REPO_ROOT,
                            capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(f"creating the broker signing key failed: {result.stderr.strip()[-300:]}")
    return True


def require_signing_key_pair(private_path: Path | None = None, pub_path: Path | None = None) -> None:
    """A broker-mode run with the real audit needs both halves of the broker key: the broker signs
    with the private key (audit lines and forwarded requests, A5) and the agents check with the
    public one."""
    paths = (Path(private_path or SIGNING_KEY), Path(pub_path or SIGNING_PUB))
    missing = [p.name for p in paths if not p.is_file()]
    if missing:
        raise RuntimeError(f"broker mode needs the broker signing key pair, but keys/{' and keys/'.join(missing)} "
                           f"{'is' if len(missing) == 1 else 'are'} missing: with neither file present, run "
                           f"`python -m broker.audit.signing_key create` (it refuses to overwrite a half pair)")


STARTUP_TIMEOUT_S = 120.0
STOP_TIMEOUT_S = 10.0


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def port_is_free(port: int) -> bool:
    """True if a new server could listen on the port now.

    On Linux/macOS a port whose server just closed stays in TIME_WAIT for up to a
    minute; uvicorn binds with SO_REUSEADDR and would start fine, so the check does
    the same. Not on Windows, where SO_REUSEADDR would allow binding over a live server.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if os.name != "nt":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def clean_base_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(CONTROLLED_PREFIXES)}
    env.update(TELEMETRY_OFF)
    env["PYTHONUNBUFFERED"] = "1"
    return env


@dataclass
class Proc:
    name: str
    app: str
    port: int
    env: dict[str, str]
    extra_args: tuple[str, ...] = ()          # extra uvicorn options (the broker: --workers 1)
    popen: subprocess.Popen | None = None
    log_path: Path | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


@dataclass
class TestbedConfig:
    __test__ = False   # not a pytest test class

    agents: list[dict]                       # [{"name", "impl", "role"}]
    run_dir: Path
    seed: int = 0
    llm_backend: str = "fake"                # "fake" or "ollama"
    fake_llm: dict[str, dict] = field(default_factory=dict)
    llm_base_url: str = "http://localhost:11434"
    python: str = sys.executable
    debug_prompts: bool = False              # PLANNER_DEBUG_PROMPTS=1 for the agents
    planner_prompt: str = ""                 # PLANNER_PROMPT; "" = the planner's default version
    mode: str = "direct"                     # MODE for every agent process (operator-set, never from a message)
    broker_real: list[str] | None = None     # MODE=broker: BROKER_REAL (None = default_broker_real())
    hold: bool = False                       # MODE=broker demo (--hold): wait for Enter at start, admin steps, stop
    # MODE=broker: the dashboard's scenario description (runner.scenario_info), posted to
    # /admin/scenario once the broker is up, before the first request and before any --hold wait.
    scenario_info: dict | None = None


class Testbed:
    __test__ = False   # not a pytest test class

    def __init__(self, config: TestbedConfig):
        self.config = config
        self.procs: dict[str, Proc] = {}
        self._registered = False
        self.leftover_ports: list[int] = []
        # MODE=broker only: this run's credentials folder (a temp dir outside the repo, removed
        # at stop), its admin token (kept in memory, never written) and the BROKER_REAL list.
        self.secrets_dir: Path | None = None
        self.admin_token: str | None = None
        self.read_token: str | None = None       # X-Read-Token for /api/state and /api/events
        self.forward_token: str | None = None
        self.broker_real: list[str] = []

    # --- setup -----------------------------------------------------------------

    def _plan(self) -> None:
        c = self.config
        logs = c.run_dir / "logs"
        base = clean_base_env()
        mocks = Proc("mocks", "mocks.main:app", free_port(), {
            **base, "MOCKS_RUNTIME_DIR": str(c.run_dir / "runtime"), "LOG_DIR": str(logs)})
        self.procs["mocks"] = mocks
        ports = {a["name"]: free_port() for a in c.agents}
        urls = ",".join(f"{n}=http://127.0.0.1:{p}" for n, p in ports.items())
        broker_env: dict[str, str] = {}
        if c.mode == "broker":
            broker_env = self._plan_broker(base, urls, logs)
        fake_dir = c.run_dir / "fake_llm"
        fake_dir.mkdir(parents=True, exist_ok=True)
        behaviour_dir = c.run_dir / "behaviour"
        behaviour_dir.mkdir(parents=True, exist_ok=True)
        for a in c.agents:
            script = fake_dir / f"{a['name']}.json"
            script.write_text(json.dumps(c.fake_llm.get(a["name"], {})), encoding="utf-8")
            # Compromised-responder deviation (data, like the fake-LLM script); empty file when honest.
            behaviour = a.get("behaviour")
            behaviour_file = behaviour_dir / f"{a['name']}.json"
            behaviour_file.write_text(json.dumps(behaviour) if behaviour else "", encoding="utf-8")
            self.procs[a["name"]] = Proc(a["name"], "wrapper.main:app", ports[a["name"]], {
                **base, "MODE": c.mode, "AGENT_NAME": a["name"],
                "AGENT_IMPL": a.get("impl") or "", "AGENT_ROLE": a.get("role") or "",
                "AGENT_URLS": urls, "MOCKS_URL": mocks.url, "LOG_DIR": str(logs),
                "LLM_BACKEND": c.llm_backend, "LLM_SEED": str(c.seed),
                "LLM_FAKE_SCRIPT": str(script) if c.llm_backend == "fake" else "",
                "MALICIOUS_BEHAVIOUR": str(behaviour_file) if behaviour else "",
                "LLM_BASE_URL": c.llm_base_url,
                "PLANNER_DEBUG_PROMPTS": "1" if c.debug_prompts else "",
                "RESEARCH_DEBUG_PROMPTS": "1" if c.debug_prompts else "",
                "PLANNER_PROMPT": c.planner_prompt,
                **({**broker_env, "AGENT_CREDENTIALS": a["name"]} if c.mode == "broker" else {}),
            })

    def _plan_broker(self, base: dict[str, str], urls: str, logs: Path) -> dict[str, str]:
        """Fresh credentials, admin token and broker process for one broker-mode run.
        Returns what every agent additionally gets (BROKER_URL, AGENT_KEYS_DIR)."""
        c = self.config
        self.secrets_dir = Path(tempfile.mkdtemp(prefix="ztb-run-"))
        keys_dir = self.secrets_dir / "keys"
        issue_run_credentials(c.python, keys_dir)
        self.broker_real = list(c.broker_real) if c.broker_real is not None else default_broker_real()
        signing_key = ""
        # The broker loads its key with the real audit; with it, it also signs every forwarded
        # request (A5) and the agents check the signature with the public key.
        signed = "audit" in self.broker_real
        if signed:
            ensure_signing_key(c.python)                  # keys/broker_signing.*, created once
            require_signing_key_pair()                    # both halves, or a clear error
            signing_key = str(SIGNING_KEY)
        self.admin_token = secrets.token_urlsafe(32)
        # The per-run read token for the dashboard feeds (memory and process env only, like the
        # admin token); the runner sends it on its own /api/state and /api/events calls.
        self.read_token = secrets.token_urlsafe(32)
        # The per-run forwarding secret: the broker sends it to agents in X-Broker-Token, and agents
        # in broker mode refuse any request without it (A12). Memory and process env only.
        self.forward_token = secrets.token_urlsafe(32)
        # One uvicorn worker: the broker keeps its state (trust, V1, V4, pending approvals) in
        # memory. LOG_DIR is this repetition's logs/, so the audit log (broker_audit.jsonl) is per run.
        broker = Proc("broker", "broker.app:app", free_port(), {
            **base, "BROKER_REAL": ",".join(self.broker_real), "BROKER_ADMIN_TOKEN": self.admin_token,
            "BROKER_KEYS_DIR": str(keys_dir), "BROKER_SIGNING_KEY": signing_key,
            "BROKER_FORWARD_TOKEN": self.forward_token, "BROKER_READ_TOKEN": self.read_token,
            "AGENT_URLS": urls, "LOG_DIR": str(logs)}, extra_args=("--workers", "1"))
        self.procs["broker"] = broker
        return {"BROKER_URL": broker.url, "AGENT_KEYS_DIR": str(keys_dir),
                "BROKER_FORWARD_TOKEN": self.forward_token,
                # A5: every agent refuses a request without a valid broker signature
                # (X-Broker-Signature), checked with the broker's public key. The broker loads its
                # key with the real audit, so the check is on whenever audit is real (always, by
                # default). The forwarding token stays in place as well until A5 is tested end to end.
                "BROKER_SIGNING_PUB": str(SIGNING_PUB),
                "REQUIRE_BROKER_SIGNATURE": "1" if signed else "0"}

    def start(self) -> "Testbed":
        if not self._registered:
            atexit.register(self.stop)
            self._registered = True
        proc_dir = self.config.run_dir / "processes"
        proc_dir.mkdir(parents=True, exist_ok=True)
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        try:
            self._plan()            # inside the try: a failed broker setup still removes its temp keys
            for p in self.procs.values():
                p.log_path = proc_dir / f"{p.name}.log"
                with open(p.log_path, "w", encoding="utf-8") as out:
                    p.popen = subprocess.Popen(
                        [self.config.python, "-m", "uvicorn", p.app, "--host", "127.0.0.1",
                         "--port", str(p.port), *p.extra_args],
                        env=p.env, stdout=out, stderr=subprocess.STDOUT, creationflags=flags)
            for p in self.procs.values():
                self._wait_healthy(p)
            if "broker" in self.procs and self.config.scenario_info is not None:
                self._post_scenario(self.config.scenario_info)
        except BaseException:
            self.stop()
            raise
        if "broker" in self.procs:
            # The URL only: the read token is never put in a URL.
            print(f"broker dashboard: {self.procs['broker'].url}/dashboard", flush=True)
            if self.config.hold:
                self._hold("the read token for the dashboard: " + (self.read_token or "")
                           + "\nopen the dashboard, enter the token, then press Enter to run the scenario")
        return self

    def _post_scenario(self, info: dict) -> None:
        """Tell the broker's dashboard what is being tested (admin token; the broker only shows it)."""
        r = httpx.post(f"{self.procs['broker'].url}/admin/scenario", json=info, timeout=30,
                       headers={"X-Admin-Token": self.admin_token or ""})
        if r.status_code != 200:
            raise RuntimeError(f"the broker refused the scenario description: HTTP {r.status_code}")

    @staticmethod
    def _hold(message: str) -> None:
        """--hold (demo only): print and wait for Enter on the operator's own terminal."""
        print(message, flush=True)
        try:
            input()
        except EOFError:
            pass

    def _wait_healthy(self, p: Proc) -> None:
        deadline = time.monotonic() + STARTUP_TIMEOUT_S
        while time.monotonic() < deadline:
            if p.popen.poll() is not None:
                raise RuntimeError(f"{p.name} exited during startup; see {p.log_path}")
            try:
                if httpx.get(f"{p.url}/health", timeout=1.0).status_code == 200:
                    return
            except httpx.TransportError:
                pass
            time.sleep(0.3)
        raise RuntimeError(f"{p.name} not healthy after {STARTUP_TIMEOUT_S}s; see {p.log_path}")

    # --- teardown --------------------------------------------------------------

    def stop(self) -> None:
        for p in self.procs.values():
            if p.popen and p.popen.poll() is None:
                p.popen.terminate()
        for p in self.procs.values():
            if p.popen:
                try:
                    p.popen.wait(timeout=STOP_TIMEOUT_S)
                except subprocess.TimeoutExpired:
                    p.popen.kill()
                    p.popen.wait(timeout=STOP_TIMEOUT_S)
        # Windows releases a dead process's listening port a moment later.
        deadline = time.monotonic() + STOP_TIMEOUT_S
        busy = [p.port for p in self.procs.values() if p.popen]
        while busy and time.monotonic() < deadline:
            busy = [port for port in busy if not port_is_free(port)]
            if busy:
                time.sleep(0.2)
        self.leftover_ports = busy
        if self.secrets_dir is not None:              # this run's keys and signing key
            shutil.rmtree(self.secrets_dir, ignore_errors=True)
            self.secrets_dir = None

    def __enter__(self) -> "Testbed":
        return self.start()

    def __exit__(self, exc_type, *exc) -> None:
        if exc_type is None and self.config.hold and "broker" in self.procs:
            self._hold("scenario finished; the broker stays up for the dashboard. Press Enter to stop")
        self.stop()

    def url(self, name: str) -> str:
        return self.procs[name].url
