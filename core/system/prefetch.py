"""Download a project's dependencies while the host is still reviewing it.

The moment a member sends a project, Stratus works out what it needs
(detect.dependencies) and starts fetching it, so by the time the host clicks
Approve the packages are already on the laptop and the build is quick.

Nothing from the project runs before the host approves it:

* pip only downloads ready-made wheels (--only-binary :all:), so no
  setup.py is executed;
* npm installs with --ignore-scripts, so no install script runs.

On approval the build installs from these downloads (pip --find-links,
npm --cache), inside the same box and limits as before. If the host denies
the project the downloads are deleted.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import threading
from pathlib import Path

STEP_TIMEOUT = 300


def folder_size(folder: Path) -> int:
    return sum(path.stat().st_size for path in folder.rglob("*") if path.is_file()) if folder.exists() else 0


class Prefetch:
    """One project's downloads, in storage/staging/<request id>/."""

    def __init__(self, folder: Path, needs: dict, limit_mb: int = 1024):
        self.folder, self.needs, self.limit_bytes = Path(folder), needs or {}, max(limit_mb, 64) * 1024 * 1024
        self.packages = list(self.needs.get("install") or self.needs.get("packages") or [])
        self.tool = self.needs.get("tool", "")
        self.done: list[str] = []
        self.already: list[str] = []
        self.failed: list[str] = []
        self.state = "waiting"
        self.message = ""
        self.cancelled = threading.Event()
        self.thread: threading.Thread | None = None
        self.lock = threading.Lock()

    # ------------------------------------------------------------ public

    @property
    def pip_dir(self) -> Path: return self.folder / "pip"

    @property
    def npm_dir(self) -> Path: return self.folder / "npm"

    def start(self) -> "Prefetch":
        if self.tool in {"npm", "jdk"}:
            # The language itself first: a host without Node.js or a JDK gets a
            # portable one, in the background, while it reviews the project.
            from core.system import runtimes
            kind = "node" if self.tool == "npm" else "java"
            if not runtimes.present(kind):
                threading.Thread(target=runtimes.ensure, args=(kind,), daemon=True, name=f"runtime-{kind}").start()
        if self.tool not in {"pip", "npm"} or not self.packages:
            self.packages = []                     # nothing to download (a website, or Java's JDK)
            self.state = "ready"; return self
        self.folder.mkdir(parents=True, exist_ok=True)
        self.state = "downloading"
        self.thread = threading.Thread(target=self.run, daemon=True, name=f"prefetch-{self.folder.name}")
        self.thread.start()
        return self

    def wait(self, timeout: float = 900) -> None:
        if self.thread: self.thread.join(timeout)

    def cancel(self) -> None:
        """Stop downloading and delete everything downloaded so far (the host said no)."""
        self.cancelled.set(); self.wait(30)
        shutil.rmtree(self.folder, ignore_errors=True)
        self.state = "cancelled"

    def status(self) -> dict:
        with self.lock:
            total, finished = len(self.packages), len(self.done) + len(self.already) + len(self.failed)
            return {"state": self.state, "tool": self.tool, "total": total, "done": finished,
                    "downloaded": list(self.done), "already": list(self.already), "failed": list(self.failed),
                    "text": self.text(total, finished)}

    def text(self, total: int, finished: int) -> str:
        if self.state == "ready" and not total: return "No packages to install"
        if self.state == "downloading": return f"Downloading {total} package(s)… {finished}/{total}"
        if self.state == "ready": return f"{total} package(s) downloaded and ready" + (
            f" ({len(self.already)} already on this laptop)" if self.already else "")
        if self.state == "offline":
            return ("Couldn't download " + ", ".join(self.failed) + ": no internet, or the package doesn't exist. "
                    "They are tried once more when the project is approved.")
        return self.message or self.state

    # ------------------------------------------------------------ the work

    def run(self) -> None:
        try:
            if self.tool == "pip": self.fetch_pip()
            else: self.fetch_npm()
        except Exception as exc:                        # never let a download take the server down
            self.state, self.message = "failed", f"Downloading stopped: {exc}"
            return
        if self.cancelled.is_set(): return
        if self.state == "downloading": self.state = "offline" if self.failed else "ready"

    def record(self, package: str, outcome: str) -> None:
        with self.lock: getattr(self, outcome).append(package)

    def too_big(self) -> bool:
        if folder_size(self.folder) <= self.limit_bytes: return False
        self.state = "too_big"
        self.message = f"The packages are bigger than the {self.limit_bytes // 1048576} MB this server allows per project."
        return True

    def fetch_pip(self) -> None:
        venv = self.folder / "venv"
        try:
            subprocess.run(["python3", "-m", "venv", str(venv)], check=True, capture_output=True, timeout=120)
        except (OSError, subprocess.SubprocessError):
            self.state = "failed"
            self.message = "Python virtual environments are missing on the host (sudo apt install python3-venv)."
            return
        for package in self.packages:
            if self.cancelled.is_set() or self.too_big(): return
            command = [str(venv / "bin" / "pip"), "download", "--only-binary=:all:", "--dest", str(self.pip_dir),
                       "--retries", "1", "--timeout", "8", "--disable-pip-version-check", "--quiet", package]
            try: ok = subprocess.run(command, capture_output=True, timeout=STEP_TIMEOUT).returncode == 0
            except (OSError, subprocess.SubprocessError): ok = False
            if ok: self.record(package, "done")
            elif installed_on_host(package): self.record(package, "already")
            else: self.record(package, "failed")
        shutil.rmtree(venv, ignore_errors=True)
        self.too_big()

    def fetch_npm(self) -> None:
        from core.system import runtimes
        runtimes.ensure("node")
        if not shutil.which("npm"):
            self.state, self.message = "failed", "Node.js (npm) is not installed on the host."
            return
        work = self.folder / "node"; work.mkdir(parents=True, exist_ok=True)
        for package in self.packages:
            if self.cancelled.is_set() or self.too_big(): return
            command = ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--no-save", "--silent",
                       "--cache", str(self.npm_dir), "--fetch-retries=1", "--fetch-timeout=15000", package]
            try:
                done = subprocess.run(command, cwd=work, capture_output=True, timeout=STEP_TIMEOUT)
                ok, said = done.returncode == 0, (done.stderr or b"").decode("utf-8", "replace")
            except (OSError, subprocess.SubprocessError): ok, said = False, ""
            broken = re.search(r"error while loading shared libraries: ([\w.+-]+)", said)
            if broken:      # node itself can't start here: no point trying the other packages
                self.state = "failed"
                self.message = (f"Node.js can't start on this laptop: the system library {broken.group(1)} is missing "
                                "(for example sudo apt install libatomic1).")
                return
            self.record(package, "done" if ok else "failed")
        shutil.rmtree(work, ignore_errors=True)            # only the cache is kept
        self.too_big()


def installed_on_host(package: str) -> bool:
    """A package the host already installed (for example apt install python3-flask)."""
    probe = f"import importlib.metadata as m; m.version({package!r})"
    try: return subprocess.run(["python3", "-c", probe], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError): return False
