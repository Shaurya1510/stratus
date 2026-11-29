"""Facts about this Linux machine and its processes, read the Linux way.

Processes are checked through /proc, background children get their own
session (so a process tree is stopped by signalling its process group), and
the machine's RAM and CPU come from /proc/meminfo and /proc/cpuinfo.
"""
from __future__ import annotations

import os
import signal
import time
from pathlib import Path


def entry_command(subcommand: str = "") -> str:
    """How a person runs a Stratus command, for messages and new windows."""
    return f"./stratus.sh {subcommand}".strip()


def process_exists(pid) -> bool:
    """Whether a process with this id is running right now (a zombie does not count)."""
    try: pid = int(pid)
    except (TypeError, ValueError): return False
    if pid <= 0: return False
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return False
    return state != "Z"


def is_stratus_server(pid) -> bool:
    """Whether this process id is a running Stratus server, not just any process.

    After a reboot (or a crash) the recorded id can belong to some unrelated
    program. Trusting the id alone then showed a server as running that was
    not, refused to start a new one, and Stop sent SIGTERM to a stranger.
    """
    if not process_exists(pid): return False
    try: arguments = Path(f"/proc/{int(pid)}/cmdline").read_bytes().split(b"\0")
    except (OSError, ValueError): return False
    return b"core.server" in arguments


def detached_popen_options() -> dict:
    """Popen arguments for a child in its own session: a Ctrl+C here does not reach it,
    and its whole process group can be stopped together."""
    return {"start_new_session": True}


background_popen_options = detached_popen_options


def stop_process_tree(pid, timeout: float = 5.0) -> None:
    """Stop a process and everything in its process group: SIGTERM, then SIGKILL."""
    try: pid = int(pid)
    except (TypeError, ValueError): return
    if pid <= 0: return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try: os.killpg(pid, sig)
        except (ProcessLookupError, PermissionError):
            # Not the leader of its own group: signal just that process.
            try: os.kill(pid, sig)
            except (ProcessLookupError, PermissionError): return
        deadline = time.monotonic() + (timeout if sig == signal.SIGTERM else 1.0)
        while time.monotonic() < deadline:
            if not process_exists(pid): return
            time.sleep(0.1)


def venv_executable(venv: Path, name: str) -> Path:
    return venv / "bin" / name


def venv_bin(venv: Path) -> Path:
    return venv / "bin"


def default_path() -> str:
    return os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")


# ------------------------------------------------------------ this machine

def memory_status() -> dict:
    """Total and available memory in megabytes, from /proc/meminfo (0 when unknown)."""
    values = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            values[key] = int(rest.split()[0]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return {"total_mb": values.get("MemTotal", 0), "free_mb": values.get("MemAvailable", 0)}


def total_ram_mb() -> int:
    return memory_status()["total_mb"]


def cpu_model() -> str:
    """The processor's name from /proc/cpuinfo, e.g. "AMD Ryzen 7 7840HS"."""
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("model name"): return line.split(":", 1)[1].strip()
    except OSError:
        pass
    import platform
    return platform.processor() or "unknown processor"


def process_usage(pid) -> dict:
    """Memory (MB, resident) and CPU time (seconds) of a process and its whole process group."""
    try: pid = int(pid)
    except (TypeError, ValueError): return {"memory_mb": 0, "cpu_seconds": 0.0}
    ticks, page = os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE")
    memory, cpu = 0, 0.0
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit(): continue
        try:
            fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            if int(entry.name) != pid and int(fields[2]) != pid: continue      # fields[2] is the process group
            memory += int((entry / "statm").read_text().split()[1]) * page
            cpu += (int(fields[11]) + int(fields[12])) / ticks
        except (OSError, ValueError, IndexError):
            continue
    return {"memory_mb": memory // 1048576, "cpu_seconds": cpu}
