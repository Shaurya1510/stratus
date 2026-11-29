"""Confinement for guest applications.

Without this, an uploaded project runs as the person hosting it, with their whole
home directory in reach: SSH keys, documents, browser data, and
~/.config/stratus/device.json, which holds the private key protecting every
encrypted message on the server. A fifteen-line Flask app could quietly copy it.

systemd's own sandboxing closes that, and needs no root: a transient user
service can be told it may see only its own directories. Sandboxing applies to
services, not to `--scope` units, which is why applications are started as
transient units here.

Not every machine can do this — a bare SSH login without lingering has no user
manager — so `start_command` reports which tier it achieved and the caller can
tell the host plainly rather than pretending an app is confined when it is not.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

UNIT_PREFIX = "stratus-"

# How strongly projects can be locked in on this machine, found once:
#   "full"   - systemd can hide the host's home and make the system read-only
#   "limits" - only RAM / CPU / task limits work (Ubuntu 23.10+ blocks the
#              user namespaces the full box needs, unless the host allows them)
#   "none"   - no systemd user manager at all
_MODE: str | None = None
ENABLE_FULL_BOX = "sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0"

# Exit statuses systemd gives a unit whose sandbox it could not set up, before
# the command ran: 218 CAPABILITIES, 226 NAMESPACE, 228 SECCOMP.
BOX_REFUSED = {218, 226, 228}


def unit_name(deployment_id: str) -> str:
    return f"{UNIT_PREFIX}{deployment_id}.service"


def available() -> bool:
    """Can this machine run transient user services at all?"""
    if not shutil.which("systemd-run") or not shutil.which("systemctl"): return False
    if not os.environ.get("XDG_RUNTIME_DIR"): return False
    try:
        completed = subprocess.run(["systemctl", "--user", "is-system-running"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError): return False
    # "degraded" and "starting" are still usable; only a missing manager is not.
    return completed.returncode == 0 or (completed.stdout or "").strip() in {"degraded", "starting", "running", "maintenance"}


def _try_unit(properties: list[str], command: list[str]) -> bool:
    import uuid
    launch = ["systemd-run", "--user", "--quiet", "--wait", "--pipe", "--collect",
              f"--unit={UNIT_PREFIX}probe-{uuid.uuid4().hex[:8]}.service"]
    for item in properties: launch += ["--property", item]
    try:
        return subprocess.run(launch + command, capture_output=True, text=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def mode(probe_folder: Path | None = None) -> str:
    """Probe once which box this machine can give projects: "full", "limits" or "none"."""
    global _MODE
    if _MODE is not None: return _MODE
    if not available():
        _MODE = "none"; return _MODE
    folder = Path(probe_folder or Path.home() / ".local" / "share" / "stratus" / "probe")
    (folder / "data").mkdir(parents=True, exist_ok=True)
    (folder / "ok").write_text("ok", encoding="utf-8")
    # A file just outside the box. If the box really works it is invisible.
    canary = folder.parent / f"{folder.name}-canary"
    canary.write_text("hidden", encoding="utf-8")
    # The probe uses the very properties a project gets, and checks that they
    # took effect. A user manager that cannot build the namespaces (Ubuntu's
    # AppArmor userns restriction) either refuses some of them outright
    # (PrivateDevices, ProtectKernelModules: "Failed to drop capabilities") or
    # silently ignores ProtectHome, which would leave the host's files in reach
    # while every screen said "locked in".
    full = confinement_properties(folder, folder / "data", None)
    check = f'test -r "{folder / "ok"}" && ! test -e "{canary}"'
    if _try_unit(full, ["/bin/sh", "-c", check]):
        _MODE = "full"
    elif _try_unit(["MemoryMax=64M", "CPUQuota=50%"], ["/bin/true"]):
        _MODE = "limits"
    else:
        _MODE = "none"
    return _MODE


def describe_mode(current: str) -> str:
    return {"full": "Member projects run locked in: they cannot see your files.",
            "limits": "Member projects get RAM and CPU limits but are not hidden from your files "
                      f"(Ubuntu blocks the full box). To lock them in: {ENABLE_FULL_BOX}",
            "none": "This laptop has no systemd user session, so member projects run without a box. "
                    "Log in to a desktop session (or run 'sudo loginctl enable-linger $USER')."}.get(current, "")


def journal(deployment_id: str, lines: int = 25, build: bool = False) -> str:
    """The last lines systemd recorded for a project's unit (why it failed, if it did)."""
    unit = f"{UNIT_PREFIX}build-{deployment_id}.service" if build else unit_name(deployment_id)
    try:
        completed = subprocess.run(["journalctl", "--user", "-u", unit, "-n", str(lines), "--no-pager", "-o", "cat"],
                                   capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    text = (completed.stdout or "").strip()
    return "" if text.startswith("-- No entries --") else text


def confinement_properties(source: Path, data: Path, runtime: Path | None) -> list[str]:
    """Let the application see its own three directories and nothing else."""
    readable = [str(source)]
    if runtime and runtime.exists(): readable.append(str(runtime))
    properties = [
        "ProtectHome=tmpfs",            # the host's documents and keys disappear
        "ProtectSystem=strict",         # the rest of the filesystem is read-only
        "ProtectProc=invisible",        # other processes are not listed in /proc
        "ProcSubset=pid",               # ...and neither is the rest of /proc
        "PrivateIPC=yes",
        f"ReadWritePaths={data}",       # except this application's own data
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "NoNewPrivileges=yes",
        "RestrictSUIDSGID=yes",
        "RestrictNamespaces=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "LockPersonality=yes",
        "UMask=0077",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        "SystemCallFilter=@system-service",
        "SystemCallErrorNumber=EPERM",
    ]
    properties += [f"BindReadOnlyPaths={path}" for path in readable + portable_runtimes()]
    properties.append(f"BindPaths={data}")
    return properties


def portable_runtimes() -> list[str]:
    """Node.js / JDK downloaded by Stratus into the home folder the box hides."""
    from core.system.runtimes import PORTABLE
    return [str(PORTABLE)] if PORTABLE.is_dir() else []


def resource_properties(memory_mb: int, cpu_percent: int, tasks: int = 96) -> list[str]:
    return [f"MemoryMax={memory_mb}M", f"CPUQuota={cpu_percent}%", f"TasksMax={tasks}", "MemorySwapMax=0"]


def build_command(deployment_id: str, command: str, environment: dict, properties: list[str], working_directory: Path,
                  log: Path | None = None) -> list[str]:
    launch = ["systemd-run", "--user", "--quiet", "--collect", f"--unit={unit_name(deployment_id)}",
              f"--working-directory={working_directory}"]
    if log is not None:
        # systemd opens the log before it hides anything, so the app's own
        # output still reaches the log the host and the member read.
        launch += ["--property", f"StandardOutput=append:{log}", "--property", f"StandardError=append:{log}"]
    for key, value in environment.items():
        launch += ["--setenv", f"{key}={value}"]
    for item in properties:
        launch += ["--property", item]
    launch += ["/bin/bash", "-lc", command]
    return launch


def build_properties(source: Path, runtime: Path) -> list[str]:
    """Confinement for a build step.

    A build has to write where a running application does not: into its own
    source tree, to unpack node_modules, and into the runtime folder, to create
    a virtual environment. Everything protecting the host is kept, above all
    ProtectHome, which is what keeps ~/.config/stratus/device.json out of reach
    of a package's install script.

    The system call filter is wider than the one used at run time because
    compilers and package managers legitimately fork, exec and change file
    modes; @system-service alone makes many wheels fail to build.
    """
    return [
        "ProtectHome=tmpfs",
        "ProtectSystem=strict",
        "ProtectProc=invisible",
        "ProcSubset=pid",
        # The project and its environment usually live in the host's home,
        # which ProtectHome hides: bind them back in, writable.
        f"BindPaths={source}",
        f"BindPaths={runtime}",
        *[f"BindReadOnlyPaths={path}" for path in portable_runtimes()],
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "NoNewPrivileges=yes",
        "RestrictSUIDSGID=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "LockPersonality=yes",
        "UMask=0077",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
        "SystemCallFilter=@system-service @process @file-system",
        "SystemCallErrorNumber=EPERM",
    ]


def run_build(deployment_id: str, command: list[str] | str, environment: dict,
              properties: list[str], working_directory: Path, timeout: float) -> subprocess.CompletedProcess:
    """Run one build command as a confined, synchronous transient unit.

    `--wait` makes systemd-run block until the unit finishes and adopt its exit
    status, so this behaves like an ordinary subprocess call while still being
    sandboxed. `--pipe` keeps the output on our own stdout/stderr instead of
    sending it to the journal, so the build log still reaches the person who
    uploaded the project.
    """
    launch = ["systemd-run", "--user", "--quiet", "--wait", "--pipe", "--collect",
              f"--unit={UNIT_PREFIX}build-{deployment_id}.service",
              f"--working-directory={working_directory}"]
    for key, value in environment.items():
        launch += ["--setenv", f"{key}={value}"]
    for item in properties:
        launch += ["--property", item]
    if isinstance(command, str):
        launch += ["/bin/bash", "-lc", command]
    else:
        launch += list(command)
    return subprocess.run(launch, capture_output=True, text=True, timeout=timeout)


def main_pid(deployment_id: str) -> int | None:
    try:
        completed = subprocess.run(["systemctl", "--user", "show", "-p", "MainPID", "--value", unit_name(deployment_id)],
                                   capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError): return None
    value = (completed.stdout or "").strip()
    return int(value) if value.isdigit() and int(value) > 0 else None


def is_active(deployment_id: str) -> bool:
    try:
        completed = subprocess.run(["systemctl", "--user", "is-active", unit_name(deployment_id)],
                                   capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError): return False
    return (completed.stdout or "").strip() == "active"


def stop_unit(deployment_id: str) -> None:
    for verb in ("stop", "reset-failed"):
        try: subprocess.run(["systemctl", "--user", verb, unit_name(deployment_id)], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError): pass
