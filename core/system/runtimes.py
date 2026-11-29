"""Portable language runtimes, so a project never fails on a missing Node or JDK.

The host may not have Node.js or a JDK, and may not be able (or willing) to
install them with apt. Stratus then downloads an official portable build once,
into ~/.local/share/stratus/runtimes/portable/, and puts its bin/ folder at the
front of PATH for the server and every project it builds and runs. Nothing is
installed system-wide and no root is needed.

    python -m core.system.runtimes ensure node java   # fetch what is missing
    python -m core.system.runtimes status
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import sys
import tarfile
import tempfile
import threading
import urllib.request
from pathlib import Path

PORTABLE = Path.home() / ".local" / "share" / "stratus" / "runtimes" / "portable"

NODE_MAJOR = 22          # current LTS line
JDK_MAJOR = 21           # LTS

# What a runtime must provide before it counts as present.
COMMANDS = {"node": ("node", "npm"), "java": ("java", "javac")}

_lock = threading.Lock()


def _arch(kind: str) -> str:
    machine = platform.machine().lower()
    if machine in {"x86_64", "amd64"}: return "x64"
    if machine in {"aarch64", "arm64"}: return "arm64" if kind == "node" else "aarch64"
    raise RuntimeError(f"no portable {kind} build for this processor ({machine})")


def bin_dirs() -> list[Path]:
    """The bin/ folders of the portable runtimes already downloaded."""
    return [folder / "bin" for folder in (PORTABLE / "node", PORTABLE / "jdk") if (folder / "bin").is_dir()]


def apply_path() -> None:
    """Put the portable runtimes first on PATH for this process and its children."""
    current = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin").split(os.pathsep)
    extra = [str(path) for path in bin_dirs() if str(path) not in current]
    if extra: os.environ["PATH"] = os.pathsep.join(extra + current)
    jdk = PORTABLE / "jdk"
    if (jdk / "bin" / "java").exists(): os.environ.setdefault("JAVA_HOME", str(jdk))


def present(kind: str) -> bool:
    apply_path()
    return all(shutil.which(command) for command in COMMANDS[kind])


def _download(url: str, destination: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "stratus-runtime-fetch"})
    with urllib.request.urlopen(request, timeout=60) as response, destination.open("wb") as output:
        shutil.copyfileobj(response, output, 1024 * 1024)


def _node_url() -> str:
    request = urllib.request.Request("https://nodejs.org/dist/index.json", headers={"User-Agent": "stratus-runtime-fetch"})
    with urllib.request.urlopen(request, timeout=30) as response:
        releases = json.load(response)
    arch = _arch("node")
    for release in releases:
        if release["version"].startswith(f"v{NODE_MAJOR}.") and f"linux-{arch}" in release.get("files", []):
            version = release["version"]
            return f"https://nodejs.org/dist/{version}/node-{version}-linux-{arch}.tar.xz"
    raise RuntimeError(f"no Node.js {NODE_MAJOR} build found for linux-{arch}")


def _jdk_url() -> str:
    return (f"https://api.adoptium.net/v3/binary/latest/{JDK_MAJOR}/ga/linux/{_arch('java')}"
            "/jdk/hotspot/normal/eclipse")


def _safe_members(archive: tarfile.TarFile, root: Path):
    for member in archive.getmembers():
        target = (root / member.name).resolve()
        if not str(target).startswith(str(root.resolve())): continue
        yield member


def fetch(kind: str, log=print) -> Path:
    """Download and unpack one portable runtime; returns its folder."""
    name = {"node": "node", "java": "jdk"}[kind]
    url = _node_url() if kind == "node" else _jdk_url()
    PORTABLE.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{name}-", dir=PORTABLE))
    try:
        log(f"Downloading a portable {'Node.js' if kind == 'node' else 'JDK'} (one time)…")
        archive_path = staging / "runtime.tar"
        _download(url, archive_path)
        with tarfile.open(archive_path) as archive:
            archive.extractall(staging / "x", members=list(_safe_members(archive, staging / "x")))
        tops = [item for item in (staging / "x").iterdir() if item.is_dir()]
        if len(tops) != 1 or not (tops[0] / "bin").is_dir():
            raise RuntimeError(f"unexpected layout in the {name} download")
        final = PORTABLE / name
        if final.exists(): shutil.rmtree(final)
        tops[0].rename(final)
        log(f"Portable {name} ready in {final}")
        return final
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def ensure(kind: str, log=print) -> bool:
    """Make `kind` ("node" or "java") available, downloading it if needed. True when it is."""
    if kind not in COMMANDS: return True
    with _lock:
        if present(kind): return True
        try:
            fetch(kind, log)
        except Exception as error:          # no internet, unknown processor, …
            log(f"Could not download {kind}: {error}")
            return False
        return present(kind)


def main(argv: list[str]) -> int:
    if argv[:1] == ["status"]:
        apply_path()
        for kind, commands in COMMANDS.items():
            print(f"{kind}: " + ", ".join(f"{command}={shutil.which(command) or 'missing'}" for command in commands))
        return 0
    if argv[:1] == ["ensure"]:
        kinds = argv[1:] or list(COMMANDS)
        return 0 if all([ensure(kind) for kind in kinds]) else 1
    print(__doc__)
    return 2


if __name__ == "__main__": sys.exit(main(sys.argv[1:]))
