from __future__ import annotations

import os
import json
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import time
import uuid
from pathlib import Path

from core.system import sandbox
from core.system import linux
from core.platform.database import Database

ALLOWED_RUNTIMES = {"static", "python", "node", "java"}
BUILD_TIMEOUT_SECONDS = 600

# The upload limit caps the compressed archive; these cap what it may become
# once unpacked, so a small file cannot fill the host's drive.
MAX_EXTRACTED_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 20_000


def suggest_memory(current_mb: int) -> int:
    """A RAM allowance to try after running out at `current_mb`: about 1.5x, in 32 MB steps."""
    return int(-(-max(current_mb, 64) * 1.5 // 32) * 32)


def tail_note(log: Path, lines: int = 8) -> str:
    tail = log_tail(log, lines)
    return f"\nDetails from the app's log:\n{tail}" if tail else ""


def explain_failure(tail: str, stage: str, memory_mb: int = 0) -> str:
    """Turn a log into one plain sentence about what went wrong, plus the log lines.

    `stage` is "build" (installing or compiling), "start" (it stopped right
    after starting) or "crash" (it stopped later on its own).
    """
    import re as _re
    text = tail or ""
    message = ""
    found = _re.search(r'File "([^"]+)", line (\d+)[\s\S]*?(SyntaxError|IndentationError|TabError): (.+)', text)
    if found:
        message = f"Syntax error in {Path(found.group(1)).name} at line {found.group(2)}: {found.group(4).strip()}."
    if not message:
        found = _re.search(r"([\w./\\-]+\.java):(\d+): error: (.+)", text)
        if found: message = f"Java compile error in {Path(found.group(1)).name} at line {found.group(2)}: {found.group(3).strip()}."
    if not message:
        found = _re.search(r"([\w./\\:-]+\.(?:js|mjs|cjs)):(\d+)[\s\S]*?SyntaxError: (.+)", text)
        if found: message = f"Syntax error in {Path(found.group(1)).name} at line {found.group(2)}: {found.group(3).strip()}."
    if not message:
        found = _re.search(r"No module named '([^']+)'", text)
        if found: message = (f"The app needs the Python package '{found.group(1)}', which is not installed. Add it to "
                             "requirements.txt; with no internet it must already be on the host.")
    if not message:
        found = _re.search(r"Cannot find module '([^']+)'", text)
        if found: message = (f"The app needs the Node.js module '{found.group(1)}', which is not installed. Add it to "
                             "package.json; with no internet it can't be downloaded.")
    if not message and ("MemoryError" in text or "OutOfMemoryError" in text or "heap out of memory" in text
                        or "OVER_LIMIT" in text):
        message = (f"Ran out of memory at {memory_mb} MB; it needs more, try about {suggest_memory(memory_mb)} MB."
                   if memory_mb else "The app ran out of memory. Ask the host for more RAM per app, or use less memory.")
    if not message and ("EADDRINUSE" in text or "Address already in use" in text or "address already in use" in text
                        or "BindException" in text):
        message = "The app tried to use a port that is already taken. Make it listen on the PORT environment variable."
    if not message and ("javac: not found" in text or "javac: command not found" in text or "java: not found" in text
                        or "java: command not found" in text or "java is not installed" in text):
        message = "Java is not installed on the host, so this project can't run."
    if not message:
        found = _re.search(r"([\w.+-]+): error while loading shared libraries: ([\w.+-]+)", text)
        if found: message = (f"{Path(found.group(1)).name} cannot start on the host: the system library {found.group(2)} "
                             "is missing. The host needs to install it (for example sudo apt install libatomic1).")
    if not message and ("node: not found" in text or "npm: not found" in text or "node: command not found" in text
                        or "npm: command not found" in text):
        message = "Node.js is not installed on the host, so this project can't run."
    if not message:
        message = {"build": "Building the project failed.", "start": "The app stopped right after starting.",
                   "crash": "The app stopped by itself while running."}.get(stage, "The app failed.")
    return message + (f"\nDetails from the app's log:\n{text}" if text else "")


OFFLINE_MESSAGE = ("this project needs packages from the internet; it can't be built offline "
                   "({tool} could not download them). ")


def install_failure(tool: str, build_log: Path) -> str:
    """Why installing packages failed: a broken tool on the host, or no internet."""
    tail = log_tail(build_log, 15)
    if "error while loading shared libraries" in tail or ": not found" in tail or "command not found" in tail:
        return explain_failure(tail, "build")
    return OFFLINE_MESSAGE.format(tool=tool) + log_tail(build_log)


def log_tail(log: Path, lines: int = 3) -> str:
    try:
        kept = [line for line in log.read_text(encoding="utf-8", errors="replace").strip().splitlines()
                if not line.startswith("[stratus] WARNING")]
        return "\n".join(kept[-lines:])
    except OSError: return ""


def node_has_dependencies(package: Path) -> bool:
    """npm install is only needed (and only needs the internet) when there is something to install."""
    try: data = json.loads(package.read_text(encoding="utf-8") or "{}")
    except (OSError, ValueError): return True
    return bool(data.get("dependencies") or data.get("devDependencies"))


def parse_manifest(project: Path) -> dict[str, str]:
    manifest = project / "stratus.yaml"
    if not manifest.is_file():
        raise ValueError("stratus.yaml is required")
    fields: dict[str, str] = {}
    for raw in manifest.read_text(encoding="utf-8").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if ":" not in raw:
            raise ValueError("manifest lines must be key: value")
        key, value = raw.split(":", 1)
        value = value.strip()
        # Only quotes around the whole value are YAML quoting; a command such as
        # javac -d build "Main.java" keeps its own quotes.
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'": value = value[1:-1]
        fields[key.strip()] = value
    for required in ("name", "runtime", "start"):
        if not fields.get(required):
            raise ValueError(f"manifest missing {required}")
    if fields["runtime"] not in ALLOWED_RUNTIMES:
        raise ValueError("runtime must be static, python, node or java")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}", fields["name"]):
        raise ValueError("manifest name contains unsupported characters")
    return fields


def safe_extract(archive: Path, destination: Path,
                 max_bytes: int = MAX_EXTRACTED_BYTES, max_entries: int = MAX_ARCHIVE_ENTRIES) -> None:
    """Unpack an upload, refusing anything that could damage the host.

    Three separate dangers are checked before a single byte is written:

    * Path traversal — an entry named ``../../.ssh/authorized_keys`` would
      otherwise overwrite exactly that file.
    * Links — a symlink or hardlink pointing outside the destination turns a
      later write into a write anywhere on the filesystem.
    * Decompression bombs — the upload limit caps the *compressed* size, and a
      few megabytes of gzip can expand to many gigabytes. The declared sizes in
      the archive header are summed first, so an oversized archive is rejected
      rather than filling the drive during extraction.
    """
    total = 0
    with tarfile.open(archive, "r:*") as bundle:
        members = bundle.getmembers()
        if len(members) > max_entries:
            raise ValueError(f"archive contains {len(members)} entries; the limit is {max_entries}")
        for member in members:
            target = (destination / member.name).resolve()
            if not target.is_relative_to(destination.resolve()) or member.issym() or member.islnk():
                raise ValueError("unsafe archive entry")
            if member.size < 0:
                raise ValueError("archive declares a negative file size")
            total += member.size
            if total > max_bytes:
                raise ValueError(
                    f"archive expands to more than {max_bytes // (1024 * 1024)} MB; "
                    "refusing to extract it")
        bundle.extractall(destination, filter="data")


def inspect_archive(archive: Path) -> dict:
    """Summarise an upload so a host can approve it knowing what is inside."""
    files, total, dependencies, flags = [], 0, [], []
    with tarfile.open(archive, "r:*") as bundle:
        for member in bundle.getmembers():
            if member.issym() or member.islnk(): flags.append(f"archive contains a link: {member.name}")
            if member.mode & 0o4000 or member.mode & 0o2000: flags.append(f"setuid/setgid file: {member.name}")
            if not member.isfile(): continue
            files.append({"name": member.name, "size": member.size})
            total += member.size
            if Path(member.name).name in {"requirements.txt", "package.json"}:
                try: dependencies.append({"file": member.name, "body": bundle.extractfile(member).read(65536).decode("utf-8", "replace")})
                except Exception: pass
    files.sort(key=lambda item: -item["size"])
    return {"file_count": len(files), "total_bytes": total, "files": files[:200], "dependencies": dependencies, "flags": flags}


class DeploymentManager:
    def __init__(self, storage: Path, database: Database, port_min: int, port_max: int):
        self.storage = storage.resolve()
        if self.storage == Path("/"):
            raise ValueError("storage root cannot be /")
        self.database, self.port_min, self.port_max = database, port_min, port_max
        # Python virtual environments and node_modules need Unix symlinks and
        # executable bits. External demo disks may be exFAT, so keep regenerable
        # runtime files on the native filesystem while source and persistent app
        # data stay on the selected Stratus storage disk.
        self.runtime_root = Path(
            os.environ.get(
                "STRATUS_RUNTIME_ROOT",
                Path.home() / ".local" / "share" / "stratus" / "runtimes",
            )
        ).expanduser().resolve()
        self.runtime_root.mkdir(parents=True, exist_ok=True)
        self.sandboxed = sandbox.available()
        self._box: str | None = None
        import threading
        self._port_lock = threading.Lock()
        # Set by the server: the access proxy members open projects through.
        # Without it (tools, tests) projects listen on their public port.
        self.proxy = None
        for name in ("deployments", "app-data", "uploads", "logs", "backups"):
            (self.storage / name).mkdir(parents=True, exist_ok=True)

    # Behind the proxy a project really listens on 127.0.0.1, this far above its public port.
    INTERNAL_OFFSET = 1000

    def proxied(self, item: dict) -> bool:
        return self.proxy is not None and item.get("owner") != "system"

    def listen_port(self, item: dict) -> int:
        """The port the project's own process listens on."""
        return int(item.get("internal_port") or 0) if self.proxied(item) else int(item["port"])

    def _allocate_internal_port(self, item: dict) -> int:
        with self._port_lock:
            for port in range(self.port_min + self.INTERNAL_OFFSET, self.port_max + self.INTERNAL_OFFSET + 1):
                if self.database.port_is_reserved(port): continue
                with socket.socket() as probe:
                    if probe.connect_ex(("127.0.0.1", port)) != 0:
                        self.database.set_internal_port(item["id"], port)
                        return port
        raise RuntimeError("no free internal application port available")

    def _allocate_port(self) -> int:
        for port in range(self.port_min, self.port_max + 1):
            if self.database.port_is_reserved(port):
                continue
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) != 0:
                    return port
        raise RuntimeError("no free application port available")

    def memory_limit(self, item: dict) -> int:
        """The app's own RAM allowance if the host gave it one, else the policy's per-app limit."""
        return int(item.get("memory_mb") or 0) or int(self.database.get_policy().get("max_memory_mb", 256))

    def deploy(self, owner: str, archive: Path, app_name: str = "", progress=None, memory_mb: int = 0,
               prefetched: Path | None = None, access=None) -> dict:
        """Unpack, build, start and health-check a project.

        `progress(stage)` is told as it moves through BUILDING, STARTING and
        CHECKING, so the person who sent it sees where it is. Any failure is
        raised as a RuntimeError whose text says, in plain words, what went
        wrong and what to do, followed by the last lines of its log.
        """
        progress = progress or (lambda stage: None)
        deployment_id = uuid.uuid4().hex[:12]
        root = self.storage / "deployments" / deployment_id
        source = root / "source"
        source.mkdir(parents=True)
        # A guest may not unpack more than the persistent-data allowance the
        # host granted it; built-in applications use the standard ceiling.
        budget = MAX_EXTRACTED_BYTES
        if owner != "system":
            budget = min(budget, max(self.database.get_policy()["max_data_mb"], 1) * 1024 * 1024)
        safe_extract(archive, source, max_bytes=budget)
        children = list(source.iterdir())
        if len(children) == 1 and children[0].is_dir() and not (source / "stratus.yaml").exists():
            inner = children[0]
            for item in inner.iterdir():
                shutil.move(str(item), source)
            inner.rmdir()
        if not (source / "stratus.yaml").is_file():
            # No manifest: work out how to run it from the files themselves.
            from core.system.detect import detect_project, write_manifest
            plan = detect_project(source)
            if plan["problems"]: raise RuntimeError("; ".join(plan["problems"]))
            # The unpacked folder is always called "source"; the sender's name for it is better.
            import re as _re
            clean = _re.sub(r"[^A-Za-z0-9 _.-]+", "-", app_name or "").strip(" -.")[:64]
            if clean and clean[0].isalnum(): plan["name"] = clean
            write_manifest(source, plan)
        manifest = parse_manifest(source)
        data = self.storage / "app-data" / deployment_id
        data.mkdir(parents=True)
        # Two approvals at once must not be handed the same port.
        with self._port_lock:
            port = self._allocate_port()
            values = {"id": deployment_id, "owner": owner, "name": manifest["name"], "runtime": manifest["runtime"], "source_path": str(source), "data_path": str(data), "port": port, "start_command": manifest["start"], "auto_start": int(manifest.get("auto_start", "false").lower() == "true"),
                      "access": access}
            self.database.create(values)
        if memory_mb: self.database.set_app_memory(deployment_id, memory_mb)
        owner_deployments = self.storage / "users" / owner / "deployments"
        owner_deployments.mkdir(parents=True, exist_ok=True)
        (owner_deployments / f"{deployment_id}.json").write_text(json.dumps(values, indent=2), encoding="utf-8")
        try:
            seen = []
            def told(stage):
                seen.append(stage); progress(stage)
            try:
                self.build(deployment_id, manifest, source, root, guest=owner != "system",
                           prefetched=prefetched, progress=told)
                if not seen: progress("BUILDING")
            except subprocess.TimeoutExpired:
                raise RuntimeError(f"Building took longer than {BUILD_TIMEOUT_SECONDS // 60} minutes and was stopped.") from None
            except subprocess.CalledProcessError:
                raise RuntimeError(explain_failure(log_tail(root / "build.log", 15), "build")) from None
            progress("STARTING")
            self.start(deployment_id, progress=progress)
            return self.database.get(deployment_id) or values
        except Exception:
            self.database.update_state(deployment_id, "BUILD_FAILED", None, "STOPPED")
            raise

    def build(self, deployment_id: str, manifest: dict, source: Path, root: Path,
              guest: bool = True, prefetched: Path | None = None, progress=None) -> None:
        """Install dependencies and run the project's declared build step.

        Everything here executes code that came out of the upload, so for a
        guest project it all runs confined. The built-in websites are part of
        Stratus itself and are built directly.
        """
        build_log = root / "build.log"
        from core.system import runtimes
        if manifest["runtime"] in runtimes.COMMANDS and not runtimes.ensure(manifest["runtime"]):
            name = "a JDK" if manifest["runtime"] == "java" else "Node.js"
            raise RuntimeError(f"{name} is not installed on the host and could not be downloaded (no internet?)")
        runtime_home = self.runtime_root / deployment_id
        runtime_home.mkdir(parents=True, exist_ok=True)
        confined = guest and self.sandboxed and self.box() != "none"
        progress = progress or (lambda stage: None)
        # Packages downloaded while the host was reviewing (core/system/prefetch.py)
        # move into the project's own runtime folder, which the build box can see.
        cache = runtime_home / "prefetch"
        if prefetched and Path(prefetched).is_dir():
            shutil.rmtree(cache, ignore_errors=True); shutil.move(str(prefetched), str(cache))
        if manifest["runtime"] == "python" and not (source / "requirements.txt").exists():
            # No requirements.txt: the packages its code imports are installed instead.
            from core.system.detect import dependencies
            found = dependencies(source, "python")
            if found["packages"]:
                (source / "requirements.txt").write_text(
                    "# Written by Stratus from the imports in the code\n" + "\n".join(found["packages"]) + "\n",
                    encoding="utf-8")
        if manifest["runtime"] == "node" and not (source / "package.json").exists():
            from core.system.detect import dependencies
            found = dependencies(source, "node")
            if found["packages"]:
                (source / "package.json").write_text(json.dumps(
                    {"name": "app", "private": True, "dependencies": {name: "*" for name in found["packages"]}}, indent=2),
                    encoding="utf-8")

        def step(command, shell: bool = False) -> None:
            if confined:
                self.run_confined_build(deployment_id, command, source, runtime_home, build_log)
                return
            with build_log.open("a", encoding="utf-8") as log:
                subprocess.run(command, cwd=source, shell=shell, check=True, stdout=log,
                               stderr=subprocess.STDOUT, timeout=BUILD_TIMEOUT_SECONDS)

        if manifest["runtime"] == "python" and (source / "requirements.txt").exists():
            progress("INSTALLING")
            venv = runtime_home / "venv"
            # Creating the environment runs no project code, so it is done
            # directly; installing into it does, so that step is confined.
            # --system-site-packages lets packages the host already installed
            # (apt install python3-flask) count, so pip has nothing to
            # download and the project builds with no internet.
            try:
                subprocess.run(["python3", "-m", "venv", "--system-site-packages", str(venv)], check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=BUILD_TIMEOUT_SECONDS)
            except (OSError, subprocess.CalledProcessError):
                raise RuntimeError("Python virtual environments are not available on the host: ask the host to "
                                   "install python3-venv (sudo apt install python3-venv).") from None
            # Short timeouts and one retry: with no internet this fails in
            # seconds with a clear message instead of hanging the build.
            quick = ["--retries", "1", "--timeout", "8", "--disable-pip-version-check"]
            if (cache / "pip").is_dir(): quick += ["--find-links", str(cache / "pip")]
            try:
                step([str(venv / "bin" / "pip"), "install", *quick, "-r", "requirements.txt"])
            except subprocess.CalledProcessError:
                raise RuntimeError(install_failure("pip", build_log)) from None
        if manifest["runtime"] == "node":
            if not shutil.which("npm"):
                raise RuntimeError("this host has no Node.js installed; ask the host to install nodejs and npm")
            if (source / "package.json").exists() and node_has_dependencies(source / "package.json"):
                progress("INSTALLING")
                quick = ["--no-audit", "--no-fund", "--prefer-offline", "--fetch-retries=1", "--fetch-timeout=15000"]
                if (cache / "npm").is_dir(): quick += ["--cache", str(cache / "npm")]
                try:
                    step(["npm", "ci", *quick] if (source / "package-lock.json").exists() else ["npm", "install", *quick])
                except subprocess.CalledProcessError:
                    raise RuntimeError(install_failure("npm", build_log)) from None
        build_command = manifest.get("build", "").strip()
        if build_command:
            progress("BUILDING")
            step(build_command, shell=True)
        self.prepare_database(deployment_id, manifest, source, build_log)

    def database_path(self, deployment_id: str) -> Path:
        return self.storage / "app-data" / deployment_id / "app.db"

    def prepare_database(self, deployment_id: str, manifest: dict, source: Path, build_log: Path) -> None:
        """Create the project's SQLite database from its .sql file, once.

        Only the first build runs the script, so the data people add is kept
        when the project is restarted or updated.
        """
        script = (manifest.get("database") or "").strip()
        if not script: return
        target = self.database_path(deployment_id)
        script_path = (source / script).resolve()
        if not script_path.is_relative_to(source.resolve()) or not script_path.is_file():
            self.note(build_log, f"database script {script} was not found"); return
        if target.exists(): return
        import sqlite3
        target.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(target)
        try:
            connection.executescript(script_path.read_text(encoding="utf-8", errors="replace"))
            connection.commit()
            self.note(build_log, f"created SQLite database {target.name} from {script}")
        except sqlite3.Error as exc:
            connection.close(); target.unlink(missing_ok=True)
            raise RuntimeError(f"{script} could not be run as SQLite: {exc}") from None
        finally:
            try: connection.close()
            except Exception: pass

    def box(self) -> str:
        """Which box member projects get here: "full", "limits" or "none" (probed once)."""
        if self._box is None:
            self._box = sandbox.mode(self.runtime_root / "probe") if self.sandboxed else "none"
        return self._box

    def run_confined_build(self, deployment_id: str, command, source: Path,
                           runtime_home: Path, build_log: Path) -> None:
        """One build step inside the sandbox, with its output kept for the log."""
        environment = {"HOME": str(runtime_home), "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")}
        policy = self.database.get_policy()
        limits = sandbox.resource_properties(max(256, int(policy.get("max_memory_mb", 256))) * 2, 400, tasks=512)
        properties = (sandbox.build_properties(source, runtime_home) + limits) if self.box() == "full" else limits
        completed = sandbox.run_build(deployment_id, command, environment, properties, source, BUILD_TIMEOUT_SECONDS)
        if completed.returncode in sandbox.BOX_REFUSED and properties is not limits:
            # systemd could not set the box up at all (the command never ran):
            # build with the limits alone, as a project's start does.
            with build_log.open("a", encoding="utf-8") as log:
                log.write((completed.stderr or "") + "WARNING: " + sandbox.describe_mode("limits") + "\n")
            properties = limits
            completed = sandbox.run_build(deployment_id, command, environment, properties, source, BUILD_TIMEOUT_SECONDS)
        with build_log.open("a", encoding="utf-8") as log:
            log.write(completed.stdout or "")
            log.write(completed.stderr or "")
        if completed.returncode != 0:
            detail = sandbox.journal(deployment_id, build=True)
            if detail and detail not in (completed.stderr or ""):
                with build_log.open("a", encoding="utf-8") as log: log.write(detail + "\n")
            raise subprocess.CalledProcessError(completed.returncode, command)

    def environment(self, item: dict) -> dict:
        port = self.listen_port(item)
        # Behind the access proxy the app listens on this laptop only; members
        # reach it through the proxy. Without it, on every address.
        host = "127.0.0.1" if self.proxied(item) else "0.0.0.0"
        env = {
            "PORT": str(port),
            # Many frameworks read these.
            "HOST": host, "FLASK_RUN_HOST": host, "FLASK_RUN_PORT": str(port),
            "SERVER_PORT": str(port),
            "STRATUS_DATA_DIR": item["data_path"],
            "HOME": item["data_path"],
            "NODE_ENV": "production",
        }
        if item["owner"] == "system":
            # Only the built-in applications may reach the platform database. A
            # guest application with this path could read every device record and
            # rewrite the hosting policy, so it never receives it.
            env["STRATUS_PLATFORM_DB"] = str(self.database.path)
            env["STRATUS_CONTROL_PATH"] = str(Path(item["source_path"]) / "_stratus")
            env["STRATUS_DEPLOYMENT_ID"] = item["id"]
        if item["runtime"] == "java":
            # The JVM reserves a large heap up front; keep it inside the app's RAM allowance.
            memory = max(64, self.memory_limit(item))
            env["JAVA_TOOL_OPTIONS"] = (f"-Xms16m -Xmx{max(32, memory // 2)}m -XX:+UseSerialGC "
                                        "-XX:ReservedCodeCacheSize=32m -XX:MaxMetaspaceSize=64m -Xss512k")
        database = self.database_path(item["id"])
        if database.exists():
            env["DATABASE_PATH"] = str(database)
            env["DATABASE_URL"] = "sqlite:///" + database.as_posix()
        venv = self.runtime_root / item["id"] / "venv"
        path = linux.default_path()
        if item["runtime"] == "python" and (venv / "bin" / "python3").exists(): path = f"{venv / 'bin'}:{path}"
        if item["runtime"] == "node": path = f"{Path(item['source_path']) / 'node_modules' / '.bin'}:{path}"
        env["PATH"] = path
        return env

    def replace_source(self, deployment_id: str, archive: Path) -> dict:
        """Update an application in place from a new archive.

        The built-in websites ship with Stratus, so a newer Stratus must be able
        to replace the copy that was unpacked when the server was created.
        Redeploying from scratch would hand out a new port and a new data
        directory; updating in place keeps the identifier, the port and
        everything the application has stored, and only swaps the code.
        """
        item = self.database.get(deployment_id)
        if not item: raise ValueError("deployment not found")
        source = Path(item["source_path"])
        root = source.parent

        try: self.stop(deployment_id)
        except Exception: pass

        staging = root / "source.incoming"
        shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir(parents=True)
        safe_extract(archive, staging)
        children = list(staging.iterdir())
        if len(children) == 1 and children[0].is_dir() and not (staging / "stratus.yaml").exists():
            inner = children[0]
            for entry in inner.iterdir(): shutil.move(str(entry), staging)
            inner.rmdir()
        manifest = parse_manifest(staging)

        # Only swap once the new copy is known good, so a bad update cannot
        # leave the application with no source at all.
        retired = root / "source.previous"
        shutil.rmtree(retired, ignore_errors=True)
        if source.exists(): source.rename(retired)
        staging.rename(source)
        shutil.rmtree(retired, ignore_errors=True)

        with self.database.lock:
            self.database.conn.execute(
                "UPDATE deployments SET runtime=?, start_command=?, auto_start=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (manifest["runtime"], manifest["start"],
                 int(manifest.get("auto_start", "false").lower() == "true"), deployment_id))
            self.database.event(deployment_id, "UPDATED", "source replaced")
            self.database.conn.commit()

        self.build(deployment_id, manifest, source, root, guest=item["owner"] != "system")
        return self.start(deployment_id)

    def start(self, deployment_id: str, progress=None) -> dict:
        item = self.database.get(deployment_id)
        if not item:
            raise ValueError("deployment not found")
        if self.status_is_live(item):
            if self.proxied(item) and item.get("internal_port"):
                try: self.proxy.ensure(deployment_id, int(item["port"]), int(item["internal_port"]))
                except OSError: pass
            return item
        root = Path(item["source_path"]).parent
        if self.proxied(item) and not item.get("internal_port"):
            item = dict(item, internal_port=self._allocate_internal_port(item))
        command = item["start_command"].replace("$PORT", str(self.listen_port(item)))
        if self.proxied(item):
            # Commands Stratus writes ask for every address; behind the proxy only this laptop.
            command = command.replace("0.0.0.0", "127.0.0.1")
        runtime_log = root / "runtime.log"
        env = self.environment(item)
        guest = item["owner"] != "system"
        if guest and self.sandboxed:
            pid = self.start_confined(item, command, env, runtime_log)
        else:
            pid = self.start_plain(item, command, env, runtime_log, guest)
        if pid is None:
            message = explain_failure(log_tail(runtime_log, 15), "start", self.memory_limit(item))
            self.database.update_state(deployment_id, "FAILED", None, "STOPPED")
            self.database.set_app_error(deployment_id, message)
            raise RuntimeError(message)
        self.database.update_state(deployment_id, "STARTING", pid, "RUNNING")
        if progress: progress("CHECKING")
        problem = self.health_check(item, pid, runtime_log)
        if problem:
            try: self.stop(deployment_id)
            except Exception: pass
            self.database.update_state(deployment_id, "FAILED", None, "STOPPED")
            self.database.set_app_error(deployment_id, problem)
            raise RuntimeError(problem)
        if self.proxied(item):
            try: self.proxy.ensure(deployment_id, int(item["port"]), self.listen_port(item))
            except OSError as error:
                try: self.stop(deployment_id)
                except Exception: pass
                message = f"Could not open the project's port {item['port']} for members: {error}"
                self.database.update_state(deployment_id, "FAILED", None, "STOPPED")
                self.database.set_app_error(deployment_id, message)
                raise RuntimeError(message) from None
        self.database.update_state(deployment_id, "RUNNING", pid, "RUNNING")
        self.database.set_app_error(deployment_id, "")
        return self.database.get(deployment_id) or item

    # How long a project has to start answering on its port.
    HEALTH_TIMEOUT = 30.0
    lan_address = ""        # set by the server: members reach apps on this address

    def health_check(self, item: dict, pid: int, runtime_log: Path) -> str:
        """Wait for the app to answer HTTP on its port. Returns "" or what went wrong."""
        import urllib.error, urllib.request
        port = self.listen_port(item)
        deadline = time.monotonic() + self.HEALTH_TIMEOUT
        while time.monotonic() < deadline:
            if not linux.process_exists(pid) and not (item["owner"] != "system" and self.sandboxed and sandbox.is_active(item["id"])):
                return explain_failure(log_tail(runtime_log, 15), "start", self.memory_limit(item))
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1): pass
            except OSError:
                time.sleep(0.4); continue
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as reply: status = reply.status
            except urllib.error.HTTPError as error: status = error.code
            except (OSError, ValueError) as error:
                return (f"The app opened port {port} but did not answer like a website ({error}). "
                        "Stratus runs web apps: it should serve HTTP.") + tail_note(runtime_log)
            if status >= 500:
                return f"The app answered with an error ({status}) on its home page." + tail_note(runtime_log)
            if self.proxied(item):
                if self.lan_address and not self.lan_address.startswith("127."):
                    try:
                        with socket.create_connection((self.lan_address, port), timeout=1): pass
                        self.note(runtime_log, f"WARNING: the app listens on every address, so port {port} can be "
                                               "reached directly, past the access check. Make it listen on the HOST "
                                               "environment variable (127.0.0.1).")
                    except OSError: pass
                return ""
            if self.lan_address and not self.lan_address.startswith("127."):
                try:
                    with socket.create_connection((self.lan_address, port), timeout=2): pass
                except OSError:
                    return (f"The app only listens on this laptop (127.0.0.1), so nobody else can open it. "
                            f"Make it listen on 0.0.0.0 (the HOST environment variable is set to 0.0.0.0).") + tail_note(runtime_log)
            return ""
        return (f"The app started but never opened its port in {self.HEALTH_TIMEOUT:.0f} seconds. Make it listen on the "
                f"PORT environment variable (it is set to {port}) and on host 0.0.0.0.") + tail_note(runtime_log)

    def start_confined(self, item: dict, command: str, env: dict, runtime_log: Path) -> int | None:
        """Run as a transient user service that can only see its own folders."""
        policy = self.database.get_policy()
        source, data = Path(item["source_path"]), Path(item["data_path"])
        runtime_home = self.runtime_root / item["id"]
        resources = sandbox.resource_properties(self.memory_limit(item), policy["max_cpu_percent"])
        # The full box hides the host's files. Where Ubuntu blocks it, the
        # project still runs with its RAM and CPU limits, and the host is told
        # (the review screen and the dashboard say so, with the fix).
        attempts = []
        if self.box() == "full": attempts.append(sandbox.confinement_properties(source, data, runtime_home) + resources)
        attempts.append(resources)
        for index, properties in enumerate(attempts):
            sandbox.stop_unit(item["id"])
            launch = sandbox.build_command(item["id"], command, env, properties, source, log=runtime_log)
            completed = subprocess.run(launch, capture_output=True, text=True)
            if completed.returncode == 0:
                time.sleep(0.6)
                pid = sandbox.main_pid(item["id"])
                if pid and sandbox.is_active(item["id"]):
                    if properties is resources:
                        self.note(runtime_log, "WARNING: " + sandbox.describe_mode("limits"))
                    return pid
            # It did not start: keep systemd's reason, then try the next, lighter box.
            detail = sandbox.journal(item["id"]) or (completed.stderr or "").strip()
            # Whatever stopped the full box (blocked namespaces, a hidden path), the
            # lighter one is tried; a real bug in the app fails there too, with its reason.
            if index + 1 < len(attempts):
                continue
            if detail:
                with runtime_log.open("a", encoding="utf-8") as log: log.write(detail + "\n")
            sandbox.stop_unit(item["id"])
            return None
        return None

    def start_plain(self, item: dict, command: str, env: dict, runtime_log: Path, guest: bool) -> int | None:
        if guest:
            if self.database.get_policy().get("require_confinement", 0) == 2:
                # Only when the host has asked for it explicitly: never run without a box.
                raise RuntimeError("This laptop can't lock member projects in their own box, so they are not run. "
                                   "The host can fix it with 'sudo loginctl enable-linger' (then start Stratus again).")
            self.note(runtime_log, "WARNING: " + sandbox.describe_mode("none"))
        with runtime_log.open("a", encoding="utf-8") as log:
            process = subprocess.Popen(command, cwd=item["source_path"], env=os.environ | env, shell=True,
                                       stdout=log, stderr=subprocess.STDOUT, **linux.detached_popen_options())
        time.sleep(0.25)
        return None if process.poll() is not None else process.pid

    def note(self, runtime_log: Path, message: str) -> None:
        try:
            with runtime_log.open("a", encoding="utf-8") as log: log.write(f"[stratus] {message}\n")
        except OSError: pass

    def status_is_live(self, item: dict) -> bool:
        if item["owner"] != "system" and self.sandboxed and sandbox.is_active(item["id"]): return True
        return bool(item["pid"]) and linux.process_exists(item["pid"])

    def stop(self, deployment_id: str) -> dict:
        item = self.database.get(deployment_id)
        if not item:
            raise ValueError("deployment not found")
        if self.proxy is not None: self.proxy.close(deployment_id)
        if self.sandboxed: sandbox.stop_unit(deployment_id)
        pid = item["pid"]
        if pid and Path(f"/proc/{pid}").exists():
            try:
                os.killpg(pid, 15)
                for _ in range(20):
                    if not Path(f"/proc/{pid}").exists(): break
                    time.sleep(0.1)
                if Path(f"/proc/{pid}").exists(): os.killpg(pid, 9)
            except (ProcessLookupError, PermissionError): pass
        self.database.update_state(deployment_id, "STOPPED", None, "STOPPED")
        return self.database.get(deployment_id) or item

    def stop_all(self) -> int:
        """Stop every app's process when the server itself stops, so none is left running without it.

        Only the processes stop: what each app should be doing is kept, so
        apps marked to start automatically come back with the server.
        """
        stopped = 0
        for item in self.database.list_all():
            if not item.get("pid"): continue
            desired = item.get("desired_state")
            try:
                self.stop(item["id"]); stopped += 1
                self.database.update_state(item["id"], "STOPPED", None, desired)
            except Exception as exc:
                print(f"Could not stop {item.get('name')}: {exc}", flush=True)
        return stopped

    def raise_memory(self, deployment_id: str, memory_mb: int) -> dict:
        """Give one app more RAM and restart it, if this laptop has room."""
        item = self.database.get(deployment_id)
        if not item: raise ValueError("deployment not found")
        from core.system.presets import project_room_mb
        free = project_room_mb()
        if free and memory_mb > free:
            raise ValueError(f"Too big for this laptop: it needs ~{memory_mb} MB, only {free} MB free for projects")
        self.database.set_app_memory(deployment_id, memory_mb)
        self.database.set_app_error(deployment_id, "", 0)
        try: self.stop(deployment_id)
        except Exception: pass
        return self.start(deployment_id)

    def remove(self, deployment_id: str) -> dict:
        """Stop an application and delete it: its files, its data and its record."""
        item = self.database.get(deployment_id)
        if not item: raise ValueError("deployment not found")
        try: self.stop(deployment_id)
        except Exception: pass
        root = Path(item["source_path"]).parent
        for path in (root, Path(item["data_path"]), self.runtime_root / deployment_id):
            resolved = path.resolve()
            # Only ever inside the server's storage or the runtime folder.
            if path.exists() and (self.storage in resolved.parents or self.runtime_root in resolved.parents):
                shutil.rmtree(path, ignore_errors=True)
        self.database.delete_deployment(deployment_id)
        return {"status": "REMOVED", "id": deployment_id}

    def usage(self) -> list[dict]:
        """RAM and CPU of each running application, CPU as % of one core since the last look."""
        now = time.monotonic()
        previous = getattr(self, "_usage_samples", {})
        samples, rows = {}, []
        for item in self.database.list_all():
            if item["status"] != "RUNNING" or not item["pid"]: continue
            measured = linux.process_usage(item["pid"])
            last = previous.get(item["id"])
            cpu = 0.0
            if last and now > last[0]: cpu = max(0.0, (measured["cpu_seconds"] - last[1]) / (now - last[0]) * 100)
            samples[item["id"]] = (now, measured["cpu_seconds"])
            peaks = getattr(self, "_peaks", {}); self._peaks = peaks
            peaks[item["id"]] = max(peaks.get(item["id"], 0), measured["memory_mb"])
            rows.append({"id": item["id"], "name": item["name"], "memory_mb": measured["memory_mb"], "cpu_percent": round(cpu, 1),
                         "peak_mb": peaks[item["id"]], "limit_mb": self.memory_limit(item)})
        self._usage_samples = samples
        return rows

    def status(self, deployment_id: str) -> dict:
        item = self.database.get(deployment_id)
        if not item: raise ValueError("deployment not found")
        if item["pid"] and not self.status_is_live(item):
            if item.get("desired_state") == "RUNNING":
                return self.crashed(item)
            self.database.update_state(deployment_id, "STOPPED", None)
            item = self.database.get(deployment_id)
        return item or {}

    def crashed(self, item: dict) -> dict:
        """A running app died by itself: restart it once, then mark it Failed with why."""
        runtime_log = Path(item["source_path"]).parent / "runtime.log"
        reason = explain_failure(log_tail(runtime_log, 15), "crash", self.memory_limit(item))
        restarts = int(item.get("restarts") or 0)
        self.database.update_state(item["id"], "CRASHED", None, "RUNNING")
        if restarts < 1:
            self.database.set_app_error(item["id"], reason, restarts + 1)
            self.note(runtime_log, "the app stopped by itself; restarting it once")
            try:
                return self.start(item["id"])
            except Exception as error:
                reason = str(error)
        self.database.update_state(item["id"], "FAILED", None, "STOPPED")
        self.database.set_app_error(item["id"], reason, max(restarts, 1))
        return self.database.get(item["id"]) or item

    def restore_auto_start(self) -> None:
        for item in self.database.list_all():
            if item["auto_start"] and item["status"] != "BUILD_FAILED":
                try: self.start(item["id"])
                except Exception:
                    self.database.update_state(item["id"], "CRASHED", None, "RUNNING")

    def monitor_once(self) -> None:
        policy = self.database.get_policy()
        quota = policy["max_data_mb"] * 1024 * 1024
        for item in self.database.list_all():
            if item["owner"] == "system":
                self.status(item["id"]); continue
            data_root = Path(item["data_path"])
            used = sum(path.stat().st_size for path in data_root.rglob("*") if path.is_file()) if data_root.exists() else 0
            if used > quota and item["status"] == "RUNNING":
                self.stop(item["id"])
                self.database.update_state(item["id"], "QUOTA_EXCEEDED", None, "STOPPED")
                continue
            # Without the systemd sandbox nothing enforces the RAM allowance,
            # so usage is watched instead: an app well over it is stopped.
            if not self.sandboxed and item["status"] == "RUNNING" and item["pid"]:
                memory = linux.process_usage(item["pid"])["memory_mb"]
                allowed = self.memory_limit(item)
                if allowed and memory > allowed * 1.2:
                    self.stop(item["id"])
                    self.database.update_state(item["id"], "FAILED", None, "STOPPED")
                    self.database.set_app_error(item["id"], explain_failure("OVER_LIMIT", "crash", allowed))
                    continue
            self.status(item["id"])
