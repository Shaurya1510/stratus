from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from pathlib import Path

from core.system.presets import PRESETS, machine_specs, presets_for
from core.system import registry
from core.system.desktop import open_terminal
from core.system.linux import detached_popen_options, entry_command
from core.system.storage import choose_storage, discover_storage, initialize_server_root

def slugify(value: str) -> str:
    value = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return value[:48] or "stratus-server"


def open_dashboard(root: Path, name: str) -> bool:
    return open_terminal(f"Stratus Host — {name}", entry_command("admin"), root)


def apply_starting_policy(port: int, token: str, preset: str) -> None:
    """The host chose a preset before the server existed; apply it now."""
    from core.platform.session import Session
    # A few tries: the server may still be opening its database.
    deadline = time.monotonic() + 10
    while True:
        session = Session("127.0.0.1", port, token, timeout=5)
        try:
            session.call("set-policy", changes=presets_for(machine_specs())[preset]); return
        except Exception as exc:
            if time.monotonic() >= deadline:
                print(f"Could not apply the {preset} preset yet: {exc}"); return
            time.sleep(2)
        finally:
            session.close()


def free_port(preferred: int = 5050) -> int:
    """The control port, or the next free one if something else has it."""
    import socket
    for port in range(preferred, preferred + 20):
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) != 0:
                return port
    return preferred


def read_log_tail(log_path: Path, lines: int = 20) -> str:
    try:
        return "\n".join(log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:])
    except OSError:
        return ""


def echo_startup(log_path: Path, seconds: float = 12.0, process=None) -> None:
    """Show what the server says while it starts.

    Installing or updating the built-in websites happens here and can take a
    few seconds. Printing it means the person watching sees progress and, more
    importantly, sees anything that went wrong instead of a silent prompt.
    """
    interesting = ("Installing built-in", "Updating built-in", "failed", "Error", "error",
                   "listening on", "reach it at", "Visible to", "Join code", "Traceback")
    shown: set[str] = set()
    deadline = time.monotonic() + seconds
    settled = 0
    while time.monotonic() < deadline:
        new = False
        for line in read_log_tail(log_path, 200).splitlines():
            if line in shown or not any(word in line for word in interesting): continue
            shown.add(line)
            print(f"  {line}")
            new = True
        # Stop early once the log has been quiet for a moment and the server has
        # announced itself, so starting stays quick when there is nothing to do.
        settled = 0 if new else settled + 1
        if settled >= 3 and any("listening on" in line for line in shown): return
        # A server that has already exited will never announce itself.
        if process is not None and process.poll() is not None and settled >= 3: return
        time.sleep(0.4)


def visibility_arguments(visibility: dict | None) -> list[str]:
    """Command-line flags for the server, from the choice made on the Host screen.

    A network the host picked last time may not exist today: the laptop is on
    a different Wi-Fi, or the cable is out. Rather than starting a server that
    nobody can see, that widens to every network this machine is on.
    """
    from core.system.network import local_interfaces, normalise_visibility
    setting = normalise_visibility(visibility or {})
    if setting["mode"] == "network":
        try: present = {item["address"] for item in local_interfaces()}
        except Exception: present = set()
        if setting["address"] not in present:
            print(f"{setting['title'] or setting['network']} is not connected right now; "
                  "the server will be visible on every network this computer is on.")
            setting = normalise_visibility({**setting, "mode": "all"})
    flags = ["--visibility", setting["mode"]]
    if setting["mode"] == "network":
        flags += ["--network", setting["network"], "--network-address", setting["address"],
                  "--network-title", setting["title"]]
        if setting["interface"]: flags += ["--network-interface", setting["interface"]]
    if not setting["listed"]: flags.append("--private")
    if setting["approve_joins"]: flags.append("--approve-joins")
    return flags


def launch(root: Path, name: str, server_root: Path, token: str, port: int, preset: str | None,
           visibility: dict | None = None) -> None:
    """Start the control server and stay attached until it stops."""
    running = registry.running_server()
    if running:
        raise SystemExit(
            f"'{running.get('name')}' is already running as PID {running.get('pid')}.\n"
            "Only one server may run at a time. Stop it first (Ctrl+C in its terminal, "
            f"or {entry_command('stop')}).")

    # The token goes in a file under the host's own config directory rather
    # than on the command line: every process of this user can read another's
    # arguments through /proc, and hosted applications run as this user.
    # Confined applications cannot see this directory at all.
    from core.security.identity import load_or_create_identity
    token_path = registry.CONFIG_DIR / "tokens" / f"{server_root.name}.token"
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_text(token, encoding="utf-8")
    try: token_path.chmod(0o600)
    except OSError: pass

    command = [sys.executable, "-m", "core.server", "--bind", "0.0.0.0", "--port", str(port),
               "--storage", str(server_root), "--token-file", str(token_path),
               "--admin-device", load_or_create_identity()["id"], "--server-name", name]
    command += visibility_arguments(visibility)
    log_path = server_root / "logs" / "stratus.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log = log_path.open("a", encoding="utf-8")
    print(f"\nServer data: {server_root}\nStarting {name}…")
    process = subprocess.Popen(command, cwd=str(root), stdout=log, stderr=subprocess.STDOUT,
                               **detached_popen_options())

    entry = {"name": name, "storage": str(server_root), "token": token, "port": port,
             "pid": process.pid, "log": str(log_path), "visibility": visibility or {"mode": "all"}}
    registry.set_active(entry)

    time.sleep(1)
    if process.poll() is not None:
        registry.clear_active()
        print(read_log_tail(log_path, 20))
        raise SystemExit(f"Stratus failed to start. Full log: {log_path}")

    # The server writes to its log, not to this terminal, so anything it says
    # while starting up — installing the built-in websites, refusing a drive,
    # a port already taken — would otherwise be invisible to the person who
    # just pressed start.
    echo_startup(log_path, seconds=12.0, process=process)

    if preset: apply_starting_policy(port, token, preset)
    if open_dashboard(root, name): print("Host dashboard opened in a new terminal window.")
    else: print(f"Open another terminal and run: {entry_command('admin')}")
    print(f"\n{name} is running as PID {process.pid} on port {port}.")
    print(f"Members join with: {entry_command('terminal')}")
    print(f"Logs: {log_path}\nPress Ctrl+C here to stop the server.")
    try: process.wait()
    except KeyboardInterrupt:
        print("\nStopping Stratus…")
        process.terminate()
        try: process.wait(timeout=10)
        except subprocess.TimeoutExpired: process.kill()
    finally:
        registry.clear_active()


def start_in_background(root: Path, name: str, server_root: Path, token: str, port: int, preset: str | None,
                        visibility: dict | None = None) -> str:
    """Start the server as a background process and return once it answers.

    The setup screen then comes straight back on My Servers with the server
    listed as running, instead of this window turning into a server log. The
    server keeps running when the window closes; My Servers (or
    `./stratus.sh stop`) stops it. Returns a message for the screen; raises
    RuntimeError if it could not start.
    """
    running = registry.running_server()
    if running:
        raise RuntimeError(f"'{running.get('name')}' is already running. Only one server runs at a time; stop it first.")
    visibility = dict(visibility or {"mode": "all"})
    from core.security.identity import load_or_create_identity
    token_path = registry.CONFIG_DIR / "tokens" / f"{server_root.name}.token"
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_text(token, encoding="utf-8")
    try: token_path.chmod(0o600)
    except OSError: pass
    command = [sys.executable, "-m", "core.server", "--bind", "0.0.0.0", "--port", str(port),
               "--storage", str(server_root), "--token-file", str(token_path),
               "--admin-device", load_or_create_identity()["id"], "--server-name", name]
    command += visibility_arguments(visibility)
    log_path = server_root / "logs" / "stratus.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    from core.system.linux import background_popen_options
    with log_path.open("a", encoding="utf-8") as log:
        process = subprocess.Popen(command, cwd=str(root), stdout=log, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, **background_popen_options())
    registry.set_active({"name": name, "storage": str(server_root), "token": token, "port": port,
                         "pid": process.pid, "log": str(log_path), "visibility": visibility})
    from core.platform.session import Session
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if process.poll() is not None:
            registry.clear_active()
            raise RuntimeError(f"The server stopped while starting: {read_log_tail(log_path, 3)}")
        session = Session("127.0.0.1", port, token, timeout=3)
        try:
            session.call("hello")
            if preset: session.call("set-policy", changes=presets_for(machine_specs())[preset])
            break
        except Exception:
            time.sleep(0.5)
        finally:
            session.close()
    else:
        raise RuntimeError(f"The server did not answer within a minute. Its log: {log_path}")
    from core.server import firewall_warning
    warning = firewall_warning(port, 5051)
    return f"{name} is running. Use Workspace to join it, or Dashboard to manage it." + (f"\n{warning}" if warning else "")


def create_server(root: Path, name: str, selection: dict, token: str, preset: str, port: int = 5050,
                  visibility: dict | None = None) -> None:
    server_root = initialize_server_root(selection, slugify(name), name=name, port=port)
    remember_visibility(server_root, visibility)
    launch(root, name, server_root, token, free_port(port), preset, visibility)


def remember_visibility(server_root: Path, visibility: dict | None) -> None:
    """Keep the visibility with the server, so reopening it shows it the same way."""
    if not visibility: return
    for item in registry.known_servers():
        if Path(item.get("storage", "")) == Path(server_root):
            item = dict(item); item["visibility"] = visibility
            registry.remember(item); return


def open_server(root: Path, server: dict) -> None:
    storage = Path(server["storage"])
    if not storage.is_dir():
        raise SystemExit(f"That server's drive is not connected: {storage}")
    visibility = server.get("chosen_visibility") or server.get("visibility")
    if server.get("chosen_visibility"): remember_visibility(storage, visibility)
    launch(root, server.get("name", storage.name), storage, server.get("token", ""),
           free_port(int(server.get("port", 5050))), None, visibility)


def text_menu(root: Path) -> None:
    while True:
        servers = registry.known_servers()
        print("\nSTRATUS\n")
        if servers:
            print("Existing servers on this machine:")
            for index, item in enumerate(servers, 1):
                mark = "" if Path(item["storage"]).is_dir() else "   (drive not connected)"
                print(f"  {index}. {item.get('name', 'unnamed')}{mark}")
            print()
        print("N. Host a new server\nJ. Join a server\nX. Exit")
        choice = input("Choose: ").strip().lower()
        if choice == "x": return
        if choice == "j": join(root); return
        if choice == "n":
            name = input("Server name [My Stratus Server]: ").strip() or "My Stratus Server"
            selection = choose_storage()
            token = input("Join token (leave blank for an open server): ").strip()
            create_server(root, name, selection, token, "medium"); return
        if choice.isdigit() and 1 <= int(choice) <= len(servers):
            open_server(root, servers[int(choice) - 1]); return


def join(root: Path) -> None:
    os.execv(sys.executable, [sys.executable, "-m", "core.interface.terminal"])


def main() -> None:
    if not sys.platform.startswith("linux"): raise SystemExit("Stratus runs on Linux.")
    root = Path(__file__).resolve().parents[2]
    try:
        from core.interface.app import SetupTUI
    except ImportError:
        SetupTUI = None
    if SetupTUI is None:
        print("Textual is unavailable; using the basic compatibility menu.")
        text_menu(root); return
    # `./stratus.sh servers` opens straight on My Servers.
    after: dict = {"start_on": "servers"} if "--servers" in sys.argv[1:] else {}
    while True:
        app = SetupTUI(discover_storage, **after)
        app.run()
        result = app.result
        if not result: return
        if result["mode"] == "join": join(root); return
        # Host or start: the server runs in the background and the screen comes
        # back on My Servers with it selected, ready to join or manage.
        try:
            storage, message = start_from_result(root, result)
            after = {"start_on": "servers", "select": str(storage), "message": message}
        except (RuntimeError, OSError) as error:
            after = {"start_on": "servers", "message": f"Could not start the server: {error}", "error": True}


def start_from_result(root: Path, result: dict) -> tuple[Path, str]:
    """Create (Host) or reopen (Start) a server in the background; (storage, message)."""
    if result["mode"] == "open":
        server = result["server"]
        storage = Path(server["storage"])
        if not storage.is_dir(): raise RuntimeError(f"that server's drive is not connected: {storage}")
        visibility = server.get("chosen_visibility") or server.get("visibility")
        if server.get("chosen_visibility"): remember_visibility(storage, visibility)
        return storage, start_in_background(root, server.get("name", storage.name), storage, server.get("token", ""),
                                            free_port(int(server.get("port", 5050))), None, visibility)
    name, visibility = result["name"], result.get("visibility")
    storage = initialize_server_root(result["selection"], slugify(name), name=name, port=5050)
    port = free_port(5050)
    registry.remember({"name": name, "storage": str(storage), "token": result["token"], "port": port,
                       "visibility": visibility or {"mode": "all"}})
    return storage, start_in_background(root, name, storage, result["token"], port, result.get("preset"), visibility)


if __name__ == "__main__": main()
