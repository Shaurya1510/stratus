"""Stratus terminal interface.

Every screen here follows the same three rules:

* Nothing that touches the network runs on the interface thread. Requests go
  through `@work(thread=True)` workers so typing, scrolling and clicking stay
  responsive while messages send, files encrypt and applications deploy.
* Screens stay open. Sending a message, uploading a file or starting an app
  updates the screen in place; failures arrive as notifications instead of
  destroying what the user was looking at.
* Escape always goes back exactly one level, and the visible footer always
  lists the keys that work on the current screen.
"""
from __future__ import annotations

import base64
import os
import re
import sys
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path

from rich.markup import escape

from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import (
    Button, DataTable, Footer, Header, Input, Label, OptionList,
    RichLog, Select, SelectionList, Static, TabbedContent, TabPane,
)
from textual.widgets.option_list import Option

from core.security.e2ee import decrypt, encrypt
from core.security.identity import key_fingerprint, load_or_create_identity, pin_peer_keys
from core.system.presets import PRESET_TITLES, PRESETS, cores, describe_policy, gb
from core.client import bundle_project

MAX_TRANSFER_BYTES = 10 * 1024 * 1024

LOGO = """[bold #8b7cff]  ███████╗████████╗██████╗  █████╗ ████████╗██╗   ██╗███████╗
  ██╔════╝╚══██╔══╝██╔══██╗██╔══██╗╚══██╔══╝██║   ██║██╔════╝
  ███████╗   ██║   ██████╔╝███████║   ██║   ██║   ██║███████╗
  ╚════██║   ██║   ██╔══██╗██╔══██║   ██║   ██║   ██║╚════██║
  ███████║   ██║   ██║  ██║██║  ██║   ██║   ╚██████╔╝███████║
  ╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚══════╝[/]"""

THEME = """
Screen { background: #080b14; color: #e9ecf5; }
Header, Footer { background: #11162a; }
#logo, #client-logo { height: 8; padding: 1 2; background: #0d1222; text-align: center; }
.panel { border: round #394267; background: #101526; padding: 1 2; }
.panel-title { text-style: bold; color: #9b8cff; margin-bottom: 1; }
.help { color: #7d86a8; }
.dim { color: #7d86a8; }
.good { color: #7ee2a8; }
.warn { color: #ffcf7a; }
.bad { color: #ff8a9b; }
StatusBar { dock: bottom; height: 1; background: #0d1222; color: #7d86a8; padding: 0 2; }
Button { width: 100%; margin: 1 0 0 0; }
DataTable { background: #0d1222; }
DataTable > .datatable--header { background: #1a2039; color: #a99dff; text-style: bold; }
DataTable > .datatable--cursor { background: #2a3157; }
ModalScreen { align: center middle; background: #000a; }
#notice, #custom-policy, #group-creator, #deploy-dialog, #picker, #prompt, #confirm, #logview {
  width: 86; max-height: 92%; padding: 2 3; background: #131a2d; border: thick #7667ef;
}
#logview { width: 100; height: 80%; }
.modal-title { text-style: bold; color: #a99dff; margin-bottom: 1; }
.modal-buttons { height: auto; margin-top: 1; }
.modal-buttons Button { width: 1fr; margin: 0 1 0 0; }
"""


# --------------------------------------------------------------------- helpers


def human_size(value: int | float) -> str:
    number = float(value or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if number < 1024 or unit == "TB": return f"{number:.0f} {unit}" if unit == "B" else f"{number:.1f} {unit}"
        number /= 1024
    return "0 B"


def relative_time(stamp: str) -> str:
    """SQLite timestamps are UTC; show them as an age the reader can scan."""
    if not stamp: return ""
    try: moment = datetime.fromisoformat(stamp.replace("Z", "")).replace(tzinfo=timezone.utc)
    except ValueError: return stamp
    seconds = (datetime.now(timezone.utc) - moment).total_seconds()
    if seconds < 60: return "just now"
    if seconds < 3600: return f"{int(seconds // 60)}m ago"
    if seconds < 86400: return f"{int(seconds // 3600)}h ago"
    return f"{int(seconds // 86400)}d ago"


def clock(stamp: str) -> str:
    try: return datetime.fromisoformat(stamp.replace("Z", "")).replace(tzinfo=timezone.utc).astimezone().strftime("%H:%M")
    except (ValueError, AttributeError): return ""


def day_label(stamp: str) -> str:
    """"Today" / "Yesterday" / a written date, for separators between messages."""
    try: moment = datetime.fromisoformat(stamp.replace("Z", "")).replace(tzinfo=timezone.utc).astimezone()
    except (ValueError, AttributeError): return ""
    today = datetime.now().astimezone().date()
    days = (today - moment.date()).days
    if days == 0: return "Today"
    if days == 1: return "Yesterday"
    return moment.strftime("%A %d %B %Y")


# Attachments travel as an ordinary encrypted message naming a Drive object,
# so both front-ends agree on this one line and neither needs a new message type.
ATTACHMENT = re.compile(r"^\[Encrypted attachment: (.+) · Drive ID ([0-9a-f]{32})\]$")


def picker_command(kind: str = "file") -> list[str] | None:
    """The desktop's own file chooser: zenity (GNOME and most desktops) or kdialog (KDE).

    None when there is no graphical session or neither is installed; then the
    path is typed instead.
    """
    import shutil
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")): return None
    home = str(Path.home())
    if shutil.which("zenity"):
        command = ["zenity", "--file-selection", f"--filename={home}/"]
        if kind == "folder": command += ["--directory", "--title=Choose a project folder"]
        elif kind == "zip": command += ["--title=Choose a project .zip", "--file-filter=Zip files | *.zip", "--file-filter=All files | *"]
        else: command += ["--title=Choose a file"]
        return command
    if shutil.which("kdialog"):
        if kind == "folder": return ["kdialog", "--getexistingdirectory", home, "--title", "Choose a project folder"]
        if kind == "zip": return ["kdialog", "--getopenfilename", home, "*.zip", "--title", "Choose a project .zip"]
        return ["kdialog", "--getopenfilename", home, "--title", "Choose a file"]
    return None


def choose_path(kind: str = "file") -> str | None:
    """Ask the desktop's file chooser for a "file", "folder" or "zip".

    "" when the person cancelled, None when there is no chooser to open.
    """
    import subprocess
    command = picker_command(kind)
    if not command: return None
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.SubprocessError):
        return None
    chosen = (result.stdout or "").strip().splitlines()
    return chosen[0] if result.returncode == 0 and chosen else ""


def save_command(default: Path) -> list[str] | None:
    """The desktop's own "Save as" dialog, starting at `default`; None without one."""
    import shutil
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")): return None
    if shutil.which("zenity"):
        return ["zenity", "--file-selection", "--save", "--confirm-overwrite", "--title=Save the file as",
                f"--filename={default}"]
    if shutil.which("kdialog"):
        return ["kdialog", "--getsavefilename", str(default), "--title", "Save the file as"]
    return None


def choose_save_path(default: Path) -> str | None:
    """Where to save a download: "" when cancelled, None when there is no dialog to show."""
    import subprocess
    command = save_command(default)
    if not command: return None
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.SubprocessError):
        return None
    chosen = (result.stdout or "").strip().splitlines()
    return chosen[0] if result.returncode == 0 and chosen else ""


NO_PICKER = "No file chooser here (install zenity or kdialog, or there is no desktop session): type the path instead"


class PathPicker(ModalScreen[str | None]):
    """A file browser inside Stratus, used when the desktop has no zenity or kdialog."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]
    DEFAULT_CSS = """
    PathPicker { align: center middle; }
    #path-picker { width: 90; height: 80%; padding: 1 2; background: #131a2d; border: thick #7667ef; }
    #picker-tree { height: 1fr; margin: 1 0; }
    """

    def __init__(self, kind: str = "file"):
        super().__init__(); self.kind = kind; self.chosen_path: Path | None = None

    def compose(self) -> ComposeResult:
        from textual.widgets import DirectoryTree
        title = {"folder": "CHOOSE A PROJECT FOLDER", "zip": "CHOOSE A PROJECT .ZIP"}.get(self.kind, "CHOOSE A FILE")
        with Vertical(id="path-picker"):
            yield Label(title, classes="modal-title")
            yield Static("[dim]Arrows move · Enter opens a folder · then press Choose[/]")
            yield DirectoryTree(str(Path.home()), id="picker-tree")
            yield Static("", id="picker-choice")
            with Horizontal(classes="modal-buttons"):
                yield Button("Choose", id="choose", variant="success"); yield Button("Cancel", id="cancel")

    def remember(self, path: Path) -> None:
        self.chosen_path = path
        self.query_one("#picker-choice", Static).update(f"[#7ee2a8]{escape(str(path))}[/]")

    def on_directory_tree_file_selected(self, event) -> None:
        if self.kind == "folder": self.remember(Path(event.path).parent); return
        self.remember(Path(event.path))

    def on_directory_tree_directory_selected(self, event) -> None:
        if self.kind == "folder": self.remember(Path(event.path))

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "cancel": self.dismiss(None); return
        path = self.chosen_path
        if path is None: self.app.notify("Select something first", severity="warning"); return
        if self.kind == "zip" and path.suffix.lower() != ".zip":
            self.app.notify("Choose a .zip file", severity="warning"); return
        if self.kind == "folder" and not path.is_dir():
            self.app.notify("Choose a folder", severity="warning"); return
        self.dismiss(str(path))

    def action_cancel(self) -> None: self.dismiss(None)


def pick_path(widget, kind: str, done) -> None:
    """Open the desktop's chooser, or the built-in browser when there is none; call done(path) with the choice."""
    def pick() -> None:
        chosen = choose_path(kind)
        if chosen is None:
            widget.app.call_from_thread(widget.app.push_screen, PathPicker(kind), lambda path: done(path) if path else None)
            return
        if chosen: widget.app.call_from_thread(done, chosen)
    widget.run_worker(pick, thread=True, group="browse")


def browse_into(widget, input_id: str, kind: str = "file") -> None:
    """Open a picker without freezing the screen, then put the choice in the text box."""
    def fill(chosen: str) -> None:
        box = widget.query_one(input_id, Input)
        box.value = chosen; box.focus()
    pick_path(widget, kind, fill)


def unpack_project_zip(archive: Path) -> Path:
    """A project sent as a .zip: unpacked into a temporary folder (no path escapes) and returned."""
    import tempfile, zipfile
    target = Path(tempfile.mkdtemp(prefix="stratus-zip-"))
    with zipfile.ZipFile(archive) as bundle:
        total = 0
        for entry in bundle.infolist():
            destination = (target / entry.filename).resolve()
            if target.resolve() not in destination.parents and destination != target.resolve():
                raise ValueError(f"{archive.name} has a file outside its folder: {entry.filename}")
            total += entry.file_size
            if total > 200 * 1048576: raise ValueError(f"{archive.name} unpacks to more than 200 MB")
        bundle.extractall(target)
    # Packing tools like to add these; they are not part of the project.
    import shutil
    shutil.rmtree(target / "__MACOSX", ignore_errors=True)
    return target


INFO = " [#7d86a8]ⓘ[/]"


def hint(text: str, tip: str, **kwargs) -> Label:
    """A short label with an ⓘ; hovering it shows the explanation."""
    label = Label(text + INFO, **kwargs)
    label.tooltip = tip
    return label


def tipped(widget, tip: str):
    """Give any widget a hover explanation and return it."""
    widget.tooltip = tip
    return widget


def local_path(raw: str) -> Path:
    """Accept anything a Linux desktop drops into a terminal field.

    Dragging from Files pastes a quoted path or a percent-encoded file:// URI
    depending on the desktop, so both are normalised here.
    """
    text = (raw or "").strip().strip("'\"")
    if text.startswith("file://"): text = urllib.parse.unquote(urllib.parse.urlparse(text).path)
    return Path(text).expanduser()


def arrival_interface(host: str, interfaces: list[dict]) -> str:
    """The interface of this laptop whose network a server's address is on ("" if none)."""
    import ipaddress
    try: address = ipaddress.ip_address(host)
    except ValueError: return ""
    for item in interfaces or []:
        try:
            if address in ipaddress.ip_network(item.get("network") or "", strict=False): return item.get("interface", "")
        except ValueError: continue
    return ""


def live_waiter(session):
    """A second connection to the same server, used only to wait for changes.

    Waiting blocks a connection for seconds at a time, so it never shares the
    one the screen sends its requests on. None when there is no session to copy.
    """
    host, port = getattr(session, "host", None), getattr(session, "port", None)
    if not host or not port: return None
    from core.platform.session import Session
    return Session(host, port, getattr(session, "token", ""), identity=getattr(session, "identity", None), timeout=20)


def stale_recipients(error: Exception) -> bool:
    """The host refused something sealed for an out-of-date member list."""
    text = str(error)
    return ("recipients do not match" in text or "recipients differ" in text
            or "have not published a current encryption key" in text)


def cached_call(client, action: str, **extra):
    """Use the session's short-lived cache when the client offers one."""
    getter = getattr(client, "cached", None)
    return getter(action, **extra) if callable(getter) else client.call(action, **extra)


def as_list(value) -> list:
    return value if isinstance(value, list) else []


def as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


class StatusBar(Static):
    """Connection line. Reads the session's own numbers; makes no requests."""

    def __init__(self, client, suffix: str = ""):
        super().__init__("", markup=True); self.client, self.suffix = client, suffix

    def on_mount(self) -> None:
        self.tick(); self.set_interval(2.0, self.tick)

    def tick(self) -> None:
        identity = getattr(self.client, "identity", {}) or {}
        latency = getattr(self.client, "latency_ms", None)
        server = getattr(self.client, "server_name", "local host")
        speed = f"{latency:.0f} ms" if isinstance(latency, (int, float)) and latency else "—"
        name = identity.get("display_name", "this device")
        if getattr(self.client, "reconnecting", False):
            self.update(f"[#ffcf7a]● Reconnecting to {server}…[/]   [dim]the network dropped; waiting for it to come back[/]")
            return
        self.update(f"[#7ee2a8]●[/] {server}   [dim]·[/]   {name}   [dim]·[/]   round trip {speed}   {self.suffix}")


# ---------------------------------------------------------------------- modals




def format_rate(bytes_per_second: float) -> str:
    return f"{human_size(bytes_per_second)}/s"


class TransferMeter(Static):
    """A live progress bar for one upload or download, with its speed.

    Hidden until a transfer starts, so it costs no space the rest of the time.
    """

    DEFAULT_CSS = """
    TransferMeter { height: auto; padding: 0 2; color: #e9ecf5; display: none; }
    """

    def report(self, label: str, done: int, total: int, elapsed: float, upload: bool, finished: bool = False) -> None:
        self.display = True
        width = 28
        fraction = (done / total) if total else 1.0
        filled = int(width * fraction)
        bar = "[#7ee2a8]" + "█" * filled + "[/][#30395c]" + "░" * (width - filled) + "[/]"
        rate = done / elapsed if elapsed > 0 else 0.0
        arrow = "▲ Uploading" if upload else "▼ Downloading"
        if finished:
            arrow = "✔ Uploaded" if upload else "✔ Downloaded"
            tail = f"{human_size(total)} in {elapsed:.1f}s · average {format_rate(rate)}"
        else:
            left = (total - done) / rate if rate > 0 else 0
            tail = f"{fraction * 100:3.0f}% · {human_size(done)} of {human_size(total)} · {format_rate(rate)} · {left:.0f}s left"
        self.update(f"{arrow} [bold]{escape(label)}[/]  {bar}  {tail}")


class TransferTracker:
    """Turns byte counts from the socket into at most ten screen updates a second."""

    def __init__(self, app, meter: TransferMeter, label: str, upload: bool):
        import time
        self.app, self.meter, self.label, self.upload = app, meter, label, upload
        self.clock = time.perf_counter
        self.started = self.clock()
        self.shown = 0.0
        self.done = self.total = 0

    def update(self, done: int, total: int) -> None:
        self.done, self.total = done, total
        now = self.clock()
        if now - self.shown < 0.1 and done < total: return
        self.shown = now
        self.push(False)

    def push(self, finished: bool) -> None:
        elapsed = max(self.clock() - self.started, 1e-6)
        try: self.app.call_from_thread(self.meter.report, self.label, self.done, self.total, elapsed, self.upload, finished)
        except Exception: pass

    def finish(self) -> None:
        if self.total: self.push(True)


def call_with_progress(app, client, meter, label: str, upload: bool, action: str, **extra):
    """client.call, reporting live transfer progress to `meter` when possible."""
    from core.platform.session import Session
    if meter is None or not isinstance(client, Session): return client.call(action, **extra)
    tracker = TransferTracker(app, meter, label, upload)
    key = "upload_progress" if upload else "download_progress"
    result = client.call(action, **{key: tracker.update}, **extra)
    tracker.finish()
    return result


def wifi_to_offer(choices: list[dict]) -> list[dict]:
    """Wi-Fi networks in range that this laptop is not connected to yet (scans first)."""
    from core.system.wifi import networks_in_range
    try: in_range = networks_in_range()
    except Exception: return []
    connected = {item.get("ssid") for item in choices if item.get("ssid")}
    return [item for item in in_range if not item.get("connected") and item["ssid"] not in connected]


class NetworkListMixin:
    """The network list shared by the Host screen and Change network.

    First the networks the laptop is on (Wi-Fi, LAN cables), then every other
    Wi-Fi network in range, found by a fresh scan in the background. Enter on a
    nearby Wi-Fi network connects the laptop to it.
    """

    network_list_id = "#network-list"

    def fill_networks(self, select_network: str = "") -> None:
        from core.system.network import network_choices
        try: self.choices = network_choices()
        except Exception: self.choices = []
        self.select_network = select_network or self.select_network_default()
        self.others = getattr(self, "others", [])          # kept on screen while the new scan runs
        self.scanning = True
        self.render_networks()
        self.scan_wifi()

    def select_network_default(self) -> str:
        return (getattr(self, "current", None) or {}).get("network", "")

    @work(thread=True, exclusive=True, group="wifi-scan")
    def scan_wifi(self) -> None:
        others = wifi_to_offer(self.choices)
        try: self.app.call_from_thread(self.show_wifi, others)
        except Exception: pass

    def show_wifi(self, others: list[dict]) -> None:
        listing = self.query_one(self.network_list_id, OptionList)
        highlighted = listing.get_option_at_index(listing.highlighted).id if listing.highlighted is not None and listing.option_count else None
        self.others, self.scanning = others, False
        self.render_networks(keep=highlighted)

    def render_networks(self, keep: str | None = None) -> None:
        from core.system import wifi
        from core.system.wifi import describe as describe_wifi
        listing = self.query_one(self.network_list_id, OptionList); listing.clear_options()
        if not self.choices:
            listing.add_option(Option("[#ffcf7a]This laptop is not on any network yet. Pick a Wi-Fi network below, "
                                      "or plug in a cable.[/]", disabled=True))
        from core.system.network import matching_choice
        current = self.select_network_default()
        setting = getattr(self, "current", None) or {}
        # Two interfaces on one network are separate choices: the saved
        # interface (or address) says which one is meant.
        current_index = matching_choice(self.choices, setting) if current and setting.get("network") == current else None
        if current_index is None and current:
            current_index = next((i for i, item in enumerate(self.choices) if item["network"] == current), None)
        for index, item in enumerate(self.choices):
            here = "  [dim](current)[/]" if index == current_index and self.network_list_id == "#move-list" else ""
            where = f"{item.get('interface', '')} · {item.get('address', '')}".strip(" ·")
            listing.add_option(Option(f"[bold]{escape(item['title'])}[/]  [dim]{escape(where)} · connected[/]{here}",
                                      id=f"net-{index}"))
        if self.scanning:
            listing.add_option(Option("[dim]Looking for nearby Wi-Fi…[/]", disabled=True))
        elif not wifi.available():
            listing.add_option(Option("[dim]⚠ No Wi-Fi scan: nmcli is not installed[/]",
                                      disabled=True))
        for index, item in enumerate(self.others):
            listing.add_option(Option(f"Wi-Fi · {escape(item['ssid'])}  [dim]{describe_wifi(item)} · Enter to connect[/]",
                                      id=f"wifi-{index}"))
        wanted = keep
        if not wanted:
            index = current_index if self.select_network == current else None
            if index is None:
                index = next((i for i, item in enumerate(self.choices) if item["network"] == self.select_network), None)
            wanted = f"net-{index}" if index is not None else ("net-0" if self.choices else None)
        for position in range(listing.option_count):
            if listing.get_option_at_index(position).id == wanted:
                listing.highlighted = position; break
        else:
            if listing.option_count: listing.highlighted = 0
        try: self.explain()
        except Exception: pass

    def selected_network_option(self) -> str:
        listing = self.query_one(self.network_list_id, OptionList)
        if listing.highlighted is None or not listing.option_count: return ""
        return listing.get_option_at_index(listing.highlighted).id or ""

    def pick_network(self, key: str) -> None:
        if key.startswith("wifi-"):
            connect_wifi_flow(self, self.others[int(key[5:])], lambda joined: self.fill_networks(joined["network"]))


def connect_wifi_flow(widget, item: dict, done) -> None:
    """Connect the laptop to a Wi-Fi network, asking for its password if NetworkManager has none saved."""
    def start(password) -> None:
        if password is None and item.get("secured") and not item.get("saved"): return
        widget.app.notify(f"Connecting to {item['ssid']}…", timeout=6)
        run(password or None)

    @work(thread=True, exclusive=True, group="wifi-connect")
    def run(self_widget, password) -> None:
        from core.system.wifi import connect, WifiError
        try:
            joined = connect(item["ssid"], password, saved=bool(item.get("saved")))
        except (WifiError, OSError) as error:
            self_widget.app.call_from_thread(self_widget.app.notify, str(error), severity="error", timeout=10); return
        except Exception as error:
            self_widget.app.call_from_thread(self_widget.app.notify, f"Could not connect: {error}", severity="error"); return
        self_widget.app.call_from_thread(self_widget.app.notify, f"Connected to {item['ssid']} ({joined['address']})")
        self_widget.app.call_from_thread(done, joined)

    run = run.__get__(widget)       # a worker bound to the widget that asked
    if item.get("secured") and not item.get("saved"):
        widget.app.push_screen(Prompt(f"WI-FI PASSWORD FOR {item['ssid']}",
                                      "This laptop has not joined this network before. Type its Wi-Fi password.",
                                      password=True), start)
    else:
        start(None)


ACCESS_CHOICES = (
    ("open", "Open: anyone can join"),
    ("password", "Password: people need the password"),
    ("approve", "I approve each person"),
    ("password+approve", "Password + I approve each person"),
)


class NetworkChooser(NetworkListMixin, Vertical):
    """Which network the server runs on, whether it is listed, and who gets in.

    The list offers the networks the laptop is on, and every Wi-Fi network in
    range, each by what it is ("Wi-Fi · Bennett-Campus",
    "LAN cable"), so the host clicks a name instead of typing an address. Visibility and access are two separate,
    plainly worded choices, and the password boxes appear only when a password
    is part of the choice.
    """

    DEFAULT_CSS = """
    NetworkChooser { height: auto; }
    NetworkChooser OptionList { height: 7; background: #0d1222; }
    NetworkChooser Select { margin: 0 0 1 0; }
    NetworkChooser #password-box { height: auto; }
    """

    def __init__(self, current: dict | None = None, with_password: bool = True, has_password: bool = False, **kwargs):
        super().__init__(**kwargs)
        self.current = current or {}
        self.with_password = with_password
        # Reopening a server: its password is already set and cannot change here.
        self.has_password = has_password
        self.choices: list[dict] = []
        self.others: list[dict] = []

    def compose(self) -> ComposeResult:
        yield hint("Network", "People must be on the same network to join. Enter on a nearby Wi-Fi network "
                              "connects this laptop to it. R rescans.")
        yield OptionList(id="network-list")
        yield hint("Visibility", "Public: everyone on the network sees it on their Join screen.\n"
                                 "Private: hidden; people need the join code.")
        yield Select((("Public: everyone on this network sees it", "public"),
                      ("Private: hidden, people join with the join code", "private")),
                     value="public" if self.current.get("listed", True) is not False else "private",
                     allow_blank=False, id="listing")
        yield hint("Access", "Who may join: anyone, people with the password, people you accept, or both.")
        if self.with_password:
            options = ACCESS_CHOICES
        else:
            options = ((("open" if not self.has_password else "password"),
                        "Anyone with the server's password" if self.has_password else "Open: anyone can join"),
                       (("approve" if not self.has_password else "password+approve"), "I approve each person"))
        initial = options[0][0]
        if self.with_password and self.has_password: initial = "password"     # what the server uses now
        if self.current.get("approve_joins"): initial = options[-1][0] if not self.with_password else (
            "password+approve" if self.has_password else "approve")
        yield Select([(label, key) for key, label in options], value=initial, allow_blank=False, id="admission")
        with Vertical(id="password-box"):
            yield Label("Password")
            yield Input(password=True, placeholder="blank keeps the current one" if self.has_password else "at least 4 characters",
                        id="server-token")
            yield Label("Repeat")
            yield Input(password=True, id="server-token2")
        yield Static("", id="network-note", classes="warn")

    def on_mount(self) -> None:
        self.load()

    def load(self, select_network: str = "") -> None:
        self.fill_networks(select_network)

    @on(OptionList.OptionSelected, "#network-list")
    def chosen(self, event: OptionList.OptionSelected) -> None:
        self.pick_network(event.option.id or "")

    def initial_index(self) -> int:
        from core.system.network import matching_choice
        return matching_choice(self.choices, self.current) or 0

    def access(self) -> str:
        return str(self.query_one("#admission", Select).value)

    def needs_password(self) -> bool:
        return self.with_password and "password" in self.access()

    @on(OptionList.OptionHighlighted, "#network-list")
    @on(Select.Changed)
    def explain(self) -> None:
        try:
            self.query_one("#password-box").display = self.needs_password()
            value = self.value()
        except Exception: return
        where = value.get("title") or "this laptop's network"
        text = (f"Everyone on {where} sees this server on their Join screen." if value["listed"] else
                f"Hidden on {where}. Share the join code you get after starting.")
        access = self.access()
        text += {"open": " Anyone who finds it can join.",
                 "password": " People type the password to join.",
                 "approve": " You accept or turn away each person who asks.",
                 "password+approve": " People need the password, and you accept each one."}[access]
        # The explanation lives in the choosers' tooltips; only a real problem is shown.
        self.query_one("#listing", Select).tooltip = text
        self.query_one("#admission", Select).tooltip = text
        warning = ("⚠ A private server needs a password" if not value["listed"] and access in {"open", "approve"}
                   and self.with_password else "")
        self.query_one("#network-note", Static).update(warning)

    def password(self) -> str | None:
        """The new password; "" for none; None to keep the current one (blank box, already has one)."""
        if not self.needs_password(): return ""
        value = self.query_one("#server-token", Input).value
        return None if not value and self.has_password else value

    def problem(self) -> str | None:
        """Why the choice cannot be used yet, or None."""
        key = self.selected_network_option()
        if key.startswith("wifi-"): return f"Connect to {self.others[int(key[5:])]['ssid']} first: press Enter on it"
        if not self.choices: return "Connect this laptop to a Wi-Fi network or a LAN cable first"
        value = self.value()
        if self.with_password:
            if not value["listed"] and not self.needs_password():
                return "A private server needs a password: choose a Password option"
            if self.needs_password():
                first = self.query_one("#server-token", Input).value
                if not first and self.has_password: return None          # keep the current password
                if len(first) < 4: return "Choose a password of at least 4 characters"
                if first != self.query_one("#server-token2", Input).value: return "The two passwords do not match"
        elif not value["listed"] and not self.has_password:
            return "This server has no password, so it cannot be private"
        return None

    def value(self) -> dict:
        listing = self.query_one("#network-list", OptionList)
        index = listing.highlighted
        option = listing.get_option_at_index(index) if index is not None and listing.option_count else None
        key = option.id if option else None
        common = {"listed": self.query_one("#listing", Select).value != "private",
                  "approve_joins": "approve" in self.access()}
        if key and key.startswith("net-"):
            item = self.choices[int(key[4:])]
            return {"mode": "network", "network": item["network"], "address": item["address"],
                    "interface": item.get("interface", ""), "title": item["title"], **common}
        return {"mode": "all", **common}


class Notice(ModalScreen[None]):
    BINDINGS = [Binding("escape", "dismiss", "Close")]

    def __init__(self, title: str, message: str):
        super().__init__(); self.notice_title, self.message = title, message

    def compose(self) -> ComposeResult:
        with Vertical(id="notice"):
            yield Label(self.notice_title, classes="modal-title")
            with VerticalScroll():
                yield Static(self.message)
            yield Button("Close", variant="primary", id="close")

    @on(Button.Pressed, "#close")
    def close(self) -> None: self.dismiss()


class Confirm(ModalScreen[bool]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, title: str, message: str, confirm_label: str = "Confirm"):
        super().__init__(); self.confirm_title, self.message, self.confirm_label = title, message, confirm_label

    def compose(self) -> ComposeResult:
        with Vertical(id="confirm"):
            yield Label(self.confirm_title, classes="modal-title")
            yield Static(self.message)
            with Horizontal(classes="modal-buttons"):
                yield Button(self.confirm_label, id="yes", variant="error")
                yield Button("Cancel", id="no")

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None: self.dismiss(event.button.id == "yes")

    def action_cancel(self) -> None: self.dismiss(False)


class Prompt(ModalScreen[str | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, title: str, hint: str, value: str = "", password: bool = False):
        super().__init__(); self.prompt_title, self.hint, self.value, self.password = title, hint, value, password

    def compose(self) -> ComposeResult:
        with Vertical(id="prompt"):
            yield Label(self.prompt_title, classes="modal-title")
            yield Static(self.hint, classes="dim")
            yield Input(self.value, id="prompt-value", password=self.password)
            with Horizontal(classes="modal-buttons"):
                yield Button("OK", id="ok", variant="success"); yield Button("Cancel", id="cancel")

    def on_mount(self) -> None: self.query_one("#prompt-value", Input).focus()

    @on(Input.Submitted, "#prompt-value")
    def submitted(self) -> None: self.dismiss(self.query_one("#prompt-value", Input).value.strip() or None)

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel": self.dismiss(None); return
        self.dismiss(self.query_one("#prompt-value", Input).value.strip() or None)

    def action_cancel(self) -> None: self.dismiss(None)


class Picker(ModalScreen[object | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, title: str, items: list[tuple[str, object]]):
        super().__init__(); self.picker_title, self.items = title, items

    def compose(self) -> ComposeResult:
        with Vertical(id="picker"):
            yield Label(self.picker_title, classes="modal-title")
            yield OptionList(*[Option(label, id=str(index)) for index, (label, _) in enumerate(self.items)], id="pick-list")
            yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        if not self.items: return
        listing = self.query_one("#pick-list", OptionList)
        listing.highlighted = 0
        listing.focus()

    @on(OptionList.OptionSelected, "#pick-list")
    def selected(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(self.items[int(event.option.id)][1])

    @on(Button.Pressed, "#cancel")
    def cancel(self) -> None: self.dismiss(None)

    def action_cancel(self) -> None: self.dismiss(None)


class GroupCreator(ModalScreen[dict | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, people: list[dict]):
        super().__init__(); self.people = people

    def compose(self) -> ComposeResult:
        with Vertical(id="group-creator"):
            yield Label("CREATE ENCRYPTED GROUP", classes="modal-title")
            yield Input(placeholder="Group name", id="group-name")
            yield SelectionList(*[(person["display_name"], person["id"], False) for person in self.people], id="group-members")
            with Horizontal(classes="modal-buttons"):
                yield Button("Create", id="create", variant="success"); yield Button("Cancel", id="cancel")

    def on_mount(self) -> None: self.query_one("#group-name", Input).focus()

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel": self.dismiss(None); return
        name = self.query_one("#group-name", Input).value.strip()
        if not name: self.app.notify("Enter a group name", severity="error"); return
        self.dismiss({"name": name, "members": list(self.query_one("#group-members", SelectionList).selected)})

    def action_cancel(self) -> None: self.dismiss(None)





class LogViewer(ModalScreen[None]):
    """Live application log. Refreshes itself without closing."""

    BINDINGS = [Binding("escape", "dismiss", "Close"), Binding("r", "reload", "Refresh")]

    def __init__(self, client, deployment: dict):
        super().__init__(); self.client, self.deployment = client, deployment

    def compose(self) -> ComposeResult:
        with Vertical(id="logview"):
            yield Label(f"LOGS — {self.deployment['name']}", classes="modal-title")
            yield RichLog(id="log-body", wrap=False, markup=False, highlight=True)
            yield Button("Close", id="close", variant="primary")

    def on_mount(self) -> None:
        self.action_reload(); self.set_interval(3.0, self.action_reload)

    def action_reload(self) -> None: self.fetch()

    @work(thread=True, exclusive=True, group="logs")
    def fetch(self) -> None:
        try: data = self.client.call("logs", id=self.deployment["id"], lines=300)
        except Exception as exc:
            self.safe(self.app.notify, f"Could not read logs: {exc}", severity="error"); return
        text = as_dict(data).get("logs", "") or "(no output yet)"
        self.safe(self.render_log, text)

    def render_log(self, text: str) -> None:
        body = self.query_one("#log-body", RichLog); body.clear(); body.write(text)

    def safe(self, fn, *args, **kwargs) -> None:
        try: self.app.call_from_thread(fn, *args, **kwargs)
        except Exception: pass

    @on(Button.Pressed, "#close")
    def close(self) -> None: self.dismiss()




STAGE_NAMES = {"PENDING": "Waiting for the host", "QUEUED": "Queued", "INSTALLING": "Installing packages",
               "BUILDING": "Building", "STARTING": "Starting",
               "CHECKING": "Health check", "RUNNING": "Running", "FAILED": "Failed", "DENIED": "Denied"}


def pipeline_text(request: dict) -> str:
    """'Queued 0.1s → Building 3.2s → Starting 0.4s → Health check 1.0s → ● Running'."""
    parts = []
    for item in as_list(request.get("stages")):
        name = STAGE_NAMES.get(item.get("stage"), item.get("stage", ""))
        seconds = item.get("seconds")
        parts.append(f"{name} {seconds:.1f}s" if isinstance(seconds, (int, float)) else f"{name}…")
    status = request.get("status", "")
    if status == "RUNNING": parts.append("[#7ee2a8]● Running[/]")
    elif status == "FAILED": parts.append("[#ff8a9b]✘ Failed[/]")
    elif status == "DENIED": parts.append("[#ff8a9b]✘ Denied[/]")
    elif status == "PENDING" and not parts: parts.append("[#ffcf7a]Waiting for the host[/]")
    fetched = as_dict(request.get("prefetch"))
    if status == "PENDING" and fetched.get("text") and fetched.get("total"):
        colour = {"ready": "#7ee2a8", "downloading": "#9db4ff"}.get(fetched.get("state"), "#ffcf7a")
        return " → ".join(parts) + f"  [{colour}]· {escape(fetched['text'])}[/]"
    return " → ".join(parts)


def first_line(text: str) -> str:
    return (str(text or "").strip().splitlines() or [""])[0]


def check_project(project: Path) -> dict:
    """Look a project over before it is sent, the same way the host will.

    Returns how it will run (detected from its files, or its stratus.yaml),
    its size, anything that stops it, and the notes the host's review shows.
    """
    from core.server import review_notes
    from core.system.detect import detect_project
    plan = detect_project(project)
    files = [path for path in project.rglob("*") if path.is_file() and ".git" not in path.parts
             and "node_modules" not in path.parts and "__pycache__" not in path.parts]
    size = sum(path.stat().st_size for path in files)
    problems = list(plan["problems"])
    if size > MAX_TRANSFER_BYTES: problems.append(f"too large ({human_size(size)}; the limit is {human_size(MAX_TRANSFER_BYTES)})")
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as temp:
        archive = Path(temp.name)
    try:
        archive.write_bytes(bundle_project(project))
        notes = review_notes(archive)
    finally:
        archive.unlink(missing_ok=True)
    return {"plan": plan, "fields": {"name": plan["name"], "runtime": plan["runtime"], "start": plan["start"]},
            "files": len(files), "size": size, "problems": problems, "notes": notes}


PROJECT_ACCESS_CHOICES = (("Private: only me", "private"),
                  ("Private + friends / groups I choose", "shared"),
                  ("Public: everyone on this server", "public"))


def project_access_label(access) -> str:
    access = as_dict(access)
    mode = access.get("mode", "public")
    if mode == "private": return "only owner"
    if mode == "shared":
        count = len(access.get("friends") or []) + len(access.get("groups") or [])
        return f"chosen ({count})" if count else "chosen"
    return "everyone"


class AccessChooser(Vertical):
    """Who may see and open a project: only its owner, chosen friends and groups, or everyone."""

    DEFAULT_CSS = """
    AccessChooser { height: auto; }
    AccessChooser #access-mode { width: 1fr; }
    AccessChooser #access-targets { height: 6; display: none; }
    """

    def __init__(self, friends: list[dict], groups: list[dict], current: dict | None = None, **kwargs):
        super().__init__(**kwargs)
        self.friends, self.groups = friends or [], groups or []
        self.current = as_dict(current) or {"mode": "public"}

    def compose(self) -> ComposeResult:
        chosen = {"friend:" + item for item in self.current.get("friends") or []} | \
                 {"group:" + item for item in self.current.get("groups") or []}
        yield Select(PROJECT_ACCESS_CHOICES, value=self.current.get("mode") if self.current.get("mode") in
                     {"private", "shared", "public"} else "public", allow_blank=False, id="access-mode")
        options = [(f"@ {item['display_name']}", "friend:" + item["id"], "friend:" + item["id"] in chosen)
                   for item in self.friends]
        options += [(f"# {item['name']}", "group:" + item["id"], "group:" + item["id"] in chosen) for item in self.groups]
        yield SelectionList(*options, id="access-targets")

    def on_mount(self) -> None: self.show_targets()

    @on(Select.Changed, "#access-mode")
    def show_targets(self) -> None:
        self.query_one("#access-targets").display = self.query_one("#access-mode", Select).value == "shared"

    def value(self) -> dict | None:
        """The chosen access, or None when "chosen" was picked with nobody ticked."""
        mode = str(self.query_one("#access-mode", Select).value)
        if mode != "shared": return {"mode": mode, "friends": [], "groups": []}
        ticked = list(self.query_one("#access-targets", SelectionList).selected)
        friends = [item[7:] for item in ticked if item.startswith("friend:")]
        groups = [item[6:] for item in ticked if item.startswith("group:")]
        if not friends and not groups: return None
        return {"mode": "shared", "friends": friends, "groups": groups}


class AccessDialog(ModalScreen[dict | None]):
    """Change who may see and open one of your projects."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, name: str, friends: list[dict], groups: list[dict], current: dict | None):
        super().__init__(); self.project, self.friends, self.groups, self.current = name, friends, groups, current

    def compose(self) -> ComposeResult:
        with Vertical(id="group-creator"):
            yield Label(f"WHO MAY OPEN {self.project.upper()}", classes="modal-title")
            yield hint("Access", "Only the people allowed here see it in Apps and can open it. Its files are never "
                                 "shared, only the running project.")
            yield AccessChooser(self.friends, self.groups, self.current)
            with Horizontal(classes="modal-buttons"):
                yield Button("Save", id="save", variant="success"); yield Button("Cancel", id="cancel")

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "cancel": self.dismiss(None); return
        value = self.query_one(AccessChooser).value()
        if value is None: self.app.notify("Tick at least one friend or group", severity="error"); return
        self.dismiss(value)

    def action_cancel(self) -> None: self.dismiss(None)


class DeployDialog(ModalScreen[tuple | None]):
    """Run a project: pick a folder or a .zip, read what Stratus detected, send it."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]
    DEFAULT_CSS = """
    #candidate-list { height: 4; background: #0d1222; display: none; }
    #project-path-row { height: 3; }
    #project-path { width: 1fr; }
    #project-path-row Button { width: 11; margin: 0 0 0 1; }
    #manifest-preview { height: auto; max-height: 16; }
    """

    def __init__(self, limit_mb: int = 0, friends: list[dict] | None = None, groups: list[dict] | None = None):
        super().__init__(); self.limit_mb = limit_mb; self.candidates: list[dict] = []
        self.friends, self.groups = friends or [], groups or []
        self.unpacked: dict[str, Path] = {}       # zip path -> where it was unpacked

    def folder_for(self, raw: str) -> Path:
        """The folder to look at: the path itself, or a .zip unpacked once."""
        path = local_path(raw)
        if path.is_file() and path.suffix.lower() == ".zip":
            key = str(path.resolve())
            if key not in self.unpacked: self.unpacked[key] = unpack_project_zip(path)
            return self.unpacked[key]
        return path

    def on_unmount(self) -> None:
        import shutil
        for folder in self.unpacked.values(): shutil.rmtree(folder, ignore_errors=True)

    def compose(self) -> ComposeResult:
        with Vertical(id="deploy-dialog"):
            yield Label("RUN A PROJECT ON THIS SERVER", classes="modal-title")
            yield hint("Folder or .zip", "Type a path, or pick one with Folder… / Zip…. Stratus works out what it is "
                                         "and how to run it; the host approves it.")
            with Horizontal(id="project-path-row"):
                yield Input(placeholder="~/projects/my-project  or  ~/Downloads/my-project.zip", id="project-path")
                yield Button("Folder…", id="browse-folder")
                yield Button("Zip…", id="browse-zip")
            yield OptionList(id="candidate-list")
            with VerticalScroll():
                yield Static("", id="manifest-preview")
            yield hint("Who may open it", "Private: only you. Chosen: you and the friends and groups you tick. "
                                          "Public: everyone on this server. You can change it later (Apps → Access…). "
                                          "Nobody but the host ever gets its files.")
            yield AccessChooser(self.friends, self.groups, {"mode": "public"})
            with Horizontal(classes="modal-buttons"):
                yield Button("Send to the host", id="deploy-now", variant="success"); yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#project-path", Input).focus()

    @on(Input.Changed, "#project-path")
    def look(self) -> None:
        from core.system.detect import find_candidates
        listing = self.query_one("#candidate-list", OptionList)
        self.candidates = []
        try: project = self.folder_for(self.query_one("#project-path", Input).value)
        except Exception as exc:
            listing.display = False
            self.query_one("#manifest-preview", Static).update(f"[#ff8a9b]✘ Could not open the zip: {escape(str(exc))}[/]"); return
        if not project.is_dir():
            listing.display = False
            self.query_one("#manifest-preview", Static).update("[#7d86a8]Waiting for a project folder…[/]"); return
        try: self.candidates = find_candidates(project)
        except Exception as exc: self.candidates = []
        listing.clear_options()
        if len(self.candidates) > 1:
            listing.add_options([Option(f"{escape(item['path'].name)}  [dim]{escape(item['plan']['kind'])}[/]", id=str(index))
                                 for index, item in enumerate(self.candidates)])
            listing.display = True; listing.highlighted = 0
        else:
            listing.display = False
        self.preview()

    @on(OptionList.OptionHighlighted, "#candidate-list")
    def preview(self) -> None:
        widget = self.query_one("#manifest-preview", Static)
        try: project = self.folder_for(self.query_one("#project-path", Input).value)
        except Exception as exc: widget.update(f"[#ff8a9b]✘ {escape(str(exc))}[/]"); return
        chosen = self.chosen()
        if not chosen:
            try:
                from core.system.detect import detect_project
                detect_project(project)
            except Exception as exc:
                widget.update(f"[#ff8a9b]✘ {escape(str(exc))}[/]"); return
            widget.update("[#ff8a9b]✘ Nothing runnable found here[/]"); return
        try: report = check_project(chosen)
        except Exception as exc: widget.update(f"[#ff8a9b]✘ {escape(str(exc))}[/]"); return
        plan = report["plan"]
        lines = []
        if len(self.candidates) > 1: lines.append(f"[#ffcf7a]This folder holds {len(self.candidates)} apps; pick one above.[/]")
        lines.append(f"[#7ee2a8]✔ {escape(plan['summary'])}[/]")
        lines += [escape(line) for line in __import__("core.system.detect", fromlist=["report_lines"]).report_lines(plan)]
        estimate = as_dict(plan.get("estimate"))
        if estimate and self.limit_mb:
            if estimate.get("recommended_mb", 0) > self.limit_mb:
                lines.append(f"[#ffcf7a]The host allows {self.limit_mb} MB per app; this needs about "
                             f"{estimate['recommended_mb']} MB, so the host has to allow more.[/]")
            else:
                lines.append(f"[#7ee2a8]Fits the host's {self.limit_mb} MB per app.[/]")
        lines.append(f"[dim]{report['files']} file(s) · {human_size(report['size'])}[/]")
        lines += [f"[#ff8a9b]✘ {escape(problem)}[/]" for problem in report["problems"]]
        lines += [f"[#ffcf7a]• {escape(note)}[/]" for note in plan["notes"]]
        if report["notes"]:
            lines.append("[#ffcf7a]The host will be told this project:[/]")
            lines += [f"[#ffcf7a]  • {escape(note)}[/]" for note in report["notes"]]
        widget.update("\n".join(lines))

    def chosen(self) -> Path | None:
        """The folder to send: the one picked when there are several, inside any wrapper folder."""
        if not self.candidates: return None
        index = 0
        listing = self.query_one("#candidate-list", OptionList)
        if len(self.candidates) > 1 and listing.highlighted is not None: index = listing.highlighted
        item = self.candidates[index]
        sub = item["plan"].get("subfolder")
        return item["path"] / sub if sub else item["path"]

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "cancel": self.dismiss(None); return
        if event.button.id == "browse-folder": browse_into(self, "#project-path", "folder"); return
        if event.button.id == "browse-zip": browse_into(self, "#project-path", "zip"); return
        project = self.chosen()
        if not project: self.app.notify("Choose a project folder Stratus can run", severity="error"); return
        try: report = check_project(project)
        except Exception as exc: self.app.notify(str(exc), severity="error"); return
        if report["problems"]:
            self.app.notify("; ".join(report["problems"]), severity="error"); return
        access = self.query_one(AccessChooser).value()
        if access is None: self.app.notify("Tick at least one friend or group, or choose another option", severity="error"); return
        plan = dict(report["plan"], name=self.project_name(), access=access)
        self.dismiss((project, plan))

    def project_name(self) -> str:
        """What the member called the project: the zip's name, or the folder they picked."""
        import re
        raw = local_path(self.query_one("#project-path", Input).value)
        index = 0
        listing = self.query_one("#candidate-list", OptionList)
        if len(self.candidates) > 1 and listing.highlighted is not None: index = listing.highlighted
        candidate = self.candidates[index]["path"] if self.candidates else raw
        if len(self.candidates) > 1: name = candidate.name
        elif raw.suffix.lower() == ".zip": name = raw.stem
        else: name = raw.name or candidate.name
        clean = re.sub(r"[^A-Za-z0-9 _.-]+", "-", name).strip(" -.")[:64]
        return clean if clean and clean[0].isalnum() else "project"

    def action_cancel(self) -> None: self.dismiss(None)


def read_manifest(project: Path) -> dict:
    """How a project runs: its stratus.yaml, or what was detected from its files."""
    from core.system.detect import detect_project
    plan = detect_project(project)
    return {"name": plan["name"], "runtime": plan["runtime"], "start": plan["start"]}


# ----------------------------------------------------------------- chat screen


class ChatPane(Horizontal):
    """Persistent conversations: the list on the left, the open chat on the right."""

    BINDINGS = [
        Binding("ctrl+n", "new_direct", "New chat"),
        Binding("ctrl+g", "create_group", "New group"),
        Binding("f5", "reload", "Reload"),
    ]
    PANE_CSS = """
    ChatPane { height: 1fr; background: #080b14; }
    #chat-buttons { height: 3; }
    #chat-buttons Button { width: 1fr; margin: 0 1 0 0; min-width: 6; }
    #group-tools { height: 3; display: none; }
    #group-tools Button { width: 1fr; margin: 0 1 0 0; }
    #chat-sidebar { width: 34; border-right: solid #30395c; background: #101526; padding: 1; }
    #chat-list { height: 1fr; background: #101526; }
    #chat-main { width: 1fr; padding: 1 2; }
    #conversation-title { height: 2; text-style: bold; color: #a99dff; }
    #messages { height: 1fr; border: round #30395c; padding: 1; background: #0d1222; }
    #composer-row { height: 3; margin-top: 1; }
    #composer { width: 1fr; }
    #send { width: 12; margin: 0 0 0 1; }
    #attach { width: 12; margin: 0 0 0 1; }
    """

    # The live connection delivers new messages instantly; this regular check
    # is only the safety net, so it can afford to be slow.
    POLL_SECONDS = 3.0
    OVERVIEW_SECONDS = 6.0

    def __init__(self, client, **kwargs):
        super().__init__(**kwargs)
        self.client = client
        self.conversation = "general"
        self.title_text = "# General"
        self.recipients: list[dict] = []
        self.last = 0
        self.conversations: list[dict] = []
        self.seen: dict[str, int] = {}
        self.overview: dict[str, dict] = {}
        self.sending = False
        self.last_sender: str | None = None   # to group a run of messages
        self.last_day: str | None = None      # to place date separators
        # Ids of the messages already on screen. The live wake-up, the regular
        # check and the sender's own refresh can all fetch the same new
        # message at once; each is written exactly once.
        self.shown: set[int] = set()
        self.empty_note = False

    def compose(self) -> ComposeResult:
        with Vertical(id="chat-sidebar"):
            yield Label("CHATS", classes="panel-title")
            with Horizontal(id="chat-buttons"):
                yield tipped(Button("+ Chat", id="new-chat"), "New 1:1 chat (Ctrl+N)")
                yield tipped(Button("+ Group", id="new-group"), "New group (Ctrl+G)")
            yield OptionList(id="chat-list")
        with Vertical(id="chat-main"):
            yield Static("# General", id="conversation-title")
            with Horizontal(id="group-tools"):
                yield Button("Add someone", id="group-add")
                yield Button("Remove someone", id="group-remove")
                yield Button("Leave group", id="group-leave", variant="error")
            yield RichLog(id="messages", wrap=True, markup=True)
            yield TransferMeter(id="transfer")
            with Horizontal(id="composer-row"):
                yield Input(placeholder="Write a message, or /file /path/to/document.pdf", id="composer")
                yield tipped(Button("Attach…", id="attach"), "Send a file, encrypted for this chat (or type /file PATH)")
                yield Button("Send", id="send", variant="primary")
            yield StatusBar(self.client, "[dim]end-to-end encrypted[/]")

    def on_mount(self) -> None:
        self.query_one("#composer", Input).focus()
        self.load_sidebar()
        self.open_conversation("general", "# General")
        self.set_interval(self.POLL_SECONDS, self.poll)
        self.set_interval(self.OVERVIEW_SECONDS, self.load_sidebar)
        import threading
        self.leaving = threading.Event()
        self.live_updates()

    def on_unmount(self) -> None:
        self.leaving.set()

    # ------------------------------------------------------------- background

    @work(thread=True, exclusive=True, group="chat-live")
    def live_updates(self) -> None:
        """Show new messages the moment they are sent.

        A second connection waits on the host, which answers as soon as anyone
        sends a message. That is what makes a reply appear instantly while the
        regular check stays slow and cheap. A host too old to support waiting
        simply leaves the regular check doing the work.
        """
        waiter = live_waiter(self.client)
        if waiter is None: return
        version = -1
        try:
            while not self.leaving.is_set():
                try: latest = int(as_dict(waiter.call("chat_wait", since=version, timeout=10)).get("version", 0))
                except Exception:
                    if self.leaving.wait(3): return
                    continue
                if version != -1 and latest != version:
                    self.call_ui(self.live_changed)
                version = latest
        finally:
            waiter.close()

    def live_changed(self) -> None:
        """Something changed on the server: show it everywhere, now.

        The host wakes this one waiting connection for every change, whether
        a message, an upload, a project request, a friend request or a new
        group, so every section refreshes at once instead of only when the
        member left and joined again.
        """
        if hasattr(self.client, "invalidate"):
            self.client.invalidate("recipients"); self.client.invalidate("groups")
        self.recipients = []          # the next message is sealed for who is there now
        self.poll()
        self.load_sidebar()
        try: panes = list(self.screen.query("DrivePane, AppsPane, FriendsPane, MembersPane"))
        except Exception: panes = []
        for pane in panes:
            refresh = getattr(pane, "live_refresh", None)
            if callable(refresh): refresh()

    @work(thread=True, exclusive=True, group="chat-sidebar")
    def load_sidebar(self) -> None:
        try:
            people = as_list(cached_call(self.client, "recipients"))
            groups = as_list(cached_call(self.client, "groups"))
            overview = as_dict(self.safe_overview())
        except Exception as exc:
            self.notify_thread(str(exc)); return
        me = (getattr(self.client, "identity", {}) or {}).get("id")
        items = [{"id": "general", "title": "# General", "kind": "general"}]
        items += [{"id": group["id"], "title": f"# {group['name']}", "kind": "group"} for group in groups]
        items += [
            {"id": "direct:" + ":".join(sorted([me, person["id"]])), "title": f"@ {person['display_name']}", "kind": "direct", "person": person}
            for person in people if person.get("id") != me
        ]
        self.call_ui(self.render_sidebar, items, overview)

    def safe_overview(self) -> dict:
        try: return self.client.call("chat_overview")
        except Exception: return {}

    def render_sidebar(self, items: list[dict], overview: dict) -> None:
        self.conversations, self.overview = items, overview
        listing = self.query_one("#chat-list", OptionList)
        listing.clear_options()
        options = []
        for index, item in enumerate(items):
            last_id = as_dict(overview.get(item["id"])).get("last_id", 0)
            unread = max(0, last_id - self.seen.get(item["id"], 0)) if item["id"] != self.conversation else 0
            label = item["title"] if not unread else f"{item['title']}  ({unread})"
            options.append(Option(label, id=str(index)))
        listing.add_options(options)
        if options: listing.highlighted = next((index for index, item in enumerate(items) if item["id"] == self.conversation), 0)

    @work(thread=True, exclusive=True, group="chat-poll")
    def poll(self) -> None:
        conversation = self.conversation
        try: rows = as_list(self.client.call("chat_messages", conversation_id=conversation, after=self.last))
        except Exception: return
        if rows and conversation == self.conversation: self.call_ui(self.render_messages, conversation, rows)

    def render_messages(self, conversation: str, rows: list[dict]) -> None:
        if conversation != self.conversation: return
        log = self.query_one("#messages", RichLog)
        identity = getattr(self.client, "identity", {}) or {}
        fresh = []
        for row in sorted(rows, key=lambda item: int(item.get("id", 0))):
            try: message_id = int(row["id"])
            except (KeyError, TypeError, ValueError): continue
            if message_id in self.shown: continue
            self.shown.add(message_id); fresh.append(row)
        if fresh and self.empty_note:
            # "No messages yet" goes once there is a message.
            log.clear(); self.empty_note = False; self.last_day = self.last_sender = None
        for row in fresh:
            self.last = max(self.last, row["id"])
            self.seen[conversation] = self.last
            try: body = decrypt(row["payload"], identity, conversation.encode()).decode()
            except Exception: body = None

            stamp = row.get("created_at", "")
            day = day_label(stamp)
            if day and day != self.last_day:
                log.write(f"\n[dim]──────── {day} ────────[/]\n")
                self.last_day, self.last_sender = day, None

            sender = row.get("sender_device_id")
            mine = sender == identity.get("id")
            if sender != self.last_sender:
                colour = "#7ee2a8" if mine else "#8b7cff"
                log.write(f"[bold {colour}]{row['sender_name']}[/] [dim]{clock(stamp)}[/]")
            self.last_sender = sender
            log.write(self.message_body(body) + "\n")

    def message_body(self, body: str | None) -> str:
        """Markup for one message, with attachments shown as attachments."""
        if body is None:
            return "[#ff8a9b][unable to decrypt this message on this device][/]"
        found = ATTACHMENT.match(body)
        if not found:
            return escape(body)   # a message must never be able to inject markup
        name, file_id = found.groups()
        return (f"[#a99dff]■ attachment[/] [bold]{escape(name)}[/]\n"
                f"  [dim]open the Drive screen and search for {escape(name)} to save it "
                f"· id {file_id[:8]}[/]")

    # ------------------------------------------------------------ conversation

    def open_conversation(self, conversation: str, title: str) -> None:
        self.conversation, self.title_text, self.last = conversation, title, 0
        try: self.query_one("#group-tools").display = conversation.startswith("group-")
        except Exception: pass
        self.last_sender = self.last_day = None
        self.shown = set(); self.empty_note = False
        self.query_one("#conversation-title", Static).update(f"{title} · end-to-end encrypted")
        self.query_one("#messages", RichLog).clear()
        self.query_one("#messages", RichLog).write("[dim]Loading conversation…[/]")
        self.load_history(conversation)

    @work(thread=True, exclusive=True, group="chat-history")
    def load_history(self, conversation: str) -> None:
        try:
            recipients = self.members_for(conversation)
            rows = as_list(self.client.call("chat_messages", conversation_id=conversation, after=0))
        except Exception as exc:
            self.notify_thread(str(exc)); return
        if conversation != self.conversation: return
        self.call_ui(self.finish_history, conversation, recipients, rows)

    def finish_history(self, conversation: str, recipients: list[dict], rows: list[dict]) -> None:
        if conversation != self.conversation: return
        self.recipients = recipients
        # Naming the readers is the clearest statement of what the encryption buys.
        names = sorted(person.get("display_name", "?") for person in recipients)
        readers = f"{len(names)} devices" if len(names) > 4 else ", ".join(names)
        self.query_one("#conversation-title", Static).update(
            f"{self.title_text} · [dim]readable by {escape(readers)}[/]")
        self.query_one("#messages", RichLog).clear()
        # The whole history is drawn again from the start.
        self.shown = set(); self.last_sender = self.last_day = None
        self.empty_note = not rows
        if not rows: self.query_one("#messages", RichLog).write("[dim]No messages yet. Say something.[/]")
        self.render_messages(conversation, rows)
        self.load_sidebar()

    def fresh_members(self, conversation: str) -> list[dict]:
        if hasattr(self.client, "invalidate"): self.client.invalidate("recipients")
        recipients = self.members_for(conversation)
        if conversation == self.conversation: self.recipients = recipients
        return recipients

    def members_for(self, conversation: str) -> list[dict]:
        """Everyone whose key a message in this conversation must be wrapped for."""
        identity = getattr(self.client, "identity", {}) or {}
        if conversation.startswith("group-"):
            recipients = as_list(self.client.call("group_recipients", group_id=conversation))
        elif conversation.startswith("direct:"):
            members = set(conversation.split(":")[1:])
            recipients = [item for item in as_list(cached_call(self.client, "recipients")) if item["id"] in members]
        else:
            recipients = as_list(cached_call(self.client, "recipients"))
        pin_peer_keys(recipients)
        if identity.get("id") and identity["id"] not in {item["id"] for item in recipients}:
            raise RuntimeError("this device is not a member of that conversation yet")
        return recipients

    @on(OptionList.OptionSelected, "#chat-list")
    def choose(self, event: OptionList.OptionSelected) -> None:
        item = self.conversations[int(event.option.id)]
        self.open_conversation(item["id"], item["title"])
        self.query_one("#composer", Input).focus()

    # -------------------------------------------------------------- composing

    @on(Input.Submitted, "#composer")
    def submitted(self) -> None: self.send()

    @on(Button.Pressed, "#attach")
    def attach_pressed(self, event: Button.Pressed) -> None:
        """Pick a file in the desktop's chooser; it goes in the box as /file PATH, ready to send (or edit)."""
        event.stop()
        def fill(chosen: str) -> None:
            box = self.query_one("#composer", Input); box.value = f"/file {chosen}"; box.focus()
        pick_path(self, "file", fill)

    @on(Button.Pressed, "#send")
    def send_pressed(self, event: Button.Pressed) -> None: event.stop(); self.send()

    @on(Button.Pressed, "#new-chat")
    def new_chat_pressed(self, event: Button.Pressed) -> None: event.stop(); self.action_new_direct()

    @on(Button.Pressed, "#new-group")
    def new_group_pressed(self, event: Button.Pressed) -> None: event.stop(); self.action_create_group()

    @on(Button.Pressed, "#group-add, #group-remove, #group-leave")
    def group_tool(self, event: Button.Pressed) -> None:
        event.stop()
        group = self.conversation
        if not group.startswith("group-"): return
        me = (getattr(self.client, "identity", {}) or {}).get("id")
        try: members = as_list(self.client.call("group_recipients", group_id=group))
        except Exception as exc: self.app.notify(str(exc), severity="error"); return
        if event.button.id == "group-leave":
            self.app.push_screen(Confirm("LEAVE GROUP", f"Leave {self.title_text}?", "Leave"),
                                 lambda yes: self.change_group("group_remove_member", group, me, leaving=True) if yes else None)
            return
        inside = {item["id"] for item in members}
        if event.button.id == "group-add":
            people = [item for item in as_list(cached_call(self.client, "recipients")) if item["id"] not in inside]
            if not people: self.app.notify("Everyone is already in this group", severity="warning"); return
            self.app.push_screen(Picker("ADD TO GROUP", [(item["display_name"], item) for item in people]),
                                 lambda person: self.change_group("group_add_member", group, person["id"]) if person else None)
        else:
            people = [item for item in members if item["id"] != me]
            if not people: self.app.notify("Nobody else is in this group", severity="warning"); return
            self.app.push_screen(Picker("REMOVE FROM GROUP", [(item["display_name"], item) for item in people]),
                                 lambda person: self.change_group("group_remove_member", group, person["id"]) if person else None)

    def change_group(self, action: str, group: str, device_id: str, leaving: bool = False) -> None:
        try: self.client.call(action, group_id=group, device_id=device_id)
        except Exception as exc: self.app.notify(str(exc), severity="error"); return
        if hasattr(self.client, "invalidate"): self.client.invalidate("groups")
        self.recipients = []
        self.app.notify("You left the group" if leaving else "Group updated. New messages use the new member list.")
        if leaving: self.open_conversation("general", "# General")
        else: self.open_conversation(group, self.title_text)
        self.load_sidebar()

    def send(self) -> None:
        composer = self.query_one("#composer", Input)
        body = composer.value.strip()
        if not body or self.sending: return
        composer.value = ""
        self.sending = True
        self.deliver(self.conversation, body)

    @work(thread=True, group="chat-send")
    def deliver(self, conversation: str, body: str) -> None:
        try:
            recipients = self.recipients or self.members_for(conversation)
            if body.startswith("/file "):
                body = self.attach(conversation, recipients, local_path(body[6:]))
            try:
                payload = encrypt(body.encode(), recipients, conversation.encode())
                self.client.call("chat_send", conversation_id=conversation, payload=payload)
            except (RuntimeError, ValueError) as exc:
                if not stale_recipients(exc): raise
                # Someone joined, left or changed key since this chat was
                # opened, so the message was sealed for an old member list and
                # the host refused it ("encryption recipients do not match").
                # Fetch the members again and seal it once more.
                recipients = self.fresh_members(conversation)
                payload = encrypt(body.encode(), recipients, conversation.encode())
                self.client.call("chat_send", conversation_id=conversation, payload=payload)
        except Exception as exc:
            self.call_ui(self.restore_draft, body, str(exc))
        finally:
            self.sending = False
        self.call_ui(self.poll)

    def attach(self, conversation: str, recipients: list[dict], source: Path) -> str:
        if not source.is_file(): raise ValueError(f"attachment not found: {source}")
        if source.stat().st_size > MAX_TRANSFER_BYTES: raise ValueError("attachments are limited to 10 MB in this MVP")
        self.notify_thread(f"Encrypting {source.name}…", "information")
        file_id = uuid.uuid4().hex
        scope = "public" if conversation == "general" else ("group:" + conversation if conversation.startswith("group-") else "direct")
        call_with_progress(
            self.app, self.client, self.query_one("#transfer", TransferMeter), source.name, True,
            "drive_upload", id=file_id, scope=scope,
            encrypted_name=encrypt(source.name.encode(), recipients, file_id.encode()),
            payload=encrypt(source.read_bytes(), recipients, file_id.encode()),
        )
        return f"[Encrypted attachment: {source.name} · Drive ID {file_id}]"

    def restore_draft(self, body: str, error: str) -> None:
        composer = self.query_one("#composer", Input)
        if not composer.value: composer.value = body
        self.app.notify(error, severity="error")

    # ----------------------------------------------------------------- actions

    def action_reload(self) -> None:
        self.open_conversation(self.conversation, self.title_text); self.load_sidebar()

    def action_new_direct(self) -> None:
        me = (getattr(self.client, "identity", {}) or {}).get("id")
        people = [item for item in as_list(cached_call(self.client, "recipients")) if item.get("id") != me]
        if not people: self.app.notify("No other devices have joined yet", severity="warning"); return
        self.app.push_screen(Picker("DIRECT MESSAGE", [(person["display_name"], person) for person in people]), self.start_direct)

    def start_direct(self, person) -> None:
        if not person: return
        me = (getattr(self.client, "identity", {}) or {}).get("id")
        try: pin_peer_keys([person], confirm_new=False)
        except Exception as exc: self.app.notify(str(exc), severity="error"); return
        self.open_conversation("direct:" + ":".join(sorted([me, person["id"]])), f"@ {person['display_name']}")

    def action_create_group(self) -> None:
        me = (getattr(self.client, "identity", {}) or {}).get("id")
        people = [item for item in as_list(cached_call(self.client, "recipients")) if item.get("id") != me]
        self.app.push_screen(GroupCreator(people), self.finish_group)

    def finish_group(self, result) -> None:
        if not result: return
        try:
            group = self.client.call("group_create", name=result["name"], members=result["members"])
            if hasattr(self.client, "invalidate"): self.client.invalidate("groups")
        except Exception as exc: self.app.notify(str(exc), severity="error"); return
        self.app.notify(f"Created {group['name']}")
        self.open_conversation(group["id"], f"# {group['name']}")
        self.load_sidebar()

    # ------------------------------------------------------------------ thread

    def call_ui(self, fn, *args) -> None:
        try: self.app.call_from_thread(fn, *args)
        except Exception: pass

    def notify_thread(self, message: str, severity: str = "error") -> None:
        try: self.app.call_from_thread(self.app.notify, message, severity=severity)
        except Exception: pass


# ---------------------------------------------------------------- drive screen


class DrivePane(Horizontal):
    """Encrypted Drive. Stays open through every upload, download and delete."""

    BINDINGS = [
        Binding("f5", "refresh_files", "Refresh"),
        Binding("u", "focus_path", "Upload path"),
        Binding("delete", "delete", "Delete"),
    ]
    PANE_CSS = """
    DrivePane { height: 1fr; background: #080b14; }
    #drive-sidebar { width: 32; border-right: solid #30395c; background: #101526; padding: 1; }
    #view-list { height: 1fr; background: #101526; }
    #space-search { margin: 0 0 1 0; }
    #drive-main { width: 1fr; }
    #drive-head { height: 3; padding: 1 2 0 2; background: #101526; }
    #drive-actions { height: 3; padding: 0 2; }
    #drive-actions2 { height: 3; padding: 0 2 1 2; }
    #file-path { width: 1fr; }
    #search { width: 1fr; }
    #drive-target { width: auto; max-width: 40; height: 3; content-align: left middle; padding: 0 1; color: #a99dff; }
    #drive-actions Button, #drive-actions2 Button { width: 14; margin: 0 0 0 1; }
    #files { height: 1fr; margin: 0 2 1 2; }
    """

    def __init__(self, client, **kwargs):
        super().__init__(**kwargs)
        self.client = client
        self.usage: dict = {}
        self.rows: list[dict] = []
        self.names: dict[str, str] = {}
        self.filter = ""
        self.view: dict = {"kind": "mine"}  # which slice of the drive is shown
        self.space_filter = ""
        self.friends: list[dict] = []
        self.views: list[dict] = []
        self.groups: list[dict] = []
        self.people: list[dict] = []

    def compose(self) -> ComposeResult:
        with Vertical(id="drive-sidebar"):
            yield Label("DRIVE", classes="panel-title")
            yield Input(placeholder="Search friends, groups…", id="space-search")
            yield tipped(OptionList(id="view-list"), "My drive: your files. Everyone: every member of this server. "
                         "Then each friend and group: files shared only with them.")
            yield tipped(Static("", id="quota", classes="dim"), "F5 refresh · U upload path · Delete removes a file")
        with Vertical(id="drive-main"):
            yield Static("", id="drive-head")
            with Horizontal(id="drive-actions"):
                yield Input(placeholder="~/Documents/file.pdf", id="file-path")
                yield Button("Browse…", id="browse-file")
                # No separate destination menu: an upload goes to whatever is
                # open in the left panel, and this label says which.
                yield Static("", id="drive-target")
                yield Button("Upload", id="upload", variant="success")
            with Horizontal(id="drive-actions2"):
                yield Input(placeholder="Search decrypted filenames…", id="search")
                yield Button("Download", id="download", variant="primary")
                yield Button("Rename", id="rename")
                yield Button("Delete", id="delete", variant="error")
            yield TransferMeter(id="transfer")
            yield DataTable(id="files", cursor_type="row", zebra_stripes=True)
            yield StatusBar(self.client, "[dim]encrypted before upload[/]")

    # --------------------------------------------------------------- views

    def group_id_of(self, item: dict) -> str | None:
        scope = str(item.get("scope", ""))
        return scope[6:] if scope.startswith("group:") else None

    def partner_of(self, item: dict) -> str | None:
        """Who a direct share is with: the envelope names two devices, one is us."""
        me = (getattr(self.client, "identity", {}) or {}).get("id")
        ids = list((item.get("payload") or {}).get("envelopes", {}))
        return next((value for value in ids if value != me), None)

    def readers(self, item: dict) -> set[str]:
        return set((item.get("payload") or {}).get("envelopes", {}))

    def in_view(self, item: dict, view: dict) -> bool:
        kind = view["kind"]
        me = (getattr(self.client, "identity", {}) or {}).get("id")
        if kind == "all": return True
        if kind == "mine":
            # My files, plus anything shared with me that has no friend or group space
            # (from someone in a group who is not a friend), so nothing is ever lost.
            if item.get("scope") == "public": return False
            return item.get("owner_device_id") == me or not self.in_a_space(item)
        if kind == "friend":
            return item.get("scope") != "public" and view.get("id") in self.readers(item) and me in self.readers(item)
        if kind == "private": return item.get("scope") == "private"
        if kind == "public": return item.get("scope") == "public"
        if kind == "direct":
            return item.get("scope") == "direct" and (not view.get("id") or self.partner_of(item) == view.get("id"))
        if kind == "group": return self.group_id_of(item) == view.get("id")
        return True

    def in_a_space(self, item: dict) -> bool:
        return any(self.in_view(item, {"kind": "friend", "id": friend["id"]})
                   for friend in self.friends if friend.get("relation") == "friend") or \
               any(self.in_view(item, {"kind": "group", "id": group["id"]}) for group in self.groups)

    def person_name(self, device_id: str) -> str:
        found = next((item for item in self.people + self.friends if item["id"] == device_id), None)
        return found["display_name"] if found else "unknown device"

    def build_views(self) -> list[dict]:
        """My drive and Everyone on this server, then each friend and group to see what you share with them."""
        views = [
            {"kind": "mine", "mark": "◆", "label": "My drive"},
            {"kind": "public", "mark": "◎", "label": "Everyone"},
        ]
        views += [{"kind": "friend", "id": friend["id"], "mark": "@", "label": friend["display_name"]}
                  for friend in self.friends if friend.get("relation") == "friend"]
        views += [{"kind": "group", "id": group["id"], "mark": "#", "label": group["name"]}
                  for group in self.groups]
        return views

    def render_views(self) -> None:
        """My drive / Everyone, then FRIENDS and GROUPS, narrowed by the search box."""
        needle = self.space_filter.lower()
        self.views = [view for view in self.build_views()
                      if view["kind"] not in {"friend", "group"} or not needle or needle in view["label"].lower()]
        listing = self.query_one("#view-list", OptionList)
        listing.clear_options()
        options, section = [], None
        for index, view in enumerate(self.views):
            heading = {"friend": "FRIENDS", "group": "GROUPS"}.get(view["kind"])
            if heading and heading != section:
                options.append(Option(f"[dim]{heading}[/]", disabled=True)); section = heading
            count = sum(1 for item in self.rows if self.in_view(item, view))
            options.append(Option(f"{view['mark']} {escape(view['label'])}  ({count})", id=str(index)))
        if needle and not any(view["kind"] in {"friend", "group"} for view in self.views):
            options.append(Option("[dim]No friend or group matches[/]", disabled=True))
        listing.add_options(options)
        for position in range(listing.option_count):
            option_id = listing.get_option_at_index(position).id
            if option_id is None: continue
            view = self.views[int(option_id)]
            if view["kind"] == self.view["kind"] and view.get("id") == self.view.get("id"):
                listing.highlighted = position; break

    @on(Input.Changed, "#space-search")
    def search_spaces(self, event: Input.Changed) -> None:
        self.space_filter = event.value.strip(); self.render_views()

    def view_heading(self) -> tuple[str, str]:
        kind, identifier = self.view["kind"], self.view.get("id")
        if kind == "mine": return "My drive", "Your files, and files shared with you that are not in a friend's or group's space."
        if kind == "friend":
            return f"@ {self.person_name(identifier)}", "Files shared between you and this friend (only the people chosen can open them)."
        if kind == "private": return "My Drive", "Your personal space, encrypted for this device alone."
        if kind == "public": return "Everyone on this server", "Encrypted for every member of this server."
        if kind == "direct" and identifier:
            return self.person_name(identifier), "Shared privately between the two of you."
        if kind == "direct": return "Shared with a person", "Files exchanged privately with one member."
        if kind == "group":
            group = next((item for item in self.groups if item["id"] == identifier), None)
            return (group["name"] if group else "Group space"), "Encrypted for the members of this group."
        return "All files", "Everything on this server you can open."

    @on(OptionList.OptionSelected, "#view-list")
    def choose_view(self, event: OptionList.OptionSelected) -> None:
        if event.option.id is None: return
        self.view = self.views[int(event.option.id)]
        self.update_target_label()
        self.render_files(self.rows)

    def space_name(self) -> str:
        """The friend or group whose space is open, or ""."""
        if self.view["kind"] == "friend": return self.person_name(self.view.get("id"))
        if self.view["kind"] == "group":
            group = next((item for item in self.groups if item["id"] == self.view.get("id")), None)
            return group["name"] if group else ""
        return ""

    def upload_target(self) -> tuple[str, str]:
        """Where an upload goes: the place open in the left panel, as (kind, label).

        kind is "private" (My drive), "public" (Everyone), "friend" or "group".
        """
        kind = self.view["kind"]
        if kind == "public": return "public", "Everyone on this server"
        if kind == "friend": return "friend", f"@ {self.person_name(self.view.get('id'))}"
        if kind == "group": return "group", f"# {self.space_name() or 'group'}"
        return "private", "My drive (only me)"

    def update_target_label(self) -> None:
        try: label = self.query_one("#drive-target", Static)
        except Exception: return
        label.update(f"Uploading to: {escape(self.upload_target()[1])}")

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns("Name", "Owner", "Shared with", "Size", "Added")
        self.action_refresh_files()

    # -------------------------------------------------------------- listing

    def action_refresh_files(self) -> None: self.fetch_files()

    def live_refresh(self) -> None: self.fetch_files()

    @work(thread=True, exclusive=True, group="drive-list")
    def fetch_files(self) -> None:
        try:
            rows = as_list(self.client.call("drive_list"))
            try: self.usage = as_dict(self.client.call("my_usage"))
            except Exception: self.usage = {}
            # Needed to name the people and groups in the sidebar.
            people = as_list(cached_call(self.client, "recipients"))
            groups = as_list(cached_call(self.client, "groups"))
            try: self.friends = as_list(self.client.call("friends"))
            except Exception: self.friends = []
        except Exception as exc:
            self.notify_thread(str(exc)); return
        identity = getattr(self.client, "identity", {}) or {}
        for item in rows:
            if item["id"] in self.names: continue
            try: self.names[item["id"]] = decrypt(item["encrypted_name"], identity, item["id"].encode()).decode()
            except Exception: self.names[item["id"]] = None
        self.people, self.groups = people, groups
        self.call_ui(self.render_files, rows)

    def render_quota(self) -> None:
        usage = self.usage
        if not usage: return
        line = f"Using {human_size(usage.get('used_bytes', 0))}"
        if usage.get("allowed_bytes"): line += f" of {human_size(usage['allowed_bytes'])}"
        line += f"\nToday {human_size(usage.get('today_bytes', 0))}"
        if usage.get("daily_bytes"): line += f" of {human_size(usage['daily_bytes'])} a day"
        full = usage.get("allowed_bytes") and usage.get("used_bytes", 0) >= usage["allowed_bytes"] * 0.9
        self.query_one("#quota", Static).update(f"[#ffcf7a]{line}[/]" if full else line)

    def render_files(self, rows: list[dict]) -> None:
        self.rows = rows
        self.render_views()
        self.render_quota()
        self.update_target_label()

        title, explanation = self.view_heading()
        needle = self.filter.lower()
        shown = []
        for item in rows:
            if not self.in_view(item, self.view): continue
            name = self.names.get(item["id"])
            if needle and (name is None or needle not in name.lower()): continue
            shown.append((item, name))

        head = self.query_one("#drive-head", Static)
        head.update(f"[bold #a99dff]{title}[/]  [dim]{len(shown)} file(s)[/]{INFO}")
        head.tooltip = f"{explanation}\nType or browse to a file, then Upload: it goes to the place chosen on the left."

        table = self.query_one(DataTable); table.clear()
        for item, name in shown:
            label = name if name is not None else "[dim]encrypted for other devices[/]"
            table.add_row(label, item.get("owner_name", ""), self.scope_label(item),
                          human_size(item.get("ciphertext_bytes", 0)), relative_time(item.get("created_at", "")),
                          key=item["id"])

    def scope_label(self, item: dict) -> str:
        """Name the people and groups a file is shared with, not just the kind."""
        group_id = self.group_id_of(item)
        if group_id:
            group = next((entry for entry in self.groups if entry["id"] == group_id), None)
            return f"# {group['name']}" if group else "a group"
        scope = item.get("scope", "")
        if scope in {"direct", "shared"}:
            me = (getattr(self.client, "identity", {}) or {}).get("id")
            names = [self.person_name(other) for other in sorted(self.readers(item) - {me})]
            return ", ".join(f"@ {name}" for name in names[:3]) + (f" +{len(names) - 3}" if len(names) > 3 else "")
        return {"private": "only me", "public": "everyone on this server"}.get(scope, scope)

    @on(Input.Changed, "#search")
    def search(self, event: Input.Changed) -> None:
        self.filter = event.value.strip(); self.render_files(self.rows)

    def selected_id(self) -> str | None:
        table = self.query_one(DataTable)
        if not table.row_count: return None
        try: return str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
        except Exception: return None

    # -------------------------------------------------------------- commands

    def action_focus_path(self) -> None: self.query_one("#file-path", Input).focus()

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "browse-file": browse_into(self, "#file-path", "file"); return
        handler = {"upload": self.upload, "download": self.download, "rename": self.rename,
                   "delete": self.action_delete}.get(event.button.id)
        if handler: handler()

    def upload(self) -> None:
        source = local_path(self.query_one("#file-path", Input).value)
        if not source.is_file(): self.app.notify("Drop or paste a valid file path", severity="error"); return
        if source.stat().st_size > MAX_TRANSFER_BYTES: self.app.notify("Encrypted uploads are limited to 10 MB in this MVP", severity="error"); return
        kind, _ = self.upload_target()
        if kind == "friend":
            friend = next((item for item in self.friends
                           if item["id"] == self.view.get("id") and item.get("relation") == "friend"), None)
            if not friend: self.app.notify("That friend is no longer on your list", severity="error"); return
            self.send_file(source, "shared", {"friends": [friend], "groups": []})
        elif kind == "group":
            group = next((item for item in self.groups if item["id"] == self.view.get("id")), None)
            if not group: self.app.notify("You are no longer in that group", severity="error"); return
            self.send_file(source, "group:" + group["id"], group)
        else:
            self.send_file(source, kind, None)

    @work(thread=True, group="drive-upload")
    def send_file(self, source: Path, scope: str, target) -> None:
        try:
            try: self.upload_once(source, scope, target)
            except (RuntimeError, ValueError) as exc:
                if not stale_recipients(exc): raise
                # The member list changed since it was last fetched: seal it
                # again for the people who are really there now.
                if hasattr(self.client, "invalidate"): self.client.invalidate("recipients")
                self.upload_once(source, scope, target)
        except Exception as exc: self.notify_thread(str(exc))

    def upload_once(self, source: Path, scope: str, target) -> None:
        identity = getattr(self.client, "identity", {}) or {}
        everyone = as_list(cached_call(self.client, "recipients"))
        if scope == "private": recipients = [item for item in everyone if item["id"] == identity.get("id")]
        elif scope == "public": recipients = everyone
        elif scope == "direct": recipients = [item for item in everyone if item["id"] in {identity.get("id"), target["id"]}]
        elif scope == "shared":
            chosen = {identity.get("id")} | {item["id"] for item in target["friends"]}
            for group in target["groups"]:
                chosen |= {item["id"] for item in as_list(self.client.call("group_recipients", group_id=group["id"]))}
            if not target["friends"] and len(target["groups"]) == 1:
                scope = "group:" + target["groups"][0]["id"]     # one group: it shows under that group
            recipients = [item for item in everyone if item["id"] in chosen]
        else: recipients = as_list(self.client.call("group_recipients", group_id=scope.split(":", 1)[1]))
        pin_peer_keys(recipients)
        self.notify_thread(f"Encrypting {source.name} for {len(recipients)} device(s)…", "information")
        file_id = uuid.uuid4().hex
        call_with_progress(
            self.app, self.client, self.query_one("#transfer", TransferMeter), source.name, True,
            "drive_upload", id=file_id, scope=scope,
            encrypted_name=encrypt(source.name.encode(), recipients, file_id.encode()),
            payload=encrypt(source.read_bytes(), recipients, file_id.encode()))
        self.notify_thread(f"{source.name} uploaded and encrypted", "information")
        self.call_ui(self.clear_path)
        self.call_ui(self.fetch_files)

    def clear_path(self) -> None: self.query_one("#file-path", Input).value = ""

    def download(self) -> None:
        file_id = self.selected_id()
        if not file_id: self.app.notify("Select a file first", severity="warning"); return
        folder = Path.home() / "Downloads" if (Path.home() / "Downloads").is_dir() else Path.home()
        default = folder / Path(self.names.get(file_id) or "download.bin").name

        def ask() -> None:
            chosen = choose_save_path(default)
            if chosen: self.app.call_from_thread(self.fetch_file, file_id, Path(chosen).expanduser()); return
            if chosen == "": return                          # cancelled in the dialog
            self.app.call_from_thread(self.app.push_screen,
                Prompt("SAVE AS", "Where should the decrypted file go?", str(default)),
                lambda destination: self.fetch_file(file_id, Path(destination).expanduser()) if destination else None)
        self.run_worker(ask, thread=True, group="save-as")

    @work(thread=True, group="drive-download")
    def fetch_file(self, file_id: str, destination: Path) -> None:
        try:
            identity = getattr(self.client, "identity", {}) or {}
            item = call_with_progress(self.app, self.client, self.query_one("#transfer", TransferMeter),
                                      destination.name, False, "drive_get", id=file_id)
            content = decrypt(item["payload"], identity, file_id.encode())
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
            self.notify_thread(f"Saved {destination}", "information")
        except Exception as exc: self.notify_thread(f"Could not download: {exc}")

    def rename(self) -> None:
        file_id = self.selected_id()
        if not file_id: self.app.notify("Select a file first", severity="warning"); return
        self.app.push_screen(Prompt("RENAME", "The new name is encrypted for the same devices.", self.names.get(file_id, "")),
                             lambda value: self.send_rename(file_id, value) if value else None)

    @work(thread=True, group="drive-rename")
    def send_rename(self, file_id: str, new_name: str) -> None:
        try:
            item = self.client.call("drive_get", id=file_id)
            recipients = as_list(self.client.call("recipients", device_ids=list(item["payload"]["envelopes"])))
            self.client.call("drive_rename", id=file_id, encrypted_name=encrypt(new_name.encode(), recipients, file_id.encode()))
            self.names[file_id] = new_name
            self.notify_thread("Renamed", "information")
            self.call_ui(self.fetch_files)
        except Exception as exc: self.notify_thread(str(exc))

    def action_delete(self) -> None:
        file_id = self.selected_id()
        if not file_id: self.app.notify("Select a file first", severity="warning"); return
        name = self.names.get(file_id, file_id)
        self.app.push_screen(Confirm("DELETE OBJECT", f"Permanently delete “{name}”? This cannot be undone.", "Delete"),
                             lambda yes: self.send_delete(file_id) if yes else None)

    @work(thread=True, group="drive-delete")
    def send_delete(self, file_id: str) -> None:
        try:
            self.client.call("drive_delete", id=file_id)
            self.names.pop(file_id, None)
            self.notify_thread("Deleted", "information")
            self.call_ui(self.fetch_files)
        except Exception as exc: self.notify_thread(str(exc))

    # ------------------------------------------------------------------ thread

    def call_ui(self, fn, *args) -> None:
        try: self.app.call_from_thread(fn, *args)
        except Exception: pass

    def notify_thread(self, message: str, severity: str = "error") -> None:
        try: self.app.call_from_thread(self.app.notify, message, severity=severity)
        except Exception: pass


# ----------------------------------------------------------------- app screens


class AppsPane(Vertical):
    """The application cloud: running projects to open, and projects to send."""

    BINDINGS = [Binding("f5", "reload", "Refresh"), Binding("l", "logs", "Logs")]
    PANE_CSS = """
    AppsPane { height: 1fr; padding: 1 2; }
    #apps-head { height: auto; margin-bottom: 1; }
    .row-buttons { height: 3; }
    .row-buttons Button { width: 1fr; margin: 0 1 0 0; }
    #apps { height: 1fr; }
    #my-requests { height: 8; }
    #host-approvals { height: 13; display: none; }
    #host-approvals DataTable { height: 1fr; }
    """

    def __init__(self, client, **kwargs):
        super().__init__(**kwargs); self.client = client; self.rows: list[dict] = []; self.names: dict[str, str] = {}

    def compose(self) -> ComposeResult:
        yield Static("[bold #a99dff]APPLICATION CLOUD[/]\nProjects running on this server. Select one and press "
                     "Enter (or Open) to use it in your browser.", id="apps-head")
        with Horizontal(classes="row-buttons"):
            yield Button("Open", id="open", variant="success")
            yield Button("Run a project…", id="deploy", variant="primary")
            yield Button("Start", id="start"); yield Button("Stop", id="stop")
            yield Button("Logs", id="logs"); yield Button("Access…", id="access")
            yield Button("Remove", id="remove", variant="error")
        yield DataTable(id="apps", cursor_type="row", zebra_stripes=True)
        yield TransferMeter(id="apps-transfer")
        yield hint("My projects", "Each stage with its time. Select one and press Enter for its link, or for what went wrong.")
        yield DataTable(id="my-requests", cursor_type="row", zebra_stripes=True)
        # Only the host sees this: projects members sent, waiting for a yes or no.
        with Vertical(id="host-approvals"):
            yield hint("Waiting for your approval", "Projects members sent to run on this laptop. Review shows what "
                       "is inside and how it will run.")
            yield ApprovalsPanel(lambda action, **extra: self.client.call(action, **extra), fetch_now=False)

    def is_host(self) -> bool:
        return bool(as_dict(getattr(self.client, "whoami", {})).get("is_admin"))

    def ask_is_host(self) -> bool:
        """Whether this is the host, asking the server when the session does not say.

        The server decides who the host is; a session opened without keeping
        its "hello" answer would otherwise hide the approvals from the host.
        """
        if as_dict(getattr(self.client, "whoami", {})).get("is_admin"): return True
        try: reply = as_dict(self.client.call("whoami"))
        except Exception: return False
        if "is_admin" in reply:
            try: self.client.whoami = reply
            except Exception: pass
        return bool(reply.get("is_admin"))

    def live_refresh(self) -> None: self.fetch()

    def on_mount(self) -> None:
        self.query_one("#apps", DataTable).add_columns("Application", "Owner", "Status", "Address", "Runtime", "Problem", "Access")
        self.query_one("#my-requests", DataTable).add_columns("Project", "Pipeline", "Link or problem")
        self.requests: list[dict] = []
        self.seen_status: dict[int, str] = {}
        self.action_reload(); self.set_interval(5.0, self.action_reload)

    def action_reload(self) -> None: self.fetch()

    @work(thread=True, exclusive=True, group="apps")
    def fetch(self) -> None:
        # Each list is fetched on its own: one failing call must not hide the
        # others (the host's approvals above all).
        try: rows = as_list(self.client.call("apps"))
        except Exception: rows = None
        try: names = {item["id"]: item.get("display_name", "") for item in as_list(cached_call(self.client, "recipients"))}
        except Exception: names = dict(getattr(self, "names", {}) or {})
        try: requests = as_list(self.client.call("my_requests"))
        except Exception: requests = None
        if rows is not None or requests is not None:
            self.call_ui(self.render_rows,
                         [item for item in (rows if rows is not None else self.rows) if item.get("owner") != "system"],
                         names, requests if requests is not None else list(getattr(self, "requests", []) or []))
        if self.ask_is_host():
            try: waiting = as_list(self.client.call("deployment_requests"))
            except Exception: waiting = None
            if waiting is not None: self.call_ui(self.render_approvals, waiting)

    def render_approvals(self, rows: list[dict]) -> None:
        self.query_one("#host-approvals").display = True
        self.query_one(ApprovalsPanel).render_rows(rows)

    def render_rows(self, rows: list[dict], names: dict, requests: list[dict]) -> None:
        self.rows, self.names = rows, names
        table = self.query_one("#apps", DataTable)
        selected = self.selected_id()
        table.clear()
        host = getattr(self.client, "host", "127.0.0.1")
        for item in rows:
            status = item.get("status", "")
            mark = {"RUNNING": "[#7ee2a8]● running[/]", "STOPPED": "[#7d86a8]○ stopped[/]"}.get(status, f"[#ffcf7a]▲ {status.lower()}[/]")
            table.add_row(item.get("name", ""), names.get(item.get("owner"), "a member"), mark,
                          f"http://{host}:{item.get('port', '')}", item.get("runtime", ""),
                          escape(first_line(item.get("last_error")))[:70], project_access_label(item.get("access")),
                          key=item.get("id"))
        if selected:
            for index, item in enumerate(rows):
                if item.get("id") == selected: table.move_cursor(row=index); break
        self.requests = requests
        table = self.query_one("#my-requests", DataTable); table.clear()
        for index, item in enumerate(requests):
            status = item.get("status", "")
            if status == "RUNNING" and item.get("port"): outcome = f"http://{host}:{item['port']}"
            elif status in {"FAILED", "DENIED"}: outcome = f"[#ff8a9b]{escape(first_line(item.get('note')) or status.lower())[:80]}[/]"
            else: outcome = ""
            table.add_row(item.get("app_name", ""), pipeline_text(item), outcome, key=str(index))
            # Tell the member the moment their project runs or fails.
            before = self.seen_status.get(item["id"])
            if before is not None and before != status:
                if status == "RUNNING":
                    self.app.notify(f"{item.get('app_name')} is running: {outcome} (select it under My projects and press Enter)", timeout=15)
                elif status in {"FAILED", "DENIED"}:
                    self.app.notify(f"{item.get('app_name')}: {first_line(item.get('note')) or status.lower()}",
                                    severity="error", timeout=15)
            self.seen_status[item["id"]] = status

    def selected_id(self) -> str | None:
        table = self.query_one("#apps", DataTable)
        if not table.row_count: return None
        try: return str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
        except Exception: return None

    def selected_row(self) -> dict | None:
        deployment_id = self.selected_id()
        return next((item for item in self.rows if item.get("id") == deployment_id), None)

    @on(DataTable.RowSelected, "#apps")
    def row_chosen(self) -> None: self.open_app()

    @on(DataTable.RowSelected, "#my-requests")
    def request_chosen(self, event: DataTable.RowSelected) -> None:
        try: item = self.requests[int(str(event.row_key.value))]
        except (ValueError, IndexError, TypeError): return
        if item.get("status") == "RUNNING" and item.get("port") and item.get("deployment_id"):
            self.open_link(item["deployment_id"])
        elif item.get("note"):
            self.app.push_screen(Notice(f"{item.get('app_name', 'PROJECT').upper()}: WHAT WENT WRONG", escape(str(item["note"]))))
        else:
            self.app.notify(pipeline_text(item) or "Waiting for the host", timeout=6)

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        event.stop()
        button = event.button.id
        if button == "deploy":
            try: limit = int(as_dict(cached_call(self.client, "policy")).get("max_memory_mb", 0))
            except Exception: limit = 0
            friends, groups = self.friends_and_groups()
            self.app.push_screen(DeployDialog(limit, friends, groups), self.send_project); return
        if button == "open": self.open_app(); return
        if button == "logs": self.action_logs(); return
        item = self.selected_row()
        if not item: self.app.notify("Select an application first", severity="warning"); return
        if button == "access":
            me = (getattr(self.client, "identity", {}) or {}).get("id")
            if item.get("owner") != me and not self.is_host():
                self.app.notify("Only the project's owner can change who may open it", severity="warning"); return
            friends, groups = self.friends_and_groups()
            self.app.push_screen(AccessDialog(item.get("name", "project"), friends, groups, as_dict(item.get("access"))),
                                 lambda access: self.change_access(item["id"], access) if access else None)
            return
        if button == "remove":
            self.app.push_screen(Confirm("REMOVE APPLICATION", f"Stop {item['name']} and delete it with its data?", "Remove"),
                                 lambda yes: self.control_app("remove_app", item["id"]) if yes else None)
            return
        self.control_app(button, item["id"])

    @work(thread=True, group="apps-control")
    def control_app(self, action: str, deployment_id: str) -> None:
        try:
            self.client.call(action, id=deployment_id)
            self.notify_thread(f"{action.replace('_app', '').title()} done", "information")
        except Exception as exc: self.notify_thread(str(exc))
        self.call_ui(self.fetch)

    def friends_and_groups(self) -> tuple[list[dict], list[dict]]:
        try: friends = [item for item in as_list(self.client.call("friends")) if item.get("relation") == "friend"]
        except Exception: friends = []
        try: groups = as_list(cached_call(self.client, "groups"))
        except Exception: groups = []
        return friends, groups

    @work(thread=True, group="apps-control")
    def change_access(self, deployment_id: str, access: dict) -> None:
        try:
            self.client.call("set_access", id=deployment_id, access=access)
            self.notify_thread(f"Now open to: {project_access_label(access)}", "information")
        except Exception as exc: self.notify_thread(str(exc))
        self.call_ui(self.fetch)

    @work(thread=True, group="apps-open")
    def open_link(self, deployment_id: str) -> None:
        """Ask the server for this person's own link (it checks access), then open it."""
        from core.system.network import browser_host
        try: link = as_dict(self.client.call("app_link", id=deployment_id))
        except Exception as exc: self.notify_thread(f"Could not open it: {exc}"); return
        url = f"http://{browser_host(getattr(self.client, 'host', '127.0.0.1'))}:{link.get('port')}{link.get('path', '/')}"
        opened = open_in_browser(url)
        self.notify_thread(f"Opened {url.split('?')[0]}" if opened else f"Open {url} in a browser (the link works once)",
                           "information")

    def action_logs(self) -> None:
        item = self.selected_row()
        if not item: self.app.notify("Select an application first", severity="warning"); return
        self.app.push_screen(LogViewer(self.client, item))

    def open_app(self) -> None:
        item = self.selected_row()
        if not item: self.app.notify("Select an application first", severity="warning"); return
        if item.get("status") != "RUNNING": self.app.notify("That application is not running", severity="warning"); return
        self.open_link(item["id"])

    # ----------------------------------------------------------- sending one

    def send_project(self, chosen) -> None:
        if not chosen: return
        project, plan = chosen
        self.app.notify(f"Packing {plan['name']}…")
        self.upload_project(project, plan)

    @work(thread=True, group="deploy")
    def upload_project(self, project: Path, plan: dict) -> None:
        try:
            archive = base64.b64encode(bundle_project(project)).decode("ascii")
            result = as_dict(call_with_progress(self.app, self.client, self.query_one("#apps-transfer", TransferMeter),
                                                plan["name"], True, "deploy", archive=archive,
                                                runtime=plan["runtime"], app_name=plan["name"],
                                                access=plan.get("access") or {"mode": "public"}))
        except Exception as exc:
            # A dialog, not a passing notice: the member must see that the
            # project never reached the host, and why.
            self.call_ui(self.app.push_screen, Notice("PROJECT NOT SENT",
                         f"{plan['name']} did not reach the host, so it will not run.\n\n{escape(str(exc))}"))
            return
        if result.get("status") == "PENDING_APPROVAL":
            needs = as_dict(result.get("dependencies"))
            fetching = (f"Its {len(needs['packages'])} package(s) are being downloaded now, so it is ready to start "
                        "the moment the host approves.\n\n") if needs.get("packages") and needs.get("tool") != "jdk" else ""
            message = (f"{plan['name']} was sent to the host.\n\n{plan['summary']}\n\n{fetching}"
                       "The host looks at it and decides whether it runs. Follow it under My projects: you get its "
                       "link as soon as it runs, or the reason if it fails.")
        else:
            message = (f"{plan['name']} is being built and started.\n\n{plan['summary']}\n\n"
                       "Follow it under My projects: you get its link as soon as it runs, or the reason if it fails.")
        self.call_ui(self.app.push_screen, Notice("PROJECT SENT", message))
        self.call_ui(self.fetch)

    def call_ui(self, fn, *args) -> None:
        try: self.app.call_from_thread(fn, *args)
        except Exception: pass

    def notify_thread(self, message: str, severity: str = "error") -> None:
        try: self.app.call_from_thread(self.app.notify, message, severity=severity)
        except Exception: pass


class MembersPane(Vertical):
    """Who is on the server, who is online, and the key fingerprints to compare."""

    BINDINGS = [Binding("f5", "reload", "Refresh")]
    PANE_CSS = """
    MembersPane { height: 1fr; padding: 1 2; }
    #members-head { height: auto; margin-bottom: 1; }
    #members { height: 1fr; }
    #member-actions { height: 3; }
    #member-actions Button { width: 1fr; margin: 0 1 0 0; }
    """

    def __init__(self, client, **kwargs):
        super().__init__(**kwargs); self.client = client; self.rows: list[dict] = []

    def compose(self) -> ComposeResult:
        yield hint("[bold #a99dff]MEMBERS[/]", "Compare a fingerprint out loud to be sure a device is who it says "
                                                "before sharing secrets.", id="members-head")
        yield DataTable(id="members", cursor_type="row", zebra_stripes=True)
        with Horizontal(id="member-actions"):
            yield Button("Message", id="member-message", variant="primary")
            yield Button("Add friend", id="member-friend", variant="success")
            yield Button("Kick", id="member-kick", variant="warning")
            yield Button("Ban", id="member-ban", variant="error")

    def is_admin(self) -> bool:
        return bool(as_dict(getattr(self.client, "whoami", {})).get("is_admin"))

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("Member", "Role", "Status", "Last seen", "Encryption fingerprint")
        admin = self.is_admin()
        self.query_one("#member-kick").display = admin
        self.query_one("#member-ban").display = admin
        self.action_reload(); self.set_interval(10.0, self.action_reload)

    def action_reload(self) -> None: self.fetch()

    def live_refresh(self) -> None: self.fetch()

    @work(thread=True, exclusive=True, group="members")
    def fetch(self) -> None:
        try: rows = as_list(self.client.call("devices"))
        except Exception: return
        self.call_ui(self.render_rows, rows)

    def render_rows(self, rows: list[dict]) -> None:
        self.rows = [item for item in rows if item.get("approved", 1) and not item.get("blocked")]
        table = self.query_one(DataTable); table.clear()
        me = (getattr(self.client, "identity", {}) or {}).get("id")
        for index, item in enumerate(self.rows):
            key = item.get("encryption_public_key")
            label = item.get("display_name", "") + ("  (you)" if item.get("id") == me else "")
            status = "[#7ee2a8]● online[/]" if item.get("online") else "[#7d86a8]○ offline[/]"
            table.add_row(label, "[#a99dff]Admin[/]" if item.get("is_host") else "Member", status,
                          relative_time(item.get("last_seen", "")), key_fingerprint(key)[:24] if key else "—", key=str(index))

    def selected(self) -> dict | None:
        table = self.query_one(DataTable)
        if not table.row_count: return None
        try: return self.rows[int(str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value))]
        except Exception: return None

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        event.stop()
        person = self.selected()
        if not person: self.app.notify("Select a member first", severity="warning"); return
        me = (getattr(self.client, "identity", {}) or {}).get("id")
        if event.button.id == "member-message":
            if person.get("id") == me: self.app.notify("That is you", severity="warning"); return
            self.screen.open_direct(person); return
        if event.button.id == "member-friend":
            if person.get("id") == me: self.app.notify("That is you", severity="warning"); return
            try: result = as_dict(self.client.call("friend_request", device_id=person["id"]))
            except Exception as exc: self.app.notify(str(exc), severity="error"); return
            self.app.notify(f"You are now friends with {person['display_name']}" if result.get("status") == "ACCEPTED"
                            else f"Friend request sent to {person['display_name']}")
            return
        if person.get("id") == me or person.get("is_host"): self.app.notify("You cannot remove the host", severity="warning"); return
        action = "kick_member" if event.button.id == "member-kick" else "ban_member"
        verb = "Kick" if action == "kick_member" else "Ban"
        self.app.push_screen(Confirm(verb.upper(), f"{verb} {person.get('display_name')}?", verb),
                             lambda yes: self.manage(action, person) if yes else None)

    def manage(self, action: str, person: dict) -> None:
        try: self.client.call(action, device_id=person["id"])
        except Exception as exc: self.app.notify(str(exc), severity="error"); return
        self.app.notify(f"{person.get('display_name')} {'kicked' if action == 'kick_member' else 'banned'}")
        self.action_reload()

    def call_ui(self, fn, *args) -> None:
        try: self.app.call_from_thread(fn, *args)
        except Exception: pass


class FriendsPane(Vertical):
    """Friends: people on this server you chat with and share files with by name.

    Add someone from the server's members; they accept (or decline) from here.
    A friend can be messaged, sent a file only the two of you can open, or
    put in a new group.
    """

    PANE_CSS = """
    FriendsPane { height: 1fr; padding: 1 2; background: #080b14; }
    #friends-head { height: auto; margin-bottom: 1; }
    #friend-search { margin: 0 0 1 0; }
    #friends { height: 1fr; }
    #friend-actions, #friend-actions2 { height: 3; margin-top: 1; }
    #friend-actions Button, #friend-actions2 Button { width: 1fr; margin: 0 1 0 0; }
    #friend-file { width: 1fr; }
    #friend-actions2 Button { width: 16; }
    """

    def __init__(self, client, **kwargs):
        super().__init__(**kwargs); self.client = client; self.rows: list[dict] = []
        self.all_rows: list[dict] = []; self.online: dict = {}; self.friend_filter = ""
        self.seen_incoming: set[str] | None = None

    def compose(self) -> ComposeResult:
        yield hint("[bold #a99dff]FRIENDS[/]", "Add people from this server. Friends can message each other and share "
                                                "files only they can open. A request waits until they accept.", id="friends-head")
        yield Input(placeholder="Search friends…", id="friend-search")
        yield DataTable(id="friends", cursor_type="row", zebra_stripes=True)
        with Horizontal(id="friend-actions"):
            yield Button("Add friend…", id="friend-add", variant="success")
            yield Button("Accept", id="friend-accept", variant="primary")
            yield Button("Decline", id="friend-decline")
            yield Button("Message", id="friend-message", variant="primary")
            yield Button("New group…", id="friend-group")
            yield Button("Remove", id="friend-remove", variant="error")
        with Horizontal(id="friend-actions2"):
            yield Input(placeholder="File for the selected friend", id="friend-file")
            yield Button("Browse…", id="friend-browse")
            yield Button("Send file", id="friend-send", variant="success")
        yield TransferMeter(id="friend-transfer")

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("Name", "Status", "Online", "Since")
        self.action_reload(); self.set_interval(8.0, self.action_reload)

    def action_reload(self) -> None: self.fetch()

    def live_refresh(self) -> None: self.fetch()

    @work(thread=True, exclusive=True, group="friends")
    def fetch(self) -> None:
        try:
            rows = as_list(self.client.call("friends"))
            online = {item["id"]: item.get("online") for item in as_list(self.client.call("devices"))}
        except Exception: return
        self.call_ui(self.render_rows, rows, online)

    @on(Input.Changed, "#friend-search")
    def search_friends(self, event: Input.Changed) -> None:
        self.friend_filter = event.value.strip().lower(); self.render_rows(self.all_rows, self.online)

    def render_rows(self, rows: list[dict], online: dict) -> None:
        self.all_rows, self.online = rows, online
        incoming = {item["id"] for item in rows if item["relation"] == "incoming"}
        rows = [item for item in rows if not self.friend_filter or self.friend_filter in item["display_name"].lower()]
        self.rows = rows
        if self.seen_incoming is not None:
            for item in rows:
                if item["id"] in incoming - self.seen_incoming:
                    self.app.notify(f"{item['display_name']} wants to be your friend (Friends → Accept)", timeout=10)
        self.seen_incoming = incoming
        table = self.query_one("#friends", DataTable); table.clear()
        status = {"friend": "[#7ee2a8]friend[/]", "incoming": "[#ffcf7a]wants to be your friend[/]",
                  "outgoing": "[#7d86a8]request sent[/]"}
        for index, item in enumerate(rows):
            table.add_row(item["display_name"], status[item["relation"]],
                          "[#7ee2a8]●[/]" if online.get(item["id"]) else "[#7d86a8]○[/]",
                          relative_time(item.get("since", "")), key=str(index))

    def selected(self) -> dict | None:
        table = self.query_one(DataTable)
        if not table.row_count: return None
        try: return self.rows[int(str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value))]
        except Exception: return None

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        event.stop()
        button = event.button.id
        if button == "friend-add": self.add_friend(); return
        if button == "friend-group": self.new_group(); return
        if button == "friend-browse": browse_into(self, "#friend-file", "file"); return
        person = self.selected()
        if not person: self.app.notify("Select someone in the list first", severity="warning"); return
        if button in {"friend-accept", "friend-decline"}:
            if person["relation"] != "incoming": self.app.notify("They have not asked you", severity="warning"); return
            self.call_and_reload("friend_respond", person, accept=button == "friend-accept",
                                 done=("You are now friends with " if button == "friend-accept" else "Declined ") + person["display_name"])
            return
        if button == "friend-remove":
            self.app.push_screen(Confirm("REMOVE FRIEND", f"Remove {person['display_name']} from your friends?", "Remove"),
                                 lambda yes: self.call_and_reload("unfriend", person, done="Removed") if yes else None)
            return
        if person["relation"] != "friend":
            self.app.notify("Only once you are friends", severity="warning"); return
        if button == "friend-message": self.screen.open_direct(person); return
        if button == "friend-send":
            source = local_path(self.query_one("#friend-file", Input).value)
            if not source.is_file(): self.app.notify("Type or browse to a file first", severity="error"); return
            if source.stat().st_size > MAX_TRANSFER_BYTES: self.app.notify("Files are limited to 10 MB", severity="error"); return
            self.send_file(source, person)

    def add_friend(self) -> None:
        me = (getattr(self.client, "identity", {}) or {}).get("id")
        known = {item["id"] for item in self.rows}
        people = [item for item in as_list(cached_call(self.client, "recipients")) if item["id"] != me and item["id"] not in known]
        if not people: self.app.notify("Everyone on this server is already a friend or asked", severity="warning"); return
        self.app.push_screen(Picker("ADD FRIEND", [(person["display_name"], person) for person in people]),
                             lambda person: self.call_and_reload("friend_request", person, done=None) if person else None)

    def call_and_reload(self, action: str, person: dict, done: str | None, **extra) -> None:
        try: result = as_dict(self.client.call(action, device_id=person["id"], **extra))
        except Exception as exc: self.app.notify(str(exc), severity="error"); return
        if done is None:
            done = (f"You are now friends with {person['display_name']}" if result.get("status") == "ACCEPTED"
                    else f"Friend request sent to {person['display_name']}")
        self.app.notify(done)
        if hasattr(self.client, "invalidate"): self.client.invalidate("recipients")
        self.action_reload()

    def new_group(self) -> None:
        friends = [item for item in self.rows if item["relation"] == "friend"]
        if not friends: self.app.notify("Add a friend first", severity="warning"); return
        chat = self.screen.query_one(ChatPane)
        self.app.push_screen(GroupCreator(friends), lambda result: self.made_group(chat, result))

    def made_group(self, chat, result) -> None:
        if not result: return
        self.screen.action_section("chat")
        chat.finish_group(result)

    @work(thread=True, group="friend-send")
    def send_file(self, source: Path, friend: dict) -> None:
        try:
            identity = getattr(self.client, "identity", {}) or {}
            everyone = as_list(cached_call(self.client, "recipients"))
            recipients = [item for item in everyone if item["id"] in {identity.get("id"), friend["id"]}]
            pin_peer_keys(recipients)
            file_id = uuid.uuid4().hex
            call_with_progress(self.app, self.client, self.query_one("#friend-transfer", TransferMeter), source.name, True,
                               "drive_upload", id=file_id, scope="shared",
                               encrypted_name=encrypt(source.name.encode(), recipients, file_id.encode()),
                               payload=encrypt(source.read_bytes(), recipients, file_id.encode()))
            self.call_ui(self.app.notify, f"{source.name} sent to {friend['display_name']}: only the two of you can open it "
                                          "(Drive → their name)")
            self.call_ui(self.clear_file)
        except Exception as exc:
            self.call_ui(self.app.notify, str(exc), severity="error")

    def clear_file(self) -> None: self.query_one("#friend-file", Input).value = ""

    def call_ui(self, fn, *args, **kwargs) -> None:
        try: self.app.call_from_thread(fn, *args, **kwargs)
        except Exception: pass


class WorkspaceScreen(Screen):
    """One screen for everything a member does, laid out like a messenger.

    A rail on the far left switches between Chats, Drive, Apps and Members;
    each section keeps its own list beside it and its content on the right,
    and keeps running in the background while another section is shown.
    """

    BINDINGS = [
        Binding("f1", "section('chat')", "Chats"),
        Binding("f2", "section('drive')", "Drive"),
        Binding("f3", "section('apps')", "Apps"),
        Binding("f4", "section('friends')", "Friends"),
        Binding("f6", "section('members')", "Members"),
        Binding("escape", "back", "Back"),
    ]
    CSS = """
    WorkspaceScreen { layout: horizontal; background: #080b14; }
    #rail { width: 20; background: #0d1222; border-right: solid #30395c; padding: 1 1; }
    #rail Button { width: 100%; height: 3; margin: 0 0 1 0; }
    #rail-title { text-style: bold; color: #9b8cff; margin-bottom: 1; }
    #rail-me { color: #7d86a8; margin-top: 1; }
    #sections { width: 1fr; height: 1fr; }
    #main-column { width: 1fr; }
    #move-banner { height: auto; background: #5a3d00; color: #ffe2a8; padding: 0 2; display: none; text-style: bold; }
    """ + ChatPane.PANE_CSS + DrivePane.PANE_CSS + AppsPane.PANE_CSS + MembersPane.PANE_CSS + FriendsPane.PANE_CSS

    SECTIONS = (("chat", "Chats", "F1"), ("drive", "Drive", "F2"), ("apps", "Apps", "F3"), ("friends", "Friends", "F4"),
                ("members", "Members", "F6"))

    def __init__(self, client, embedded: bool = False):
        super().__init__(); self.client = client; self.embedded = embedded

    def leave(self) -> None:
        """Disconnect: back to My Servers inside the setup app, otherwise quit."""
        closer = getattr(self.client, "close", None)
        if self.embedded:
            self.stopped = True
            if callable(closer):
                try: closer()
                except Exception: pass
            self.app.pop_screen()
        else:
            self.app.exit()

    def compose(self) -> ComposeResult:
        from textual.widgets import ContentSwitcher
        identity = getattr(self.client, "identity", {}) or {}
        with Vertical(id="rail"):
            yield Static("STRATUS", id="rail-title")
            for key, label, shortcut in self.SECTIONS:
                yield Button(f"{label}  {shortcut}", id=f"go-{key}", variant="primary" if key == "chat" else "default")
            yield Button("Disconnect", id="go-disconnect", variant="error")
            admin = as_dict(getattr(self.client, "whoami", {})).get("is_admin")
            yield Static(f"{escape(identity.get('display_name', 'this device'))}" + ("\n[#a99dff]admin[/]" if admin else ""),
                         id="rail-me")
        with Vertical(id="main-column"):
            yield Static("", id="move-banner")
            with ContentSwitcher(initial="pane-chat", id="sections"):
                yield ChatPane(self.client, id="pane-chat")
                yield DrivePane(self.client, id="pane-drive")
                yield AppsPane(self.client, id="pane-apps")
                yield FriendsPane(self.client, id="pane-friends")
                yield MembersPane(self.client, id="pane-members")
        yield Footer()

    def on_mount(self) -> None:
        self.move: dict | None = None
        self.set_interval(5.0, self.check_membership)
        self.set_interval(1.0, self.render_move)
        self.check_membership()

    def show_move(self, move: dict | None) -> None:
        import time
        self.move = dict(move, deadline=time.monotonic() + move.get("seconds_left", 0)) if move else None
        self.render_move()

    def render_move(self) -> None:
        import time
        if getattr(self, "stopped", False): return      # the stopped banner stays
        banner = self.query_one("#move-banner", Static)
        if not self.move: banner.display = False; return
        left = max(0, int(self.move["deadline"] - time.monotonic()))
        when = f"{left // 60} min {left % 60:02d} s" if left >= 60 else f"{left} s"
        banner.update(f"⚠ The host is moving this server to {escape(str(self.move.get('title')))} in {when}. "
                      "Save anything you need.")
        banner.display = True

    def action_section(self, key: str) -> None:
        from textual.widgets import ContentSwitcher
        self.query_one("#sections", ContentSwitcher).current = f"pane-{key}"
        for name, _, _ in self.SECTIONS:
            self.query_one(f"#go-{name}", Button).variant = "primary" if name == key else "default"
        pane = self.query_one(f"#pane-{key}")
        target = {"chat": "#composer", "drive": "#files", "apps": "#apps", "friends": "#friends", "members": "#members"}[key]
        try: pane.query_one(target).focus()
        except Exception: pass

    def open_direct(self, person: dict) -> None:
        self.action_section("chat")
        self.query_one(ChatPane).start_direct(person)

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        button = event.button.id or ""
        if not button.startswith("go-"): return
        if button == "go-disconnect": self.leave(); return
        self.action_section(button[3:])

    def action_back(self) -> None:
        """Esc: from inside a section, back to the rail; from the rail, offer to disconnect."""
        focused = self.focused
        if focused is not None and focused.id and focused.id.startswith("go-"):
            self.app.push_screen(Confirm("DISCONNECT", "Leave this server?", "Disconnect"),
                                 lambda yes: self.leave() if yes else None)
            return
        from textual.widgets import ContentSwitcher
        current = (self.query_one("#sections", ContentSwitcher).current or "pane-chat")[5:]
        self.query_one(f"#go-{current}", Button).focus()

    @work(thread=True, exclusive=True, group="membership")
    def check_membership(self) -> None:
        """A member the host kicked or banned, or whose server stopped, is told so."""
        if getattr(self, "stopped", False): return
        try: reply = as_dict(self.client.call("whoami"))
        except ConnectionError:
            # Retried for about 15 seconds and the server is still gone.
            self.app.call_from_thread(self.server_stopped,
                                      "The server has stopped. The host's Wi-Fi may have gone down, or they stopped it.")
            return
        except Exception as exc:
            text = str(exc)
            if any(word in text for word in ("removed you", "blocked", "authentication failed", "moved this server")):
                self.app.call_from_thread(self.removed, text)
            return
        if reply.get("stopping"):
            reason = str(reply["stopping"])
            message = ("The server has stopped: the host's Wi-Fi went down." if "Wi-Fi" in reason
                       else "The server has stopped: the host's LAN cable was unplugged." if "LAN" in reason
                       else reason + ".")
            self.app.call_from_thread(self.server_stopped, message)
            return
        if "is_admin" in reply:
            try: self.client.whoami = reply          # the host's role is always the server's latest answer
            except Exception: pass
        self.app.call_from_thread(self.show_move, reply.get("move"))
        if reply.get("is_admin") and not getattr(self, "network_checked", False):
            # The host can always reach their own server from this laptop, but
            # nobody else can if the laptop has left the server's network.
            self.network_checked = True
            try: settings = as_dict(self.client.call("server_settings"))
            except Exception: return
            if settings and not settings.get("on_network", True):
                message = (off_network_warning(as_dict(settings.get("visibility"))) +
                           "\n\nYou can still use the workspace here on the host. Use My Servers or the host "
                           "dashboard to change the network.")
                self.app.call_from_thread(self.app.push_screen, Notice("NOBODY ELSE CAN JOIN RIGHT NOW", message))

    def removed(self, text: str) -> None:
        self.app.push_screen(Notice("YOU ARE NO LONGER ON THIS SERVER", text), lambda _: self.leave())

    def server_stopped(self, message: str) -> None:
        if getattr(self, "stopped", False): return
        self.stopped = True
        banner = self.query_one("#move-banner", Static)
        banner.update(f"■ {escape(message)}  Anything you had not sent is still in its box.")
        banner.display = True
        self.move = None
        self.app.push_screen(ServerStoppedScreen(message), self.after_stopped)

    def after_stopped(self, back: bool) -> None:
        # Switch once the dialog has fully closed, not from inside its callback.
        if back: self.app.call_later(self.back_to_join)

    def back_to_join(self) -> None:
        if self.embedded: self.leave(); return
        closer = getattr(self.client, "close", None)
        if callable(closer):
            try: closer()
            except Exception: pass
        if any(isinstance(screen, JoinScreen) for screen in self.app.screen_stack):
            while not isinstance(self.app.screen, JoinScreen): self.app.pop_screen()
        else:
            self.app.switch_screen(JoinScreen(getattr(self.app, "discovery_port", 5051)))


class ServerStoppedScreen(ModalScreen[bool]):
    """The server this member was on has stopped; go back to Join, or stay to copy things."""

    BINDINGS = [Binding("escape", "stay", "Stay")]

    def __init__(self, message: str):
        super().__init__(); self.message = message

    def compose(self) -> ComposeResult:
        with Vertical(id="notice"):
            yield Label("THE SERVER HAS STOPPED", classes="modal-title")
            yield Static(f"{escape(self.message)}\n\nNothing on the server was lost. When the host starts it again "
                         "(maybe on another network), join it again from the Join screen.")
            with Horizontal(classes="modal-buttons"):
                yield Button("Back to Join", id="back", variant="primary")
                yield Button("Stay here", id="stay")

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        event.stop(); self.dismiss(event.button.id == "back")

    def action_stay(self) -> None: self.dismiss(False)


class JoinScreen(Screen):
    """Discovery, token entry and validation, before any dashboard appears."""

    BINDINGS = [Binding("r", "rescan", "Rescan"), Binding("escape", "app.quit", "Quit")]
    CSS = """
    #join-grid { grid-size: 2; grid-columns: 1fr 1fr; grid-gutter: 2; padding: 1 4; height: 1fr; }
    #server-list { height: 1fr; background: #0d1222; }
    #join-status { margin-top: 1; }
    """

    def __init__(self, discovery_port: int = 5051):
        super().__init__(); self.discovery_port = discovery_port; self.servers: list[dict] = []
        self.interfaces: list[dict] = []
        self.identity = load_or_create_identity()

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(LOGO, id="client-logo")
        with Grid(id="join-grid"):
            with Vertical(classes="panel"):
                yield Label("NEARBY SERVERS", classes="panel-title")
                yield tipped(OptionList(id="server-list"), "Servers appear here by themselves. R searches again.")
            with Vertical(classes="panel"):
                yield Label("JOIN BY CODE OR ADDRESS", classes="panel-title")
                yield Static("[dim]A server on the left joins with Enter or a click. Use this for a private "
                             "server, or one that is not listed.[/]")
                yield Label("Join code or host address")
                yield Input(placeholder="60N0-NQA4-XT  or  192.168.1.10", id="join-host")
                yield hint("Port", "Leave 5050 unless the host says otherwise. A join code already includes it.")
                yield Input("5050", id="join-port", type="integer")
                yield hint("Password", "Leave blank if the server has none.")
                yield Input(password=True, id="join-token")
                yield Button("Join Server", id="join", variant="success")
                yield Static("", id="join-status")
        yield Static(f"[dim]This device joins as[/] {self.identity['display_name']}", classes="dim")
        yield Footer()

    # How often servers already on the list are asked again, directly. It keeps
    # a server whose announcements this network drops on the list, and lets
    # one that stopped fall off within a few seconds.
    RECHECK_SECONDS = 3.0

    def on_mount(self) -> None:
        import threading
        from core.system.discovery import ServerList
        self.found = ServerList()
        self.listening = threading.Event()
        self.listen()
        self.action_rescan(); self.query_one("#server-list", OptionList).focus()
        self.set_interval(1.0, self.expire)
        self.set_interval(self.RECHECK_SECONDS, self.recheck)

    def on_unmount(self) -> None:
        self.listening.set()

    @work(thread=True, exclusive=True, group="listen")
    def listen(self) -> None:
        """Hear servers announcing themselves, for as long as this screen is open.

        This is what makes a server simply appear: the host announces every two
        seconds, so nobody has to press anything for it to show up.
        """
        from core.system.discovery import listen_for_announcements

        def heard(item: dict) -> None:
            # A renamed server shows its new name; a stopped one says goodbye
            # and leaves the list at once.
            if self.found.note(item): self.call_ui(self.show_found)

        listen_for_announcements(heard, self.listening)

    def expire(self) -> None:
        """Take off the list any server that has stopped answering."""
        if self.found.prune(): self.show_found()

    @work(thread=True, exclusive=True, group="recheck")
    def recheck(self) -> None:
        """Ask the listed servers again, one packet each, so the list stays true."""
        from core.system.discovery import sweep
        addresses = self.found.addresses()
        if not addresses or self.listening.is_set(): return
        try: answers = sweep(addresses, self.discovery_port, 1.0)
        except Exception: return
        changed = False
        for item in answers.values(): changed = self.found.note(item) or changed
        if changed: self.call_ui(self.show_found)

    def show_found(self, searching: bool = False) -> None:
        self.render_servers(self.found.current(), self.interfaces, searching)

    def action_rescan(self) -> None:
        self.status("Searching this local network…")
        self.scan()

    @work(thread=True, exclusive=True, group="discover")
    def scan(self) -> None:
        """Search broadly, and show the quick answer before the slow one.

        Broadcast answers in a moment when it works at all, so those servers
        are put on screen immediately rather than making the user wait for the
        full search behind them. The wider sweep then adds anything broadcast
        could not reach, which on a phone hotspot is usually everything.
        """
        from core.system.discovery import discover_everywhere, discover, discover_here
        from core.system.network import local_interfaces
        try: interfaces = local_interfaces()
        except Exception: interfaces = []

        self.interfaces = interfaces
        try:
            quick = discover(self.discovery_port, timeout=1.0)
        except Exception:
            quick = []
        # A server on this laptop is asked directly: its own broadcast does not
        # come back to it on every machine, which left it off this list.
        try: quick += discover_here(self.discovery_port)
        except Exception: pass
        for item in quick: self.found.note(item)
        if quick:
            self.call_ui(self.show_found, True)

        try:
            wide = discover_everywhere(self.discovery_port, timeout=6.0,
                                       extra=self.remembered_hosts())
        except Exception as exc:
            if not quick:
                self.call_ui(self.status,
                             f"Discovery unavailable ({exc}). Enter an address manually.", "warn")
                return
            # The quick results are still good; only the wider search failed.
            wide = []

        # Merged, never replaced: UDP loses packets, so a server seen a moment
        # ago may miss this round. One entry per server (by its id), and only
        # servers heard in the last few seconds; anything older has stopped.
        for item in wide: self.found.note(item)
        self.call_ui(self.show_found, False)

    def remembered_hosts(self) -> list[str]:
        """Addresses that worked before.

        A server already joined once is worth asking directly: it costs one
        packet, and it answers instantly on a network where nothing else does.
        """
        try:
            from core.system.registry import joined_hosts
            return joined_hosts()
        except Exception:
            return []

    def render_servers(self, servers: list[dict], interfaces: list[dict] | None = None,
                       searching: bool = False) -> None:
        from core.system.discovery import server_key
        listing = self.query_one("#server-list", OptionList)
        # The highlighted server stays highlighted while the list refreshes.
        chosen = None
        if self.servers and listing.highlighted is not None and listing.highlighted < len(self.servers):
            chosen = server_key(self.servers[listing.highlighted])
        self.servers = servers
        if interfaces is not None: self.interfaces = interfaces
        listing.clear_options()
        if not servers:
            if searching:
                self.status("Searching every reachable network…")
            else:
                self.explain_empty()
            return
        mine = {item.get("address") for item in self.interfaces}
        for item in servers:
            if not item.get("seen_on"): item["seen_on"] = arrival_interface(item.get("host", ""), self.interfaces)
        listing.add_options([Option(self.describe_server(item, mine), id=str(index)) for index, item in enumerate(servers)])
        keys = [server_key(item) for item in servers]
        listing.highlighted = keys.index(chosen) if chosen in keys else 0
        if searching:
            self.status(f"Found {len(servers)} so far, still searching…", "good")
        else:
            self.status(f"Found {len(servers)} server(s). Press Enter or click one to join.", "good")

    @staticmethod
    def describe_server(item: dict, mine: set | None = None) -> str:
        badges = []
        if item.get("locked"): badges.append("[#ffcf7a]· password[/]")
        if item.get("approval"): badges.append("[#a99dff]· host approves[/]")
        # The address (and the machine's name, when it sends one) is always
        # shown: two servers on one Wi-Fi otherwise look identical, and there
        # is no way to tell which laptop is running which.
        address = f"{item['host']}" + (f":{item['control_port']}" if int(item["control_port"]) != 5050 else "")
        machine = str(item.get("host_name") or "")
        if item["host"] in (mine or set()): machine = "this laptop"
        elif not machine and not item.get("server_id"):
            # Servers started by a Stratus older than this one send neither a
            # machine name nor an id. Said plainly, so a server left running in
            # the background on another laptop (or its Windows side) is not
            # mistaken for something this app made up.
            machine = "older Stratus version, machine name not sent"
        seen = f"seen on {item['seen_on']}" if item.get("seen_on") else ""
        where = " · ".join(part for part in (str(item.get("network_title") or ""), address, machine, seen) if part)
        return (f"[bold]{escape(str(item.get('name', 'Stratus Server')))}[/]  [dim]{escape(where)}[/]"
                + ("  " + " ".join(badges) if badges else ""))

    def explain_empty(self) -> None:
        """Say which network this device is actually on, and what usually breaks.

        Almost every report of "I cannot find the server" turns out to be one
        of three things, and the first two are visible from here. Showing this
        device's own address lets the two people compare in one glance: if the
        first three numbers differ, they are not on the same network at all and
        no amount of searching will help.
        """
        listing = self.query_one("#server-list", OptionList)
        lines = ["[#ffcf7a]No servers answered on this network.[/]", ""]

        if self.interfaces:
            lines.append("[bold]This device is on:[/]")
            for item in self.interfaces:
                lines.append(f"  {item['address']}/{item['prefix']}  [dim]({item['interface']} · {item['network']})[/]")
            lines.append("")
            lines.append("[bold]Compare that with the host's address.[/]")
            lines.append("[dim]If the first three numbers differ, you are on different[/]")
            lines.append("[dim]networks and no search can reach them.[/]")
        else:
            lines.append("[dim]This device has no usable network address.[/]")

        lines += [
            "",
            "[bold]Common causes[/]",
            "[dim]• A virtual machine set to NAT can reach out, so it can join[/]",
            "[dim]  a server — but nothing can reach in, so it cannot host one.[/]",
            "[dim]  Change its adapter to Bridged to host from it.[/]",
            "[dim]• Phone hotspots often block devices from seeing each other[/]",
            "[dim]  (client isolation). Try a normal Wi-Fi router.[/]",
            "[dim]• A firewall may drop the search while letting traffic through.[/]",
            "",
            "[#7ee2a8]You can still type the host's address on the right.[/]",
            "[dim]Ask them for the address Stratus shows on their screen.[/]",
        ]
        listing.add_options([Option(line, disabled=True) for line in lines])
        self.status("Nothing found automatically — enter the address manually.", "warn")

    @on(OptionList.OptionSelected, "#server-list")
    def choose(self, event: OptionList.OptionSelected) -> None:
        """Join a listed server at once; ask only for a password, and only if it has one."""
        try: item = self.servers[int(event.option.id)]
        except (TypeError, ValueError, IndexError): return
        self.join_listed(item)

    def join_listed(self, item: dict) -> None:
        if item.get("locked"): self.ask_password(item); return
        self.status(f"Joining {item.get('name', 'the server')}…")
        self.connect(item["host"], int(item["control_port"]), "", item)

    def ask_password(self, item: dict, wrong: bool = False) -> None:
        name = str(item.get("name", "this server"))
        hint_text = ("That password was not accepted. Try again." if wrong
                     else f"{escape(name)} needs a password. Ask its host for it.")
        def chosen(password: str | None) -> None:
            if password is None: self.status("Not joined."); return
            self.status(f"Joining {name}…")
            self.connect(item["host"], int(item["control_port"]), password, item)
        self.app.push_screen(Prompt("PASSWORD", hint_text, password=True), chosen)

    @on(Input.Submitted, "#join-token")
    def submitted(self) -> None: self.join()

    @on(Button.Pressed, "#join")
    def join_pressed(self) -> None: self.join()

    def join(self) -> None:
        from core.system.network import parse_join_target
        raw = self.query_one("#join-host", Input).value.strip()
        port_text = self.query_one("#join-port", Input).value.strip() or "5050"
        if not raw: self.status("Choose a server, or type its join code or address.", "bad"); return
        try: default_port = int(port_text)
        except ValueError: default_port = 5050
        target = parse_join_target(raw, default_port)
        if not target: self.status("That is not a join code or an address.", "bad"); return
        host, port = target
        self.status(f"Connecting to {host}:{port}…")
        self.connect(host, port, self.query_one("#join-token", Input).value)

    @work(thread=True, exclusive=True, group="join")
    def connect(self, host: str, port: int, token: str, listed: dict | None = None) -> None:
        import time as _time
        from core.platform.session import probe
        asked = False
        while True:
            try:
                session = probe(host, port, token); break
            except Exception as exc:
                # A server where the host accepts each person: this device is
                # now on the host's list. Keep asking quietly until they decide.
                if "waiting for the host" in str(exc) and not self.listening.is_set():
                    if not asked:
                        self.call_ui(self.status, "Request sent. Waiting for the host to let you in…", "warn")
                        asked = True
                    _time.sleep(3); continue
                if listed is not None and "authentication failed" in str(exc):
                    # Listed as open but it wants a password after all (an
                    # older server, or one given a password a moment ago).
                    self.call_ui(self.ask_password, listed, bool(token)); return
                message = "The host turned this device away." if "blocked" in str(exc) else f"Could not join: {exc}"
                if "TimeoutError" in str(exc) or isinstance(exc, TimeoutError):
                    # Nothing answered at all: a refused connection fails at
                    # once, so this is almost always a firewall dropping it.
                    message += (f". Nothing answered on {host}:{port}: check the server is running, and on the "
                                f"host computer allow it through its firewall (sudo ufw allow {port}/tcp, "
                                "or ./stratus.sh netcheck --fix).")
                self.call_ui(self.status, message, "bad")
                self.call_ui(self.focus_token); return
        label = str((listed or {}).get("name") or "")
        for name in self.servers:
            if not label and name["host"] == host and int(name["control_port"]) == port: label = name["name"]
        if label: session.server_name = f"{label} ({host}:{port})"
        # Written down only after the token was accepted, so a mistyped address
        # never joins the list of places worth searching.
        try:
            from core.system.registry import remember_joined
            remember_joined(host, port, label)
        except Exception:
            pass
        self.call_ui(self.enter, session)

    def focus_token(self) -> None: self.query_one("#join-token", Input).focus()

    def enter(self, session) -> None:
        self.app.client = session
        self.app.push_screen(WorkspaceScreen(session))

    def status(self, message: str, kind: str = "dim") -> None:
        widget = self.query_one("#join-status", Static)
        widget.set_classes(kind); widget.update(message)

    def call_ui(self, fn, *args) -> None:
        try: self.app.call_from_thread(fn, *args)
        except Exception: pass


class ClientTUI(App):
    TITLE = "Stratus"
    SUB_TITLE = "encrypted local cloud"
    CSS = THEME + WorkspaceScreen.CSS + JoinScreen.CSS
    BINDINGS = [Binding("ctrl+q", "quit", "Quit")]

    def __init__(self, client=None, discovery_port: int = 5051):
        super().__init__(); self.client = client; self.discovery_port = discovery_port

    def on_mount(self) -> None:
        if self.client is None: self.push_screen(JoinScreen(self.discovery_port))
        else: self.push_screen(WorkspaceScreen(self.client))

    def on_unmount(self) -> None:
        closer = getattr(self.client, "close", None)
        if callable(closer):
            try: closer()
            except Exception: pass


# ------------------------------------------------------------------- host side


class CustomPolicy(ModalScreen[dict | None]):
    """Every hosting limit as one form, checked against what this laptop has."""

    FIELDS = (
        ("max_memory_mb", "RAM per app (MB, 1024 = 1 GB)"),
        ("max_cpu_percent", "CPU per app (cores, e.g. 0.5 or 2)"),
        ("max_apps_per_device", "Apps per member"),
        ("max_members", "Members (0 = no limit)"),
        ("storage_per_member_mb", "Drive storage per member (MB)"),
        ("daily_upload_mb", "Daily upload per member (MB, 0 = no limit)"),
        ("max_upload_mb", "Largest project upload (MB)"),
        ("max_data_mb", "Data each app may keep (MB)"),
    )
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, policy: dict, capabilities: dict):
        super().__init__(); self.policy, self.capabilities = policy, capabilities

    def compose(self) -> ComposeResult:
        caps = self.capabilities
        with Vertical(id="custom-policy"):
            yield Label("CUSTOM LIMITS", classes="modal-title")
            from core.system.presets import available, maths_lines
            room = available(caps.get("machine") or self.machine())
            yield hint(f"Up to {gb(room['ram_mb'])} RAM · {cores(room['cpu_percent'])} per app",
                       "\n".join(maths_lines(caps.get("machine") or self.machine())), classes="dim")
            with VerticalScroll():
                for key, label in self.FIELDS:
                    yield Label(label)
                    if key == "max_cpu_percent":
                        yield Input(f"{self.policy.get(key, 0) / 100:g}", id=key, type="number")
                    else:
                        yield Input(str(self.policy.get(key, 0)), id=key, type="integer")
                yield Label("Approval to run a project")
                yield Select((("Required: I approve each project", 1), ("Automatic", 0)),
                             value=1 if self.policy.get("require_approval", 1) else 0, allow_blank=False, id="require_approval")
                yield Label("Projects that can run (space toggles)")
                from core.system.presets import RUNTIME_NAMES
                allowed = set(self.policy.get("allowed_runtimes") or [])
                yield SelectionList(*[(label, key, key in allowed) for key, label in RUNTIME_NAMES.items()], id="runtimes")
            yield Static("", id="policy-warning", classes="warn")
            with Horizontal(classes="modal-buttons"):
                yield Button("Apply", variant="success", id="apply"); yield Button("Cancel", id="cancel")

    def machine(self) -> dict:
        caps = self.capabilities
        return caps.get("machine") or {"cpu": caps.get("cpu", 1), "ram_mb": caps.get("ram_mb", 0),
                                       "free_mb": caps.get("free_mb", 0)}

    def values(self) -> dict:
        result = {}
        for key, _ in self.FIELDS:
            raw = self.query_one(f"#{key}", Input).value.strip()
            if key == "max_cpu_percent":
                try: result[key] = int(round(float(raw) * 100))       # cores -> % of one core, as systemd counts it
                except ValueError: result[key] = 0
                continue
            result[key] = int(raw) if raw.isdigit() else 0
        result["require_approval"] = int(self.query_one("#require_approval", Select).value or 0)
        result["allowed_runtimes"] = list(self.query_one("#runtimes", SelectionList).selected)
        return result

    def problems(self, values: dict) -> tuple[list[str], list[str]]:
        """(errors that block applying, warnings worth reading)."""
        from core.system.presets import available
        caps, errors, warnings = self.capabilities, [], []
        room = available(self.machine())
        ram = room["ram_mb"]                  # free RAM now, minus what is kept for the host
        if values["max_memory_mb"] < 32: errors.append("RAM per app must be at least 32 MB.")
        if room["total_mb"] and values["max_memory_mb"] > ram:
            errors.append(f"RAM per app can be at most {ram} MB: that is what is free now after keeping "
                          f"{room['reserve_mb']} MB for you.")
        if not 1 <= values["max_cpu_percent"] <= room["cpu_percent"]:
            errors.append(f"CPU per app must be between 0.01 and {cores(room['cpu_percent'])} "
                          f"({room['reserve_threads']} kept for you).")
        if values["storage_per_member_mb"] < 1: errors.append("Give each member at least 1 MB of storage.")
        if values["max_upload_mb"] < 1: errors.append("The largest upload must be at least 1 MB.")
        members = values["max_members"] or 1
        apps = values["max_apps_per_device"] * members
        if ram and apps * values["max_memory_mb"] > ram:
            warnings.append(f"{apps} apps × {values['max_memory_mb']} MB could use {apps * values['max_memory_mb']} MB, "
                            f"more than the {ram} MB free for projects; the host check stops any that do not fit.")
        disk = caps.get("disk_free", 0)
        if disk and values["max_members"] and values["max_members"] * values["storage_per_member_mb"] * 1048576 > disk:
            warnings.append("If every member fills their storage, the server drive runs out of space.")
        return errors, warnings

    @on(Input.Changed)
    @on(Select.Changed)
    def review(self) -> None:
        try: errors, warnings = self.problems(self.values())
        except Exception: return
        lines = [f"[#ff8a9b]✘ {item}[/]" for item in errors] + [f"[#ffcf7a]! {item}[/]" for item in warnings]
        self.query_one("#policy-warning", Static).update("\n".join(lines))

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "cancel": self.dismiss(None); return
        values = self.values()
        errors, _ = self.problems(values)
        if errors: self.app.notify(errors[0], severity="error"); return
        self.dismiss(values)

    def action_cancel(self) -> None: self.dismiss(None)


class ApprovalsPanel(Vertical):
    """Projects members sent, waiting for the host to let them run."""

    def __init__(self, call_fn, fetch_now: bool = True):
        super().__init__(); self.call = call_fn; self.rows: list[dict] = []; self.fetch_now = fetch_now
        self.known: set[int] | None = None       # request ids already shown, to announce new ones

    def compose(self) -> ComposeResult:
        yield tipped(DataTable(id="approvals", cursor_type="row", zebra_stripes=True),
                     "Projects waiting to run on this laptop. Review shows what is inside and how it will run.")
        with Horizontal(classes="modal-buttons"):
            yield Button("Review…", id="review", variant="primary")
            yield Button("Approve", id="approve", variant="success"); yield Button("Deny", id="deny", variant="error")

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("Request", "Project", "Sent by", "Runtime", "Size", "When")
        if self.fetch_now: self.reload()

    def reload(self) -> None:
        self.fetch()

    @work(thread=True, exclusive=True, group="approvals")
    def fetch(self) -> None:
        try: rows = as_list(self.call("deployment_requests"))
        except Exception: return
        try: self.app.call_from_thread(self.render_rows, rows)
        except Exception: pass

    def render_rows(self, rows: list[dict]) -> None:
        """Show the waiting projects; tell the host when a new one arrives."""
        ids = {int(item["id"]) for item in rows}
        if self.known is None and rows:
            # Projects that were already waiting when this screen opened.
            self.app.notify(f"{len(rows)} project request(s) waiting for your approval. Review them under "
                            "Apps (Waiting for your approval) or the dashboard's Project requests.", title="Project request", timeout=12)
        if self.known is not None:
            for item in rows:
                if int(item["id"]) not in self.known:
                    self.app.notify(f"{item.get('display_name') or 'A member'} wants to run "
                                    f"{item.get('app_name') or 'a project'} on this laptop. Review it under "
                                    "Apps (Waiting for your approval) or the dashboard's Project requests.", title="Project request", timeout=12)
        self.known = ids
        table = self.query_one(DataTable)
        selected = None
        if table.row_count:
            try: selected = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
            except Exception: selected = None
        if [item["id"] for item in rows] == [item["id"] for item in self.rows] and table.row_count == len(rows):
            self.rows = rows; return                  # nothing new: the cursor stays where it is
        self.rows = rows
        table.clear()
        for item in rows:
            table.add_row(str(item["id"]), item.get("app_name", ""), item.get("display_name", ""), item.get("runtime", ""),
                          human_size(item.get("upload_bytes", 0)), relative_time(item.get("created_at", "")), key=str(item["id"]))
        for index, item in enumerate(rows):
            if str(item["id"]) == selected: table.move_cursor(row=index); break

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        event.stop()
        table = self.query_one(DataTable)
        if not table.row_count: self.app.notify("No project is waiting", severity="warning"); return
        request_id = int(str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value))
        if event.button.id == "review":
            try: review = self.call("review_deployment", request_id=request_id)
            except Exception as exc: self.app.notify(str(exc), severity="error"); return
            self.app.push_screen(DeploymentReview(review, lambda: self.call("review_deployment", request_id=request_id)),
                                 lambda decision: self.decide(request_id, decision))
            return
        self.decide(request_id, event.button.id)

    def decide(self, request_id: int, decision) -> None:
        if not decision: return
        self.app.notify("Building and starting the project…" if not str(decision).startswith("deny") else "Denying…")
        self.send_decision(request_id, decision)

    @work(thread=True, group="approve")
    def send_decision(self, request_id: int, decision: str) -> None:
        extra = {}
        if decision.startswith("allow:"):
            extra["memory_mb"] = int(decision.split(":", 1)[1]); decision = "approve"
        elif decision.startswith("deny:"):
            extra["reason"] = decision.split(":", 1)[1]; decision = "deny"
        action = "approve_deployment" if decision == "approve" else "deny_deployment"
        try:
            result = self.call(action, request_id=request_id, **extra)
            message = (f"Approved: {as_dict(result).get('name', 'project')} is being built and started. "
                       "It appears under Applications when it is running." if decision == "approve" else "Denied")
            self.app.call_from_thread(self.app.notify, message)
        except Exception as exc:
            self.app.call_from_thread(self.app.notify, f"Could not {decision}: {exc}", severity="error", timeout=10)
        self.app.call_from_thread(self.reload)


def preset_summary(machine: dict) -> str:
    """One line per preset with what it gives on this laptop."""
    from core.system.presets import presets_for
    lines = ["[dim]On this laptop each preset gives:[/]"]
    for key, item in presets_for(machine).items():
        storage = item["storage_per_member_mb"]
        lines.append(f"  [b]{key.title():6}[/] {gb(item['max_memory_mb'])} RAM and {cores(item['max_cpu_percent'])} per app · "
                     f"{item['max_apps_per_device']} app(s) per member · "
                     f"{storage // 1024 if storage >= 1024 else storage} {'GB' if storage >= 1024 else 'MB'} Drive each · "
                     f"{'you approve each project' if item['require_approval'] else 'projects run without approval'}")
    from core.system.presets import available
    room = available(machine)
    lines.append(f"  [b]Custom[/] you type each value: up to {gb(room['ram_mb'])} RAM and {cores(room['cpu_percent'])} per app "
                 "(what is free now, minus what is kept for you)")
    return "\n".join(lines)


class AdminDashboard(Screen):
    """A server's dashboard, as two full pages.

    Server (F1): its name, the network it runs on (change it here), who can
    see it and who gets in, the password, and the hosting limits next to this
    laptop's specs. Save applies everything live.

    People & Projects (F2): members, join requests, project requests and the
    applications that run.
    """

    BINDINGS = [Binding("f1", "page('server')", "Server"), Binding("f2", "page('people')", "People & Projects"),
                Binding("f5", "reload", "Refresh"), Binding("escape", "back", "Back")]
    CSS = """
    #dash-nav { height: 3; padding: 0 2; background: #0d1222; }
    #dash-nav Button { width: 1fr; margin: 0 1 0 0; }
    #dash-pages { height: 1fr; }
    #page-server-body { grid-size: 2; grid-columns: 1fr 1fr; height: 1fr; padding: 1 2 0 2; grid-gutter: 2; }
    #status { color: #7ee2a8; margin: 1 0 0 0; }
    #page-people { height: 1fr; padding: 1 2 0 2; }
    #overview-tabs { height: 1fr; }
    #page-people DataTable { height: 1fr; }
    #policy-table { height: auto; max-height: 13; }
    .tab-help { color: #7d86a8; margin-bottom: 1; }
    #page-server-body .panel-title { margin-top: 1; }
    .row-buttons { height: 3; }
    .row-buttons Button { width: 1fr; margin: 0 1 0 0; }
    #srv-save { margin-top: 1; }
    """

    def __init__(self, call_fn, config, embedded: bool = False):
        super().__init__(); self.call, self.config, self.embedded = call_fn, config, embedded
        self.join_requests: list[dict] = []
        self.members: list[dict] = []
        self.apps: list[dict] = []
        self.policy: dict = {}
        self.info: dict = {}
        # The server's settings are needed to lay out page 1; it is a local call.
        try: self.live = as_dict(call_fn("server_settings"))
        except Exception: self.live = {}

    def compose(self) -> ComposeResult:
        from textual.widgets import ContentSwitcher
        live = self.live
        visibility = as_dict(live.get("visibility"))
        yield Header(show_clock=True)
        with Horizontal(id="dash-nav"):
            yield Button("Server  F1", id="page-server", variant="primary")
            yield Button("People & Projects  F2", id="page-people-button")
            yield Button("Join (workspace)", id="workspace", variant="success")
            yield Button("Stop server", id="stop-server", variant="error")
            yield Button("Back  Esc", id="back")
        with ContentSwitcher(initial="page-server-body", id="dash-pages"):
            with Grid(id="page-server-body"):
                with VerticalScroll(classes="panel"):
                    yield Label("SERVER", classes="panel-title")
                    yield Static("", id="server-access")
                    yield Static("", id="network-warning", classes="warn")
                    yield Label("Name")
                    yield Input(live.get("name", self.config.get("name", "")), id="srv-name")
                    yield NetworkChooser(visibility, with_password=True, has_password=bool(live.get("has_password")),
                                         id="srv-network")
                    yield hint("Notice before moving", "When you change network, people on the server get this much warning.")
                    yield Select((("Switch now", 0), ("In 10 minutes", 10), ("In 20 minutes", 20), ("In 30 minutes", 30)),
                                 value=10, allow_blank=False, id="srv-when")
                    yield Label("Drive per member (MB)")
                    yield Input("", id="srv-storage", type="integer")
                    yield hint("Daily upload (MB)", "How much each member may upload a day. 0 = no limit.")
                    yield Input("", id="srv-daily", type="integer")
                    yield Static("", id="srv-error", classes="bad")
                    yield Button("Save", id="srv-save", variant="success")
                with VerticalScroll(classes="panel"):
                    yield Label("THIS LAPTOP", classes="panel-title")
                    yield Static("Reading this laptop…", id="specs")
                    yield Label("HOSTING LIMITS", classes="panel-title")
                    yield Select([(PRESET_TITLES[key], key) for key in ("low", "medium", "high")] + [("Custom…", "custom")],
                                 prompt="Choose a hosting preset…", id="preset")
                    yield DataTable(id="policy-table", show_cursor=False, zebra_stripes=True)
                    yield Static("", id="status")
                    with Horizontal(classes="row-buttons"):
                        yield tipped(Button("Project hosting: on", id="toggle", variant="warning"),
                                     "Whether members may send projects at all. Each runs locked in its own box that "
                                     "sees only its own folders, capped at its RAM and CPU.")
                    yield Label("RUNNING APPS", classes="panel-title")
                    yield Static("[dim]No app is running.[/]", id="usage")
            with Vertical(id="page-people"):
                with TabbedContent(id="overview-tabs"):
                    with TabPane("Members", id="tab-members"):
                        yield tipped(DataTable(id="admin-devices", cursor_type="row", zebra_stripes=True),
                                     "Kick removes someone (if they ask again they appear under Join requests). Ban keeps them out.")
                        with Horizontal(classes="row-buttons"):
                            yield Button("Kick", id="kick", variant="warning")
                            yield Button("Ban", id="ban", variant="error")
                            yield Button("Unban", id="unban")
                            yield Button("Remove + files", id="remove-member", variant="error")
                    with TabPane("Join requests", id="tab-joins"):
                        yield tipped(DataTable(id="join-requests", cursor_type="row", zebra_stripes=True),
                                     "People waiting to get in (only when you approve each person).")
                        with Horizontal(classes="row-buttons"):
                            yield Button("Let In", id="accept-join", variant="success")
                            yield Button("Turn Away", id="reject-join", variant="error")
                    with TabPane("Project requests", id="tab-approvals"):
                        yield ApprovalsPanel(self.call)
                        yield hint("Recent projects", "Every stage with its time, and any problem. Enter shows the full error.")
                        yield DataTable(id="pipeline", cursor_type="row", zebra_stripes=True)
                    with TabPane("Applications", id="tab-apps"):
                        yield tipped(DataTable(id="admin-apps", cursor_type="row", zebra_stripes=True),
                                     "Approved projects. Members open them from their workspace.")
                        with Horizontal(classes="row-buttons"):
                            yield Button("Start", id="app-start", variant="success")
                            yield Button("Stop", id="app-stop")
                            yield Button("Logs", id="app-logs", variant="primary")
                            yield Button("More RAM & restart", id="app-raise", variant="warning")
                            yield Button("Remove", id="app-remove", variant="error")
        yield Static("", id="admin-status-line", classes="dim")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#admin-devices", DataTable).add_columns("Member", "Role", "Status", "Storage", "Today", "Last seen")
        self.query_one("#admin-apps", DataTable).add_columns("Application", "Owner", "Status", "RAM used / allowed", "Problem")
        self.query_one("#pipeline", DataTable).add_columns("Project", "From", "Pipeline", "Link or problem")
        self.recent: list[dict] = []
        self.failed_seen: set[int] = set()
        self.query_one("#join-requests", DataTable).add_columns("Who is asking", "Computer", "Platform", "Asked")
        self.query_one("#policy-table", DataTable).add_columns("Limit", "Allowed")
        self.limits_loaded = False
        self.action_reload(); self.set_interval(4.0, self.action_reload)
        self.load_specs()
        import threading
        self.leaving = threading.Event()
        self.live_updates()

    def on_unmount(self) -> None:
        leaving = getattr(self, "leaving", None)
        if leaving is not None: leaving.set()

    @work(thread=True, exclusive=True, group="admin-live")
    def live_updates(self) -> None:
        """Refresh the moment anything changes: a project request, a join request, a member."""
        waiter = live_waiter(getattr(self.call, "__self__", None) or getattr(self, "session", None))
        if waiter is None: return
        version = -1
        try:
            while not self.leaving.is_set():
                try: latest = int(as_dict(waiter.call("chat_wait", since=version, timeout=10)).get("version", 0))
                except Exception:
                    if self.leaving.wait(3): return
                    continue
                if version != -1 and latest != version: self.call_ui(self.action_reload)
                version = latest
        finally:
            waiter.close()

    # ------------------------------------------------------------- pages

    def action_page(self, page: str) -> None:
        from textual.widgets import ContentSwitcher
        self.query_one("#dash-pages", ContentSwitcher).current = "page-server-body" if page == "server" else "page-people"
        self.query_one("#page-server", Button).variant = "primary" if page == "server" else "default"
        self.query_one("#page-people-button", Button).variant = "primary" if page != "server" else "default"

    def action_back(self) -> None:
        if self.embedded: self.app.pop_screen()
        else: self.app.exit()

    # ----------------------------------------------------------- this laptop

    def capabilities(self) -> dict:
        from core.system.linux import cpu_model
        from core.system.presets import machine_specs, recommended_preset
        machine = machine_specs(self.config.get("storage"))
        return {"cpu": machine["cpu"], "ram_mb": machine["ram_mb"], "free_mb": machine["free_mb"], "cpu_model": cpu_model(),
                "disk_free": machine["disk_free_mb"] * 1048576, "machine": machine,
                "recommended": recommended_preset(machine)}

    @work(thread=True, exclusive=True, group="specs")
    def load_specs(self) -> None:
        from core.system.presets import maths_lines
        caps = self.capabilities()
        self.caps = caps
        from core.system.presets import available
        room = available(caps["machine"])
        text = (f"{caps['cpu']} cores · {human_size(caps['ram_mb'] * 1048576)} RAM · "
                f"{human_size(caps['disk_free'])} disk{INFO}\n"
                f"Free for projects: [#7ee2a8]{human_size(room['ram_mb'] * 1048576)}[/] · {cores(room['cpu_percent'])}"
                f"   Suggested: [#7ee2a8]{caps['recommended'].title()}[/]")
        details = (f"{caps['cpu_model']}\n" + "\n".join(maths_lines(caps["machine"])) +
                   "\nOffline: Stratus needs no internet while it runs.")
        def show() -> None:
            specs = self.query_one("#specs", Static); specs.update(text); specs.tooltip = details
            self.query_one("#preset", Select).tooltip = preset_summary(caps["machine"]).replace("[dim]", "").replace("[/]", "") \
                .replace("[b]", "")
        self.call_ui(show)

    # ------------------------------------------------------------- refreshing

    def action_reload(self) -> None: self.refresh_tables()

    @work(thread=True, exclusive=True, group="admin")
    def refresh_tables(self) -> None:
        try:
            devices = as_list(self.call("devices"))
            apps = as_list(self.call("apps"))
            policy = as_dict(self.call("policy"))
        except Exception as exc:
            self.call_ui(self.app.notify, str(exc)); return
        def optional(action, default):
            try: return self.call(action)
            except Exception: return default
        info = as_dict(optional("server_info", {}))
        live = as_dict(optional("server_settings", {}))
        self.call_ui(self.render_network, live)
        requests = as_list(optional("join_requests", []))
        usage = as_dict(optional("members_usage", {}))
        app_usage = as_list(optional("app_usage", []))
        self.call_ui(self.render_pipeline, as_list(optional("all_requests", [])))
        # Project requests were loaded only when the dashboard opened, so one
        # sent while it was open never appeared. They refresh with the rest.
        waiting = optional("deployment_requests", None)
        if waiting is not None: self.call_ui(self.query_one(ApprovalsPanel).render_rows, as_list(waiting))
        self.call_ui(self.render_access, info, requests)
        self.call_ui(self.render_tables, devices, apps, policy, usage, app_usage)

    def render_network(self, live: dict) -> None:
        if live: self.live = live
        lines = []
        if live and not live.get("on_network", True):
            lines.append(off_network_warning(as_dict(live.get("visibility"))))
        move = as_dict(live.get("pending_move"))
        if move:
            lines.append(f"Moving to {move.get('title')} in {time_left(move.get('seconds_left'))}.")
        self.query_one("#network-warning", Static).update("\n".join(lines))

    def render_pipeline(self, rows: list[dict]) -> None:
        self.recent = rows
        table = self.query_one("#pipeline", DataTable); table.clear()
        host = self.info.get("address", "127.0.0.1") if self.info else "127.0.0.1"
        for index, item in enumerate(rows):
            status = item.get("status", "")
            outcome = (f"http://{host}:{item['port']}" if status == "RUNNING" and item.get("port")
                       else escape(first_line(item.get("note")))[:70])
            table.add_row(item.get("app_name", ""), item.get("display_name", ""), pipeline_text(item), outcome, key=str(index))
            if status == "FAILED" and item["id"] not in self.failed_seen:
                if self.failed_seen or getattr(self, "pipeline_loaded", False):
                    self.app.notify(f"{item.get('app_name')} from {item.get('display_name')} failed: {first_line(item.get('note'))}",
                                    severity="error", timeout=12)
                self.failed_seen.add(item["id"])
        self.pipeline_loaded = True

    @on(DataTable.RowSelected, "#pipeline")
    def pipeline_chosen(self, event: DataTable.RowSelected) -> None:
        try: item = self.recent[int(str(event.row_key.value))]
        except (ValueError, IndexError, TypeError): return
        if item.get("note"):
            self.app.push_screen(Notice(f"{item.get('app_name', 'PROJECT').upper()}: WHAT WENT WRONG", escape(str(item["note"]))))

    def render_access(self, info: dict, requests: list[dict]) -> None:
        from core.system.network import describe_visibility
        self.info = info
        visibility = as_dict(info.get("visibility"))
        lines = []
        if info:
            lines.append(f"Join code [#7ee2a8]{info.get('join_code', '')}[/]{INFO}")
        if requests:
            lines.append(f"[#ffcf7a]⚠ {len(requests)} waiting to join[/]")
        if info.get("box_note"):
            lines.append("[#ffcf7a]⚠ Projects not fully locked in[/]")
        access = self.query_one("#server-access", Static)
        access.update("\n".join(lines))
        if info:
            access.tooltip = (f"{describe_visibility(visibility)}\n"
                              f"Address {info.get('address', '')}:{info.get('port', '')}"
                              + (f"\n\n{info['box_note']}" if info.get("box_note") else ""))
        previous = {item["id"] for item in self.join_requests}
        for item in requests:
            if item["id"] not in previous:
                self.app.notify(f"{item.get('display_name', 'Someone')} is asking to join", timeout=8)
        self.join_requests = requests
        table = self.query_one("#join-requests", DataTable); table.clear()
        for index, item in enumerate(requests):
            table.add_row(item.get("display_name", ""), item.get("hostname", ""), item.get("platform", ""),
                          relative_time(item.get("first_seen", "")), key=str(index))

    def render_tables(self, devices: list[dict], apps: list[dict], policy: dict, usage: dict, app_usage: list[dict]) -> None:
        self.policy = policy
        if not self.limits_loaded:
            # Filled once, so typing in them is never overwritten by a refresh.
            self.query_one("#srv-storage", Input).value = str(policy.get("storage_per_member_mb", 500))
            self.query_one("#srv-daily", Input).value = str(policy.get("daily_upload_mb", 0))
            self.limits_loaded = True
        self.members = [item for item in devices if item.get("approved", 1) or item.get("blocked")]
        names = {item["id"]: item.get("display_name", "") for item in devices}
        allowed = int(policy.get("storage_per_member_mb", 0) or 0) * 1048576
        table = self.query_one("#admin-devices", DataTable); table.clear()
        for index, item in enumerate(self.members):
            role = "[#a99dff]Admin[/]" if item.get("is_host") else "Member"
            status = ("[#ff8a9b]banned[/]" if item.get("blocked") else
                      "[#7ee2a8]● online[/]" if item.get("online") else "[#7d86a8]○ offline[/]")
            used = as_dict(usage.get(item["id"]))
            storage = human_size(used.get("used_bytes", 0)) + (f" / {human_size(allowed)}" if allowed else "")
            table.add_row(item.get("display_name", ""), role, status, storage, human_size(used.get("today_bytes", 0)),
                          relative_time(item.get("last_seen", "")), key=str(index))
        self.apps = apps
        peaks = {item["id"]: item for item in app_usage}
        table = self.query_one("#admin-apps", DataTable); table.clear()
        running = 0
        for index, item in enumerate(apps):
            status = item.get("status", "")
            running += status == "RUNNING"
            owner = "built-in" if item.get("owner") == "system" else names.get(item.get("owner"), item.get("owner", ""))
            usage_row = peaks.get(item["id"], {})
            limit = int(item.get("memory_mb") or 0) or int(policy.get("max_memory_mb", 0))
            ram = f"{gb(usage_row['peak_mb']) if usage_row else '—'} / {gb(limit)}"
            table.add_row(item.get("name", ""), owner, status, ram,
                          escape(first_line(item.get("last_error")))[:60], key=str(index))
        self.render_policy(policy)
        self.query_one("#toggle", Button).label = f"Project hosting: {'on' if policy.get('guest_deploy_enabled') else 'off'}"
        if app_usage:
            self.query_one("#usage", Static).update("\n".join(
                f"{escape(item['name'])}: {gb(item['memory_mb'])} RAM (most {gb(item.get('peak_mb', 0))}) of "
                f"{gb(item.get('limit_mb') or policy.get('max_memory_mb', 0))} · "
                f"CPU {cores(item['cpu_percent'])} of {cores(policy.get('max_cpu_percent', 0))}" for item in app_usage))
        else:
            self.query_one("#usage", Static).update("[dim]None[/]")
        self.query_one("#admin-status-line", Static).update(
            f"  {len(self.members)} member(s) · {running}/{len(apps)} application(s) running · "
            f"storage {self.config.get('storage', 'unknown')}")
        try: self.query_one(ApprovalsPanel).reload()
        except Exception: pass

    # ---------------------------------------------------------------- policy

    @on(Select.Changed, "#preset")
    def preset(self, event: Select.Changed) -> None:
        if event.value == Select.BLANK: return
        if event.value == "custom":
            caps = getattr(self, "caps", None) or self.capabilities()
            self.app.push_screen(CustomPolicy(as_dict(self.call("policy")), caps), self.apply_custom); return
        from core.system.presets import presets_for
        caps = getattr(self, "caps", None) or self.capabilities()
        result = as_dict(self.call("set-policy", changes=presets_for(caps.get("machine"))[str(event.value)]))
        self.query_one("#status", Static).update(f"{str(event.value).title()} preset applied")
        self.limits_loaded = False
        self.render_policy(result)
        self.action_reload()

    def render_policy(self, policy: dict) -> None:
        table = self.query_one("#policy-table", DataTable); table.clear()
        from core.system.presets import EXPLANATIONS
        rows = describe_policy(policy)
        for what, value in rows: table.add_row(what, value)
        table.tooltip = "\n".join(f"{what}: {EXPLANATIONS.get(what, '')}" for what, _ in rows)

    def apply_custom(self, changes) -> None:
        if not changes: return
        try: self.call("set-policy", changes=changes)
        except Exception as exc: self.app.notify(str(exc), severity="error"); return
        self.query_one("#status", Static).update("Custom policy applied")
        self.limits_loaded = False
        self.action_reload()

    # ------------------------------------------------------------ save page 1

    def save_server(self) -> None:
        error = self.query_one("#srv-error", Static); error.update("")
        chooser = self.query_one("#srv-network", NetworkChooser)
        name = self.query_one("#srv-name", Input).value.strip()
        storage = self.query_one("#srv-storage", Input).value.strip()
        daily = self.query_one("#srv-daily", Input).value.strip()
        problem = (("The server needs a name" if not name else None) or chooser.problem()
                   or (None if storage.isdigit() and int(storage) >= 1 else "Give each member at least 1 MB of storage")
                   or (None if daily.isdigit() else "The daily limit must be a whole number (0 = no limit)"))
        if problem: error.update(problem); return
        value = chooser.value()
        changes = {"name": name, "listed": value["listed"], "approve_joins": value["approve_joins"]}
        password = chooser.password()
        if password is not None: changes["token"] = password          # None keeps the current password
        current = as_dict(self.live.get("visibility"))
        moving = value.get("mode") == "network" and value.get("network") != current.get("network")
        others = sum(1 for item in self.members if not item.get("is_host") and not item.get("blocked"))
        try:
            self.call("update_server", changes=changes)
            self.call("set-policy", changes={"storage_per_member_mb": int(storage), "daily_upload_mb": int(daily)})
            if moving:
                minutes = int(self.query_one("#srv-when", Select).value or 0) if others else 0
                self.call("schedule_move", visibility=value, minutes=minutes)
        except Exception as exc:
            error.update(str(exc)); return
        note = ""
        if moving: note = (f" Moving to {value.get('title')} in {minutes} min; members see a countdown." if others and minutes
                           else f" Now on {value.get('title')}.")
        self.app.notify("Saved." + note, timeout=8)
        self.limits_loaded = False
        self.action_reload()

    # --------------------------------------------------------------- buttons

    def selected_index(self, table_id: str) -> int | None:
        table = self.query_one(table_id, DataTable)
        if not table.row_count: return None
        try: return int(str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value))
        except Exception: return None

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        button = event.button.id
        if button == "page-server": self.action_page("server")
        elif button == "page-people-button": self.action_page("people")
        elif button == "back": self.action_back()
        elif button == "srv-save": self.save_server()
        elif button == "stop-server":
            self.app.push_screen(Confirm("STOP SERVER", "Stop this server? Everyone is told it stopped.", "Stop"),
                                 lambda yes: self.stop_server() if yes else None)
        elif button == "toggle":
            policy = as_dict(self.call("policy"))
            self.call("set-policy", changes={"guest_deploy_enabled": 0 if policy.get("guest_deploy_enabled") else 1})
            self.action_reload()
        elif button == "workspace":
            self.action_workspace()
        elif button in {"accept-join", "reject-join"}:
            self.decide_join(button == "accept-join")
        elif button in {"kick", "ban", "unban", "remove-member"}:
            self.manage_member(button)
        elif button in {"app-start", "app-stop", "app-logs", "app-remove", "app-raise"}:
            self.manage_app(button[4:])

    def stop_server(self) -> None:
        try: self.call("stop_server")
        except Exception as exc: self.app.notify(str(exc), severity="error"); return
        self.app.notify("Stopping the server: members are told first…")
        if self.embedded:
            self.app.pop_screen()
            screen = self.app.screen
            if hasattr(screen, "action_reload"): screen.set_timer(4.5, screen.action_reload)
        else:
            self.app.exit()

    def decide_join(self, accept: bool) -> None:
        index = self.selected_index("#join-requests")
        if index is None or index >= len(self.join_requests): self.app.notify("Nobody is waiting", severity="warning"); return
        item = self.join_requests[index]
        try: self.call("decide_join", device_id=item["id"], accept=accept)
        except Exception as exc: self.app.notify(str(exc), severity="error"); return
        self.app.notify(f"{item.get('display_name', 'Device')} {'let in' if accept else 'turned away'}")
        self.action_reload()

    def manage_member(self, button: str) -> None:
        index = self.selected_index("#admin-devices")
        if index is None or index >= len(self.members): self.app.notify("Select a member first", severity="warning"); return
        member = self.members[index]
        if member.get("is_host"): self.app.notify("That is you, the host", severity="warning"); return
        name = member.get("display_name", "this member")
        action, title, message = {
            "kick": ("kick_member", "KICK", f"Remove {name} from the server? They can ask to join again."),
            "ban": ("ban_member", "BAN", f"Ban {name}? They cannot join again until you unban them."),
            "unban": ("unban_member", "UNBAN", f"Let {name} back in?"),
            "remove-member": ("remove_member", "REMOVE MEMBER AND FILES",
                              f"Remove {name} and delete every file and message they stored here? This cannot be undone."),
        }[button]
        self.app.push_screen(Confirm(title, message, title.split()[0].title()),
                             lambda yes: self.member_action(action, member) if yes else None)

    def member_action(self, action: str, member: dict) -> None:
        try: self.call(action, device_id=member["id"])
        except Exception as exc: self.app.notify(str(exc), severity="error"); return
        self.app.notify(f"{member.get('display_name', 'Member')}: {action.split('_')[0]} done")
        self.action_reload()

    def manage_app(self, verb: str) -> None:
        index = self.selected_index("#admin-apps")
        if index is None or index >= len(self.apps): self.app.notify("Select an application first", severity="warning"); return
        item = self.apps[index]
        if verb == "logs":
            self.app.push_screen(LogViewer(_CallClient(self.call), item)); return
        if verb == "remove":
            self.app.push_screen(Confirm("REMOVE APPLICATION", f"Stop {item['name']} and delete it with its data?", "Remove"),
                                 lambda yes: self.app_action("remove_app", item) if yes else None)
            return
        if verb == "raise":
            from core.system.deployment import suggest_memory
            current = int(item.get("memory_mb") or 0) or int(self.policy.get("max_memory_mb", 256))
            more = suggest_memory(current)
            self.app.push_screen(Confirm("MORE RAM", f"Give {item['name']} {more} MB of RAM (now {current} MB) and restart it? "
                                         "Only this app changes, not the preset.", f"Allow {more} MB"),
                                 lambda yes: self.raise_app(item, more) if yes else None)
            return
        self.app_action(verb, item)

    @work(thread=True, group="admin-app")
    def raise_app(self, item: dict, memory_mb: int) -> None:
        try:
            self.call("raise_memory", id=item["id"], memory_mb=memory_mb)
            self.call_ui(self.app.notify, f"{item['name']} now has {memory_mb} MB and was restarted")
        except Exception as exc:
            self.call_ui(self.app.notify, str(exc), severity="error")
        self.call_ui(self.action_reload)

    @work(thread=True, group="admin-app")
    def app_action(self, action: str, item: dict) -> None:
        try:
            self.call(action, id=item["id"])
            self.call_ui(self.app.notify, f"{item['name']}: {action.replace('_app', '')} done")
        except Exception as exc:
            self.call_ui(self.app.notify, str(exc))
        self.call_ui(self.action_reload)

    def action_workspace(self) -> None:
        """Join this server as its admin member, as a screen inside this app."""
        session = host_session({"port": self.config.get("port", 5050), "token": self.config.get("token", "")})
        if not session: self.app.notify("Could not reach the server to join it", severity="error"); return
        session.server_name = f"{self.config.get('name', 'Stratus')} (this laptop)"
        self.app.push_screen(WorkspaceScreen(session, embedded=True))

    def call_ui(self, fn, *args) -> None:
        try: self.app.call_from_thread(fn, *args)
        except Exception: pass


class _CallClient:
    """Lets screens written for a session (like LogViewer) use the dashboard's call function."""

    def __init__(self, call_fn): self.call = lambda action, **extra: call_fn(action, **extra)


class AdminTUI(App):
    TITLE = "Stratus Host Control"
    SUB_TITLE = "hosting policy, devices and approvals"
    CSS = THEME + AdminDashboard.CSS + WorkspaceScreen.CSS
    BINDINGS = [Binding("ctrl+q", "quit", "Quit")]

    def __init__(self, call_fn, config): super().__init__(); self.call_fn, self.config = call_fn, config

    def on_mount(self) -> None: self.push_screen(AdminDashboard(self.call_fn, self.config))


# ------------------------------------------------------------ first-run setup


class FirstRunScreen(Screen):
    """The screen shown by ./stratus.sh before a server exists."""

    BINDINGS = [Binding("escape", "app.quit", "Exit")]
    CSS = """
    #first-run { padding: 2 6; height: 1fr; }
    #first-run Button { width: 100%; height: 3; margin: 1 0; }
    """

    def on_screen_resume(self) -> None:
        """Re-read the registry whenever this screen comes back to the front.

        `compose` runs once, so without this the button below still counted
        servers that were removed or deleted in the picker, and handed that
        stale list straight back to it.
        """
        from core.system.registry import known_servers
        self.servers = known_servers()
        try: button = self.query_one("#open-server", Button)
        except Exception: return
        button.label = f"My Servers  ({len(self.servers)})"

    def compose(self) -> ComposeResult:
        from core.system.registry import known_servers
        # Servers this machine has created or opened before. When there are any,
        # reopening one is the likelier intent than creating another, so it is
        # offered first.
        self.servers = known_servers()
        yield Header(show_clock=True)
        yield Static(LOGO, id="logo")
        with Vertical(id="first-run"):

            if self.servers:
                yield Button(f"My Servers  ({len(self.servers)})", id="open-server", variant="success")
                yield Button("Host a New Server", id="host", variant="primary")
            else:
                yield Button("Host a Server on this computer", id="host", variant="success")
            yield Button("Join a Server on this network", id="join", variant="primary")
            if not self.servers:
                yield Button("My Servers  (0)", id="open-server")
            yield Button("Exit", id="exit", variant="error")
        yield Footer()

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "exit": self.app.exit(); return
        if event.button.id == "join": self.app.result = {"mode": "join"}; self.app.exit(); return
        if event.button.id == "open-server":
            from core.system.registry import known_servers
            self.app.push_screen(ServerPicker(known_servers())); return
        self.app.push_screen(HostSetupScreen())


class HostSetupScreen(Screen):
    """Name the server, choose its drive and network, and decide who gets in.

    Limits (RAM, apps, storage per member) are set on the host dashboard once
    the server is running; it starts on the Medium preset.
    """

    BINDINGS = [Binding("escape", "app.pop_screen", "Back"), Binding("r", "reload", "Rescan drives and networks")]
    CSS = """
    #setup-grid { grid-size: 2; grid-columns: 1fr 1fr; grid-gutter: 2; padding: 1 3; height: 1fr; }
    #storage-table { height: 8; }
    #storage-panel { height: auto; }
    #details-panel { height: auto; }
    #setup-warning { margin-top: 1; }
    """

    def __init__(self): super().__init__(); self.options: list[dict] = []; self.warning = ""

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Grid(id="setup-grid"):
            with VerticalScroll(id="setup-left"):
                with Vertical(classes="panel", id="details-panel"):
                    yield Label("SERVER NAME", classes="panel-title")
                    yield Input("My Stratus Server", id="server-name")
                with Vertical(classes="panel", id="storage-panel"):
                    yield hint("STORAGE", "Pick a drive. Stratus makes a StratusData folder on it named after the server; "
                                          "every message and file inside is end-to-end encrypted.", classes="panel-title")
                    yield DataTable(id="storage-table", cursor_type="row", zebra_stripes=True)
                    yield Static("", id="setup-warning", classes="warn")
            with VerticalScroll(classes="panel"):
                yield Label("NETWORK & ACCESS", classes="panel-title")
                yield NetworkChooser(id="visibility")
                yield tipped(Button("Create & Start Server", id="create", variant="success"),
                             "Starts on the Medium limits; change them on its dashboard.")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#storage-table", DataTable).add_columns("Drive", "Kind", "Filesystem", "Free", "Total", "Location")
        self.action_reload()

    def action_reload(self) -> None:
        self.scan()
        try: self.query_one(NetworkChooser).load()
        except Exception: pass

    @work(thread=True, exclusive=True, group="storage")
    def scan(self) -> None:
        try: options = self.app.storage_source()
        except Exception as exc:
            self.call_ui(self.app.notify, f"Could not read drives: {exc}"); return
        self.call_ui(self.render_storage, options)

    def render_storage(self, options: list[dict]) -> None:
        self.options = options
        table = self.query_one("#storage-table", DataTable); table.clear()
        for index, item in enumerate(options):
            kind = "HDD" if item.get("rotational") else "SSD / flash"
            kind += " · removable" if item.get("removable") else " · internal"
            if item.get("mounted", True):
                where, free = item.get("mount", ""), human_size(item.get("free", 0))
            else:
                where, free = "[#ffcf7a]not mounted — will be mounted[/]", "—"
            table.add_row(item.get("label") or item.get("model") or item.get("path", ""), kind,
                          item.get("filesystem", ""), free, human_size(item.get("size", 0)),
                          where, key=str(index))
        if options: table.move_cursor(row=0)
        self.review()

    @on(DataTable.RowHighlighted)
    def review(self) -> None:
        item = self.selection()
        notes = []
        if item:
            if not item.get("mounted", True):
                notes.append(f"{item.get('path', 'This drive')} is attached but not mounted. "
                             "Creating the server here will mount it first.")
            filesystem = (item.get("filesystem") or "").lower()
            if filesystem in {"exfat", "vfat", "msdos", "ntfs"}:
                notes.append(f"{filesystem} cannot store Linux permissions or symlinks. Server data is safe there; "
                             "application environments stay on this computer's own drive.")
            elif item.get("free", 0) and item["free"] < 2 * 1024 ** 3:
                notes.append("Less than 2 GB free on this drive.")
        self.warning = "\n".join(notes)
        try: self.query_one("#setup-warning", Static).update(self.warning)
        except Exception: pass

    def selection(self) -> dict | None:
        table = self.query_one("#storage-table", DataTable)
        if not table.row_count or not self.options: return None
        try: return self.options[int(str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value))]
        except Exception: return None

    @on(Button.Pressed, "#create")
    def create(self) -> None:
        name = self.query_one("#server-name", Input).value.strip()
        item = self.selection()
        chooser = self.query_one(NetworkChooser)
        if not name: self.app.notify("Give the server a name", severity="error"); return
        if not item: self.app.notify("Choose the drive the server data lives on", severity="error"); return
        problem = chooser.problem()
        if problem: self.app.notify(problem, severity="error"); return
        details = {"name": name, "token": chooser.password(), "preset": "medium", "visibility": chooser.value()}
        if item.get("mounted", True):
            self.finish(item, details); return
        self.query_one("#create", Button).disabled = True
        self.app.notify(f"Mounting {item.get('path', 'the drive')}…")
        self.mount_then_create(item, details)

    @work(thread=True, exclusive=True, group="mount")
    def mount_then_create(self, item: dict, details: dict) -> None:
        from core.system.storage import mount_drive
        try:
            where = mount_drive(item["path"])
        except (RuntimeError, OSError) as exc:
            self.call_ui(self.mount_failed, str(exc)); return
        chosen = dict(item); chosen["mount"] = where; chosen["mounted"] = True
        try:
            import shutil
            chosen["free"] = shutil.disk_usage(where).free
        except OSError:
            pass
        self.call_ui(self.finish, chosen, details)

    def mount_failed(self, message: str) -> None:
        self.query_one("#create", Button).disabled = False
        self.app.notify(message, severity="error", timeout=12)

    def finish(self, item: dict, details: dict) -> None:
        self.app.result = {"mode": "host", "selection": item, **details}
        self.app.exit()

    def call_ui(self, fn, *args) -> None:
        try: self.app.call_from_thread(fn, *args)
        except Exception: pass


class SetupTUI(App):
    TITLE = "Stratus"
    SUB_TITLE = "create or join a local cloud"
    CSS = THEME + FirstRunScreen.CSS + HostSetupScreen.CSS + AdminDashboard.CSS + WorkspaceScreen.CSS + JoinScreen.CSS
    BINDINGS = [Binding("ctrl+q", "quit", "Quit")]

    def __init__(self, storage_source, start_on: str = "", select: str = "", message: str = "", error: bool = False):
        super().__init__(); self.storage_source = storage_source; self.result: dict | None = None
        self.start_on, self.select, self.message, self.error = start_on, select, message, error

    def on_mount(self) -> None:
        self.push_screen(FirstRunScreen())
        # Back from creating or starting a server: straight to My Servers, with it selected.
        if self.start_on == "servers":
            self.push_screen(ServerPicker(select=self.select))
        if self.message:
            self.notify(self.message, severity="error" if self.error else "information", timeout=12)





def open_in_browser(url: str) -> bool:
    """Hand a link to the desktop browser without blocking the interface."""
    import shutil as _shutil, subprocess as _subprocess
    for opener in ("xdg-open", "gio", "sensible-browser", "x-www-browser", "firefox"):
        if not _shutil.which(opener): continue
        command = [opener, "open", url] if opener == "gio" else [opener, url]
        try:
            _subprocess.Popen(command, stdout=_subprocess.DEVNULL, stderr=_subprocess.DEVNULL, start_new_session=True)
            return True
        except OSError: continue
    return False


class DeploymentReview(ModalScreen[str | None]):
    """What is actually inside an upload, before the host approves it."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]
    CSS = """#review { width: 92; height: 85%; padding: 2 3; background: #131a2d; border: thick #7667ef; }
    #review-body { height: 1fr; }"""

    def __init__(self, review: dict, refresh=None):
        super().__init__(); self.review, self.reload_review = review, refresh

    def prefetch_text(self) -> str:
        needs, fetched = as_dict(self.review.get("needs")), as_dict(self.review.get("prefetch"))
        if not needs.get("packages"): return "[dim]Dependencies: none[/]"
        from core.system.detect import dependency_line
        line = f"[bold]Dependencies[/] {escape(dependency_line(needs))}"
        if fetched.get("text") and needs.get("tool") != "jdk":
            colour = {"ready": "#7ee2a8", "downloading": "#9db4ff"}.get(fetched.get("state"), "#ffcf7a")
            line += f"\n[{colour}]{escape(fetched['text'])}[/]"
        return line

    def on_mount(self) -> None:
        if self.reload_review and as_dict(self.review.get("prefetch")).get("state") == "downloading":
            self.set_interval(1.5, self.poll)

    @work(thread=True, exclusive=True, group="prefetch")
    def poll(self) -> None:
        try: fresh = as_dict(self.reload_review())
        except Exception: return
        self.review["prefetch"] = fresh.get("prefetch") or {}
        try: self.app.call_from_thread(lambda: self.query_one("#prefetch", Static).update(self.prefetch_text()))
        except Exception: pass

    def compose(self) -> ComposeResult:
        request = as_dict(self.review.get("request"))
        with Vertical(id="review"):
            yield Label(f"REVIEW — {request.get('app_name', 'application')}", classes="modal-title")
            yield Static(
                f"From [bold]{request.get('display_name', 'unknown device')}[/] · runtime {request.get('runtime', '?')} · "
                f"{self.review.get('file_count', 0)} files · {human_size(self.review.get('total_bytes', 0))} unpacked")
            if self.review.get("detected"):
                yield Static(f"[bold]{escape(str(self.review['detected']))}[/]")
            yield Static(self.prefetch_text(), id="prefetch")
            if self.review.get("box_note"):
                yield hint("[#ffcf7a]⚠ Not fully locked in on this laptop[/]", str(self.review["box_note"]))
            estimate, fit = as_dict(self.review.get("estimate")), as_dict(self.review.get("fit"))
            if estimate:
                colour = {"fits": "#7ee2a8", "over_limit": "#ffcf7a", "too_big": "#ff8a9b"}.get(fit.get("verdict"), "#e9ecf5")
                yield Static(f"{escape(estimate.get('text', ''))} · [{colour}]{escape(fit.get('text', ''))}[/]")
            with VerticalScroll(id="review-body"):
                notes = as_list(self.review.get("notes"))
                flags = as_list(self.review.get("flags"))
                if flags: yield Static("\n".join(f"[#ff8a9b]! {item}[/]" for item in flags))
                if notes:
                    yield hint("\n[bold #ffcf7a]Worth a look[/]", "Not proof of anything bad: files that touch the "
                                                                    "network, other programs, or paths outside the project.")
                    yield Static("\n".join(f"[#ffcf7a]•[/] {item}" for item in notes))

                else:
                    yield Static("\n[#7ee2a8]Nothing in this upload matched the patterns worth flagging.[/]")
                for dependency in as_list(self.review.get("dependencies")):
                    yield Static(f"\n[bold]{dependency.get('file')}[/]")
                    yield Static(f"[dim]{dependency.get('body', '')[:1500]}[/]")
                yield Static("\n[bold]Largest files[/]")
                yield Static("\n".join(f"  {item['name']}  [dim]{human_size(item['size'])}[/]"
                                       for item in as_list(self.review.get("files"))[:40]) or "  (none)")
            fit = as_dict(self.review.get("fit"))
            with Horizontal(classes="modal-buttons"):
                if fit.get("verdict") == "over_limit":
                    yield Button(f"Allow {fit['allow_mb']} MB for this project", id="allow", variant="success")
                if fit.get("verdict") != "too_big":
                    yield Button("Approve & Deploy", id="approve", variant="success" if fit.get("verdict") != "over_limit" else "default")
                yield Button("Deny" if fit.get("verdict") != "too_big" else "Deny: too big for this laptop", id="deny", variant="error")
                yield Button("Decide later", id="cancel")

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        event.stop()
        fit = as_dict(self.review.get("fit"))
        if event.button.id == "allow": self.dismiss(f"allow:{fit.get('allow_mb', 0)}"); return
        if event.button.id == "deny" and fit.get("verdict") == "too_big": self.dismiss(f"deny:{fit.get('text', '')}"); return
        self.dismiss(None if event.button.id == "cancel" else event.button.id)

    def action_cancel(self) -> None: self.dismiss(None)


# ------------------------------------------------------- multiple servers


class DeleteServer(ModalScreen[bool]):
    """Confirm deleting a server by typing its name.

    Everything a server holds lives in one directory, so this cannot be undone
    and there is no copy anywhere else. A plain yes/no button is too easy to hit
    by accident for that, so the name has to be typed out.
    """

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, server: dict, detail: dict):
        super().__init__(); self.server, self.detail = server, detail

    def compose(self) -> ComposeResult:
        name = self.server.get("name", "server")
        with Vertical(id="confirm"):
            yield Label("DELETE SERVER FOREVER", classes="modal-title")
            yield Static(
                f"[bold #ff8a9b]“{escape(name)}” and everything in it will be erased.[/]\n\n"
                f"  {self.detail.get('devices', 0)} member device(s)\n"
                f"  {self.detail.get('applications', 0)} deployed application(s)\n"
                f"  {human_size(self.detail.get('size_bytes', 0))} of messages, files and keys\n\n"
                f"[dim]{escape(self.server.get('storage', ''))}[/]\n\n"
                "This cannot be undone. There is no copy anywhere else. Members will not be "
                "able to reach the server again, and their messages cannot be recovered.\n")
            yield Static(f"Type the server name to confirm: [bold]{escape(name)}[/]")
            yield Input(placeholder=name, id="delete-name")
            with Horizontal(classes="modal-buttons"):
                yield Button("Delete Forever", id="yes", variant="error")
                yield Button("Cancel", id="no")

    def on_mount(self) -> None:
        self.query_one("#delete-name", Input).focus()

    @on(Input.Submitted, "#delete-name")
    def submitted(self) -> None: self.attempt()

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "no": self.dismiss(False); return
        self.attempt()

    def attempt(self) -> None:
        typed = self.query_one("#delete-name", Input).value.strip()
        if typed != self.server.get("name", "").strip():
            self.app.notify("The name does not match, so nothing was deleted", severity="warning")
            return
        self.dismiss(True)

    def action_cancel(self) -> None: self.dismiss(False)


def host_session(server: dict):
    """A host connection to a server running on this laptop, or None if it is not reachable."""
    from core.platform.session import Session
    try:
        session = Session("127.0.0.1", int(server.get("port", 5050)), server.get("token", ""), timeout=5)
        # Kept on the session: the workspace reads `whoami` to know it is the
        # host. Dropping it made the host's own workspace look like a member's,
        # so the projects members sent never showed up for approval.
        session.whoami = session.call("hello")
        return session
    except Exception:
        return None


def time_left(seconds) -> str:
    seconds = max(0, int(seconds or 0))
    return f"{seconds // 60} min" if seconds >= 60 else f"{seconds} s"


def access_label(visibility: dict, has_password: bool) -> str:
    seen = "Public" if visibility.get("listed", True) is not False else "Private"
    approve = visibility.get("approve_joins")
    who = ("Password + approve" if has_password and approve else "Password" if has_password
           else "Approve each" if approve else "Open")
    return f"{seen} · {who}"


def network_label(visibility: dict) -> str:
    if (visibility or {}).get("mode") == "network":
        return visibility.get("title") or visibility.get("network", "one network")
    return "every network"


def on_network(visibility: dict, interfaces: list[dict] | None = None) -> bool:
    """Is this laptop still on the network the server is tied to?"""
    if (visibility or {}).get("mode") != "network": return True
    if interfaces is None:
        from core.system.network import local_interfaces
        try: interfaces = local_interfaces()
        except Exception: interfaces = []
    return visibility.get("address") in {item["address"] for item in interfaces}


def off_network_warning(visibility: dict) -> str:
    return (f"This laptop is not on {network_label(visibility)} any more, so nobody can join. "
            "Change network?")


def policy_changes(changes: dict) -> dict:
    from core.system.presets import machine_specs, presets_for
    limits = dict(presets_for(machine_specs())[changes["preset"]]) if changes.get("preset") in PRESETS else {}
    for key in ("storage_per_member_mb", "daily_upload_mb"):
        if key in changes: limits[key] = changes[key]
    return limits


def current_network_for(server: dict) -> dict:
    """The network a server starts on: its saved one if the laptop is on it, else the one the laptop is on now."""
    from core.system.network import network_choices
    saved = dict(server.get("visibility") or {})
    try: choices = network_choices()
    except Exception: choices = []
    if not choices: raise RuntimeError("Connect this laptop to a Wi-Fi or LAN first.")
    from core.system.network import matching_choice
    index = matching_choice(choices, saved) if saved.get("mode", "network") == "network" else None
    chosen = choices[index or 0]
    return {"mode": "network", "network": chosen["network"], "address": chosen["address"], "title": chosen["title"],
            "interface": chosen.get("interface", ""),
            "listed": saved.get("listed", True) is not False, "approve_joins": bool(saved.get("approve_joins"))}


class ServerPicker(Screen):
    """My Servers: each server and whether it runs. Everything else is in its Dashboard."""

    BINDINGS = [Binding("escape", "app.pop_screen", "Back"), Binding("r", "reload", "Refresh")]
    CSS = """
    #picker-head { height: auto; padding: 1 2; background: #101526; }
    #server-table { height: 1fr; margin: 1 2; }
    .picker-actions { height: 3; padding: 0 2; }
    .picker-actions Button { width: 1fr; margin-right: 1; }
    #picker-status { padding: 0 2 1 2; height: auto; }
    """

    def __init__(self, servers: list[dict] | None = None, select: str = ""):
        super().__init__(); self.servers = servers or []; self.details: dict[str, dict] = {}
        self.select = select

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static("[bold #a99dff]MY SERVERS[/]\nDouble-click a server (or press Enter) to open its dashboard.", id="picker-head")
        yield DataTable(id="server-table", cursor_type="row", zebra_stripes=True)
        yield Static("", id="picker-status")
        with Horizontal(classes="picker-actions"):
            yield Button("Start", id="start", variant="success")
            yield Button("Stop", id="stop", variant="error")
            yield Button("Dashboard", id="dashboard", variant="primary")
            yield Button("Join (workspace)", id="workspace", variant="primary")
            yield Button("Create another", id="create")
            yield Button("Delete forever", id="delete", variant="error")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("Server", "Status")
        self.action_reload()

    def action_reload(self) -> None:
        from core.system.registry import describe, known_servers, running_server
        self.servers = known_servers()
        self.details = {}
        table = self.query_one(DataTable); table.clear()
        running = running_server()
        notes = []
        for index, server in enumerate(self.servers):
            detail = describe(server)
            self.details[server.get("storage", "")] = detail
            last = as_dict(server.get("last_stop"))
            if not detail["available"]: status = "[#ff8a9b]drive not connected[/]"
            elif running and running.get("storage") == server.get("storage"): status = "[#7ee2a8]● running[/]"
            elif last.get("reason"): status = f"[#ff8a9b]○ {escape(last['reason'])}[/]"
            else: status = "[#7d86a8]○ stopped[/]"
            table.add_row(detail.get("name", "unnamed"), status, key=str(index))
        if not self.servers: notes.append("No servers yet. Press Create another to host your first one.")
        self.query_one("#picker-status", Static).update("\n".join(notes))
        if self.select:
            for index, server in enumerate(self.servers):
                if Path(server.get("storage", "")) == Path(self.select):
                    table.move_cursor(row=index); break

    def selected(self) -> dict | None:
        table = self.query_one(DataTable)
        if not table.row_count: return None
        try: return self.servers[int(str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value))]
        except Exception: return None

    def running_entry(self, server: dict) -> dict | None:
        from core.system.registry import running_server
        running = running_server()
        return running if running and running.get("storage") == server.get("storage") else None

    @on(DataTable.RowSelected, "#server-table")
    def row_chosen(self) -> None:
        server = self.selected()
        if server: self.open_dashboard(server)

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        button = event.button.id
        if button == "create": self.app.push_screen(HostSetupScreen()); return
        server = self.selected()
        if not server: self.app.notify("Select a server first", severity="warning"); return
        mine = self.running_entry(server)
        if button == "delete":
            if mine: self.app.notify("Stop that server before deleting it", severity="error"); return
            self.app.push_screen(DeleteServer(server, self.details.get(server.get("storage", ""), {})),
                                 lambda yes: self.do_delete(server) if yes else None)
        elif button == "dashboard": self.open_dashboard(server)
        elif button == "workspace": self.open_workspace(server)
        elif button == "stop":
            if not mine: self.app.notify("That server is not running", severity="warning"); return
            self.app.push_screen(Confirm("STOP SERVER", f"Stop {server.get('name')}? Everyone is told it stopped.", "Stop"),
                                 lambda yes: self.stop_server(mine) if yes else None)
        elif button == "start": self.start(server)

    # ---------------------------------------------------------------- actions

    def start(self, server: dict) -> None:
        from core.system.registry import running_server
        if not Path(server.get("storage", "")).is_dir():
            self.app.notify("That server's drive is not connected", severity="error"); return
        running = running_server()
        if running:
            message = ("It is already running." if running.get("storage") == server.get("storage")
                       else f"{running.get('name', 'Another server')} is running. Stop it first.")
            self.app.notify(message, severity="warning"); return
        try: visibility = current_network_for(server)
        except RuntimeError as error: self.app.notify(str(error), severity="error", timeout=8); return
        if not visibility.get("listed", True) and not server.get("token"):
            visibility["listed"] = True            # a private server needs a password; without one it is public
        self.app.result = {"mode": "open", "server": {**server, "chosen_visibility": visibility}}
        self.app.exit()

    def open_dashboard(self, server: dict) -> None:
        running = self.running_entry(server)
        if not running: self.app.notify("Start the server first, then open its dashboard", severity="warning"); return
        session = host_session(running)
        if not session: self.app.notify("Could not reach the running server", severity="error"); return
        config = {"name": running.get("name"), "storage": running.get("storage"), "port": running.get("port"),
                  "token": running.get("token", "")}
        dashboard = AdminDashboard(session.call, config, embedded=True)
        dashboard.session = session
        self.app.push_screen(dashboard, lambda _=None: session.close())

    def open_workspace(self, server: dict) -> None:
        running = self.running_entry(server)
        if not running: self.app.notify("Start the server first, then join it", severity="warning"); return
        session = host_session(running)
        if not session: self.app.notify("Could not reach the running server", severity="error"); return
        session.server_name = f"{running.get('name', 'Stratus')} (this laptop)"
        self.app.push_screen(WorkspaceScreen(session, embedded=True))

    def stop_server(self, running: dict) -> None:
        session = host_session(running)
        stopped = False
        if session:
            try: session.call("stop_server"); stopped = True
            except Exception: pass
            finally: session.close()
        if not stopped:
            import signal
            try: os.kill(int(running.get("pid")), signal.SIGTERM)
            except (OSError, ValueError, TypeError): pass
        self.app.notify(f"Stopping {running.get('name', 'the server')}…")
        self.set_timer(4.5, self.action_reload)

    def do_forget(self, server: dict) -> None:
        from core.system.registry import forget
        forget(server.get("storage", ""))
        self.action_reload()
        self.leave_if_empty()

    def do_delete(self, server: dict) -> None:
        from core.system.registry import delete_server
        try:
            outcome = delete_server(server.get("storage", ""))
        except (OSError, RuntimeError, ValueError) as exc:
            self.app.notify(str(exc), severity="error"); return
        self.action_reload()
        if outcome["erased"]:
            self.app.notify(f"Deleted {outcome['name']} and all of its data", severity="warning")
        else:
            self.app.notify(
                f"{outcome['name']} was removed from the list, but its drive is not connected "
                "so the data could not be erased. Reconnect the drive and delete it again.",
                severity="warning", timeout=10)
        self.leave_if_empty()

    def leave_if_empty(self) -> None:
        if not self.servers: self.app.pop_screen()
