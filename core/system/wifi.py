"""Wi-Fi networks in range, and joining one, through NetworkManager (nmcli).

The host picks the network a server lives on. Besides the networks the laptop
is already on (core.system.network), this lists every Wi-Fi network in range
with its signal, whether it is secured and whether NetworkManager already has a
saved connection for it. Choosing one connects the laptop to it, asking for the
password when there is no saved connection, and waits for an IPv4 address.

Without nmcli (no NetworkManager, or no Wi-Fi card) the list is simply empty.
"""
from __future__ import annotations

import shutil
import subprocess
import time


def _nmcli(*arguments: str, timeout: float = 20) -> subprocess.CompletedProcess:
    return subprocess.run(["nmcli", *arguments], capture_output=True, text=True, timeout=timeout, errors="replace")


def available() -> bool:
    return shutil.which("nmcli") is not None


def split_terse(line: str) -> list[str]:
    """Split one line of `nmcli -t` output: fields are ':'-separated, with '\\:' for a literal colon."""
    fields, current, escaped = [], "", False
    for character in line:
        if escaped: current += character; escaped = False
        elif character == "\\": escaped = True
        elif character == ":": fields.append(current); current = ""
        else: current += character
    fields.append(current)
    return fields


def parse_networks(text: str) -> list[dict]:
    """Networks from `nmcli -t -f IN-USE,SSID,SIGNAL,SECURITY device wifi list`, one per name, connected first."""
    best: dict[str, dict] = {}
    for line in text.splitlines():
        if not line.strip(): continue
        fields = split_terse(line)
        if len(fields) < 4: continue
        in_use, ssid, signal, security = fields[0], fields[1], fields[2], ":".join(fields[3:])
        if not ssid: continue                            # hidden networks have no name to offer
        try: strength = int(signal)
        except ValueError: strength = 0
        item = {"ssid": ssid, "signal": strength, "secured": security.strip() not in {"", "--"},
                "authentication": security.strip(), "connected": in_use.strip() == "*"}
        known = best.get(ssid)
        if not known or item["connected"] or (strength > known["signal"] and not known["connected"]):
            best[ssid] = item
    return sorted(best.values(), key=lambda item: (not item["connected"], -item["signal"]))


def parse_saved(text: str) -> set[str]:
    """Names of saved Wi-Fi connections, from `nmcli -t -f NAME,TYPE connection show`."""
    names = set()
    for line in text.splitlines():
        fields = split_terse(line)
        if len(fields) >= 2 and fields[1] in {"802-11-wireless", "wifi"}: names.add(fields[0])
    return names


def connected_ssid() -> str:
    for item in networks_in_range(scan=False):
        if item["connected"]: return item["ssid"]
    return ""


def networks_in_range(scan: bool = True) -> list[dict]:
    """Every Wi-Fi network in range: name, signal %, secured, saved, connected."""
    if not available(): return []
    try:
        listing = _nmcli("-t", "-f", "IN-USE,SSID,SIGNAL,SECURITY", "device", "wifi", "list",
                         "--rescan", "yes" if scan else "no")
        saved = parse_saved(_nmcli("-t", "-f", "NAME,TYPE", "connection", "show").stdout or "")
    except (OSError, subprocess.SubprocessError):
        return []
    networks = parse_networks(listing.stdout or "")
    for item in networks: item["saved"] = item["ssid"] in saved
    return networks


def describe(item: dict) -> str:
    bars = "▂▄▆█"[: max(1, min(4, round(item.get("signal", 0) / 25)))] if item.get("signal") else ""
    state = "connected" if item.get("connected") else "saved" if item.get("saved") else "new"
    lock = "secured" if item.get("secured") else "open"
    signal = f"{bars} {item['signal']}%" if item.get("signal") else ""
    return f"{signal} · {lock} · {state}".strip(" ·")


class WifiError(RuntimeError):
    pass


def connect(ssid: str, password: str | None = None, timeout: float = 30.0, saved: bool | None = None) -> dict:
    """Connect this laptop to a Wi-Fi network and wait for its IPv4 address.

    Returns the network entry from core.system.network.network_choices() for it.
    A connection nmcli created for a new network is deleted again if joining
    fails, so a wrong password leaves nothing behind.
    """
    if not available(): raise WifiError("NetworkManager (nmcli) is not installed, so Stratus cannot join Wi-Fi")
    if password is not None and 0 < len(password) < 8:
        raise WifiError("A Wi-Fi password has at least 8 characters")
    if saved is None:
        saved = ssid in parse_saved(_nmcli("-t", "-f", "NAME,TYPE", "connection", "show").stdout or "")
    if saved and not password:
        result = _nmcli("connection", "up", "id", ssid, timeout=timeout)
    else:
        command = ["device", "wifi", "connect", ssid]
        if password: command += ["password", password]
        result = _nmcli(*command, timeout=timeout)
    if result.returncode != 0:
        if not saved: _nmcli("connection", "delete", "id", ssid)
        message = (result.stderr or result.stdout).strip()
        if "secrets were required" in message.lower() or "password" in message.lower():
            raise WifiError(f"Could not join {ssid}: the password is wrong")
        raise WifiError(f"Could not connect to {ssid}: {message}")
    from core.system.network import network_choices
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        for item in network_choices():
            if item.get("ssid") == ssid: return item
        time.sleep(1.0)
    raise WifiError(f"Timed out waiting for {ssid} to give this laptop an address")
