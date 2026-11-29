"""Which address other devices on this network should use for this host."""
from __future__ import annotations

import socket
import re
from pathlib import Path


def lan_address(fallback: str = "127.0.0.1") -> str:
    """The address of the interface that reaches the local network.

    Opening a UDP socket toward an off-link address makes the kernel choose an
    outgoing interface without sending a single packet, which works whether the
    host is on Wi-Fi, Ethernet or a phone hotspot. A classroom host is often
    offline, so any failure falls back to the loopback address.
    """
    for probe in ("192.168.1.1", "10.255.255.255", "1.1.1.1"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.2)
            sock.connect((probe, 9))
            address = sock.getsockname()[0]
            if address and not address.startswith("127."): return address
        except OSError: continue
        finally: sock.close()
    try:
        address = socket.gethostbyname(socket.gethostname())
        if address and not address.startswith("127."): return address
    except OSError: pass
    return fallback


def local_subnet(fallback: str = "192.168.1.0/24") -> str:
    """The CIDR block this host sits in, for suggesting a sensible default.

    A /24 is assumed because that is what essentially every home router, phone
    hotspot and small campus network hands out. It is a suggestion the host can
    edit, not a claim about the real netmask.
    """
    address = lan_address()
    if address.startswith("127."): return fallback
    octets = address.split(".")
    if len(octets) != 4: return fallback
    return f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"


def parse_networks(values) -> list:
    """Turn host-supplied text into networks, rejecting anything malformed.

    Accepts a plain address ("192.168.1.50"), a CIDR block
    ("192.168.1.0/24") or a range ("192.168.1.50-192.168.1.80"). A range is
    expanded into the smallest set of CIDR blocks that covers it, because that
    is what the standard library can match against efficiently.
    """
    import ipaddress

    if isinstance(values, str): values = [values]
    networks = []
    for raw in values or []:
        text = str(raw).strip()
        if not text: continue
        try:
            if "-" in text:
                first, last = (part.strip() for part in text.split("-", 1))
                networks.extend(ipaddress.summarize_address_range(
                    ipaddress.ip_address(first), ipaddress.ip_address(last)))
            else:
                networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError as error:
            raise ValueError(f"'{text}' is not a valid address, range or network: {error}") from None
    return networks


def address_allowed(address: str, networks) -> bool:
    """May a client at this address join?

    An empty list means no restriction. The loopback address is always allowed
    no matter what the host configures, because the administration tools connect
    over it — a typo in a range must never lock the owner out of their own
    server.
    """
    import ipaddress

    if not networks: return True
    try:
        candidate = ipaddress.ip_address(address)
    except ValueError:
        return False
    if candidate.is_loopback: return True
    return any(candidate in network for network in networks)


def describe_networks(networks) -> str:
    if not networks: return "any device on this network"
    return ", ".join(str(network) for network in networks)


def local_addresses() -> set:
    """Every address that belongs to this machine.

    Used to decide whether a service is running on the same computer as the
    browser about to open it. That matters because browsers only expose the
    WebCrypto API in a "secure context": HTTPS, or a loopback address. Reaching
    a local service through its LAN address gives a page with no crypto support
    at all, while 127.0.0.1 works with no certificate.
    """
    import socket
    addresses = {"127.0.0.1", "::1", "localhost"}
    try:
        hostname = socket.gethostname()
        addresses.add(hostname)
        for info in socket.getaddrinfo(hostname, None):
            addresses.add(info[4][0])
    except OSError:
        pass
    addresses.add(lan_address())
    return addresses


def is_local(address: str) -> bool:
    return bool(address) and address in local_addresses()


def browser_host(address: str) -> str:
    """The address a browser on this machine should use to reach a service.

    Loopback is preferred whenever the service is local, because it is a secure
    context and therefore the only way WebCrypto works without a certificate.
    """
    return "127.0.0.1" if is_local(address) else address


def local_interfaces() -> list[dict]:
    """Every usable IPv4 network this machine is attached to.

    Returns one entry per address with its interface name, its address, the
    prefix length, and the broadcast address for that subnet.

    `ip -json addr` is asked first because it is exact and iproute2 is already
    a requirement. Its JSON output was added in iproute2 4.13 (2017); anything
    older falls back to reading the plain text, and a machine where neither
    works still gets the single address the routing table implies.
    """
    import ipaddress
    import json
    import subprocess

    found: list[dict] = []
    seen: set[str] = set()

    def remember(name: str, address: str, prefix: int, broadcast: str = "") -> None:
        if not address or address in seen: return
        try:
            interface = ipaddress.ip_interface(f"{address}/{prefix}")
        except ValueError:
            return
        if interface.ip.is_loopback or interface.ip.is_link_local: return
        seen.add(address)
        found.append({"interface": name, "address": address, "prefix": prefix,
                      "broadcast": broadcast or str(interface.network.broadcast_address),
                      "network": str(interface.network)})

    try:
        result = subprocess.run(["ip", "-json", "-4", "addr", "show"],
                                capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            # `ip` is expected to print a list of interfaces. Anything else —
            # an object, a string, a wrapper's error report — is not something
            # to iterate over, and iterating it anyway raised an exception the
            # caller had no reason to expect.
            entries = json.loads(result.stdout or "[]")
            if not isinstance(entries, list): entries = []
            for entry in entries:
                if not isinstance(entry, dict): continue
                # A cable that is unplugged still has an address; sending on it
                # wastes a second of the scan and can never be answered.
                if entry.get("operstate") == "DOWN": continue
                for info in entry.get("addr_info") or []:
                    if not isinstance(info, dict): continue
                    if info.get("family") != "inet": continue
                    try: prefix = int(info.get("prefixlen", 24))
                    except (TypeError, ValueError): prefix = 24
                    remember(entry.get("ifname", "?"), info.get("local", ""),
                             prefix, info.get("broadcast") or "")
    except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError):
        pass

    if not found:
        try:
            result = subprocess.run(["ip", "-4", "addr", "show"], capture_output=True, text=True, timeout=5)
            name = "?"
            for line in (result.stdout or "").splitlines():
                stripped = line.strip()
                if not line.startswith(" ") and ": " in line:
                    name = line.split(": ", 2)[1].split("@")[0]
                elif stripped.startswith("inet "):
                    parts = stripped.split()
                    address, _, prefix = parts[1].partition("/")
                    broadcast = parts[parts.index("brd") + 1] if "brd" in parts else ""
                    remember(name, address, int(prefix or 24), broadcast)
        except (OSError, ValueError, TypeError, AttributeError,
                subprocess.SubprocessError, IndexError):
            pass

    if not found:
        remember("default", lan_address(), 24)

    return found


def same_network(first: str, second: str, prefix: int = 24) -> bool:
    """Whether two addresses could reach each other without a router.

    Used to explain the commonest reason two people cannot see each other: the
    virtual machine is on its own private NAT network rather than on the Wi-Fi
    the other person is using, so no amount of broadcasting will help.
    """
    import ipaddress

    try:
        one = ipaddress.ip_interface(f"{first}/{prefix}")
        two = ipaddress.ip_address(second)
    except ValueError:
        return False
    return two in one.network


# ------------------------------------------------------------ choosing a network

# Interfaces that belong to software on this machine rather than to a network
# anyone else is on. Offering "docker0" as a place to host a server would only
# confuse the person choosing.
VIRTUAL_PREFIXES = ("docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "lxc", "lxd", "cni", "flannel", "podman")
VPN_PREFIXES = ("tun", "tap", "wg", "tailscale", "zt", "ppp")


def _wifi_name(interface: str) -> str:
    """The Wi-Fi network (SSID) an interface is connected to, if it is Wi-Fi.

    Three tools are tried because no single one is installed everywhere:
    NetworkManager's nmcli on most desktops, iw on minimal installs, and the
    older iwgetid from wireless-tools.
    """
    import subprocess

    attempts = (
        ["nmcli", "-t", "-g", "GENERAL.CONNECTION", "device", "show", interface],
        ["iwgetid", interface, "--raw"],
    )
    for command in attempts:
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=3)
        except (OSError, subprocess.SubprocessError):
            continue
        name = (result.stdout or "").strip().splitlines()[0:1]
        if result.returncode == 0 and name and name[0] and name[0] != "--":
            return name[0].strip()
    try:
        result = subprocess.run(["iw", "dev", interface, "link"], capture_output=True, text=True, timeout=3)
        for line in (result.stdout or "").splitlines():
            if line.strip().startswith("SSID:"):
                return line.split(":", 1)[1].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def classify_interface(name: str) -> str:
    """wifi, ethernet, vpn, virtual or other — judged from the kernel's name.

    Modern Linux names interfaces predictably: wl* is wireless, en*/eth* is
    wired. /sys is checked as well because a renamed interface keeps its
    wireless directory there.
    """
    lowered = (name or "").lower()
    if lowered.startswith(VIRTUAL_PREFIXES): return "virtual"
    if lowered.startswith(VPN_PREFIXES): return "vpn"
    if lowered.startswith(("wl", "wlan", "ath", "ra")) or Path(f"/sys/class/net/{name}/wireless").exists():
        return "wifi"
    if lowered.startswith(("en", "eth", "em", "eno", "ens", "enp", "usb")): return "ethernet"
    return "other"


KIND_LABELS = {"wifi": "Wi-Fi", "ethernet": "LAN cable", "vpn": "VPN", "virtual": "Virtual", "other": "Network"}


def network_choices(include_virtual: bool = False) -> list[dict]:
    """Every network a host could make its server visible on, in plain words.

    One entry per attached IPv4 network: what kind it is, its Wi-Fi name when
    it has one, and the address people on it would connect to. The person
    hosting picks from these instead of typing addresses, which is the whole
    point: "Wi-Fi · Bennett-Campus" means something, "10.12.4.0/22" does not.
    """
    choices = []
    for item in local_interfaces():
        kind = classify_interface(item.get("interface", ""))
        if kind == "virtual" and not include_virtual: continue
        ssid = _wifi_name(item["interface"]) if kind == "wifi" else ""
        title = KIND_LABELS.get(kind, "Network")
        if ssid: title = f"{title} · {ssid}"
        choices.append({**item, "kind": kind, "ssid": ssid, "title": title})
    # Every interface is its own choice, even when two of them are on the
    # same network (a laptop on the Wi-Fi with a LAN cable to the same
    # router, or straight to the other laptop). Two that would read the same
    # are told apart by the interface's name, so "LAN cable" and "Wi-Fi" never
    # merge and the host can pick the cable alone.
    titles = [entry["title"] for entry in choices]
    networks = [entry["network"] for entry in choices]
    for entry in choices:
        if titles.count(entry["title"]) > 1 or networks.count(entry["network"]) > 1:
            entry["title"] = f"{entry['title']} · {entry['interface']}"[:80]
        entry["label"] = f"{entry['title']}  ({entry['interface']} · {entry['address']} on {entry['network']})"
    order = {"wifi": 0, "ethernet": 1, "other": 2, "vpn": 3, "virtual": 4}
    choices.sort(key=lambda entry: order.get(entry["kind"], 9))
    return choices


def matching_choice(choices: list[dict], wanted: dict | None) -> int | None:
    """Which of `choices` a saved network setting means: its interface first, then address, then network."""
    wanted = wanted or {}
    for field in ("interface", "address", "network"):
        value = wanted.get(field)
        if not value: continue
        for index, item in enumerate(choices):
            if item.get(field) == value: return index
    return None


INTERFACE_NAME = re.compile(r"^[A-Za-z0-9_.:@-]{1,15}$")


def interface_index(name: str) -> int:
    """The kernel's number for an interface, or 0 when there is none by that name."""
    try: return socket.if_nametoindex(name) if name else 0
    except (OSError, ValueError): return 0


def interface_name(index: int) -> str:
    try: return socket.if_indextoname(int(index)) if index else ""
    except (OSError, ValueError): return ""


def neighbour_devices(address: str) -> set[str]:
    """The interfaces this machine has seen a neighbour on (from the kernel's neighbour table).

    A device that reached the server over the Wi-Fi is in the table on the
    Wi-Fi interface, even when the cable is on the same network; that is how a
    connection is traced to the interface it really came in on.
    """
    import subprocess
    try:
        result = subprocess.run(["ip", "-4", "neigh", "show", "to", str(address)],
                                capture_output=True, text=True, timeout=2)
    except (OSError, subprocess.SubprocessError):
        return set()
    devices = set()
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if "FAILED" in parts or "INCOMPLETE" in parts: continue
        if "dev" in parts and parts.index("dev") + 1 < len(parts): devices.add(parts[parts.index("dev") + 1])
    return devices


# Where a server can be seen. "network" keeps it to the one network the host
# picked, "all" to every network this machine is attached to. Independently of
# that, a server is either listed (public: it appears on everyone's Join
# screen) or unlisted (private: it is reached only by its join code).
VISIBILITY_MODES = ("network", "all")


def normalise_visibility(value) -> dict:
    """A visibility setting with every field present and nothing malformed."""
    import ipaddress

    value = value if isinstance(value, dict) else {}
    mode = value.get("mode") if value.get("mode") in VISIBILITY_MODES else "all"
    result = {"mode": mode, "network": "", "address": "", "title": str(value.get("title") or "")[:80],
              "listed": value.get("listed", True) is not False,
              "approve_joins": bool(value.get("approve_joins", False)), "interface": ""}
    if mode == "network":
        # The interface the host picked: the server lives on that one alone.
        name = str(value.get("interface") or "")
        if INTERFACE_NAME.match(name): result["interface"] = name
        try:
            result["network"] = str(ipaddress.ip_network(str(value.get("network")), strict=False))
            result["address"] = str(ipaddress.ip_address(str(value.get("address"))))
        except ValueError:
            # A setting that cannot be understood widens to every local network
            # rather than hiding the server from everyone.
            result["mode"] = "all"
    return result


def describe_visibility(value) -> str:
    setting = normalise_visibility(value)
    where = (f"{setting['title'] or 'one network'} ({setting['network']}"
             + (f" on {setting['interface']} only" if setting["interface"] else "") + ")" if setting["mode"] == "network"
             else "every network this computer is on")
    kind = "public, listed on" if setting["listed"] else "private, reachable only by join code on"
    return f"{kind} {where}"


# ---------------------------------------------------------------- join codes
#
# A private server is not listed, so people need some way to reach it that is
# easier to read out across a classroom than "192.168.43.117 port 5050". The
# address and port are packed into six bytes and written in Crockford's
# base32, which has no I, L, O or U, so nothing can be misheard or misread:
# 192.168.43.117:5050 becomes "60N0-NQA4-XT".
#
# A code is not a secret. It is only an address. The password (join token) is
# what keeps a private server private.

_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def join_code(address: str, port: int) -> str:
    import ipaddress
    packed = int(ipaddress.IPv4Address(address)) << 16 | (int(port) & 0xFFFF)
    characters = []
    for _ in range(10):
        characters.append(_CODE_ALPHABET[packed & 31]); packed >>= 5
    text = "".join(reversed(characters))
    return f"{text[:4]}-{text[4:8]}-{text[8:]}"


def parse_join_code(code: str) -> tuple[str, int] | None:
    """The address and port a join code names, or None if it is not one."""
    import ipaddress
    text = (code or "").upper().replace("-", "").replace(" ", "")
    text = text.replace("O", "0").replace("I", "1").replace("L", "1")
    if len(text) != 10 or any(ch not in _CODE_ALPHABET for ch in text): return None
    packed = 0
    for ch in text: packed = packed * 32 + _CODE_ALPHABET.index(ch)
    if packed >> 48: return None
    port = packed & 0xFFFF
    if not port: return None
    return str(ipaddress.IPv4Address(packed >> 16)), port


def parse_join_target(text: str, default_port: int = 5050) -> tuple[str, int] | None:
    """Accept a join code, "address", or "address:port" from the Join screen."""
    import ipaddress
    text = (text or "").strip()
    if not text: return None
    decoded = parse_join_code(text)
    if decoded: return decoded
    host, _, port = text.rpartition(":") if text.count(":") == 1 else (text, "", "")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not host or " " in host: return None
    try: number = int(port) if port else int(default_port)
    except ValueError: return None
    if not 0 < number < 65536: return None
    return host, number
