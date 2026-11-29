"""Finding Stratus servers on the local network.

A server answers a UDP probe with its name and control port. Simple in theory;
the difficulty is entirely in getting the probe onto the right wire.

Three things went wrong in practice and are handled here:

* **One broadcast address is not enough.** 255.255.255.255 is the "limited
  broadcast" address. It is never routed, and several stacks — phone hotspots
  especially — drop it or fail to deliver it to every client. The
  subnet-directed broadcast (192.168.43.255 for a 192.168.43.0/24 network) is
  usually the one that arrives, so both are sent.

* **One interface is not enough.** The operating system sends a broadcast out
  of whichever interface the default route names. A virtual machine typically
  has two or three, and the one carrying the Wi-Fi the other person is on is
  often not the default. A separate socket is therefore bound to every local
  address and the probe is sent from each.

* **One packet is not enough.** UDP has no retransmission, and a hotspot under
  load drops packets freely. The probe is repeated until the deadline.

And when broadcasting fails entirely, it is abandoned: every candidate address
is probed individually instead. A unicast packet is ordinary traffic. It is
routed, it crosses between subnets, and it passes the isolation rules that
exist specifically to drop broadcasts. That is what lets a server on another
network be found at all.

The one thing nothing here can do is reach a machine that has no address on any
network the searcher can route to. A virtual machine on NAT is the usual
example: it can open connections outwards, so it can *join* a server, but
nothing outside can reach it, so it cannot usefully *host* one.
"""
from __future__ import annotations

import ipaddress
import json
import select
import socket
import threading
import time

DISCOVERY_MESSAGE = b"STRATUS_DISCOVER_V1"

# Long enough that a slow or busy hotspot has several chances to answer, short
# enough that the scan still feels immediate.
DEFAULT_TIMEOUT = 2.5
PROBE_INTERVAL = 0.4

# Ranges a phone or laptop hands out when it shares its connection. A machine
# on its own private network (a NAT virtual machine, say) can still route to
# these, so probing them finds servers that no broadcast could ever reach.
COMMON_RANGES = (
    "192.168.43.0/24",     # Android tethering
    "172.20.10.0/28",      # iPhone personal hotspot
    "192.168.137.0/24",    # Windows mobile hotspot / ICS
    "10.42.0.0/24",        # NetworkManager hotspot (GNOME)
    "192.168.1.0/24",      # the two commonest home router ranges
    "192.168.0.0/24",
)

# A sweep must stay quick and stay polite. A /24 is 254 addresses; this allows
# a handful of those and refuses to enumerate anything larger, so a /16 route
# cannot turn a search into a ten-minute scan of sixty thousand machines.
MAX_SWEEP_ADDRESSES = 1800
MAX_NETWORK_SIZE = 512


# ------------------------------------------------------- one interface only
#
# A host can put a server on one interface: the LAN cable, say, while the same
# laptop is also on the Wi-Fi, perhaps on the very same network. Matching
# addresses is not enough then, so every datagram is traced to the interface
# it really arrived on (IP_PKTINFO), and announcements are pinned to the
# chosen interface (SO_BINDTODEVICE where the kernel allows it).

_PKTINFO = getattr(socket, "IP_PKTINFO", 8)
_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)


def _want_arrival_interface(sock: socket.socket) -> bool:
    try:
        sock.setsockopt(socket.IPPROTO_IP, _PKTINFO, 1); return True
    except (OSError, AttributeError):
        return False


def _receive(sock: socket.socket, size: int, traced: bool) -> tuple[bytes, tuple, int]:
    """One datagram, who sent it, and the index of the interface it arrived on (0 = unknown)."""
    if not traced or not hasattr(sock, "recvmsg"):
        data, address = sock.recvfrom(size); return data, address, 0
    import struct
    data, ancillary, _flags, address = sock.recvmsg(size, socket.CMSG_SPACE(12))
    for level, kind, value in ancillary:
        if level == socket.IPPROTO_IP and kind == _PKTINFO and len(value) >= 4:
            return data, address, struct.unpack("I", value[:4])[0]
    return data, address, 0


def _pin_to_interface(sock: socket.socket, interface: str | None) -> None:
    if not interface: return
    try: sock.setsockopt(socket.SOL_SOCKET, _BINDTODEVICE, interface.encode() + b"\0")
    except (OSError, AttributeError): pass       # not permitted here: the source address still pins it


def arrived_elsewhere(index: int, interface: str | None) -> bool:
    """True when a datagram provably came in on an interface other than the chosen one."""
    if not interface or not index: return False
    from core.system.network import interface_index
    wanted = interface_index(interface)
    if not wanted: return False
    if index == wanted: return False
    from core.system.network import interface_name
    return interface_name(index) != "lo"        # this laptop asking itself is always answered


def _visible_to(address: str, visible) -> bool:
    """Whether a device at this address may see the server at all.

    `visible` is None for "every network", or a list of networks the host
    chose. Loopback always sees it, so the host's own tools keep working.
    """
    if not visible: return True
    import ipaddress
    try: candidate = ipaddress.ip_address(address)
    except ValueError: return False
    if candidate.is_loopback: return True
    return any(candidate in network for network in visible)


def _parse_visible(visible):
    import ipaddress
    if not visible: return None
    networks = []
    for text in visible:
        try: networks.append(ipaddress.ip_network(str(text), strict=False))
        except ValueError: continue
    return networks or None


def serve_discovery(server_name: str, control_port: int, discovery_port: int, stop: threading.Event,
                    visible=None, extra: dict | None = None, interface: str | None = None,
                    address: str | None = None) -> None:
    """Answer probes until told to stop.

    Bound to 0.0.0.0 so a probe arriving on any interface is heard, and the
    reply goes back to the address it came from, which is already unicast and
    needs no broadcast permission. When the host limited the server to one
    network, probes from anywhere else are ignored: the server stays invisible
    there rather than showing up and then refusing the join.
    """
    networks = _parse_visible(visible)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        # Some stacks deliver a broadcast to a bound socket only when this is
        # set, even though the socket only ever receives here.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    except OSError:
        pass
    sock.bind(("0.0.0.0", discovery_port))
    sock.settimeout(1)
    traced = bool(interface) and _want_arrival_interface(sock)
    try:
        while not stop.is_set():
            try: message, sender, arrived = _receive(sock, 1024, traced)
            except socket.timeout: continue
            except OSError: continue
            if message.strip() != DISCOVERY_MESSAGE: continue
            if not _visible_to(sender[0], networks): continue
            # Someone on the Wi-Fi asking about a server on the LAN cable gets
            # no answer at all, even when both are on one network.
            if arrived_elsewhere(arrived, interface): continue
            payload = json.dumps({"protocol": 1, "name": server_name,
                                  "control_port": control_port, **(extra or {})}).encode()
            try: sock.sendto(payload, sender)
            except OSError: continue
    finally:
        sock.close()


# ------------------------------------------------------------------ announcing
#
# Answering probes only works when the joiner's probe arrives. A host that
# also *announces* itself every couple of seconds is seen by anyone who is
# simply listening, which is what makes a server appear on a Join screen by
# itself, the way a Wi-Fi network appears in a phone's list.
#
# Each announcement goes three ways at once: the subnet-directed broadcast of
# every chosen network, the limited broadcast, and a multicast group. Phone
# hotspots and campus Wi-Fi each drop a different one of those; very few drop
# all three.

ANNOUNCE_MESSAGE = "STRATUS_HERE_V1"
# Sent once when a server stops, so Join screens drop it at once instead of
# waiting for it to go quiet.
GOODBYE_MESSAGE = "STRATUS_GONE_V1"
ANNOUNCE_PORT = 5052
ANNOUNCE_GROUP = "239.255.80.52"
ANNOUNCE_INTERVAL = 2.0


def announcement(server_name: str, control_port: int, extra: dict | None = None,
                 kind: str = ANNOUNCE_MESSAGE) -> bytes:
    return json.dumps({"protocol": 1, "name": server_name, "control_port": control_port,
                       **(extra or {}), "kind": kind}).encode()


def _announce_targets(visible, interface: str | None = None,
                      address: str | None = None) -> list[tuple[str, list[str]]]:
    """Which local addresses to announce from, and where to send each time.

    With a chosen interface (or address), only that one: a second interface on
    the same network would otherwise carry the announcement there too.
    """
    import ipaddress
    from core.system.network import local_interfaces

    networks = _parse_visible(visible)
    chosen = address
    try: interfaces = local_interfaces()
    except Exception: interfaces = []
    targets = []
    for item in interfaces:
        try: address = ipaddress.ip_address(item["address"])
        except (KeyError, ValueError): continue
        if networks and not any(address in network for network in networks): continue
        if interface and item.get("interface") not in (interface, None): continue
        if chosen and item["address"] != chosen: continue
        destinations = [item["broadcast"]] if item.get("broadcast") else []
        destinations.append(ANNOUNCE_GROUP)
        if not networks: destinations.append("255.255.255.255")
        targets.append((item["address"], destinations))
    return targets


def announce_forever(server_name: str, control_port: int, stop: threading.Event, visible=None,
                     extra: dict | None = None, port: int = ANNOUNCE_PORT,
                     interval: float = ANNOUNCE_INTERVAL, interface: str | None = None,
                     address: str | None = None) -> None:
    """Tell every chosen network that this server exists, until told to stop.

    The interface list is read again every few rounds, so a laptop that joins
    a Wi-Fi network after the server started begins announcing there too.
    """
    payload = announcement(server_name, control_port, extra)
    rounds = 0
    targets: list[tuple[str, list[str]]] = []

    def send(message: bytes) -> None:
        for source, destinations in targets:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
                try: sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(source))
                except OSError: pass
                _pin_to_interface(sock, interface)
                sock.bind((source, 0))
            except OSError:
                continue
            try:
                for destination in destinations:
                    try: sock.sendto(message, (destination, port))
                    except OSError: continue
            finally:
                sock.close()

    while not stop.is_set():
        if rounds % 5 == 0: targets = _announce_targets(visible, interface, address)
        rounds += 1
        send(payload)
        stop.wait(interval)
    # A stopped (or renamed, or moved) server says so, rather than lingering
    # on everyone's Join screen until it is noticed to be quiet.
    if targets: send(announcement(server_name, control_port, extra, kind=GOODBYE_MESSAGE))


def listen_for_announcements(on_server, stop: threading.Event, port: int = ANNOUNCE_PORT) -> None:
    """Call `on_server(item)` for every announcement heard, until stopped.

    Joins the multicast group on every local interface, because a membership
    on the default interface alone never hears a group on the Wi-Fi when the
    default route is a cable.
    """
    from core.system.network import local_interfaces

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try: sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError: pass
    try:
        sock.bind(("", port))
    except OSError:
        sock.close(); return
    try: interfaces = local_interfaces()
    except Exception: interfaces = []
    joined = False
    for item in interfaces:
        try:
            membership = socket.inet_aton(ANNOUNCE_GROUP) + socket.inet_aton(item["address"])
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
            joined = True
        except (OSError, KeyError):
            continue
    if not joined:
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                            socket.inet_aton(ANNOUNCE_GROUP) + socket.inet_aton("0.0.0.0"))
        except OSError:
            pass
    sock.settimeout(0.5)
    traced = _want_arrival_interface(sock)
    try:
        while not stop.is_set():
            try: data, address, arrived = _receive(sock, 4096, traced)
            except socket.timeout: continue
            except OSError: continue
            item = parse_announcement(data, address[0])
            if item is not None:
                # Which of this laptop's interfaces heard it: "seen on the LAN
                # cable" is how two listings of one server are told apart.
                from core.system.network import interface_name
                seen_on = interface_name(arrived)
                if seen_on: item["seen_on"] = seen_on
                try: on_server(item)
                except Exception: pass
    finally:
        sock.close()


def parse_announcement(data: bytes, source: str) -> dict | None:
    try:
        item = json.loads(data)
        if not isinstance(item, dict) or item.get("kind") not in (ANNOUNCE_MESSAGE, GOODBYE_MESSAGE): return None
        port = int(item["control_port"])
        if not 0 < port < 65536: return None
    except (ValueError, KeyError, TypeError):
        return None
    clean = {key: item[key][:80] for key in ("name", "visibility", "network_title", "public_address", "server_id",
                                              "host_name", "locked", "approval", "bound_address", "interface")
             if isinstance(item.get(key), str)}
    clean["name"] = str(clean.get("name") or "Stratus Server")[:80]
    clean.update({"protocol": 1, "control_port": port, "host": source, "found_by": "announcement"})
    if item.get("kind") == GOODBYE_MESSAGE: clean["gone"] = True
    return clean


# ------------------------------------------------------------ what is listed
#
# A Join screen used to keep every server it had ever heard for as long as it
# was open, keyed by address, and the first name heard for an address stuck.
# A stopped server, or one renamed since, stayed on the list. This keeps only
# what is still answering, once per server.

# Announcements arrive every ANNOUNCE_INTERVAL seconds and the Join screen
# re-asks the servers it knows every few seconds, so a live server is always
# refreshed well inside this; a stopped one is gone within it.
SEEN_TTL = 8.0


def server_key(item: dict) -> str:
    """One key per server: its id when it sends one, else its address."""
    identifier = str(item.get("server_id") or "").strip()
    if identifier: return "id:" + identifier
    return f"at:{item.get('host')}:{item.get('control_port')}"


class ServerList:
    """Servers heard recently, one entry per server, oldest dropped. Thread-safe."""

    def __init__(self, ttl: float = SEEN_TTL):
        self.ttl = ttl
        self.lock = threading.Lock()
        self.entries: dict[str, dict] = {}

    def note(self, item: dict, now: float | None = None) -> bool:
        """Record one answer or announcement. True when what is listed changed."""
        now = time.monotonic() if now is None else now
        try: port = int(item["control_port"]); host = str(item["host"])
        except (KeyError, TypeError, ValueError): return False
        if item.get("gone"): return self.forget(item)
        key = server_key(item)
        with self.lock:
            # Older servers send no id; once the same address answers with an
            # id, the address-keyed entry is the same server and goes.
            address_key = f"at:{host}:{port}"
            changed = key != address_key and self.entries.pop(address_key, None) is not None
            before = self.entries.get(key)
            entry = dict(item, host=host, control_port=port, seen=now)
            if before and before.get("host") != host and now - before.get("seen", 0) < self.ttl:
                # Heard two ways (two interfaces): it is listed once, by the
                # address and interface the server is really bound to.
                bound = item.get("bound_address") or before.get("bound_address")
                if host != bound:
                    entry["host"] = before["host"]
                    if before.get("seen_on"): entry["seen_on"] = before["seen_on"]
                    else: entry.pop("seen_on", None)
            entry.pop("gone", None)
            self.entries[key] = entry
            if before is None: return True
            visible = ("name", "host", "network_title", "locked", "approval", "host_name", "seen_on")
            return changed or any(before.get(field) != entry.get(field) for field in visible)

    def forget(self, item: dict) -> bool:
        with self.lock:
            removed = False
            for key in {server_key(item), f"at:{item.get('host')}:{item.get('control_port')}"}:
                removed = self.entries.pop(key, None) is not None or removed
            return removed

    def prune(self, now: float | None = None) -> bool:
        """Drop servers not heard from within the time limit. True when any went."""
        now = time.monotonic() if now is None else now
        with self.lock:
            stale = [key for key, entry in self.entries.items() if now - entry.get("seen", 0) > self.ttl]
            for key in stale: del self.entries[key]
            return bool(stale)

    def current(self, now: float | None = None) -> list[dict]:
        self.prune(now)
        with self.lock:
            return sorted((dict(entry) for entry in self.entries.values()),
                          key=lambda entry: (str(entry.get("name", "")).lower(), entry["host"], entry["control_port"]))

    def addresses(self) -> list[str]:
        with self.lock: return sorted({entry["host"] for entry in self.entries.values()})


def _probe_targets(discovery_port: int) -> list[tuple[str | None, list[str]]]:
    """Where to send from, and where to send to.

    Each entry is one local address to send from, paired with the broadcast
    addresses worth trying from it. Binding the socket to a specific local
    address is what forces the packet onto that interface rather than whichever
    one the default route prefers.
    """
    from core.system.network import local_interfaces

    targets: list[tuple[str | None, list[str]]] = []
    try:
        interfaces = local_interfaces()
    except Exception:
        interfaces = []

    for item in interfaces:
        destinations = []
        if item.get("broadcast"): destinations.append(item["broadcast"])
        destinations.append("255.255.255.255")
        targets.append((item["address"], destinations))

    # A machine whose interfaces could not be read still gets the default route.
    if not targets:
        targets.append((None, ["255.255.255.255"]))
    return targets


def discover(discovery_port: int = 5051, timeout: float = DEFAULT_TIMEOUT) -> list[dict]:
    """Every server that answers, keyed by address and control port."""
    results: dict[tuple[str, int], dict] = {}
    sockets: list[socket.socket] = []
    plan: list[tuple[socket.socket, list[str]]] = []
    seen_on: dict[int, str] = {}
    try:
        from core.system.network import local_interfaces
        names = {item["address"]: item.get("interface", "") for item in local_interfaces()}
    except Exception:
        names = {}

    for source, destinations in _probe_targets(discovery_port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((source or "", 0))
            sock.setblocking(False)
        except OSError:
            # An interface can disappear between being listed and being used.
            continue
        sockets.append(sock)
        plan.append((sock, destinations))
        if source and names.get(source): seen_on[sock.fileno()] = names[source]

    if not sockets: return []

    deadline = time.monotonic() + timeout
    next_probe = 0.0
    try:
        while time.monotonic() < deadline:
            now = time.monotonic()
            if now >= next_probe:
                for sock, destinations in plan:
                    for destination in destinations:
                        try: sock.sendto(DISCOVERY_MESSAGE, (destination, discovery_port))
                        except OSError: continue      # no route this way; try the rest
                next_probe = now + PROBE_INTERVAL

            remaining = min(next_probe, deadline) - time.monotonic()
            if remaining <= 0: continue
            readable, _, _ = select.select(sockets, [], [], remaining)
            for sock in readable:
                try: data, address = sock.recvfrom(4096)
                except OSError: continue
                try:
                    item = json.loads(data)
                    item["host"] = address[0]
                    if seen_on.get(sock.fileno()): item.setdefault("seen_on", seen_on[sock.fileno()])
                    results[(address[0], int(item["control_port"]))] = item
                except (ValueError, KeyError, TypeError):
                    continue
    finally:
        for sock in sockets:
            try: sock.close()
            except OSError: pass

    return list(results.values())


def reachable(host: str, port: int, timeout: float = 1.0) -> bool:
    """Whether a TCP connection to a control server can be opened.

    Discovery uses UDP broadcast, which a hotspot may block while still passing
    ordinary traffic. When someone types an address by hand this answers the
    question discovery could not.
    """
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except (OSError, ValueError):
        return False


def candidate_addresses(deep: bool = True, extra: list[str] | None = None) -> list[str]:
    """Every address worth probing one by one.

    The networks this machine is on come first, because a server is most often
    on one of them. `deep` adds the ranges a shared connection typically hands
    out, which is what finds a server on a network this machine is not itself a
    member of but can still route to.

    Broadcast and network addresses are skipped — no host answers on those —
    and so is this machine's own address.
    """
    import ipaddress

    from core.system.network import local_interfaces

    try: interfaces = local_interfaces()
    except Exception: interfaces = []

    mine = {item.get("address") for item in interfaces if item.get("address")}
    networks: list[ipaddress.IPv4Network] = []
    seen_networks: set[str] = set()

    def add_network(text: str) -> None:
        try: network = ipaddress.ip_network(text, strict=False)
        except ValueError: return
        if network.num_addresses > MAX_NETWORK_SIZE: return
        if str(network) in seen_networks: return
        seen_networks.add(str(network))
        networks.append(network)

    for item in interfaces:
        # An interface record may be missing its network, in which case one is
        # derived from the address and prefix rather than the whole search
        # failing over a single odd entry.
        text = item.get("network") or ""
        if not text and item.get("address"):
            text = f"{item['address']}/{item.get('prefix', 24)}"
        if text: add_network(text)
    if deep:
        for text in COMMON_RANGES:
            add_network(text)

    addresses: list[str] = []
    chosen: set[str] = set()

    def take(value: str) -> bool:
        """Add one address. Returns False once the cap is reached."""
        if value in mine or value in chosen: return True
        chosen.add(value)
        addresses.append(value)
        return len(addresses) < MAX_SWEEP_ADDRESSES

    for value in extra or []:
        if value and not take(value): return addresses

    for network in networks:
        for host in network.hosts():
            if not take(str(host)): return addresses
    return addresses


def own_addresses() -> list[str]:
    """This laptop's own IPv4 addresses (not loopback), to probe for its own servers."""
    from core.system.network import local_interfaces
    try: interfaces = local_interfaces()
    except Exception: return []
    found: list[str] = []
    for item in interfaces:
        address = str(item.get("address") or "")
        if _is_ipv4(address) and not address.startswith("127.") and address not in found: found.append(address)
    return found


def discover_here(discovery_port: int = 5051, timeout: float = 0.8) -> list[dict]:
    """Servers running on this laptop, asked one unicast packet per own address.

    Unicast to one's own address always arrives (it goes over loopback), which
    broadcast to one's own network does not on every machine.
    """
    addresses = own_addresses()
    if not addresses: return []
    found = sweep(addresses, discovery_port, timeout)
    for item in found.values(): item["found_by"] = "this laptop"
    return list(found.values())


def neighbours() -> list[str]:
    """Machines this one has already exchanged packets with.

    The kernel keeps them in its neighbour table, so they are known to be
    present and are worth probing before anything else. On a busy network this
    finds the answer long before a full sweep would.
    """
    import subprocess

    try:
        result = subprocess.run(["ip", "-4", "neigh", "show"],
                                capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.SubprocessError):
        return []
    found = []
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if not parts: continue
        if "FAILED" in line or "INCOMPLETE" in line: continue
        found.append(parts[0])
    return found


def _is_ipv4(address) -> bool:
    try: return isinstance(ipaddress.ip_address(str(address)), ipaddress.IPv4Address)
    except ValueError: return False


def sweep(addresses: list[str], discovery_port: int, timeout: float,
          results: dict | None = None) -> dict:
    """Probe each address directly and collect whatever answers.

    Unicast, so the operating system routes each packet by its destination and
    no interface juggling is needed. Probes go out in bursts with a short pause
    between them: firing fifteen hundred datagrams at once makes a phone drop
    most of them, which would defeat the entire point.
    """
    found = results if results is not None else {}
    if not addresses: return found

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    deadline = time.monotonic() + timeout
    burst = 120

    def collect() -> None:
        while True:
            readable, _, _ = select.select([sock], [], [], 0)
            if not readable: return
            try: data, address = sock.recvfrom(4096)
            except OSError: return
            try:
                item = json.loads(data)
                item["host"] = address[0]
                item["found_by"] = "direct"
                found[(address[0], int(item["control_port"]))] = item
            except (ValueError, KeyError, TypeError):
                continue

    try:
        for start in range(0, len(addresses), burst):
            if time.monotonic() >= deadline: break
            for address in addresses[start:start + burst]:
                # An empty or malformed address must not be probed: sendto("")
                # means "this machine", which made a sweep of garbage report
                # whatever server happened to run here.
                if not _is_ipv4(address): continue
                try: sock.sendto(DISCOVERY_MESSAGE, (address, discovery_port))
                except OSError: continue
            time.sleep(0.05)
            collect()

        # Keep listening after the last burst: a reply is always slower than
        # the send that provoked it.
        while time.monotonic() < deadline:
            readable, _, _ = select.select([sock], [], [], 0.1)
            if readable: collect()
    finally:
        sock.close()
    return found


def discover_everywhere(discovery_port: int = 5051, timeout: float = 4.0,
                        deep: bool = True, extra: list[str] | None = None) -> list[dict]:
    """Find servers whether or not they are on this machine's own network.

    Broadcast first, because it is instant and costs one packet. Then every
    address individually, which is what works when the network refuses to carry
    a broadcast — the usual reason two people on one phone hotspot cannot see
    each other.
    """
    results: dict[tuple[str, int], dict] = {}
    for item in discover(discovery_port, timeout=min(timeout / 3, 1.2)):
        item.setdefault("found_by", "broadcast")
        results[(item["host"], int(item["control_port"]))] = item

    known = neighbours()
    # This laptop's own addresses are asked directly, first. A server running
    # here is otherwise found only if the kernel loops its own broadcast and
    # multicast back, and on some machines (a VMware guest on a bridged
    # adapter, for one) it does not: the host's own server was then missing
    # from its own Join screen while every other laptop listed it.
    addresses = own_addresses() + candidate_addresses(deep=deep, extra=(extra or []) + known)
    remaining = max(timeout - min(timeout / 3, 1.2), 1.0)
    sweep(addresses, discovery_port, remaining, results)
    return list(results.values())
