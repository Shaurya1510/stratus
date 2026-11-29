"""The door in front of every hosted project.

A project listens on this laptop only (127.0.0.1, on an internal port). Members
reach it through this proxy, on the project's public port, and the proxy lets a
request through only for someone the project's owner chose:

1. In Stratus, Apps → Open asks the server for a link (`app_link`). The server
   checks the person may see the project and hands out a one-time ticket that
   expires within a minute.
2. The browser opens http://<host>:<port>/__stratus/enter?t=<ticket>. The proxy
   swaps the ticket for a cookie that names this person for this project, and
   sends the browser on to the project's home page.
3. Every request after that carries the cookie. Each one is checked against the
   project's current access, so a change by the owner applies at once, and is
   then passed to the project on a connection of its own.

Nothing here ever reads or serves the project's files: members only reach what
the running app answers.
"""
from __future__ import annotations

import secrets
import socket
import threading
import time
from urllib.parse import parse_qs, urlsplit

TICKET_SECONDS = 60.0
SESSION_SECONDS = 12 * 3600.0
MAX_HEAD = 64 * 1024
ENTER_PATH = "/__stratus/enter"


def cookie_name(deployment_id: str) -> str:
    # Browsers share cookies between the ports of one host, so each project
    # has its own name.
    return f"stratus_{deployment_id}"


def page(status: str, title: str, text: str, extra_headers: str = "") -> bytes:
    body = (f"<!doctype html><meta charset=utf-8><title>{title}</title>"
            f"<body style='font-family:sans-serif;max-width:36em;margin:4em auto'>"
            f"<h2>{title}</h2><p>{text}</p></body>").encode()
    return (f"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {len(body)}\r\n"
            f"Cache-Control: no-store\r\nConnection: close\r\n{extra_headers}\r\n").encode() + body


def read_head(connection: socket.socket) -> tuple[bytes, bytes]:
    """The request line and headers, and whatever of the body arrived with them."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = connection.recv(8192)
        if not chunk: break
        data += chunk
        if len(data) > MAX_HEAD: raise ValueError("request head too large")
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest


def parse_cookies(lines: list[str]) -> dict[str, str]:
    found = {}
    for line in lines:
        name, _, value = line.partition(":")
        if name.strip().lower() != "cookie": continue
        for part in value.split(";"):
            key, _, item = part.strip().partition("=")
            if key: found[key] = item
    return found


def rewrite_head(head: bytes, deployment_id: str) -> bytes:
    """Ask the project to close after one answer, and keep the proxy's cookie from it."""
    lines = head.decode("latin-1").split("\r\n")
    out = [lines[0]]
    mine = cookie_name(deployment_id)
    for line in lines[1:]:
        name, _, value = line.partition(":")
        lowered = name.strip().lower()
        if lowered in {"connection", "keep-alive", "proxy-connection"}: continue
        if lowered == "cookie":
            kept = [part.strip() for part in value.split(";") if part.strip() and not part.strip().startswith(mine + "=")]
            if not kept: continue
            line = "Cookie: " + "; ".join(kept)
        out.append(line)
    out.append("Connection: close")
    return ("\r\n".join(out) + "\r\n\r\n").encode("latin-1")


def pipe(source: socket.socket, target: socket.socket) -> None:
    try:
        while True:
            chunk = source.recv(65536)
            if not chunk: break
            target.sendall(chunk)
    except OSError:
        pass
    finally:
        try: target.shutdown(socket.SHUT_WR)
        except OSError: pass


class AppProxy:
    """One listener per running project, all checking access the same way.

    `allowed(device_id, deployment_id)` is asked on every request, so access
    always follows the project's current setting and membership.
    """

    def __init__(self, allowed, bind: str = "0.0.0.0"):
        self.allowed = allowed
        self.bind = bind
        self.lock = threading.Lock()
        self.listeners: dict[str, tuple[socket.socket, int, int]] = {}   # id -> (socket, public, internal)
        self.tickets: dict[str, tuple[str, str, float]] = {}             # ticket -> (device, deployment, expiry)
        self.sessions: dict[str, tuple[str, str, float]] = {}            # cookie -> (device, deployment, expiry)

    # ---------------------------------------------------------------- tickets

    def ticket(self, device_id: str, deployment_id: str) -> str:
        value = secrets.token_urlsafe(24)
        now = time.monotonic()
        with self.lock:
            self.tickets = {key: item for key, item in self.tickets.items() if item[2] > now}
            self.tickets[value] = (device_id, deployment_id, now + TICKET_SECONDS)
        return value

    def redeem(self, ticket: str, deployment_id: str) -> str | None:
        """Swap a fresh ticket for a session cookie value; None if it is unknown, used or old."""
        with self.lock:
            found = self.tickets.pop(ticket, None)
            if not found or found[1] != deployment_id or found[2] < time.monotonic(): return None
            value = secrets.token_urlsafe(32)
            self.sessions[value] = (found[0], deployment_id, time.monotonic() + SESSION_SECONDS)
            return value

    def who(self, cookie: str, deployment_id: str) -> str | None:
        with self.lock:
            found = self.sessions.get(cookie)
        if not found or found[1] != deployment_id or found[2] < time.monotonic(): return None
        return found[0]

    # -------------------------------------------------------------- listeners

    def ensure(self, deployment_id: str, public_port: int, internal_port: int) -> None:
        """Listen on the project's public port and forward to its internal one."""
        with self.lock:
            current = self.listeners.get(deployment_id)
            if current and current[1] == public_port and current[2] == internal_port: return
        self.close(deployment_id)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self.bind, int(public_port)))
        listener.listen(64)
        with self.lock:
            self.listeners[deployment_id] = (listener, int(public_port), int(internal_port))
        threading.Thread(target=self.accept_forever, args=(listener, deployment_id), daemon=True,
                         name=f"proxy-{deployment_id}").start()

    def close(self, deployment_id: str) -> None:
        with self.lock:
            found = self.listeners.pop(deployment_id, None)
        if found:
            try: found[0].close()
            except OSError: pass

    def close_all(self) -> None:
        for deployment_id in list(self.listeners): self.close(deployment_id)

    def internal_port(self, deployment_id: str) -> int | None:
        with self.lock:
            found = self.listeners.get(deployment_id)
        return found[2] if found else None

    def accept_forever(self, listener: socket.socket, deployment_id: str) -> None:
        while True:
            try: connection, _ = listener.accept()
            except OSError: return
            threading.Thread(target=self.serve, args=(connection, deployment_id), daemon=True).start()

    # ----------------------------------------------------------------- serving

    def serve(self, connection: socket.socket, deployment_id: str) -> None:
        connection.settimeout(30)
        try:
            try: head, rest = read_head(connection)
            except (OSError, ValueError): return
            if not head: return
            lines = head.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) < 3: connection.sendall(page("400 Bad Request", "Bad request", "")); return
            target = urlsplit(parts[1])
            if target.path == ENTER_PATH:
                ticket = (parse_qs(target.query).get("t") or [""])[0]
                cookie = self.redeem(ticket, deployment_id)
                if not cookie:
                    connection.sendall(page("403 Forbidden", "This link has expired",
                                            "Open the project again from Stratus: Apps → Open.")); return
                connection.sendall(
                    f"HTTP/1.1 302 Found\r\nLocation: /\r\nCache-Control: no-store\r\nContent-Length: 0\r\n"
                    f"Set-Cookie: {cookie_name(deployment_id)}={cookie}; Path=/; HttpOnly; SameSite=Lax\r\n"
                    f"Connection: close\r\n\r\n".encode())
                return
            device = self.who(parse_cookies(lines[1:]).get(cookie_name(deployment_id), ""), deployment_id)
            if not device:
                connection.sendall(page("401 Unauthorized", "Open this project from Stratus",
                                        "Projects on this server are opened from Stratus (Apps → Open), "
                                        "so only the people their owner chose can use them.")); return
            try: permitted = bool(self.allowed(device, deployment_id))
            except Exception: permitted = False
            if not permitted:
                connection.sendall(page("403 Forbidden", "No access",
                                        "The owner of this project has not shared it with you.")); return
            internal = self.internal_port(deployment_id)
            if not internal:
                connection.sendall(page("503 Service Unavailable", "Not running", "This project is not running.")); return
            try: upstream = socket.create_connection(("127.0.0.1", internal), timeout=10)
            except OSError:
                connection.sendall(page("502 Bad Gateway", "Not answering", "The project is not answering right now.")); return
            with upstream:
                upstream.settimeout(None); connection.settimeout(None)
                upstream.sendall(rewrite_head(head, deployment_id) + rest)
                back = threading.Thread(target=pipe, args=(upstream, connection), daemon=True)
                back.start()
                pipe(connection, upstream)
                back.join()
        except OSError:
            pass
        finally:
            try: connection.close()
            except OSError: pass
