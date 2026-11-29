from __future__ import annotations

import argparse
import base64
import secrets
import shutil
import hashlib
import socket
import socketserver
import sys
import tempfile
import threading
import time
import tarfile
import uuid
from pathlib import Path

from core.platform.database import Database
from core.system.deployment import DeploymentManager
from core.platform.protocol import receive_message, send_message
from core.system.discovery import announce_forever, serve_discovery
from core.system.network import lan_address
from core.platform import platform_api
from core.system.storage import validate_server_storage


# Sent to a device the host has not accepted yet. The client recognises this
# exact text and keeps asking, instead of reporting a failure.
WAITING_FOR_HOST = "waiting for the host to accept this device"
# Sent to a device the host kicked. It may ask again by joining afresh, which
# sends "hello"; its old session, still polling, is refused instead.
KICKED = "the host removed you from this server; join again to ask to come back"


class ControlHandler(socketserver.BaseRequestHandler):
    """One connection, many requests.

    Terminal clients poll Chat and Drive constantly. Opening a fresh TCP
    connection, re-authenticating and re-registering the device for every
    single poll dominated the response time, so a connection now stays open
    and serves framed requests until the client closes it or goes idle.
    """

    IDLE_TIMEOUT = 300.0
    DEVICE_TOUCH_SECONDS = 30.0

    def setup(self) -> None:
        self.request.settimeout(self.IDLE_TIMEOUT)
        # Checked before anything is read from the socket, so a client outside
        # the permitted range never reaches authentication and cannot probe the
        # join token at all.
        self.permitted = self.address_permitted()
        try: self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError: pass
        self.device: dict | None = None
        self.device_touched = 0.0
        self.epoch = getattr(self.server, "network_epoch", 0)

    def address_permitted(self) -> bool:
        from core.system.network import address_allowed, parse_networks
        # The visibility the host chose when starting the server comes first:
        # a server limited to one Wi-Fi network refuses every other network,
        # whatever the stored policy says.
        visible = getattr(self.server, "visible_networks", None)
        if visible and not address_allowed(self.client_address[0], visible):
            return self.refused("it is not on the server's network")
        if not self.arrived_on_chosen_interface():
            return self.refused("it did not arrive on the server's interface")
        try:
            configured = self.server.manager.database.get_policy().get("allowed_networks") or []
            if not configured: return True
            if address_allowed(self.client_address[0], parse_networks(configured)): return True
            return self.refused("the host's allowed networks do not include it")
        except Exception:
            # A broken restriction must not brick the server; fail open and let
            # the token remain the barrier.
            return True

    def refused(self, reason: str) -> bool:
        """Log a refused connection (the client is told too), and return False."""
        print(f"Refused a connection from {self.client_address[0]}: {reason}", flush=True)
        return False

    def arrived_on_chosen_interface(self) -> bool:
        """A server the host put on one interface takes connections from that interface alone.

        Two checks, because two interfaces can share one network (the Wi-Fi
        and a LAN cable to the same router): the connection must be addressed
        to that interface's own address, and the kernel must know the device it
        came from on that interface. Someone only on the Wi-Fi can do neither.
        Loopback stays allowed: it is the host's own tools on this laptop.
        """
        visibility = getattr(self.server, "visibility", None) or {}
        if visibility.get("mode") != "network" or not visibility.get("address"): return True
        peer = str(self.client_address[0]).removeprefix("::ffff:")
        if peer.startswith("127.") or peer == "::1": return True
        try: local = str(self.request.getsockname()[0]).removeprefix("::ffff:")
        except (OSError, AttributeError, IndexError): local = ""
        if local and local != visibility["address"]: return False
        interface = visibility.get("interface")
        if interface:
            from core.system.network import neighbour_devices
            seen_on = neighbour_devices(peer)
            if seen_on and interface not in seen_on: return False
        return True

    def handle(self) -> None:
        if not self.permitted:
            # The client's opening frame is read and discarded before replying.
            # Closing a socket that still holds unread data makes the kernel
            # send RST rather than FIN, which throws away the queued reply and
            # leaves the user staring at a connection error instead of being
            # told why they were refused. Nothing in the frame is examined, so
            # the join token is still never checked.
            try: receive_message(self.request)
            except (ConnectionError, OSError, ValueError): pass
            self.reply({"ok": False, "error": "this device is not permitted to join from its network address"})
            try: self.request.shutdown(socket.SHUT_WR)
            except OSError: pass
            return
        while True:
            try: request = receive_message(self.request)
            except (ConnectionError, OSError, ValueError): return
            try:
                reply = {"ok": True, "data": self.dispatch(request)}
                # Anything that changed what someone else sees (a file, a
                # project request, a friend request, a group...) wakes every
                # waiting member at once, not only chat messages. Without this
                # the other members saw a new upload or the host a new project
                # request only after leaving and joining again.
                if request.get("action") not in self.READ_ONLY: self.server.chat_changed()
            except PermissionError as exc:
                self.reply({"ok": False, "error": str(exc)}); return
            except Exception as exc:
                reply = {"ok": False, "error": str(exc)}
            if not self.reply(reply): return

    def reply(self, payload: dict) -> bool:
        try: send_message(self.request, payload); return True
        except (OSError, ValueError): return False

    def authenticate(self, request: dict) -> dict:
        # Compared in constant time so the reply latency cannot be used to
        # recover the token one character at a time.
        if not secrets.compare_digest(str(request.get("token") or ""), self.server.token):
            raise PermissionError("authentication failed")
        supplied = dict(request.get("device") or {})
        supplied.pop("_host", None)
        kicked = getattr(self.server, "kicked", set())
        if supplied.get("id") in kicked:
            if request.get("action") != "hello": raise PermissionError(KICKED)
            kicked.discard(supplied.get("id")); self.device = None
        # Only the host may join past a full server; decided here, never by the client.
        if self.is_host(supplied): supplied["_host"] = True
        now = time.monotonic()
        cached = self.device is not None and self.device["id"] == supplied.get("id")
        if not cached or now - self.device_touched > self.DEVICE_TOUCH_SECONDS or not self.device.get("approved", 1):
            # The host never waits for their own approval.
            needs_approval = bool(getattr(self.server, "approve_joins", False)) and not self.is_host(supplied)
            self.device = self.server.manager.database.register_device(supplied, needs_approval=needs_approval)
            self.device_touched = now
            if self.device.pop("new", False): self.server.chat_changed()
        if self.device["blocked"]: raise PermissionError("this device has been blocked by the host")
        if not self.device.get("approved", 1):
            if not self.is_host(self.device): raise PermissionError(WAITING_FOR_HOST)
            # The host can never be left waiting at their own door, even if an
            # earlier run recorded their device before it was the host's.
            self.server.manager.database.decide_join(self.device["id"], True)
            self.device = dict(self.device, approved=1)
        return self.device

    # Answers that only read are safe to repeat, so they are not remembered.
    READ_ONLY = {"ping", "hello", "whoami", "server_info", "policy", "recipients", "devices", "apps", "list",
                 "chat_wait", "chat_messages", "conversations", "chat_overview", "drive_list", "drive_get",
                 "groups", "group_recipients", "friends", "join_requests", "deployment_requests", "review_deployment",
                 "my_usage", "members_usage", "my_requests", "server_settings", "host_info", "app_usage",
                 "logs", "status", "app_link"}

    def dispatch(self, request: dict):
        request_id = str(request.get("request_id") or "")
        if not request_id or request.get("action") in self.READ_ONLY:
            return self.dispatch_once(request)
        # The same request arriving twice (a retry after the network dropped
        # before the answer got back) is answered from memory, not run again.
        device = self.authenticate(request)              # replays are only ever shown to their sender
        key = (device["id"], request_id)
        entry, first = self.server.remember_request(key)
        if not first:
            entry["done"].wait(timeout=120)
            if "result" in entry: return entry["result"]
            if "error" in entry: raise entry["error"]
        try:
            entry["result"] = self.dispatch_once(request)
            return entry["result"]
        except Exception as error:
            entry["error"] = error
            self.server.forget_request(key)        # a failed request may be tried again for real
            raise
        finally:
            entry["done"].set()

    def dispatch_once(self, request: dict):
        database = self.server.manager.database
        if getattr(self.server, "network_epoch", 0) != self.epoch:
            # The host moved the server to another network since this
            # connection opened: only addresses on the new network stay.
            self.epoch = self.server.network_epoch
            if not self.address_permitted():
                title = self.server.visibility.get("title") or self.server.visibility.get("network", "another network")
                raise PermissionError(f"the host moved this server to {title}; join it from that network")
        device = self.authenticate(request)
        action, owner = request.get("action"), device["id"]
        is_admin = self.is_host(device)
        if action == "ping": return {"pong": True, "server": self.server.server_name}
        if action in {"hello", "whoami"}:
            return {"id": owner, "display_name": device.get("display_name"), "is_admin": is_admin,
                    "server": self.server.server_name, "move": self.server.move_notice(),
                    "stopping": self.server.stopping_reason}
        if action in {"server_settings", "update_server", "schedule_move", "cancel_move", "move_now", "stop_server"}:
            if not is_admin: raise ValueError("only the host can change the server")
            if action == "server_settings": return self.server.settings()
            if action == "update_server": return self.server.apply_settings(request.get("changes") or {})
            if action == "schedule_move":
                minutes = float(request.get("minutes", 0) or 0)
                if not 0 <= minutes <= 60: raise ValueError("the notice period must be between 0 and 60 minutes")
                return self.server.schedule_move(request.get("visibility") or {}, minutes * 60)
            if action == "cancel_move": self.server.cancel_move(); return self.server.settings()
            if action == "move_now": self.server.move_now(); return self.server.settings()
            self.server.stop_with_reason("The server was stopped by the host", grace=3.0)
            return {"status": "STOPPING"}
        if action == "host_info":
            if not is_admin: raise ValueError("host only")
            import os as _os, shutil as _shutil
            from core.system import linux as _linux
            disk = _shutil.disk_usage(self.server.upload_dir)
            return {"cpu_model": _linux.cpu_model(), "cpu_threads": _os.cpu_count() or 1,
                    **_linux.memory_status(), "disk_free_bytes": disk.free, "disk_total_bytes": disk.total}
        if action == "app_usage":
            if not is_admin: raise ValueError("host only")
            return self.server.manager.usage()
        if action in {"kick_member", "ban_member", "unban_member", "remove_member"}:
            if not is_admin: raise ValueError("only the host can manage members")
            target = str(request.get("device_id", ""))
            if target == owner: raise ValueError("you cannot remove yourself, you are the host")
            if action == "ban_member": result = database.ban_device(target, True)
            elif action == "unban_member": result = database.ban_device(target, False)
            elif action == "remove_member": result = database.remove_device(target)
            else: result = database.kick_device(target)
            # Their open session is cut off at its next request.
            if action != "unban_member": getattr(self.server, "kicked", set()).add(target)
            self.server.chat_changed()
            return result
        if action == "group_remove_member":
            result = database.remove_group_member(str(request["group_id"]), str(request["device_id"]), owner, is_admin)
            self.server.chat_changed(); return result
        if action == "group_add_member":
            result = database.add_group_member(str(request["group_id"]), str(request["device_id"]), owner)
            self.server.chat_changed(); return result
        if action == "my_usage": return database.storage_usage(owner)
        if action == "members_usage":
            if not is_admin: raise ValueError("host only")
            return database.all_storage_usage()
        if action == "my_requests":
            rows = database.requests_for(owner)
            for row in rows:
                if row.get("status") == "PENDING": row["prefetch"] = self.server.prefetch_status(row["id"])
            return rows
        if action == "all_requests":
            if not is_admin: raise ValueError("host only")
            return database.recent_requests()
        if action == "raise_memory":
            if not is_admin: raise ValueError("host only")
            return self.server.manager.raise_memory(str(request["id"]), int(request["memory_mb"]))
        if action == "remove_app":
            self.owned(request["id"], owner, is_admin)
            return self.server.manager.remove(request["id"])
        if action == "server_info":
            from core.system.network import join_code
            port = self.server.server_address[1]
            try: code = join_code(self.server.lan_address, port)
            except ValueError: code = ""
            return {"name": self.server.server_name, "address": self.server.lan_address,
                    "port": port, "join_code": code,
                    "visibility": getattr(self.server, "visibility", {"mode": "all"}),
                    "allowed_networks": database.get_policy().get("allowed_networks") or [],
                    "box_note": self.box_note() if is_admin else ""}
        if action == "list": return database.list_all() if is_admin else database.list(owner)
        if action == "deploy":
            raw = base64.b64decode(request["archive"], validate=True)
            if len(raw) > self.server.max_upload: raise ValueError("archive exceeds upload limit")
            database.validate_deployment_policy(owner, request.get("runtime", ""), len(raw), is_admin=is_admin)
            with tempfile.NamedTemporaryFile(dir=self.server.upload_dir, suffix=".tar.gz", delete=False) as archive:
                archive.write(raw); archive_path = Path(archive.name)
            try: plan = upload_plan(archive_path)
            except ValueError:
                archive_path.unlink(missing_ok=True); raise
            policy = database.get_policy()
            request_id = database.create_deployment_request(owner, request.get("app_name", "application"), request.get("runtime", ""), len(raw), str(archive_path))
            database.set_request_access(request_id, request.get("access") or {"mode": "public"})
            if not is_admin and policy["require_approval"]:
                database.request_stage(request_id, "PENDING")
                # Start downloading what it needs now, so it is ready when the host approves.
                self.server.start_prefetch(request_id, plan)
                return {"status": "PENDING_APPROVAL", "request_id": request_id,
                        "dependencies": (plan or {}).get("dependencies")}
            self.server.run_pipeline(database.deployment_request(request_id))
            return {"status": "QUEUED", "request_id": request_id}
        if action in {"start", "stop", "status"}:
            self.owned(request["id"], owner, is_admin)
            return getattr(self.server.manager, action)(request["id"])
        if action == "restart":
            self.owned(request["id"], owner, is_admin)
            self.server.manager.stop(request["id"]); return self.server.manager.start(request["id"])
        if action == "logs":
            item = self.owned(request["id"], owner, is_admin)
            log = Path(item["source_path"]).parent / "runtime.log"
            # Clamped: a negative count used to return everything but the
            # first lines (a slice from the front), a huge one the whole file.
            try: lines = max(1, min(int(request.get("lines", 200)), 5000))
            except (TypeError, ValueError): lines = 200
            return {"logs": "\n".join(log.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]) if log.exists() else ""}
        if action == "devices":
            host_device = getattr(self.server, "admin_device", "") or ""
            rows = database.list_devices()
            for row in rows: row["is_host"] = bool(host_device) and row["id"] == host_device
            return rows
        if action == "apps":
            from core.platform.database import access_of
            rows = database.list_all()
            for row in rows: row["access"] = access_of(row); row.pop("internal_port", None)
            if is_admin: return rows
            # Members see only the projects shared with them: what runs and
            # where to open it, never where it lives on the host's disk, the
            # exact command or process, or whom else it is shared with.
            private = ("source_path", "data_path", "start_command", "pid")
            visible = [row for row in rows if database.can_open(owner, row)]
            return [{key: (value if key != "access" or row.get("owner") == owner else {"mode": value["mode"]})
                     for key, value in row.items() if key not in private} for row in visible]
        if action == "app_link":
            # A one-time ticket the app's proxy swaps for a cookie; checked again on every request.
            item = database.get(str(request.get("id", "")))
            if not item or not database.can_open(owner, item, is_admin):
                raise ValueError("that project is not shared with you")
            proxy = getattr(self.server, "proxy", None)
            if proxy is None or item.get("owner") == "system":
                return {"port": item["port"], "path": "/"}
            if item.get("status") != "RUNNING": raise ValueError("that project is not running")
            from core.system.proxy import ENTER_PATH
            return {"port": item["port"], "path": f"{ENTER_PATH}?t={proxy.ticket(owner, item['id'])}"}
        if action == "set_access":
            item = database.get(str(request.get("id", "")))
            if not item: raise ValueError("deployment not found")
            if not is_admin and item["owner"] != owner:
                raise ValueError("only the project's owner can change who may open it")
            return {"id": item["id"], "access": database.set_access(item["id"], request.get("access"))}
        if action == "recipients": return database.encryption_recipients(request.get("device_ids"))
        if action == "chat_send":
            message_id = platform_api.send_message(database, request["conversation_id"], owner, request.get("payload") or {})
            self.server.chat_changed()
            return {"id": message_id}
        if action == "chat_wait":
            # Live chat without hammering the host: the client asks "has anything
            # changed since version N?" and the answer comes back the moment a
            # message is sent, or after the timeout if nothing happens.
            return {"version": self.server.wait_for_chat(int(request.get("since", -1)),
                                                         min(float(request.get("timeout", 10)), 25.0))}
        if action == "chat_messages":
            return platform_api.messages(database, request["conversation_id"], owner, int(request.get("after", 0)))
        if action == "conversations": return platform_api.conversation_catalogue(database, owner)
        if action == "chat_overview": return database.conversation_overview(owner)
        if action == "drive_upload":
            encoded = str((request.get("payload") or {}).get("ciphertext", ""))
            database.check_storage(owner, len(encoded) * 3 // 4)
            file_id = platform_api.store_file(database, owner, request.get("scope", "private"),
                                              request.get("encrypted_name") or {}, request.get("payload") or {}, request.get("id"))
            return {"id": file_id}
        if action == "drive_list": return database.encrypted_files(owner)
        if action == "drive_get":
            item = database.encrypted_file(request["id"], owner)
            if not item: raise ValueError("file not found")
            return item
        if action == "drive_rename":
            current = database.encrypted_file(request["id"], owner, with_content=False)
            if not current or current["owner_device_id"] != owner: raise ValueError("file not owned by this device")
            encrypted_name = request.get("encrypted_name") or {}
            if set(encrypted_name.get("envelopes", {})) != set(current["payload"].get("envelopes", {})): raise ValueError("rename recipients differ")
            database.rename_encrypted_file(request["id"], owner, encrypted_name); return {"status": "RENAMED"}
        if action == "drive_delete":
            database.delete_encrypted_file(request["id"], owner); return {"status": "DELETED"}
        if action == "group_create":
            group_id = "group-" + uuid.uuid4().hex[:16]
            # A blank or missing name (None) used to crash or make a nameless group.
            name = str(request.get("name") or "").strip() or "Group"
            return database.create_group(group_id, name, owner, request.get("members") or [])
        if action == "groups": return database.groups_for(owner)
        if action == "friends": return database.friends(owner)
        if action == "friend_request": return {"status": database.friend_request(owner, str(request.get("device_id", "")))}
        if action == "friend_respond":
            return {"status": database.friend_respond(owner, str(request.get("device_id", "")), bool(request.get("accept")))}
        if action == "unfriend":
            database.unfriend(owner, str(request.get("device_id", ""))); return {"status": "REMOVED"}
        if action == "group_recipients":
            return database.encryption_recipients(database.group_member_ids(request["group_id"], owner))
        if action == "join_requests":
            if not is_admin: raise ValueError("host only")
            return database.join_requests()
        if action == "decide_join":
            if not is_admin: raise ValueError("host only")
            return database.decide_join(str(request.get("device_id", "")), bool(request.get("accept")))
        if action == "policy": return database.get_policy()
        if action == "set-policy":
            if not is_admin: raise ValueError("host policy can only be changed on the host computer")
            return database.update_policy(request.get("changes") or {})
        if action == "deployment_requests":
            if not is_admin: raise ValueError("host only")
            return database.pending_requests()
        if action == "review_deployment":
            if not is_admin: raise ValueError("host only")
            pending = database.deployment_request(int(request["request_id"]))
            if not pending: raise ValueError("pending request not found")
            from core.system.deployment import inspect_archive
            review = inspect_archive(Path(pending["archive_path"]))
            review["request"] = pending
            review["detected"], estimate = detected_plan(Path(pending["archive_path"]), with_estimate=True)
            from core.system.presets import project_room_mb
            from core.system.detect import fit_check
            review["estimate"] = estimate
            review["fit"] = fit_check(estimate or {}, int(database.get_policy().get("max_memory_mb", 256)),
                                      project_room_mb())
            review["notes"] = review_notes(Path(pending["archive_path"]))
            review["box_note"] = self.box_note()
            review["prefetch"] = self.server.prefetch_status(pending["id"])
            try: review["needs"] = (upload_plan(Path(pending["archive_path"])) or {}).get("dependencies") or {}
            except ValueError: review["needs"] = {}
            return review
        if action in {"approve_deployment", "deny_deployment"}:
            if not is_admin: raise ValueError("host only")
            pending = database.deployment_request(int(request["request_id"]))
            if not pending or pending["status"] != "PENDING": raise ValueError("pending request not found")
            archive_path = Path(pending["archive_path"])
            if action == "deny_deployment":
                database.decide_request(pending["id"], "DENIED", str(request.get("reason") or "")[:500])
                archive_path.unlink(missing_ok=True)
                self.server.drop_prefetch(pending["id"])          # delete what was downloaded for it
                return {"status": "DENIED"}
            memory_mb = int(request.get("memory_mb") or 0)
            if not memory_mb:
                # A project too big for this laptop is never started, whatever screen sent the approval.
                from core.system.presets import project_room_mb
                from core.system.detect import fit_check
                estimate = detected_plan(archive_path, with_estimate=True)[1] or {}
                fit = fit_check(estimate, int(database.get_policy().get("max_memory_mb", 256)),
                                project_room_mb())
                if fit["verdict"] == "too_big": raise ValueError(fit["text"] + "; deny it with that reason")
            if memory_mb:
                from core.system.presets import project_room_mb
                from core.system.presets import project_room_mb
                free = project_room_mb()
                if free and memory_mb > free:
                    raise ValueError(f"Too big for this laptop: needs ~{memory_mb} MB, only {free} MB free for projects")
                database.set_request_memory(pending["id"], memory_mb)
                pending = database.deployment_request(pending["id"])
            self.server.run_pipeline(pending)
            return {"status": "QUEUED", "name": pending["app_name"]}
        raise ValueError("unsupported action")

    def box_note(self) -> str:
        """Empty when member projects are fully locked in; otherwise what is missing and how to fix it."""
        from core.system import sandbox
        manager = getattr(self.server, "manager", None)
        if manager is None: return ""
        current = manager.box()
        return "" if current == "full" else sandbox.describe_mode(current)

    def is_host(self, device: dict) -> bool:
        """Whether this connection is the person running the server.

        Two things must hold: the connection comes from this machine, and the
        device is the one the server was started by. The address alone is not
        enough, because every hosted application also runs on this machine and
        would otherwise be an administrator the moment it learned the token.
        """
        address = self.client_address[0]
        if address.startswith("::ffff:"): address = address[7:]
        # The laptop's own network addresses are this machine as much as
        # loopback is: a host who joined their own server from the Join screen
        # (by its Wi-Fi address) is still the host, and still sees the project
        # requests waiting for them. Nothing outside can send from these.
        own = set(getattr(self.server, "own_addresses", ()) or ())
        # A connection whose two ends share one address never left this
        # machine, whatever the list of addresses taken at start-up says (an
        # address can change, or be added, while the server runs).
        try: local = str(self.request.getsockname()[0]).removeprefix("::ffff:")
        except (OSError, AttributeError, IndexError): local = ""
        if address not in {"127.0.0.1", "::1"} and address not in own and address != local: return False
        expected = getattr(self.server, "admin_device", "") or ""
        # An older server started without an admin device keeps the previous
        # behaviour rather than locking its owner out of their own host.
        return not expected or device["id"] == expected

    def owned(self, deployment_id: str, owner: str, is_admin: bool) -> dict:
        item = self.server.manager.database.get(deployment_id)
        if not item: raise ValueError("deployment not found")
        if not is_admin and item["owner"] != owner:
            raise ValueError("only the device that deployed an application can control it")
        return item


class ThreadedServer(socketserver.ThreadingTCPServer):
    # SO_REUSEADDR lets a restart reuse the port while it is in TIME_WAIT.
    allow_reuse_address = True
    daemon_threads = True
    server_name = "Stratus Server"
    server_id = ""
    own_addresses: frozenset = frozenset()
    lan_address = "127.0.0.1"
    admin_device = ""
    visible_networks: list = []
    visibility: dict = {"mode": "all"}
    approve_joins = False

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.kicked: set[str] = set()
        self.build_lock = threading.Lock()
        self.chat_version = 0
        self.chat_condition = threading.Condition()
        # Network management: which network the server lives on can change
        # while it runs. Each change bumps network_epoch, and every open
        # connection re-checks that its address still belongs.
        self.network_epoch = 0
        self.settings_lock = threading.RLock()
        self.discovery_stop: threading.Event | None = None
        self.discovery_threads: list[threading.Thread] = []
        self.discovery_port = 5051
        self.pending_move: dict | None = None
        self.move_timer: threading.Timer | None = None
        self.storage_root: Path | None = None
        self.token_file: Path | None = None
        self.network_present = True
        self.network_lost_at = 0.0
        self.stopping_reason = ""
        from collections import OrderedDict
        self.recent_requests: "OrderedDict[tuple, dict]" = OrderedDict()
        self.prefetches: dict = {}
        self.recent_lock = threading.Lock()

    def run_pipeline(self, pending: dict) -> None:
        """Queued → Building → Starting → Health check → Running (or Failed), in the background.

        Building can take minutes, far longer than a request may wait, and
        only one project builds at a time so they do not fight over the CPU.
        Each stage and its timing is recorded for the member and the host.
        """
        database, manager = self.manager.database, self.manager
        archive_path = Path(pending["archive_path"])
        request_id = pending["id"]
        database.request_stage(request_id, "QUEUED")
        clock = {"at": time.monotonic()}

        def stage(name: str) -> None:
            now = time.monotonic()
            database.request_stage(request_id, name, now - clock["at"])
            clock["at"] = now
            self.chat_changed()

        def build() -> None:
            fetched = self.prefetches.pop(request_id, None)
            try:
                if fetched: fetched.wait()           # finish the downloads started while it waited for the host
                with self.build_lock:
                    manager.lan_address = self.lan_address
                    result = manager.deploy(pending["device_id"], archive_path, pending["app_name"], progress=stage,
                                            memory_mb=int(pending.get("memory_mb") or 0),
                                            prefetched=fetched.folder if fetched else None,
                                            access=pending.get("access"))
                database.request_stage(request_id, "RUNNING", time.monotonic() - clock["at"], note="",
                                       deployment_id=result.get("id"))
                print(f"Project {pending['app_name']} is running on port {result.get('port')}", flush=True)
            except Exception as exc:
                database.request_stage(request_id, "FAILED", time.monotonic() - clock["at"], note=str(exc)[:3000])
                print(f"Project {pending['app_name']} failed: {str(exc).splitlines()[0]}", flush=True)
            finally:
                archive_path.unlink(missing_ok=True)
                if fetched: shutil.rmtree(fetched.folder, ignore_errors=True)
                self.chat_changed()

        threading.Thread(target=build, daemon=True, name=f"build-{request_id}").start()

    # ------------------------------------------------------------ dependencies

    def staging_root(self) -> Path:
        return Path(self.manager.storage) / "staging"

    def start_prefetch(self, request_id: int, plan: dict | None) -> None:
        """Download a waiting project's packages in the background (nothing of it runs yet)."""
        from core.system.prefetch import Prefetch
        if not plan: return
        limit = int(self.manager.database.get_policy().get("max_data_mb", 1024) or 1024)
        self.prefetches[request_id] = Prefetch(self.staging_root() / str(request_id), plan.get("dependencies") or {},
                                               limit).start()

    def prefetch_status(self, request_id: int) -> dict:
        fetched = self.prefetches.get(request_id)
        return fetched.status() if fetched else {}

    def drop_prefetch(self, request_id: int) -> None:
        fetched = self.prefetches.pop(request_id, None)
        if fetched: fetched.cancel()

    def remember_request(self, key: tuple) -> tuple[dict, bool]:
        """(entry, True) the first time a request id is seen; (entry, False) for a repeat."""
        with self.recent_lock:
            if key in self.recent_requests: return self.recent_requests[key], False
            entry = {"done": threading.Event()}
            self.recent_requests[key] = entry
            while len(self.recent_requests) > 2000: self.recent_requests.popitem(last=False)
            return entry, True

    def forget_request(self, key: tuple) -> None:
        with self.recent_lock: self.recent_requests.pop(key, None)

    def check_network(self, interfaces: list[dict] | None = None) -> str:
        """Follow the laptop's network: dropouts, reconnections and a new address.

        Called every few seconds. When the server's network disappears (Wi-Fi
        dropped) the server keeps running and waits. When it comes back it
        announces itself again, and if the router handed out a new address the
        join code is updated and saved. Returns what happened, for the log.
        """
        from core.system.network import local_interfaces
        if interfaces is None:
            try: interfaces = local_interfaces()
            except Exception: return ""
        visibility = self.visibility
        if visibility.get("mode") == "network":
            match = next((item for item in interfaces if item.get("network") == visibility.get("network")), None)
            if match is None:
                # A blip of a few seconds is ridden out; a real outage stops the
                # server cleanly, and My Servers says why.
                if self.network_present:
                    self.network_present = False
                    self.network_lost_at = time.monotonic()
                    print(f"{visibility.get('title') or visibility.get('network')} is gone; stopping in "
                          f"{self.NETWORK_GRACE:.0f} s unless it comes back", flush=True)
                    return "gone"
                if not self.stopping_reason and time.monotonic() - self.network_lost_at >= self.NETWORK_GRACE:
                    self.stop_with_reason(outage_reason(visibility))
                    return "stopped"
                return ""
            changed = match["address"] != self.lan_address
            if self.network_present and not changed: return ""
            self.network_present = True
            if changed:
                self.configure_network({**visibility, "address": match["address"]})
                self.persist()
            self.start_discovery()
            self.chat_changed()
            from core.system.network import join_code
            try: code = join_code(self.lan_address, self.server_address[1])
            except ValueError: code = ""
            print(f"Back on {visibility.get('title') or visibility.get('network')} at {self.lan_address}; Join code: {code}", flush=True)
            return "changed" if changed else "back"
        current = lan_address()
        if current != self.lan_address and not current.startswith("127."):
            self.configure_network(visibility)
            self.start_discovery()
            return "changed"
        return ""

    # ------------------------------------------------------------ network

    def configure_network(self, visibility: dict) -> None:
        """Make the server live on one network (or every network, mode 'all')."""
        from core.system.network import normalise_visibility, parse_networks
        visibility = normalise_visibility(visibility)
        with self.settings_lock:
            self.visibility = visibility
            self.approve_joins = visibility["approve_joins"]
            if visibility["mode"] == "network":
                self.visible_networks = parse_networks([visibility["network"]])
                self.lan_address = visibility["address"]
            else:
                self.visible_networks = []
                self.lan_address = lan_address()
            self.network_epoch += 1

    def start_discovery(self) -> None:
        """(Re)start announcing on the current network; a private server announces nothing."""
        if self.discovery_stop is not None:
            self.discovery_stop.set()
            for thread in self.discovery_threads: thread.join(timeout=4)
        self.discovery_stop = threading.Event()
        self.discovery_threads = []
        self.refresh_own_addresses()
        visibility = self.visibility
        if not visibility.get("listed", True): return
        visible = [visibility["network"]] if visibility["mode"] == "network" else None
        # The id lets a Join screen show a server once however many ways it
        # was heard (two interfaces, a probe and an announcement), and the
        # machine's name says which laptop a listed server is really on.
        details = {"server_id": self.server_id or "", "host_name": socket.gethostname()[:64],
                   "bound_address": self.lan_address, "interface": visibility.get("interface", ""),
                   "visibility": visibility["mode"], "network_title": visibility.get("title", ""),
                   "approval": "host accepts each device" if self.approve_joins else "",
                   "locked": "yes" if self.token else ""}
        port = self.server_address[1]
        for target, arguments in ((serve_discovery, (self.server_name, port, self.discovery_port, self.discovery_stop)),
                                  (announce_forever, (self.server_name, port, self.discovery_stop))):
            # Answered and announced on the chosen interface alone.
            thread = threading.Thread(target=target, args=arguments, daemon=True,
                                      kwargs={"visible": visible, "extra": details,
                                              "interface": visibility.get("interface") or None,
                                              "address": visibility.get("address") or None})
            thread.start(); self.discovery_threads.append(thread)

    def refresh_own_addresses(self) -> None:
        try:
            from core.system.network import local_interfaces
            self.own_addresses = frozenset(item["address"] for item in local_interfaces() if item.get("address"))
        except Exception:
            pass

    # How long the server's network may be gone before the server stops.
    NETWORK_GRACE = 8.0

    def stop_with_reason(self, reason: str, grace: float = 0.0) -> None:
        """Stop the server cleanly, telling members and My Servers why.

        Requests already being handled finish first (shutdown waits for the
        serving loop, and each request is stored whole or not at all), so a
        stop never leaves data half-written. `grace` gives members' apps a
        moment to hear the reason before the server goes.
        """
        if self.stopping_reason: return
        self.stopping_reason = reason
        self.chat_changed()
        print(f"Stopping: {reason}", flush=True)
        try:
            from core.system import registry
            for item in registry.known_servers():
                if self.storage_root and Path(item.get("storage", "")) == self.storage_root:
                    registry.remember({**item, "last_stop": {"reason": reason, "at": time.time(),
                                                             "visibility": self.visibility}})
        except Exception as exc:
            print(f"Could not record why the server stopped: {exc}", flush=True)

        def finish() -> None:
            if grace: time.sleep(grace)
            self.shutdown()

        threading.Thread(target=finish, daemon=True).start()

    def stop_discovery(self) -> None:
        if self.discovery_stop is not None: self.discovery_stop.set()

    def persist(self) -> None:
        """Remember the server's name, password and network for its next start."""
        try:
            from core.system import registry
            for item in registry.known_servers():
                if self.storage_root and Path(item.get("storage", "")) == self.storage_root:
                    registry.remember({**item, "name": self.server_name, "token": self.token,
                                       "visibility": self.visibility})
            active = registry.active_server()
            if active and self.storage_root and Path(active.get("storage", "")) == self.storage_root:
                active.update({"name": self.server_name, "token": self.token, "visibility": self.visibility})
                registry._write(registry.ACTIVE_PATH, active)
        except Exception as exc:
            print(f"Could not save the server settings: {exc}", flush=True)
        if self.storage_root:
            config = self.storage_root / "config" / "storage.json"
            try:
                import json as _json
                stored = _json.loads(config.read_text(encoding="utf-8")) if config.is_file() else {}
                stored["server_name"] = self.server_name
                config.write_text(_json.dumps(stored, indent=2), encoding="utf-8")
            except (OSError, ValueError): pass
        if self.token_file:
            try: Path(self.token_file).write_text(self.token, encoding="utf-8")
            except OSError: pass

    def settings(self) -> dict:
        from core.system.network import join_code, local_interfaces
        port = self.server_address[1]
        try: code = join_code(self.lan_address, port)
        except ValueError: code = ""
        visibility = dict(self.visibility)
        try: present = {item["address"] for item in local_interfaces()}
        except Exception: present = set()
        on_network = visibility.get("mode") != "network" or visibility.get("address") in present
        return {"name": self.server_name, "address": self.lan_address, "port": port, "join_code": code,
                "visibility": visibility, "has_password": bool(self.token), "on_network": on_network,
                "pending_move": self.move_notice()}

    def apply_settings(self, changes: dict) -> dict:
        """Change the name, password, visibility or admission of a running server, live."""
        with self.settings_lock:
            if "name" in changes:
                name = str(changes["name"]).strip()[:64]
                if not name: raise ValueError("the server needs a name")
                self.server_name = name
            if "token" in changes: self.token = str(changes["token"] or "")
            visibility = dict(self.visibility)
            if "listed" in changes: visibility["listed"] = bool(changes["listed"])
            if "approve_joins" in changes: visibility["approve_joins"] = bool(changes["approve_joins"])
            if not visibility.get("listed", True) and not self.token:
                raise ValueError("a private server must have a password")
            self.configure_network(visibility)
        self.persist()
        self.chat_changed()
        self.start_discovery()
        return self.settings()

    # ------------------------------------------------------- moving network

    def move_notice(self) -> dict | None:
        move = self.pending_move
        if not move: return None
        return {"title": move["visibility"].get("title") or move["visibility"].get("network", "another network"),
                "seconds_left": max(0, int(move["at"] - time.time()))}

    def schedule_move(self, visibility: dict, seconds: float) -> dict:
        """Move to another network after `seconds` (0 = now), keeping every bit of data."""
        from core.system.network import normalise_visibility
        target = normalise_visibility({**self.visibility, **visibility, "mode": "network"})
        if target["mode"] != "network": raise ValueError("choose a network to move to")
        self.cancel_move()
        if seconds <= 0:
            self.move_now(target); return self.settings()
        self.pending_move = {"visibility": target, "at": time.time() + seconds}
        self.move_timer = threading.Timer(seconds, self.move_now)
        self.move_timer.daemon = True
        self.move_timer.start()
        self.chat_changed()
        print(f"Moving to {target['title'] or target['network']} in {int(seconds)} s", flush=True)
        return self.settings()

    def cancel_move(self) -> None:
        if self.move_timer is not None: self.move_timer.cancel()
        self.move_timer = None
        if self.pending_move: self.pending_move = None; self.chat_changed()

    def move_now(self, target: dict | None = None) -> None:
        target = target or (self.pending_move or {}).get("visibility")
        if not target: return
        if self.move_timer is not None: self.move_timer.cancel()
        self.move_timer, self.pending_move = None, None
        self.configure_network(target)
        self.persist()              # saved first: restarting discovery can take a few seconds
        self.chat_changed()
        self.start_discovery()
        from core.system.network import join_code
        try: code = join_code(self.lan_address, self.server_address[1])
        except ValueError: code = ""
        print(f"Moved to {target.get('title') or target.get('network')}: devices reach it at "
              f"{self.lan_address}:{self.server_address[1]}; Join code: {code}", flush=True)

    def chat_changed(self) -> None:
        with self.chat_condition:
            self.chat_version += 1
            self.chat_condition.notify_all()

    def wait_for_chat(self, since: int, timeout: float) -> int:
        with self.chat_condition:
            if since == self.chat_version:
                self.chat_condition.wait_for(lambda: self.chat_version != since, timeout=max(0.0, timeout))
            return self.chat_version


RISKY_PATTERNS = (
    ("reads files outside its own folder", (b"/etc/passwd", b"/etc/shadow", b".ssh", b"id_rsa", b"device.json", b"known-peers")),
    ("starts other programs", (b"subprocess", b"os.system", b"child_process", b"popen", b"execSync")),
    ("sends data somewhere else", (b"requests.post", b"urllib.request", b"http.client", b"fetch(", b"axios", b"curl ", b"wget ")),
    ("reaches Stratus's own storage", (b"StratusData", b"stratus.db", b"STRATUS_PLATFORM_DB")),
    ("runs code built at runtime", (b"eval(", b"exec(", b"base64.b64decode", b"Function(")),
)


def server_identifier(storage: Path) -> str:
    """A stable id for this server: its storage's id, so a restart keeps it."""
    try:
        import json as _json
        stored = _json.loads((storage / "config" / "storage.json").read_text(encoding="utf-8"))
        if stored.get("storage_uuid"): return str(stored["storage_uuid"])[:64]
    except (OSError, ValueError, AttributeError):
        pass
    return hashlib.sha256(str(storage).encode()).hexdigest()[:32]


def review_notes(archive: Path) -> list[str]:
    """Point out what a host should look at before approving an upload.

    This is not virus scanning and does not pretend to be: fresh malicious code
    matches no signature. It reports which files do things worth a second look,
    so approval is an informed decision instead of a guess at a filename.
    """
    notes: dict[str, set[str]] = {}
    try:
        with tarfile.open(archive, "r:*") as bundle:
            for member in bundle.getmembers():
                if not member.isfile() or member.size > 512 * 1024: continue
                if Path(member.name).suffix.lower() not in {".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".html", ""}: continue
                try: body = bundle.extractfile(member).read(512 * 1024)
                except Exception: continue
                for label, needles in RISKY_PATTERNS:
                    if any(needle in body for needle in needles): notes.setdefault(label, set()).add(member.name)
    except (tarfile.TarError, OSError) as exc:
        return [f"The upload could not be inspected: {exc}"]
    return [f"{label}: {', '.join(sorted(files)[:6])}" for label, files in sorted(notes.items())]


def outage_reason(visibility: dict) -> str:
    when = time.strftime("%H:%M")
    title = visibility.get("title") or visibility.get("network") or "its network"
    if "lan" in title.lower() or "cable" in title.lower():
        return f"Stopped: the LAN cable was unplugged ({title}) at {when}"
    name = title.split("·", 1)[1].strip() if "·" in title else title
    return f"Stopped: Wi-Fi '{name}' went down at {when}"


def upload_plan(archive: Path) -> dict | None:
    """How an upload will run, or ValueError when Stratus can't run it at all.

    A project that is refused here (Go, C++, an empty folder, a desktop app...)
    never reaches the host's queue; the member is told why straight away.
    A project with its own stratus.yaml is taken as it says (None).
    """
    from core.system.deployment import safe_extract
    from core.system.detect import detect_project
    with tempfile.TemporaryDirectory() as temp:
        try: safe_extract(archive, Path(temp))
        except Exception as exc: raise ValueError(f"the upload could not be unpacked: {exc}") from None
        folder = Path(temp)
        children = list(folder.iterdir())
        if len(children) == 1 and children[0].is_dir(): folder = children[0]
        if (folder / "stratus.yaml").is_file(): return None
        plan = detect_project(folder)
        if plan["problems"]: raise ValueError("This project can't run here: " + "; ".join(plan["problems"]))
        return plan


def detected_plan(archive: Path, with_estimate: bool = False):
    """What the host will run for an upload, in one line, for the review screen."""
    from core.system.deployment import safe_extract
    from core.system.detect import detect_project
    with tempfile.TemporaryDirectory() as temp:
        try:
            safe_extract(archive, Path(temp))
            folder = Path(temp)
            children = list(folder.iterdir())
            if len(children) == 1 and children[0].is_dir(): folder = children[0]
            plan = detect_project(folder)
        except Exception as exc:
            text = f"Could not work out how to run it: {exc}"
            return (text, None) if with_estimate else text
    text = plan["summary"] + ("" if not plan["problems"] else " (" + "; ".join(plan["problems"]) + ")")
    return (text, plan.get("estimate")) if with_estimate else text


def retire_builtins(manager: DeploymentManager) -> None:
    """Remove the old browser Chat and Drive apps from a server created before Stratus became terminal only."""
    for item in manager.database.list_all():
        if item["owner"] == "system" and item["name"] in {"stratus-chat", "stratus-drive"}:
            try:
                manager.remove(item["id"]); print(f"Removed the old browser app {item['name']}", flush=True)
            except Exception as exc:
                print(f"Could not remove {item['name']}: {exc}", flush=True)


def firewall_warning(port: int, discovery_port: int, conf: Path = Path("/etc/ufw/ufw.conf"),
                     defaults: Path = Path("/etc/default/ufw")) -> str:
    """A warning when ufw is on and drops what it is not told to let in.

    ufw silently drops a member's connection, so their Join screen waits and
    then says the connection timed out, with nothing in this server's log. Its
    rules cannot be read without root, so this only says when the firewall is
    on with a dropping default, and how to let Stratus through.
    """
    try:
        enabled = any(line.strip().upper() == "ENABLED=YES" for line in conf.read_text(encoding="utf-8").splitlines())
    except OSError:
        return ""
    if not enabled: return ""
    policy = "DROP"
    try:
        for line in defaults.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("DEFAULT_INPUT_POLICY="):
                policy = line.split("=", 1)[1].strip().strip('"').upper()
    except OSError:
        pass
    if policy == "ACCEPT": return ""
    return (f"Firewall: ufw is on and blocks incoming connections by default. Unless it allows them, other "
            f"devices cannot join (their join times out) or find this server. Allow them with: "
            f"sudo ufw allow {port}/tcp && sudo ufw allow {discovery_port}/udp && sudo ufw allow 8000:8999/tcp  "
            f"(the last is for the projects it runs; or ./stratus.sh netcheck --fix)")


def monitor_deployments(manager: DeploymentManager, stop: threading.Event) -> None:
    while not stop.wait(30):
        try: manager.monitor_once()
        except Exception as exc: print(f"Monitor warning: {exc}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="0.0.0.0"); parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--storage", required=True)
    parser.add_argument("--token", help="join token (visible in the process list; prefer --token-file)")
    parser.add_argument("--token-file", help="file holding the join token, readable only by the host user")
    parser.add_argument("--admin-device", default="",
                        help="device id allowed to administer this server from this machine")
    parser.add_argument("--port-min", type=int, default=8000); parser.add_argument("--port-max", type=int, default=8999)
    parser.add_argument("--max-upload-mb", type=int, default=10)
    parser.add_argument("--server-name", default="Stratus Server")
    parser.add_argument("--discovery-port", type=int, default=5051)
    parser.add_argument("--visibility", choices=("network", "all"), default="all",
                        help="network: only the chosen network; all: every network this computer is on")
    parser.add_argument("--network", default="", help="with --visibility network: the network, e.g. 192.168.1.0/24")
    parser.add_argument("--network-address", default="", help="this machine's address on that network")
    parser.add_argument("--network-title", default="", help="a readable name for it, e.g. 'Wi-Fi · Campus'")
    parser.add_argument("--network-interface", default="",
                        help="with --visibility network: the interface (e.g. enp3s0); nothing on any other is answered")
    parser.add_argument("--private", action="store_true",
                        help="do not appear on anyone's Join screen; members join with the join code")
    parser.add_argument("--approve-joins", action="store_true",
                        help="every new device waits until the host accepts it")
    args = parser.parse_args()
    # A token on the command line is readable by every process of this user
    # through /proc, so a file is preferred and the argument stays only for
    # compatibility with an already-installed service unit.
    if args.token_file:
        token = Path(args.token_file).expanduser().read_text(encoding="utf-8").strip()
    elif args.token is not None:
        token = args.token
    else:
        parser.error("either --token or --token-file is required")
    storage = Path(args.storage).expanduser().resolve()
    if storage == Path("/"): parser.error("--storage cannot be /")
    storage.mkdir(parents=True, exist_ok=True)
    validate_server_storage(storage)
    if not storage.is_dir() or not storage.stat(): parser.error("storage is unavailable")
    from core.system.network import normalise_visibility, parse_networks
    visibility = normalise_visibility({"mode": args.visibility, "network": args.network,
                                       "address": args.network_address, "title": args.network_title,
                                       "interface": args.network_interface,
                                       "listed": not args.private, "approve_joins": args.approve_joins})
    db = Database(storage / "platform" / "stratus.db")
    # Bound now (a port already in use fails at once) but listening only once
    # everything is ready: before that, a member's join attempt was accepted
    # by the kernel and then left unanswered until it timed out.
    with ThreadedServer((args.bind, args.port), ControlHandler, bind_and_activate=False) as server:
        server.server_bind()
        server.token, server.upload_dir, server.max_upload = token, storage / "uploads", args.max_upload_mb * 1024 * 1024
        server.admin_device = args.admin_device
        server.server_name = args.server_name
        server.server_id = server_identifier(storage)
        server.storage_root = storage
        server.token_file = Path(args.token_file).expanduser() if args.token_file else None
        server.discovery_port = args.discovery_port
        server.configure_network(visibility)
        server.upload_dir.mkdir(parents=True, exist_ok=True)
        from core.system import runtimes
        runtimes.apply_path()
        server.manager = DeploymentManager(storage, db, args.port_min, args.port_max)
        # Members open projects through this proxy, which checks each request
        # against the project's access; the projects listen on 127.0.0.1.
        from core.system.proxy import AppProxy
        server.proxy = AppProxy(lambda device, deployment_id: db.can_open(
            device, db.get(deployment_id), is_admin=bool(server.admin_device) and device == server.admin_device))
        server.manager.proxy = server.proxy
        shutil.rmtree(server.staging_root(), ignore_errors=True)   # downloads left by a server that was stopped
        # Everything runs in the terminal; browser versions of Chat and Drive
        # left by an older Stratus are removed.
        retire_builtins(server.manager)
        server.manager.restore_auto_start()
        discovery_stop = threading.Event()
        # A private server answers nobody's search and announces nothing.
        server.start_discovery()

        def watch_network() -> None:
            while not discovery_stop.wait(5):
                try: server.check_network()
                except Exception as exc: print(f"Network check warning: {exc}", flush=True)

        threading.Thread(target=watch_network, daemon=True, name="network-watch").start()
        monitor_thread = threading.Thread(target=monitor_deployments, args=(server.manager, discovery_stop), daemon=True)
        monitor_thread.start()
        print(f"Stratus host listening on {args.bind}:{args.port}; storage={storage}", flush=True)
        print(f"Devices on this network reach it at {server.lan_address}:{args.port}", flush=True)
        from core.system.network import describe_visibility
        print(f"Visible to: {describe_visibility(visibility)}", flush=True)
        from core.system.network import join_code
        try: print(f"Join code: {join_code(server.lan_address, args.port)}", flush=True)
        except ValueError: pass
        # `./stratus.sh stop`, systemd and logging out all send SIGTERM. By
        # default that ends the process on the spot, skipping the cleanup
        # below: the apps were left marked Running and the next start counted
        # each one as a crash. Turned into SystemExit, it unwinds normally.
        import signal

        def terminate(signum, frame): raise SystemExit(0)

        signal.signal(signal.SIGTERM, terminate)
        warning = firewall_warning(args.port, args.discovery_port)
        if warning: print(warning, flush=True)
        server.server_activate()
        try: server.serve_forever()
        finally:
            discovery_stop.set(); server.stop_discovery(); server.cancel_move()
            # The apps stop with the server; otherwise they keep running with nobody managing them.
            try: print(f"Stopped {server.manager.stop_all()} app(s)", flush=True)
            except Exception as exc: print(f"Could not stop the apps: {exc}", flush=True)
            server.proxy.close_all()
            db.close()


if __name__ == "__main__": main()
