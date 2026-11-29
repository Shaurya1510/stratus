from __future__ import annotations

import os
import re
import sqlite3
import threading
import json
import hashlib
import base64
import secrets
import time
from pathlib import Path


# A device id is supplied by the client and then used as a directory name and
# rendered into HTML, so it is restricted to characters that are safe in both.
# Real ids look like "device-1a2b3c4d5e6f"; the pattern is a little wider so
# older servers keep working.
DEVICE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


# Every kind of project the host can run (see core.system.detect).
RUNTIMES = {"static", "python", "node", "java"}


def valid_device_id(value: object) -> bool:
    return isinstance(value, str) and bool(DEVICE_ID.match(value)) and value not in {".", ".."}



ACCESS_MODES = ("private", "shared", "public")


def normalise_access(value) -> dict:
    """A project's access: private (only its owner), shared (chosen friends and groups) or public."""
    if isinstance(value, str):
        try: value = json.loads(value)
        except ValueError: value = {"mode": value}
    value = value if isinstance(value, dict) else {}
    mode = value.get("mode") if value.get("mode") in ACCESS_MODES else "public"
    def ids(key):
        items = value.get(key) or []
        return sorted({str(item) for item in items if str(item).strip()})[:200] if isinstance(items, list) else []
    friends, groups = ids("friends"), ids("groups")
    if mode != "shared": friends, groups = [], []
    elif not friends and not groups: mode = "private"
    return {"mode": mode, "friends": friends, "groups": groups}


def access_of(item: dict) -> dict:
    return normalise_access((item or {}).get("access"))

class Database:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path.resolve()
        # The TCP host handles each client in its own thread. Serializing database
        # operations preserves SQLite's single-writer semantics while allowing all
        # handler threads to use this one platform metadata connection.
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.executescript("""
        PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS deployments (
          id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL,
          runtime TEXT NOT NULL, source_path TEXT NOT NULL, data_path TEXT NOT NULL,
          port INTEGER NOT NULL UNIQUE, start_command TEXT NOT NULL,
          pid INTEGER, desired_state TEXT NOT NULL DEFAULT 'STOPPED',
          status TEXT NOT NULL DEFAULT 'STOPPED', auto_start INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
          updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS deployment_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT NOT NULL,
          event TEXT NOT NULL, details TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(deployment_id) REFERENCES deployments(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS devices (
          id TEXT PRIMARY KEY, display_name TEXT NOT NULL, hostname TEXT NOT NULL,
          platform TEXT NOT NULL, secret_hash TEXT NOT NULL,
          first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
          last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
          approved INTEGER NOT NULL DEFAULT 1,
          blocked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS hosting_policy (
          id INTEGER PRIMARY KEY CHECK(id=1), guest_deploy_enabled INTEGER NOT NULL DEFAULT 0,
          require_approval INTEGER NOT NULL DEFAULT 1, max_apps_per_device INTEGER NOT NULL DEFAULT 2,
          max_upload_mb INTEGER NOT NULL DEFAULT 10, max_data_mb INTEGER NOT NULL DEFAULT 500,
          max_total_guest_gb INTEGER NOT NULL DEFAULT 20, allowed_runtimes TEXT NOT NULL DEFAULT '["static","python","node"]',
          max_memory_mb INTEGER NOT NULL DEFAULT 256, max_cpu_percent INTEGER NOT NULL DEFAULT 25,
          inactivity_minutes INTEGER NOT NULL DEFAULT 60
        );
        INSERT OR IGNORE INTO hosting_policy(id) VALUES(1);
        CREATE TABLE IF NOT EXISTS deployment_requests (
          id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL, app_name TEXT NOT NULL,
          runtime TEXT NOT NULL, upload_bytes INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'PENDING',
          created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
          decided_at TEXT, FOREIGN KEY(device_id) REFERENCES devices(id)
        );
        CREATE TABLE IF NOT EXISTS shared_spaces (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_device_id TEXT NOT NULL,
          visibility TEXT NOT NULL DEFAULT 'private', quota_bytes INTEGER NOT NULL DEFAULT 1073741824,
          created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS shared_space_members (
          space_id TEXT NOT NULL, device_id TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member',
          PRIMARY KEY(space_id,device_id), FOREIGN KEY(space_id) REFERENCES shared_spaces(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS encrypted_messages (
          id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id TEXT NOT NULL,
          sender_device_id TEXT NOT NULL, payload TEXT NOT NULL,
          created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS encrypted_files (
          id TEXT PRIMARY KEY, owner_device_id TEXT NOT NULL, scope TEXT NOT NULL,
          encrypted_name TEXT NOT NULL, payload TEXT NOT NULL, ciphertext_bytes INTEGER NOT NULL,
          created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS conversations (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL,
          owner_device_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS conversation_members (
          conversation_id TEXT NOT NULL, device_id TEXT NOT NULL,
          PRIMARY KEY(conversation_id,device_id), FOREIGN KEY(conversation_id) REFERENCES conversations(id) ON DELETE CASCADE
        );
        """)
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS app_tickets (
          token TEXT PRIMARY KEY, device_id TEXT NOT NULL, deployment_id TEXT,
          created_at REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS friendships (
          requester TEXT NOT NULL, addressee TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'PENDING',
          created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(requester, addressee)
        );
        CREATE TABLE IF NOT EXISTS device_key_blobs (
          device_id TEXT PRIMARY KEY, blob TEXT NOT NULL,
          updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        """)
        try: self.conn.execute("ALTER TABLE devices ADD COLUMN encryption_public_key TEXT")
        except sqlite3.OperationalError: pass
        try: self.conn.execute("ALTER TABLE devices ADD COLUMN ecdh_public_key TEXT")
        except sqlite3.OperationalError: pass
        try: self.conn.execute("ALTER TABLE hosting_policy ADD COLUMN allowed_networks TEXT NOT NULL DEFAULT '[]'")
        except sqlite3.OperationalError: pass
        try: self.conn.execute("ALTER TABLE hosting_policy ADD COLUMN require_confinement INTEGER NOT NULL DEFAULT 1")
        except sqlite3.OperationalError: pass
        try: self.conn.execute("ALTER TABLE deployment_requests ADD COLUMN archive_path TEXT")
        except sqlite3.OperationalError: pass
        try: self.conn.execute("ALTER TABLE encrypted_files ADD COLUMN ciphertext_path TEXT")
        except sqlite3.OperationalError: pass
        # The project pipeline: each request's stages with their timings, the
        # application it became, and why an application last failed.
        for table, column in (("deployment_requests", "note TEXT NOT NULL DEFAULT ''"),
                              ("deployment_requests", "stages TEXT NOT NULL DEFAULT '[]'"),
                              ("deployment_requests", "deployment_id TEXT"),
                              ("deployments", "restarts INTEGER NOT NULL DEFAULT 0"),
                              ("deployments", "memory_mb INTEGER NOT NULL DEFAULT 0"),
                              ("deployment_requests", "memory_mb INTEGER NOT NULL DEFAULT 0"),
                              ("deployments", "last_error TEXT NOT NULL DEFAULT ''"),
                              # Who may see and open a project, and the port it
                              # really listens on behind the access proxy.
                              ("deployments", "access TEXT NOT NULL DEFAULT '{\"mode\": \"public\"}'"),
                              ("deployments", "internal_port INTEGER"),
                              ("deployment_requests", "access TEXT NOT NULL DEFAULT '{\"mode\": \"public\"}'")):
            try: self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
            except sqlite3.OperationalError: pass
        # Limits the owner sets for members: how many may join, how much each
        # may keep in the Drive, and how much each may upload per day.
        for column in ("max_members INTEGER NOT NULL DEFAULT 0",
                       "storage_per_member_mb INTEGER NOT NULL DEFAULT 500",
                       "daily_upload_mb INTEGER NOT NULL DEFAULT 0"):
            try: self.conn.execute(f"ALTER TABLE hosting_policy ADD COLUMN {column}")
            except sqlite3.OperationalError: pass
        self.conn.commit()

    def close(self) -> None:
        with self.lock:
            self.conn.close()

    def port_is_reserved(self, port: int) -> bool:
        with self.lock:
            return self.conn.execute("SELECT 1 FROM deployments WHERE port=? OR internal_port=?",
                                     (port, port)).fetchone() is not None

    def set_internal_port(self, deployment_id: str, port: int) -> None:
        with self.lock:
            self.conn.execute("UPDATE deployments SET internal_port=? WHERE id=?", (port, deployment_id)); self.conn.commit()

    # ---------------------------------------------------------------- access

    def set_access(self, deployment_id: str, access) -> dict:
        value = normalise_access(access)
        with self.lock:
            self.conn.execute("UPDATE deployments SET access=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
                              (json.dumps(value), deployment_id))
            self.event(deployment_id, "ACCESS", value["mode"]); self.conn.commit()
        return value

    def set_request_access(self, request_id: int, access) -> dict:
        value = normalise_access(access)
        with self.lock:
            self.conn.execute("UPDATE deployment_requests SET access=? WHERE id=?", (json.dumps(value), request_id))
            self.conn.commit()
        return value

    def are_friends(self, first: str, second: str) -> bool:
        with self.lock:
            return self.conn.execute("""SELECT 1 FROM friendships WHERE status='ACCEPTED' AND
                ((requester=? AND addressee=?) OR (requester=? AND addressee=?))""",
                                     (first, second, second, first)).fetchone() is not None

    def in_group(self, group_id: str, device_id: str) -> bool:
        with self.lock:
            return self.conn.execute("SELECT 1 FROM conversation_members WHERE conversation_id=? AND device_id=?",
                                     (group_id, device_id)).fetchone() is not None

    def can_open(self, device_id: str, item: dict | None, is_admin: bool = False) -> bool:
        """Whether a person may see a project and open it.

        The host sees everything, the owner their own projects, and built-in
        ones are for everybody. Otherwise the owner's choice decides, read live:
        someone dropped from a chosen group, or no longer a friend, loses access
        at once.
        """
        if not item: return False
        if is_admin or item.get("owner") in {device_id, "system"}: return True
        access = access_of(item)
        if access["mode"] == "public": return True
        if access["mode"] != "shared": return False
        owner = item.get("owner", "")
        if device_id in access["friends"] and self.are_friends(owner, device_id): return True
        return any(self.in_group(group, device_id) and self.in_group(group, owner) for group in access["groups"])

    def create(self, values: dict) -> None:
        with self.lock:
            self.conn.execute("""INSERT INTO deployments
            (id, owner, name, runtime, source_path, data_path, port, start_command, auto_start, access)
            VALUES (:id,:owner,:name,:runtime,:source_path,:data_path,:port,:start_command,:auto_start,:access)""",
                              {**values, "access": json.dumps(normalise_access(values.get("access")))})
            self.event(values["id"], "CREATED", f"runtime={values['runtime']}")
            self.conn.commit()

    def event(self, deployment_id: str, event: str, details: str = "") -> None:
        self.conn.execute("INSERT INTO deployment_events(deployment_id,event,details) VALUES(?,?,?)", (deployment_id, event, details))

    def get(self, deployment_id: str) -> dict | None:
        with self.lock:
            row = self.conn.execute("SELECT * FROM deployments WHERE id=?", (deployment_id,)).fetchone()
            return dict(row) if row else None

    def list(self, owner: str) -> list[dict]:
        with self.lock:
            return [dict(row) for row in self.conn.execute("SELECT * FROM deployments WHERE owner=? ORDER BY created_at DESC", (owner,))]

    def list_all(self) -> list[dict]:
        with self.lock:
            return [dict(row) for row in self.conn.execute("SELECT * FROM deployments ORDER BY created_at DESC")]

    def update_state(self, deployment_id: str, status: str, pid: int | None, desired: str | None = None) -> None:
        with self.lock:
            self.conn.execute("""UPDATE deployments SET status=?,pid=?,desired_state=COALESCE(?,desired_state),updated_at=CURRENT_TIMESTAMP WHERE id=?""", (status, pid, desired, deployment_id))
            self.event(deployment_id, status, f"pid={pid or ''}")
            self.conn.commit()

    def register_device(self, device: dict, needs_approval: bool = False) -> dict:
        """Record a device, or refresh one already known.

        With `needs_approval`, a device seen for the first time is stored as
        waiting: it exists, so the host can see who is asking, but it cannot
        read or send anything until the host accepts it. Devices already known
        keep whatever state they had.
        """
        required = ("id", "display_name", "hostname", "platform", "secret", "ecdh_public_key")
        if any(not device.get(key) for key in required):
            raise ValueError("incomplete device identity")
        if not valid_device_id(device["id"]):
            raise ValueError("device identifier contains unsupported characters")
        secret_hash = hashlib.sha256(device["secret"].encode("utf-8")).hexdigest()
        with self.lock:
            existing = self.conn.execute("SELECT * FROM devices WHERE id=?", (device["id"],)).fetchone()
            if existing and existing["secret_hash"] != secret_hash:
                raise ValueError("device authentication failed")
            if not existing and not device.get("_host"):
                limit = int(self.conn.execute("SELECT max_members FROM hosting_policy WHERE id=1").fetchone()[0] or 0)
                members = self.conn.execute("SELECT COUNT(*) FROM devices WHERE blocked=0").fetchone()[0]
                if limit and members >= limit:
                    raise ValueError(f"this server is full ({limit} members); ask the host to raise the limit")
            self.conn.execute("""INSERT INTO devices(id,display_name,hostname,platform,secret_hash,encryption_public_key,ecdh_public_key,approved)
              VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET display_name=excluded.display_name,
              hostname=excluded.hostname,platform=excluded.platform,encryption_public_key=excluded.encryption_public_key,
              ecdh_public_key=excluded.ecdh_public_key,last_seen=CURRENT_TIMESTAMP""",
              (device["id"], device["display_name"][:80], device["hostname"][:80], device["platform"][:40], secret_hash,
               device.get("encryption_public_key"), device["ecdh_public_key"], 0 if needs_approval else 1))
            self.conn.commit()
            registered = dict(self.conn.execute("SELECT id,display_name,hostname,platform,first_seen,last_seen,approved,blocked FROM devices WHERE id=?", (device["id"],)).fetchone())
        server_root = self.path.parent.parent
        user_root = server_root / "users" / device["id"]
        for name in ("private-drive", "received-files", "chat-exports", "deployments"):
            (user_root / name).mkdir(parents=True, exist_ok=True)
        (user_root / "profile.json").write_text(json.dumps(registered, indent=2), encoding="utf-8")
        # Tells the server a new person arrived, so members and the host's
        # join requests update at once. Not stored, not sent to clients.
        registered["new"] = existing is None
        return registered

    def join_requests(self) -> list[dict]:
        """Devices that asked to join and are waiting for the host."""
        with self.lock:
            return [dict(row) for row in self.conn.execute(
                "SELECT id,display_name,hostname,platform,first_seen,last_seen FROM devices "
                "WHERE approved=0 AND blocked=0 ORDER BY first_seen")]

    def decide_join(self, device_id: str, accept: bool) -> dict:
        """Let a waiting device in, or turn it away for good."""
        with self.lock:
            row = self.conn.execute("SELECT id FROM devices WHERE id=?", (device_id,)).fetchone()
            if not row: raise ValueError("device not found")
            if accept: self.conn.execute("UPDATE devices SET approved=1, blocked=0 WHERE id=?", (device_id,))
            else: self.conn.execute("UPDATE devices SET blocked=1 WHERE id=?", (device_id,))
            self.conn.commit()
        return {"status": "ACCEPTED" if accept else "REJECTED"}

    def list_devices(self) -> list[dict]:
        """Every device, with whether it was seen in the last 90 seconds (online)."""
        with self.lock:
            rows = [dict(row) for row in self.conn.execute(
                "SELECT id,display_name,hostname,platform,first_seen,last_seen,approved,blocked,encryption_public_key, "
                "(strftime('%s','now') - strftime('%s', last_seen)) <= 90 AS online FROM devices ORDER BY display_name")]
        for row in rows: row["online"] = bool(row["online"])
        return rows

    def touch_device(self, device_id: str) -> None:
        with self.lock:
            self.conn.execute("UPDATE devices SET last_seen=CURRENT_TIMESTAMP WHERE id=?", (device_id,)); self.conn.commit()

    # ------------------------------------------------------------ membership

    def kick_device(self, device_id: str) -> dict:
        """Take a member out of the server. Nothing they stored is erased.

        They leave every group and go back to waiting at the door: if they try
        to join again they appear under Join requests, and the host decides.
        """
        with self.lock:
            if not self.conn.execute("SELECT 1 FROM devices WHERE id=?", (device_id,)).fetchone():
                raise ValueError("member not found")
            self.conn.execute("DELETE FROM conversation_members WHERE device_id=?", (device_id,))
            self.conn.execute("UPDATE devices SET approved=0 WHERE id=?", (device_id,))
            self.conn.commit()
        return {"status": "KICKED"}

    def ban_device(self, device_id: str, banned: bool = True) -> dict:
        """Block (or unblock) a member. A banned device cannot get back in."""
        with self.lock:
            if not self.conn.execute("SELECT 1 FROM devices WHERE id=?", (device_id,)).fetchone():
                raise ValueError("member not found")
            self.conn.execute("UPDATE devices SET blocked=? WHERE id=?", (1 if banned else 0, device_id))
            if banned: self.conn.execute("DELETE FROM conversation_members WHERE device_id=?", (device_id,))
            else: self.conn.execute("UPDATE devices SET approved=1 WHERE id=?", (device_id,))
            self.conn.commit()
        return {"status": "BANNED" if banned else "UNBANNED"}

    def remove_device(self, device_id: str) -> dict:
        """Remove a member and everything they own on the server: files and messages."""
        with self.lock:
            paths = [row[0] for row in self.conn.execute(
                "SELECT ciphertext_path FROM encrypted_files WHERE owner_device_id=?", (device_id,))]
            self.conn.execute("DELETE FROM encrypted_files WHERE owner_device_id=?", (device_id,))
            self.conn.execute("DELETE FROM encrypted_messages WHERE sender_device_id=?", (device_id,))
            self.conn.execute("DELETE FROM deployment_requests WHERE device_id=?", (device_id,))
            self.conn.execute("DELETE FROM conversation_members WHERE device_id=?", (device_id,))
            self.conn.execute("DELETE FROM devices WHERE id=?", (device_id,))
            self.conn.commit()
        for path in paths:
            if path: Path(path).unlink(missing_ok=True)
        return {"status": "REMOVED"}

    def remove_group_member(self, group_id: str, device_id: str, by: str, is_admin: bool = False) -> dict:
        """Take someone out of a group. The group's creator, the host, or the person themself may."""
        with self.lock:
            group = self.conn.execute("SELECT owner_device_id FROM conversations WHERE id=?", (group_id,)).fetchone()
            if not group: raise ValueError("group not found")
            if not (is_admin or by == device_id or group[0] == by):
                raise ValueError("only the group's creator can remove other people")
            self.conn.execute("DELETE FROM conversation_members WHERE conversation_id=? AND device_id=?", (group_id, device_id))
            left = self.conn.execute("SELECT COUNT(*) FROM conversation_members WHERE conversation_id=?", (group_id,)).fetchone()[0]
            if not left: self.conn.execute("DELETE FROM conversations WHERE id=?", (group_id,))
            self.conn.commit()
        return {"status": "REMOVED"}

    def add_group_member(self, group_id: str, device_id: str, by: str) -> dict:
        with self.lock:
            if not self.conn.execute("SELECT 1 FROM conversation_members WHERE conversation_id=? AND device_id=?", (group_id, by)).fetchone():
                raise ValueError("not a member of this group")
            if not self.conn.execute("SELECT 1 FROM devices WHERE id=? AND approved=1 AND blocked=0", (device_id,)).fetchone():
                raise ValueError("unknown or blocked device")
            self.conn.execute("INSERT OR IGNORE INTO conversation_members(conversation_id,device_id) VALUES(?,?)", (group_id, device_id))
            self.conn.commit()
        return {"status": "ADDED"}

    # --------------------------------------------------------------- storage

    def storage_usage(self, device_id: str) -> dict:
        """What one member keeps in the Drive, and what they uploaded today (UTC)."""
        with self.lock:
            total = self.conn.execute("SELECT COALESCE(SUM(ciphertext_bytes),0) FROM encrypted_files WHERE owner_device_id=?", (device_id,)).fetchone()[0]
            today = self.conn.execute("SELECT COALESCE(SUM(ciphertext_bytes),0) FROM encrypted_files WHERE owner_device_id=? "
                                      "AND date(created_at)=date('now')", (device_id,)).fetchone()[0]
            policy = self.conn.execute("SELECT storage_per_member_mb, daily_upload_mb FROM hosting_policy WHERE id=1").fetchone()
        return {"used_bytes": int(total), "today_bytes": int(today),
                "allowed_bytes": int(policy[0] or 0) * 1024 * 1024, "daily_bytes": int(policy[1] or 0) * 1024 * 1024}

    def check_storage(self, device_id: str, incoming: int) -> None:
        """Refuse an upload that would go over the member's storage or daily limit."""
        usage = self.storage_usage(device_id)
        mb = lambda value: f"{value / 1024 / 1024:.1f} MB"
        if usage["allowed_bytes"] and usage["used_bytes"] + incoming > usage["allowed_bytes"]:
            raise ValueError(f"storage limit reached: you use {mb(usage['used_bytes'])} of {mb(usage['allowed_bytes'])}, "
                             f"and this file needs {mb(incoming)}. Delete something or ask the host for more space.")
        if usage["daily_bytes"] and usage["today_bytes"] + incoming > usage["daily_bytes"]:
            raise ValueError(f"daily upload limit reached: {mb(usage['today_bytes'])} of {mb(usage['daily_bytes'])} "
                             "uploaded today. Try again tomorrow.")

    def all_storage_usage(self) -> dict:
        with self.lock:
            rows = self.conn.execute("SELECT owner_device_id, COALESCE(SUM(ciphertext_bytes),0), "
                                     "COALESCE(SUM(CASE WHEN date(created_at)=date('now') THEN ciphertext_bytes ELSE 0 END),0) "
                                     "FROM encrypted_files GROUP BY owner_device_id").fetchall()
        return {row[0]: {"used_bytes": int(row[1]), "today_bytes": int(row[2])} for row in rows}

    def encryption_recipients(self, device_ids: list[str] | None = None) -> list[dict]:
        columns = "id,display_name,encryption_public_key,ecdh_public_key"
        with self.lock:
            if device_ids:
                marks = ",".join("?" for _ in device_ids)
                rows = self.conn.execute(f"SELECT {columns} FROM devices WHERE id IN ({marks}) AND approved=1 AND blocked=0", tuple(device_ids))
            else: rows = self.conn.execute(f"SELECT {columns} FROM devices WHERE approved=1 AND blocked=0")
            return [dict(row) for row in rows if row["ecdh_public_key"]]

    def store_encrypted_message(self, conversation_id: str, sender: str, payload: dict) -> int:
        with self.lock:
            cursor = self.conn.execute("INSERT INTO encrypted_messages(conversation_id,sender_device_id,payload) VALUES(?,?,?)", (conversation_id, sender, json.dumps(payload)))
            self.conn.commit(); return cursor.lastrowid

    def encrypted_messages(self, conversation_id: str, after: int = 0) -> list[dict]:
        with self.lock:
            rows = self.conn.execute("""SELECT encrypted_messages.*,devices.display_name AS sender_name FROM encrypted_messages
              JOIN devices ON devices.id=sender_device_id WHERE conversation_id=? AND encrypted_messages.id>? ORDER BY encrypted_messages.id LIMIT 500""", (conversation_id, after))
            result=[]
            for row in rows:
                item=dict(row); item["payload"]=json.loads(item["payload"]); result.append(item)
            return result

    def store_key_blob(self, device_id: str, blob: dict) -> None:
        """Keep a device's passphrase-sealed key. The host cannot open it."""
        with self.lock:
            self.conn.execute("""INSERT INTO device_key_blobs(device_id,blob) VALUES(?,?)
              ON CONFLICT(device_id) DO UPDATE SET blob=excluded.blob,updated_at=CURRENT_TIMESTAMP""",
              (device_id, json.dumps(blob)))
            self.conn.commit()

    def key_blob(self, device_id: str) -> dict | None:
        with self.lock:
            row = self.conn.execute("SELECT blob FROM device_key_blobs WHERE device_id=?", (device_id,)).fetchone()
        return json.loads(row["blob"]) if row else None

    def forget_key_blob(self, device_id: str) -> None:
        with self.lock:
            self.conn.execute("DELETE FROM device_key_blobs WHERE device_id=?", (device_id,)); self.conn.commit()

    def issue_app_ticket(self, device_id: str, deployment_id: str | None = None, lifetime: float = 60.0) -> str:
        """A short-lived, single-use ticket that logs a device into a built-in app.

        The device secret must never travel in a URL: web servers log request
        lines, and the log is stored on the host and copied into backups. A
        ticket is useless a minute later and useless twice.
        """
        token = secrets.token_urlsafe(24)
        with self.lock:
            self.conn.execute("DELETE FROM app_tickets WHERE created_at < ?", (time.time() - max(lifetime, 60.0),))
            self.conn.execute("INSERT INTO app_tickets(token,device_id,deployment_id,created_at) VALUES(?,?,?,?)",
                              (token, device_id, deployment_id, time.time()))
            self.conn.commit()
        return token

    def redeem_app_ticket(self, token: str, deployment_id: str | None = None, lifetime: float = 60.0) -> str | None:
        """Spend a sign-in ticket, once.

        The ticket names the application it was issued for. An application that
        is handed a ticket meant for a different one must refuse it, otherwise a
        link for Chat would also open Drive, and a ticket would grant more than
        the person clicking it expected.
        """
        with self.lock:
            row = self.conn.execute("SELECT * FROM app_tickets WHERE token=? AND used=0", (token,)).fetchone()
            if not row: return None
            if time.time() - row["created_at"] > lifetime:
                self.conn.execute("DELETE FROM app_tickets WHERE token=?", (token,)); self.conn.commit(); return None
            if deployment_id and row["deployment_id"] and row["deployment_id"] != deployment_id:
                # Spend it anyway: a ticket presented to the wrong application
                # has been mishandled, and leaving it valid invites a retry.
                self.conn.execute("UPDATE app_tickets SET used=1 WHERE token=?", (token,))
                self.conn.commit()
                return None
            self.conn.execute("UPDATE app_tickets SET used=1 WHERE token=?", (token,))
            self.conn.commit()
        return row["device_id"]

    def conversation_overview(self, device_id: str) -> dict:
        """Latest message id per conversation this device belongs to.

        One grouped query replaces one poll per conversation, so the sidebar
        can show unread badges without the client asking about every chat it
        can see. Conversations belonging to other devices are filtered out
        here rather than on the client.
        """
        with self.lock:
            rows = self.conn.execute("SELECT conversation_id, MAX(id) AS last_id, COUNT(*) AS total FROM encrypted_messages GROUP BY conversation_id").fetchall()
            groups = {row[0] for row in self.conn.execute("SELECT conversation_id FROM conversation_members WHERE device_id=?", (device_id,))}
        overview = {}
        for row in rows:
            conversation = row["conversation_id"]
            mine = conversation == "general" or conversation in groups or (conversation.startswith("direct:") and device_id in conversation.split(":")[1:])
            if mine: overview[conversation] = {"last_id": row["last_id"], "total": row["total"]}
        return overview

    def store_encrypted_file(self, file_id: str, owner: str, scope: str, encrypted_name: dict, payload: dict, size: int) -> None:
        """Store one encrypted object.

        The file id is chosen by the client, so it must be claimed in the
        database *before* anything is written to disk. Writing first would let
        one member destroy another member's stored file simply by uploading
        with their id: the write would land, the insert would then fail on the
        primary key, and the original ciphertext would be gone. Opening with
        "xb" is a second guard — it refuses to open a path that already exists.
        """
        object_root = self.path.parent.parent / "drive" / "objects"
        object_root.mkdir(parents=True, exist_ok=True)
        ciphertext = base64.b64decode(payload["ciphertext"], validate=True)
        object_path = object_root / f"{file_id}.bin"
        stored_payload = dict(payload); stored_payload.pop("ciphertext", None)
        with self.lock:
            try:
                self.conn.execute("INSERT INTO encrypted_files(id,owner_device_id,scope,encrypted_name,payload,ciphertext_bytes,ciphertext_path) VALUES(?,?,?,?,?,?,?)", (file_id, owner, scope, json.dumps(encrypted_name), json.dumps(stored_payload), len(ciphertext), str(object_path)))
            except sqlite3.IntegrityError:
                raise ValueError("a file with that identifier already exists") from None
            # Written to a side file first and renamed into place, then the row
            # is committed: a crash or a dropped connection part-way leaves
            # either nothing or the whole file, never half of one. An object
            # already on disk is never replaced, row or no row.
            if object_path.exists():
                self.conn.rollback()
                raise ValueError("a stored object with that identifier already exists")
            partial = object_path.with_suffix(".part")
            try:
                with open(partial, "wb") as handle:
                    handle.write(ciphertext)
                    handle.flush(); os.fsync(handle.fileno())
                os.replace(partial, object_path)
            except OSError:
                self.conn.rollback()
                partial.unlink(missing_ok=True)
                raise
            self.conn.commit()

    def _decode_file_row(self, row) -> dict:
        item = dict(row)
        item["encrypted_name"] = json.loads(item["encrypted_name"])
        item["payload"] = json.loads(item["payload"])
        return item

    def encrypted_files(self, device_id: str) -> list[dict]:
        """List file metadata only.

        Ciphertext lives on disk and is never read here: listing a Drive must
        stay instant no matter how large the stored objects are. Envelopes are
        kept so membership can be checked, and the small encrypted filename is
        kept so authorized clients can render the real name.
        """
        with self.lock:
            rows = self.conn.execute("SELECT encrypted_files.*,devices.display_name AS owner_name FROM encrypted_files JOIN devices ON devices.id=owner_device_id ORDER BY created_at DESC").fetchall()
        result = []
        for row in rows:
            item = self._decode_file_row(row)
            item.pop("ciphertext_path", None)
            if device_id in item["payload"].get("envelopes", {}): result.append(item)
        return result

    def encrypted_file(self, file_id: str, device_id: str, with_content: bool = True) -> dict | None:
        with self.lock:
            row = self.conn.execute("SELECT encrypted_files.*,devices.display_name AS owner_name FROM encrypted_files JOIN devices ON devices.id=owner_device_id WHERE encrypted_files.id=?", (file_id,)).fetchone()
        if not row: return None
        item = self._decode_file_row(row)
        if device_id not in item["payload"].get("envelopes", {}): return None
        path = item.pop("ciphertext_path", None)
        if with_content and path and Path(path).is_file():
            item["payload"]["ciphertext"] = base64.b64encode(Path(path).read_bytes()).decode()
        return item

    def rename_encrypted_file(self, file_id: str, owner: str, encrypted_name: dict) -> None:
        with self.lock:
            row = self.conn.execute("SELECT 1 FROM encrypted_files WHERE id=? AND owner_device_id=?", (file_id, owner)).fetchone()
            if not row: raise ValueError("file not found or not owned by this device")
            self.conn.execute("UPDATE encrypted_files SET encrypted_name=? WHERE id=?", (json.dumps(encrypted_name), file_id)); self.conn.commit()

    def delete_encrypted_file(self, file_id: str, owner: str) -> None:
        with self.lock:
            row = self.conn.execute("SELECT ciphertext_path FROM encrypted_files WHERE id=? AND owner_device_id=?", (file_id, owner)).fetchone()
            if not row: raise ValueError("file not found or not owned by this device")
            self.conn.execute("DELETE FROM encrypted_files WHERE id=?", (file_id,)); self.conn.commit()
        if row["ciphertext_path"]: Path(row["ciphertext_path"]).unlink(missing_ok=True)

    def create_group(self, group_id: str, name: str, owner: str, members: list[str]) -> dict:
        """Create a group conversation.

        Membership is checked against the device table first. A group naming a
        device that does not exist, or one the host has blocked, could never be
        encrypted for successfully: every send would fail the membership check
        and the group would simply appear broken.
        """
        wanted = {str(item) for item in members if str(item).strip()} | {owner}
        with self.lock:
            marks = ",".join("?" for _ in wanted)
            usable = {row[0] for row in self.conn.execute(
                f"SELECT id FROM devices WHERE id IN ({marks}) AND approved=1 AND blocked=0", tuple(wanted))}
            missing = wanted - usable
            if missing:
                raise ValueError(f"unknown or blocked device(s): {', '.join(sorted(missing))}")
            self.conn.execute("INSERT INTO conversations(id,name,type,owner_device_id) VALUES(?,?,'group',?)", (group_id, name[:80], owner))
            for device_id in usable:
                self.conn.execute("INSERT INTO conversation_members(conversation_id,device_id) VALUES(?,?)", (group_id, device_id))
            self.conn.commit()
        return {"id": group_id, "name": name, "type": "group"}

    # ------------------------------------------------------------------ friends

    def friend_request(self, device_id: str, other: str) -> str:
        """Ask `other` to be friends. If they already asked us, it is accepted at once."""
        if device_id == other: raise ValueError("you cannot add yourself")
        if not self.encryption_recipients([other]): raise ValueError("that member is not on this server")
        with self.lock:
            reverse = self.conn.execute("SELECT status FROM friendships WHERE requester=? AND addressee=?",
                                        (other, device_id)).fetchone()
            if reverse:
                self.conn.execute("UPDATE friendships SET status='ACCEPTED' WHERE requester=? AND addressee=?", (other, device_id))
                self.conn.commit(); return "ACCEPTED"
            existing = self.conn.execute("SELECT status FROM friendships WHERE requester=? AND addressee=?",
                                         (device_id, other)).fetchone()
            if existing: return existing[0]
            self.conn.execute("INSERT INTO friendships(requester,addressee) VALUES(?,?)", (device_id, other))
            self.conn.commit(); return "PENDING"

    def friend_respond(self, device_id: str, other: str, accept: bool) -> str:
        with self.lock:
            row = self.conn.execute("SELECT status FROM friendships WHERE requester=? AND addressee=? AND status='PENDING'",
                                    (other, device_id)).fetchone()
            if not row: raise ValueError("no friend request from that member")
            if accept:
                self.conn.execute("UPDATE friendships SET status='ACCEPTED' WHERE requester=? AND addressee=?", (other, device_id))
            else:
                self.conn.execute("DELETE FROM friendships WHERE requester=? AND addressee=?", (other, device_id))
            self.conn.commit()
        return "ACCEPTED" if accept else "DECLINED"

    def unfriend(self, device_id: str, other: str) -> None:
        with self.lock:
            self.conn.execute("DELETE FROM friendships WHERE (requester=? AND addressee=?) OR (requester=? AND addressee=?)",
                              (device_id, other, other, device_id))
            self.conn.commit()

    def friend_ids(self, device_id: str) -> set[str]:
        with self.lock:
            rows = self.conn.execute("""SELECT CASE WHEN requester=? THEN addressee ELSE requester END FROM friendships
                WHERE status='ACCEPTED' AND (requester=? OR addressee=?)""", (device_id, device_id, device_id)).fetchall()
        return {row[0] for row in rows}

    def friends(self, device_id: str) -> list[dict]:
        """Friends, requests to us and requests we sent, each with the person's keys for encryption."""
        with self.lock:
            rows = self.conn.execute("""SELECT requester, addressee, status, created_at FROM friendships
                WHERE requester=? OR addressee=?""", (device_id, device_id)).fetchall()
        result = []
        for requester, addressee, status, created in rows:
            other = addressee if requester == device_id else requester
            found = self.encryption_recipients([other])
            if not found: continue
            relation = "friend" if status == "ACCEPTED" else ("outgoing" if requester == device_id else "incoming")
            result.append(dict(found[0], relation=relation, since=created))
        order = {"incoming": 0, "friend": 1, "outgoing": 2}
        return sorted(result, key=lambda item: (order[item["relation"]], item["display_name"].lower()))

    def share_targets(self, device_id: str) -> set[str]:
        """Everyone a member may share a file with by name: friends and fellow group members."""
        allowed = self.friend_ids(device_id)
        for group in self.groups_for(device_id):
            allowed.update(self.group_member_ids(group["id"], device_id))
        return allowed

    def groups_for(self, device_id: str) -> list[dict]:
        with self.lock:
            return [dict(row) for row in self.conn.execute("""SELECT conversations.* FROM conversations JOIN conversation_members
              ON conversation_members.conversation_id=conversations.id WHERE conversation_members.device_id=? ORDER BY name""", (device_id,))]

    def group_member_ids(self, group_id: str, device_id: str) -> list[str]:
        with self.lock:
            allowed = self.conn.execute("SELECT 1 FROM conversation_members WHERE conversation_id=? AND device_id=?", (group_id, device_id)).fetchone()
            if not allowed: raise ValueError("not a member of this group")
            return [row[0] for row in self.conn.execute("SELECT device_id FROM conversation_members WHERE conversation_id=?", (group_id,))]

    def get_policy(self) -> dict:
        with self.lock:
            row = dict(self.conn.execute("SELECT * FROM hosting_policy WHERE id=1").fetchone())
            row["allowed_runtimes"] = json.loads(row["allowed_runtimes"])
            row["allowed_networks"] = json.loads(row.get("allowed_networks") or "[]")
            return row

    def update_policy(self, changes: dict) -> dict:
        allowed = {"guest_deploy_enabled", "require_approval", "max_apps_per_device", "max_upload_mb", "max_data_mb", "max_total_guest_gb", "allowed_runtimes", "max_memory_mb", "max_cpu_percent", "inactivity_minutes", "allowed_networks", "require_confinement",
                   "max_members", "storage_per_member_mb", "daily_upload_mb"}
        clean = {key: value for key, value in changes.items() if key in allowed}
        for key, value in list(clean.items()):
            if key in {"allowed_runtimes", "allowed_networks"}: continue
            try: number = int(value)
            except (TypeError, ValueError): raise ValueError(f"{key} must be a whole number") from None
            if number < 0: raise ValueError(f"{key} cannot be negative")
            clean[key] = number
        if "allowed_runtimes" in clean:
            runtimes = clean["allowed_runtimes"]
            if not isinstance(runtimes, list) or not set(runtimes) <= RUNTIMES: raise ValueError("invalid runtimes")
            clean["allowed_runtimes"] = json.dumps(runtimes)
        if "allowed_networks" in clean:
            # Parsed here so a malformed range is refused at the moment the host
            # sets it, rather than silently locking every client out later.
            from core.system.network import parse_networks
            entries = clean["allowed_networks"]
            if isinstance(entries, str): entries = [entries]
            if not isinstance(entries, list): raise ValueError("allowed networks must be a list")
            entries = [str(item).strip() for item in entries if str(item).strip()]
            parse_networks(entries)
            clean["allowed_networks"] = json.dumps(entries)
        if not clean: return self.get_policy()
        with self.lock:
            assignments = ",".join(f"{key}=?" for key in clean)
            self.conn.execute(f"UPDATE hosting_policy SET {assignments} WHERE id=1", tuple(clean.values()))
            self.conn.commit()
        return self.get_policy()

    def validate_deployment_policy(self, device_id: str, runtime: str, upload_bytes: int, is_admin: bool = False) -> None:
        if is_admin: return
        policy = self.get_policy()
        if not policy["guest_deploy_enabled"]: raise ValueError("guest application hosting is disabled by the host")
        if runtime not in policy["allowed_runtimes"]:
            names = {"static": "website", "python": "Python", "node": "Node.js", "java": "Java"}
            allowed = ", ".join(names.get(item, item) for item in policy["allowed_runtimes"]) or "nothing"
            raise ValueError(f"runtime is not allowed by host policy: this host doesn't accept "
                             f"{names.get(runtime, runtime or 'this kind of')} projects (it accepts: {allowed})")
        if upload_bytes > policy["max_upload_mb"] * 1024 * 1024: raise ValueError("upload exceeds host policy")
        with self.lock:
            count = self.conn.execute("SELECT COUNT(*) FROM deployments WHERE owner=?", (device_id,)).fetchone()[0]
        if count >= policy["max_apps_per_device"]: raise ValueError(
            f"device application limit reached: you already have {count} project(s), the most this server allows "
            f"per member ({policy['max_apps_per_device']}); ask the host to remove one, or to allow more")

    def create_deployment_request(self, device_id: str, app_name: str, runtime: str, size: int, archive_path: str) -> int:
        with self.lock:
            cursor = self.conn.execute("INSERT INTO deployment_requests(device_id,app_name,runtime,upload_bytes,archive_path) VALUES(?,?,?,?,?)", (device_id, app_name[:80], runtime, size, archive_path))
            self.conn.commit(); return cursor.lastrowid

    def requests_for(self, device_id: str) -> list[dict]:
        """One member's own project requests, newest first, with their status."""
        with self.lock:
            rows = [dict(row) for row in self.conn.execute(
                "SELECT deployment_requests.id,app_name,deployment_requests.runtime,upload_bytes,deployment_requests.status,note,"
                "stages,deployment_id,deployment_requests.created_at,decided_at,deployments.port AS port "
                "FROM deployment_requests LEFT JOIN deployments ON deployments.id=deployment_id "
                "WHERE device_id=? ORDER BY deployment_requests.id DESC LIMIT 50", (device_id,))]
        for row in rows: row["stages"] = json.loads(row.get("stages") or "[]")
        return rows

    def recent_requests(self, limit: int = 50) -> list[dict]:
        """Every member's recent project requests, for the host."""
        with self.lock:
            rows = [dict(row) for row in self.conn.execute(
                "SELECT deployment_requests.id,app_name,deployment_requests.runtime,deployment_requests.status,note,stages,"
                "deployment_id,deployment_requests.created_at,devices.display_name,deployments.port AS port "
                "FROM deployment_requests JOIN devices ON devices.id=device_id "
                "LEFT JOIN deployments ON deployments.id=deployment_id ORDER BY deployment_requests.id DESC LIMIT ?", (limit,))]
        for row in rows: row["stages"] = json.loads(row.get("stages") or "[]")
        return rows

    def request_stage(self, request_id: int, stage: str, seconds: float | None = None, note: str | None = None,
                      deployment_id: str | None = None) -> None:
        """Move a request to its next stage, recording how long the last one took."""
        with self.lock:
            row = self.conn.execute("SELECT stages FROM deployment_requests WHERE id=?", (request_id,)).fetchone()
            stages = json.loads((row[0] if row else "[]") or "[]")
            now = time.time()
            if stages and seconds is None and stages[-1].get("seconds") is None and stages[-1].get("at"):
                seconds = now - stages[-1]["at"]            # e.g. how long it waited for the host
            if stages and seconds is not None: stages[-1]["seconds"] = round(seconds, 1)
            if stage not in {"RUNNING", "FAILED"}: stages.append({"stage": stage, "seconds": None, "at": round(now, 1)})
            assignments, values = ["status=?", "stages=?"], [stage, json.dumps(stages)]
            if note is not None: assignments.append("note=?"); values.append(note)
            if deployment_id: assignments.append("deployment_id=?"); values.append(deployment_id)
            self.conn.execute(f"UPDATE deployment_requests SET {','.join(assignments)},decided_at=CURRENT_TIMESTAMP WHERE id=?",
                              (*values, request_id))
            self.conn.commit()

    def set_app_memory(self, deployment_id: str, memory_mb: int) -> None:
        """A RAM allowance for one app, above the hosting policy's per-app limit."""
        with self.lock:
            self.conn.execute("UPDATE deployments SET memory_mb=? WHERE id=?", (int(memory_mb), deployment_id)); self.conn.commit()

    def set_request_memory(self, request_id: int, memory_mb: int) -> None:
        with self.lock:
            self.conn.execute("UPDATE deployment_requests SET memory_mb=? WHERE id=?", (int(memory_mb), request_id)); self.conn.commit()

    def set_app_error(self, deployment_id: str, message: str, restarts: int | None = None) -> None:
        with self.lock:
            if restarts is None:
                self.conn.execute("UPDATE deployments SET last_error=? WHERE id=?", (message[:2000], deployment_id))
            else:
                self.conn.execute("UPDATE deployments SET last_error=?, restarts=? WHERE id=?", (message[:2000], restarts, deployment_id))
            self.conn.commit()

    def delete_deployment(self, deployment_id: str) -> None:
        with self.lock:
            self.conn.execute("DELETE FROM deployment_events WHERE deployment_id=?", (deployment_id,))
            self.conn.execute("DELETE FROM deployments WHERE id=?", (deployment_id,))
            self.conn.commit()

    def pending_requests(self) -> list[dict]:
        with self.lock:
            return [dict(row) for row in self.conn.execute("""SELECT deployment_requests.*,devices.display_name FROM deployment_requests
              JOIN devices ON devices.id=device_id WHERE status='PENDING' ORDER BY created_at""")]

    def deployment_request(self, request_id: int) -> dict | None:
        with self.lock:
            # The sender's name comes along, so the host's review says who sent it.
            row = self.conn.execute("""SELECT deployment_requests.*, devices.display_name FROM deployment_requests
              LEFT JOIN devices ON devices.id=deployment_requests.device_id WHERE deployment_requests.id=?""",
                                    (request_id,)).fetchone()
            return dict(row) if row else None

    def decide_request(self, request_id: int, status: str, note: str = "") -> None:
        with self.lock:
            self.conn.execute("UPDATE deployment_requests SET status=?,note=?,decided_at=CURRENT_TIMESTAMP WHERE id=?",
                              (status, note, request_id)); self.conn.commit()
