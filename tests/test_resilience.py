"""Network dropouts, retries, offline builds and the Wi-Fi picker.

A dropout is simulated the way it really happens: a socket closed part-way
through a frame, a server that disappears and comes back, an adapter whose
address changes. Nothing may be stored half-written, twice, or not at all
without the person being told.
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "tests"))
from core.platform.database import Database
from core.platform.protocol import receive_message, send_message
from core.platform.session import Session
from core.security.e2ee import encrypt
from core.security.identity import public_identity
from core.system import wifi
from test_redesign import identity


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0)); return probe.getsockname()[1]


class ServerFixture(unittest.TestCase):
    PORT = 0

    def start_server(self, port: int = 0):
        from core.server import ControlHandler, ThreadedServer
        from core.system.deployment import DeploymentManager
        server = ThreadedServer(("127.0.0.1", port), ControlHandler)
        server.token, server.server_name = "pw", "Resilient"
        server.upload_dir = self.storage / "uploads"; server.upload_dir.mkdir(parents=True, exist_ok=True)
        server.max_upload = 10 * 1024 * 1024
        server.admin_device = self.host["id"]
        server.discovery_port = 0
        server.manager = DeploymentManager(self.storage, self.database, 8995, 8999)
        server.configure_network({"mode": "network", "network": "192.168.1.0/24", "address": "192.168.1.2",
                                  "title": "Wi-Fi", "listed": False})
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.storage = Path(self.temp.name) / "server"
        self.env = patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(Path(self.temp.name) / "runtimes")}); self.env.start()
        self.database = Database(self.storage / "platform" / "stratus.db")
        self.host, self.member = identity("host"), identity("member")
        self.server = self.start_server()
        self.port = self.server.server_address[1]

    def tearDown(self):
        try: self.server.shutdown(); self.server.server_close()
        except Exception: pass
        self.database.close(); self.env.stop(); self.temp.cleanup()

    def session(self, who=None):
        return Session("127.0.0.1", self.port, "pw", identity=who or self.member, timeout=5)

    def raw(self, request: dict) -> dict:
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as connection:
            send_message(connection, request); return receive_message(connection)

    def upload_request(self, who: dict, data: bytes, request_id: str) -> dict:
        file_id = uuid.uuid4().hex
        me = [{"id": who["id"], "display_name": "x", "ecdh_public_key": who["ecdh_public_key"],
               "encryption_public_key": who.get("encryption_public_key")}]
        return {"action": "drive_upload", "token": "pw", "device": public_identity(who), "request_id": request_id,
                "id": file_id, "scope": "private", "encrypted_name": encrypt(b"f", me, file_id.encode()),
                "payload": encrypt(data, me, file_id.encode())}


class DropoutTests(ServerFixture):
    def test_a_half_received_upload_is_thrown_away_and_the_server_keeps_going(self):
        request = self.upload_request(self.member, os.urandom(300_000), uuid.uuid4().hex)
        import json
        body = json.dumps(request).encode()
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as connection:
            connection.sendall(struct.pack("!I", len(body)) + body[: len(body) // 2])   # the Wi-Fi drops here
        time.sleep(0.3)
        member = self.session()
        try:
            member.call("hello")
            self.assertEqual(member.call("drive_list"), [], "a half upload must not be stored")
        finally:
            member.close()
        objects = self.storage / "drive" / "objects"
        self.assertEqual(list(objects.glob("*")) if objects.exists() else [], [], "no half-written file on disk")

    def test_a_retried_request_is_stored_once(self):
        """The host stored it, the answer was lost, the client sent it again."""
        self.raw({"action": "hello", "token": "pw", "device": public_identity(self.member)})
        request_id = uuid.uuid4().hex
        request = self.upload_request(self.member, b"only once", request_id)
        first, second = self.raw(request), self.raw(request)
        self.assertTrue(first["ok"] and second["ok"])
        self.assertEqual(first["data"]["id"], second["data"]["id"])
        member = self.session()
        try: self.assertEqual(len(member.call("drive_list")), 1)
        finally: member.close()

    def test_a_retried_chat_message_appears_once(self):
        self.raw({"action": "hello", "token": "pw", "device": public_identity(self.member)})
        me = [{"id": self.member["id"], "display_name": "m", "ecdh_public_key": self.member["ecdh_public_key"]}]
        host = self.session(self.host); host.call("hello")
        everyone = host.call("recipients"); host.close()
        request = {"action": "chat_send", "token": "pw", "device": public_identity(self.member),
                   "request_id": uuid.uuid4().hex, "conversation_id": "general",
                   "payload": encrypt(b"hello once", everyone, b"general")}
        self.assertEqual(self.raw(request)["data"], self.raw(request)["data"])
        member = self.session()
        try: self.assertEqual(len(member.call("chat_messages", conversation_id="general", after=0)), 1)
        finally: member.close()

    def test_a_dropped_connection_reconnects_by_itself(self):
        member = self.session()
        try:
            member.call("hello")
            member.socket.shutdown(socket.SHUT_RDWR)       # the old connection is dead
            self.assertTrue(member.call("whoami")["id"])
            self.assertFalse(member.reconnecting)
        finally:
            member.close()

    def test_the_server_coming_back_is_waited_for(self):
        member = self.session()
        member.RETRY_DELAYS = (0, 1, 1, 1, 1)
        try:
            member.call("hello")
            port = self.port
            self.server.shutdown(); self.server.server_close()
            member.socket.shutdown(socket.SHUT_RDWR)       # the link itself is gone too
            states = []

            def come_back():
                time.sleep(1.2); states.append(member.reconnecting)
                self.server = self.start_server(port)

            threading.Thread(target=come_back).start()
            self.assertTrue(member.call("whoami")["id"])
            self.assertEqual(states, [True], "the client said it was reconnecting while the server was away")
            self.assertFalse(member.reconnecting)
        finally:
            member.close()

    def test_a_server_that_never_comes_back_is_reported(self):
        member = self.session()
        member.RETRY_DELAYS = (0, 0.2, 0.2)
        try:
            member.call("hello")
            self.server.shutdown(); self.server.server_close()
            member.socket.shutdown(socket.SHUT_RDWR)
            with self.assertRaises(ConnectionError) as caught: member.call("whoami")
            self.assertIn("nothing was stored twice", str(caught.exception))
        finally:
            member.close()

    def test_a_first_connection_to_a_wrong_address_fails_at_once(self):
        stranger = Session("127.0.0.1", free_port(), "pw", identity=self.member, timeout=2)
        started = time.monotonic()
        with self.assertRaises(ConnectionError): stranger.call("hello")
        self.assertLess(time.monotonic() - started, 4)


class AddressChangeTests(ServerFixture):
    def test_a_short_blip_is_ridden_out_and_a_new_address_updates_the_join_code(self):
        wifi_here = [{"interface": "Wi-Fi", "network": "192.168.1.0/24", "address": "192.168.1.2"}]
        self.assertEqual(self.server.check_network(wifi_here), "")
        self.assertEqual(self.server.check_network([]), "gone")
        self.assertEqual(self.server.check_network([]), "", "a few seconds without Wi-Fi does not stop it")
        self.assertTrue(self.session(self.host).call("hello"), "the server keeps running through a blip")
        code_before = self.session(self.host).call("server_settings")["join_code"]
        new = [{"interface": "Wi-Fi", "network": "192.168.1.0/24", "address": "192.168.1.77"}]
        self.assertEqual(self.server.check_network(new), "changed")
        settings = self.session(self.host).call("server_settings")
        self.assertEqual(settings["address"], "192.168.1.77")
        self.assertNotEqual(settings["join_code"], code_before)
        self.assertEqual(self.server.check_network(new), "", "nothing more to do once settled")


class OfflineBuildTests(unittest.TestCase):
    def test_node_without_dependencies_needs_no_install(self):
        from core.system.deployment import node_has_dependencies
        self.assertFalse(node_has_dependencies(ROOT / "tests" / "fixtures" / "projects" / "node-todo" / "package.json"))

    def test_every_demo_builds_without_the_internet(self):
        from core.system.deployment import node_has_dependencies
        for folder in sorted((ROOT / "tests" / "fixtures" / "projects").iterdir()):
            if not folder.is_dir(): continue
            with self.subTest(demo=folder.name):
                self.assertFalse((folder / "requirements.txt").exists(), "the demos need nothing downloaded")
                if (folder / "package.json").exists():
                    self.assertFalse(node_has_dependencies(folder / "package.json"))

    @unittest.skipUnless(subprocess.run(["python3", "-c", "import ensurepip, venv"], capture_output=True).returncode == 0,
                         "python3-venv is not installed here")
    def test_a_project_that_needs_downloads_fails_clearly_offline(self):
        from core.system.deployment import DeploymentManager
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"; source.mkdir()
            (source / "requirements.txt").write_text("not-a-real-package-xyz==1.0\n", encoding="utf-8")
            # An index nobody answers on stands in for having no internet.
            with patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(Path(temp) / "rt"),
                                         "PIP_INDEX_URL": "http://127.0.0.1:9/simple", "PIP_NO_CACHE_DIR": "1"}):
                database = Database(Path(temp) / "server" / "platform" / "stratus.db")
                try:
                    manager = DeploymentManager(Path(temp) / "server", database, 8990, 8991)
                    started = time.monotonic()
                    with self.assertRaises(RuntimeError) as caught:
                        manager.build("x1", {"runtime": "python", "start": "python3 app.py"}, source, Path(temp), guest=False)
                    self.assertIn("can't be built offline", str(caught.exception))
                    self.assertLess(time.monotonic() - started, 120, "it must not hang")
                finally:
                    database.close()


SCAN = (
    "*:Campus:62:WPA2\n"
    " :Campus:91:WPA2\n"
    " :Library Guest:40:--\n"
    " ::70:WPA2\n"
    " :Lab\\: Room 4:55:WPA1 WPA2\n"
)
SAVED = "Campus:802-11-wireless\nHome:802-11-wireless\nWired connection 1:802-3-ethernet\n"


class WifiTests(unittest.TestCase):
    def test_networks_in_range_are_read_with_signal_and_security(self):
        networks = wifi.parse_networks(SCAN)
        self.assertEqual([item["ssid"] for item in networks], ["Campus", "Lab: Room 4", "Library Guest"],
                         "connected first, hidden networks left out, escaped colons kept")
        self.assertTrue(networks[0]["connected"])
        self.assertEqual(networks[0]["signal"], 62, "the access point in use is the one shown")
        self.assertTrue(networks[0]["secured"]); self.assertFalse(networks[2]["secured"])
        self.assertEqual(wifi.parse_saved(SAVED), {"Campus", "Home"})
        self.assertIn("secured · saved", wifi.describe({**networks[0], "saved": True, "connected": False}))
        self.assertIn("open · new", wifi.describe(networks[2]))

    def fake_nmcli(self, calls, ok=True):
        def run(*arguments, timeout=20):
            calls.append(arguments)
            failing = arguments[:2] in {("device", "wifi"), ("connection", "up")} and not ok
            return subprocess.CompletedProcess(arguments, 4 if failing else 0, stdout="",
                                               stderr="Secrets were required, but not provided" if failing else "")
        return run

    def test_joining_a_saved_network_waits_for_an_address(self):
        calls = []
        joined = {"ssid": "Campus", "address": "10.1.1.5", "network": "10.1.1.0/24", "title": "Wi-Fi · Campus"}
        with patch.object(wifi, "available", return_value=True), patch.object(wifi, "_nmcli", self.fake_nmcli(calls)), \
             patch("core.system.network.network_choices", return_value=[joined]):
            self.assertEqual(wifi.connect("Campus", saved=True), joined)
        self.assertIn(("connection", "up", "id", "Campus"), calls)

    def test_a_wrong_password_is_reported_and_leaves_nothing_behind(self):
        calls = []
        with patch.object(wifi, "available", return_value=True), patch.object(wifi, "_nmcli", self.fake_nmcli(calls, ok=False)):
            with self.assertRaises(wifi.WifiError) as caught:
                wifi.connect("Cafe", "wrongpass1", saved=False)
        self.assertIn("password is wrong", str(caught.exception))
        self.assertIn(("device", "wifi", "connect", "Cafe", "password", "wrongpass1"), calls)
        self.assertIn(("connection", "delete", "id", "Cafe"), calls, "the failed connection is removed")

    def test_a_too_short_password_is_refused_before_trying(self):
        with patch.object(wifi, "available", return_value=True), patch.object(wifi, "_nmcli") as nmcli:
            with self.assertRaises(wifi.WifiError): wifi.connect("Cafe", "short", saved=False)
        nmcli.assert_not_called()

    def test_without_nmcli_nothing_is_listed(self):
        with patch.object(wifi, "available", return_value=False):
            self.assertEqual(wifi.networks_in_range(), [])


if __name__ == "__main__": unittest.main()
