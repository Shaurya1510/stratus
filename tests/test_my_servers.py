"""My Servers and network management: live edits, moving network, warnings."""
import os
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
from core.security.e2ee import encrypt
from core.interface.app import (ServerPicker, SetupTUI, access_label, network_label,
                                off_network_warning, on_network)
from test_redesign import identity
from test_tui import settle

WIFI = {"mode": "network", "network": "192.168.1.0/24", "address": "192.168.1.2", "title": "Wi-Fi · Campus",
        "listed": True, "approve_joins": False}
LAN = {"mode": "network", "network": "10.0.0.0/24", "address": "10.0.0.5", "title": "LAN cable"}


class HelperTests(unittest.TestCase):
    def test_labels(self):
        self.assertEqual(network_label(WIFI), "Wi-Fi · Campus")
        self.assertEqual(network_label({"mode": "all"}), "every network")
        self.assertEqual(access_label(WIFI, True), "Public · Password")
        self.assertEqual(access_label({**WIFI, "listed": False, "approve_joins": True}, True), "Private · Password + approve")
        self.assertEqual(access_label({**WIFI, "approve_joins": True}, False), "Public · Approve each")

    def test_the_wrong_network_is_noticed(self):
        here = [{"address": "192.168.1.2"}]
        self.assertTrue(on_network(WIFI, here))
        self.assertFalse(on_network(LAN, here))
        self.assertTrue(on_network({"mode": "all"}, []))
        self.assertIn("not on LAN cable any more, so nobody can join", off_network_warning(LAN))


class LiveNetworkTests(unittest.TestCase):
    """A real server: settings change live, and it moves network with notice."""

    def setUp(self):
        from core.server import ControlHandler, ThreadedServer
        from core.system.deployment import DeploymentManager
        from core.system import registry
        self.temp = tempfile.TemporaryDirectory(); base = Path(self.temp.name)
        self.storage = base / "StratusData" / "servers" / "class"
        (self.storage / "config").mkdir(parents=True)
        (self.storage / "config" / "storage.json").write_text('{"server_name": "Class"}', encoding="utf-8")
        self.patches = [patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(base / "runtimes")}),
                        patch.object(registry, "REGISTRY_PATH", base / "servers.json"),
                        patch.object(registry, "ACTIVE_PATH", base / "active.json")]
        for item in self.patches: item.start()
        registry.remember({"name": "Class", "storage": str(self.storage), "token": "pw", "port": 1})
        self.database = Database(self.storage / "platform" / "stratus.db")
        self.host, self.member = identity("host"), identity("member")
        server = self.server = ThreadedServer(("127.0.0.1", 0), ControlHandler)
        server.token, server.server_name = "pw", "Class"
        server.upload_dir = self.storage / "uploads"; server.upload_dir.mkdir()
        server.max_upload = 10 * 1024 * 1024
        server.admin_device = self.host["id"]
        server.storage_root = self.storage
        server.token_file = base / "token.txt"
        server.discovery_port = 0
        server.manager = DeploymentManager(self.storage, self.database, 8980, 8990)
        server.configure_network({**WIFI, "listed": False})        # private: no discovery threads in tests
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.port = server.server_address[1]

    def tearDown(self):
        self.server.cancel_move(); self.server.shutdown(); self.server.server_close(); self.database.close()
        for item in self.patches: item.stop()
        self.temp.cleanup()

    def session(self, who, token="pw"):
        from core.platform.session import Session
        return Session("127.0.0.1", self.port, token, identity=who, timeout=5)

    def test_settings_change_live_and_are_saved(self):
        from core.system import registry
        host = self.session(self.host)
        try:
            settings = host.call("update_server", changes={"name": "Lab 4", "token": "newpass", "approve_joins": True})
            self.assertEqual(settings["name"], "Lab 4")
            self.assertTrue(settings["visibility"]["approve_joins"])
            with self.assertRaises(RuntimeError): self.session(self.member, "pw").call("hello")
            self.assertEqual(self.session(self.host, "newpass").call("hello")["server"], "Lab 4")
            saved = registry.known_servers()[0]
            self.assertEqual((saved["name"], saved["token"]), ("Lab 4", "newpass"))
            self.assertIn("Lab 4", (self.storage / "config" / "storage.json").read_text(encoding="utf-8"))
            self.assertEqual(Path(self.server.token_file).read_text(encoding="utf-8"), "newpass")
        finally:
            host.close()

    def test_a_private_server_must_keep_a_password(self):
        host = self.session(self.host)
        try:
            with self.assertRaises(RuntimeError) as caught:
                host.call("update_server", changes={"token": ""})
            self.assertIn("private server must have a password", str(caught.exception))
        finally:
            host.close()

    def test_only_the_host_changes_the_server(self):
        member = self.session(self.member)
        try:
            member.call("hello")
            with self.assertRaises(RuntimeError): member.call("update_server", changes={"name": "Mine"})
            with self.assertRaises(RuntimeError): member.call("schedule_move", visibility=LAN, minutes=1)
        finally:
            member.close()

    def test_a_scheduled_move_is_announced_and_can_be_cancelled(self):
        host, member = self.session(self.host), self.session(self.member)
        try:
            member.call("hello")
            self.assertIsNone(member.call("whoami")["move"])
            host.call("schedule_move", visibility=LAN, minutes=20)
            notice = member.call("whoami")["move"]
            self.assertEqual(notice["title"], "LAN cable")
            self.assertGreater(notice["seconds_left"], 19 * 60)
            host.call("cancel_move")
            self.assertIsNone(member.call("whoami")["move"])
            self.assertEqual(host.call("server_settings")["visibility"]["network"], "192.168.1.0/24")
        finally:
            host.close(); member.close()

    def test_moving_keeps_the_data_and_changes_the_join_code(self):
        from core.system import registry
        host, member = self.session(self.host), self.session(self.member)
        try:
            member.call("hello")
            me = [item for item in member.call("recipients") if item["id"] == self.member["id"]]
            file_id = uuid.uuid4().hex
            member.call("drive_upload", id=file_id, scope="private", encrypted_name=encrypt(b"a.txt", me, file_id.encode()),
                        payload=encrypt(b"kept", me, file_id.encode()))
            before = host.call("server_settings")["join_code"]
            self.server.schedule_move(LAN, 0.3)              # a short notice period for the test
            time.sleep(1.0)
            after = host.call("server_settings")
            self.assertEqual(after["visibility"]["network"], "10.0.0.0/24")
            self.assertIsNone(after["pending_move"])
            self.assertNotEqual(after["join_code"], before)
            self.assertEqual(registry.known_servers()[0]["visibility"]["title"], "LAN cable")
            # Loopback (this laptop) still reaches it, and the file is still there.
            self.assertIn(file_id, [item["id"] for item in member.call("drive_list")])
        finally:
            host.close(); member.close()

    def test_a_device_on_the_old_network_is_refused_after_the_move(self):
        from core.server import ControlHandler
        handler = ControlHandler.__new__(ControlHandler)
        handler.server, handler.client_address = self.server, ("192.168.1.40", 5000)
        self.assertTrue(handler.address_permitted())
        self.server.move_now(LAN)
        self.assertFalse(handler.address_permitted(), "an address on the old Wi-Fi must be refused")
        handler.client_address = ("10.0.0.7", 5000)
        self.assertTrue(handler.address_permitted())


class MyServersScreenTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.patcher = patch("core.security.identity.identity_path", return_value=Path(self.temp.name) / "d.json")
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop(); self.temp.cleanup()

    def servers(self):
        servers = [{"name": "Class A", "storage": str(Path(self.temp.name) / "a"), "port": 5050, "token": "x", "visibility": WIFI},
                   {"name": "Club", "storage": str(Path(self.temp.name) / "b"), "port": 5060, "token": "", "visibility": LAN}]
        for server in servers: Path(server["storage"]).mkdir(exist_ok=True)
        return servers

    async def test_the_list_is_only_name_and_status_with_six_buttons(self):
        with patch("core.system.registry.known_servers", return_value=self.servers()), \
             patch("core.system.registry.running_server", return_value=None):
            app = SetupTUI(lambda: [])
            async with app.run_test(size=(170, 45)) as pilot:
                await pilot.pause(); await pilot.click("#open-server")
                self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, ServerPicker)))
                table = app.screen.query_one("#server-table")
                self.assertTrue(await settle(pilot, lambda: table.row_count == 2))
                headers = [str(column.label) for column in table.columns.values()]
                buttons = [str(button.label) for button in app.screen.query("Button")]
                row = [str(cell) for cell in table.get_row_at(0)]
        self.assertEqual(headers, ["Server", "Status"])
        self.assertEqual(buttons, ["Start", "Stop", "Dashboard", "Join (workspace)", "Create another", "Delete forever"])
        self.assertEqual(row[0], "Class A"); self.assertIn("stopped", row[1])

    async def test_start_uses_the_network_the_laptop_is_on_now(self):
        here = [{"interface": "Ethernet", "address": "10.0.0.9", "prefix": 24, "network": "10.0.0.0/24", "broadcast": "",
                 "kind": "ethernet", "ssid": "", "title": "LAN cable", "label": "LAN cable"}]
        with patch("core.system.registry.known_servers", return_value=self.servers()), \
             patch("core.system.registry.running_server", return_value=None), \
             patch("core.system.network.network_choices", return_value=here):
            app = SetupTUI(lambda: [])
            async with app.run_test(size=(170, 45)) as pilot:
                await pilot.pause(); await pilot.click("#open-server")
                self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, ServerPicker)))
                await pilot.click("#start"); await pilot.pause()
        chosen = app.result["server"]["chosen_visibility"]
        self.assertEqual((chosen["network"], chosen["address"], chosen["title"]), ("10.0.0.0/24", "10.0.0.9", "LAN cable"))

    async def test_start_with_no_network_says_what_to_do(self):
        messages = []
        with patch("core.system.registry.known_servers", return_value=self.servers()), \
             patch("core.system.registry.running_server", return_value=None), \
             patch("core.system.network.network_choices", return_value=[]):
            app = SetupTUI(lambda: [])
            async with app.run_test(size=(170, 45)) as pilot:
                app.notify = lambda message, **kwargs: messages.append(message)
                await pilot.pause(); await pilot.click("#open-server")
                self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, ServerPicker)))
                await pilot.click("#start"); await pilot.pause()
        self.assertIsNone(app.result)
        self.assertIn("Connect this laptop to a Wi-Fi or LAN first.", messages)

    async def test_double_click_opens_the_dashboard_inside_the_app_and_esc_comes_back(self):
        from test_tui import FakeClient
        from core.interface.app import AdminDashboard, WorkspaceScreen
        client = FakeClient()
        servers = self.servers()
        running = {**servers[0], "pid": 1}
        with patch("core.system.registry.known_servers", return_value=servers), \
             patch("core.system.registry.running_server", return_value=running), \
             patch("core.interface.app.host_session", return_value=client), \
             patch("core.system.network.network_choices", return_value=[]), \
             patch("core.system.wifi.networks_in_range", return_value=[]):
            client.close = lambda: None
            app = SetupTUI(lambda: [])
            async with app.run_test(size=(170, 50)) as pilot:
                await pilot.pause(); await pilot.click("#open-server")
                self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, ServerPicker)))
                table = app.screen.query_one("#server-table")
                self.assertTrue(await settle(pilot, lambda: table.row_count == 2))
                table.focus(); await pilot.press("enter")
                self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, AdminDashboard)))
                await pilot.press("f2"); await pilot.pause()
                self.assertEqual(app.screen.query_one("#dash-pages").current, "page-people")
                await pilot.press("escape")
                self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, ServerPicker)))
                app.screen.query_one("#workspace").press()
                self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, WorkspaceScreen)))
                self.assertTrue(app.screen.embedded)

    async def test_the_server_page_saves_name_password_and_limits(self):
        from test_tui import FakeClient
        from core.interface.app import AdminTUI
        client = FakeClient()
        original = client.call
        def call(action, **extra):
            if action == "server_settings":
                return {"name": "Class A", "visibility": WIFI, "has_password": True, "join_code": "60N0-0G44-XT",
                        "on_network": True, "pending_move": None}
            return original(action, **extra)
        client.call = call
        with patch("core.system.network.network_choices", return_value=[{**WIFI, "kind": "wifi", "ssid": "Campus",
                                                                       "interface": "Wi-Fi", "prefix": 24, "broadcast": "",
                                                                       "label": "Wi-Fi · Campus"}]), \
             patch("core.system.wifi.networks_in_range", return_value=[]):
            app = AdminTUI(client.call, {"name": "Class A", "storage": self.temp.name, "port": 5050, "token": "x"})
            async with app.run_test(size=(170, 60)) as pilot:
                self.assertTrue(await settle(pilot, lambda: app.screen.query("#srv-name")))
                await pilot.pause(0.5)
                app.screen.query_one("#srv-name").value = "Class B"
                app.screen.query_one("#admission").value = "password"
                await pilot.pause()
                app.screen.query_one("#server-token").value = "newpass1"
                app.screen.query_one("#server-token2").value = "newpass1"
                app.screen.query_one("#srv-storage").value = "250"
                app.screen.query_one("#srv-save").press(); await pilot.pause()
        update = [extra for action, extra in client.sent if action == "update_server"][-1]["changes"]
        limits = [extra for action, extra in client.sent if action == "set-policy"][-1]["changes"]
        self.assertEqual((update["name"], update["token"]), ("Class B", "newpass1"))
        self.assertEqual(limits["storage_per_member_mb"], 250)
        self.assertFalse([1 for action, _ in client.sent if action == "schedule_move"], "same network: no move")


if __name__ == "__main__": unittest.main()
