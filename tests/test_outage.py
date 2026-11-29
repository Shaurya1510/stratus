"""The server's network goes down: it stops cleanly, says why, and starts again elsewhere."""
import asyncio
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "tests"))
from core.interface.app import ClientTUI, ServerPicker, ServerStoppedScreen, SetupTUI, WorkspaceScreen
from core.platform.database import Database
from test_redesign import identity
from test_tui import FakeClient, WIFI, settle

HOME_WIFI = {"mode": "network", "network": "192.168.1.0/24", "address": "192.168.1.2",
             "title": "Wi-Fi · A2 1303_5G", "listed": True, "approve_joins": False}


class OutageTests(unittest.TestCase):
    def setUp(self):
        from core.server import ControlHandler, ThreadedServer
        from core.system.deployment import DeploymentManager
        from core.system import registry
        self.temp = tempfile.TemporaryDirectory(); base = Path(self.temp.name)
        self.storage = base / "StratusData" / "servers" / "class"; (self.storage / "config").mkdir(parents=True)
        self.patches = [patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(base / "rt")}),
                        patch.object(registry, "REGISTRY_PATH", base / "servers.json"),
                        patch.object(registry, "ACTIVE_PATH", base / "active.json")]
        for item in self.patches: item.start()
        registry.remember({"name": "Class", "storage": str(self.storage), "token": "pw", "port": 1, "visibility": HOME_WIFI})
        self.database = Database(self.storage / "platform" / "stratus.db")
        self.host, self.member = identity("host"), identity("member")
        server = self.server = ThreadedServer(("127.0.0.1", 0), ControlHandler)
        server.token, server.server_name, server.admin_device = "pw", "Class", self.host["id"]
        server.upload_dir = self.storage / "uploads"; server.upload_dir.mkdir()
        server.max_upload = 1024 * 1024; server.storage_root = self.storage; server.discovery_port = 0
        server.manager = DeploymentManager(self.storage, self.database, 8960, 8965)
        server.configure_network({**HOME_WIFI, "listed": False})
        server.NETWORK_GRACE = 0.2
        self.thread = threading.Thread(target=server.serve_forever, daemon=True); self.thread.start()
        self.port = server.server_address[1]

    def tearDown(self):
        try: self.server.shutdown()
        except Exception: pass
        self.server.server_close(); self.database.close()
        for item in self.patches: item.stop()
        self.temp.cleanup()

    def test_the_wifi_going_down_stops_the_server_and_records_why(self):
        from core.system import registry
        self.assertEqual(self.server.check_network([]), "gone")
        time.sleep(0.3)
        self.assertEqual(self.server.check_network([]), "stopped")
        self.thread.join(timeout=5)
        self.assertFalse(self.thread.is_alive(), "the server stopped")
        last = registry.known_servers()[0]["last_stop"]
        self.assertIn("Wi-Fi 'A2 1303_5G' went down at", last["reason"])
        self.assertEqual(last["visibility"]["network"], "192.168.1.0/24")

    def test_a_lan_cable_says_so(self):
        from core.server import outage_reason
        self.assertIn("LAN cable was unplugged", outage_reason({"title": "LAN cable", "network": "10.0.0.0/24"}))

    def test_members_hear_why_before_a_host_stop(self):
        from core.platform.session import Session
        member = Session("127.0.0.1", self.port, "pw", identity=self.member, timeout=5)
        host = Session("127.0.0.1", self.port, "pw", identity=self.host, timeout=5)
        try:
            member.call("hello")
            self.assertEqual(host.call("stop_server")["status"], "STOPPING")
            self.assertEqual(member.call("whoami")["stopping"], "The server was stopped by the host")
        finally:
            member.close(); host.close()


class OutageScreenTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.patcher = patch("core.security.identity.identity_path", return_value=Path(self.temp.name) / "d.json")
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop(); self.temp.cleanup()

    async def test_a_member_sees_the_server_stopped_and_can_go_back_to_join(self):
        client = FakeClient()
        original = client.call
        client.call = lambda action, **extra: ({"id": "device-test", "stopping": "Stopped: Wi-Fi 'Lab' went down at 13:40"}
                                                if action == "whoami" else original(action, **extra))
        app = ClientTUI(client)
        with patch("core.system.discovery.discover", return_value=[]), \
             patch("core.system.discovery.discover_everywhere", return_value=[]), \
             patch("core.system.discovery.listen_for_announcements"), \
             patch("core.system.network.local_interfaces", return_value=[]):
            async with app.run_test(size=(150, 45)) as pilot:
                self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, ServerStoppedScreen), 200))
                shown = " ".join(str(widget.content) for widget in app.screen.query("Static"))
                self.assertIn("host's Wi-Fi went down", shown)
                app.screen.query_one("#back").press()
                from core.interface.app import JoinScreen
                self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, JoinScreen)))
                await pilot.pause(0.5)          # let the Join screen finish mounting before the test ends

    async def test_my_servers_shows_why_it_stopped(self):
        storage = Path(self.temp.name) / "srv"; storage.mkdir()
        servers = [{"name": "Class", "storage": str(storage), "port": 5050, "token": "x", "visibility": HOME_WIFI,
                    "last_stop": {"reason": "Stopped: Wi-Fi 'A2 1303_5G' went down at 13:40", "visibility": HOME_WIFI}}]
        interfaces = [{"interface": "Wi-Fi", "address": "192.168.1.2", "prefix": 24, "network": "192.168.1.0/24", "broadcast": ""}]
        with patch("core.system.registry.known_servers", return_value=servers), \
             patch("core.system.registry.running_server", return_value=None), \
             patch("core.system.network.local_interfaces", return_value=interfaces):
            app = SetupTUI(lambda: [])
            async with app.run_test(size=(180, 45)) as pilot:
                await pilot.pause(); await pilot.click("#open-server")
                self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, ServerPicker)))
                table = app.screen.query_one("#server-table")
                self.assertTrue(await settle(pilot, lambda: table.row_count == 1))
                status = str(table.get_row_at(0)[1])
        self.assertIn("went down at 13:40", status)

if __name__ == "__main__": unittest.main()
