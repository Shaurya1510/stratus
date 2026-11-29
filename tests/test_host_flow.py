"""After Create: My Servers with the server running. Plus the network list and hotspot."""
import asyncio
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "tests"))
from core.interface.app import NetworkChooser, ServerPicker, SetupTUI
from core.system import wifi
from test_tui import WIFI, settle

NEARBY = [{"ssid": "Library", "authentication": "WPA2-Personal", "signal": 70, "secured": True, "saved": False,
           "connected": False},
          {"ssid": "Campus", "authentication": "WPA2-Personal", "signal": 90, "secured": True, "saved": True,
           "connected": True}]


class CreateFlowTests(unittest.TestCase):
    """The real thing: create a server in the background, then land on My Servers."""

    def test_create_lands_on_my_servers_with_the_server_running_and_selected(self):
        from core.interface import setup
        from core.system import registry
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp) / "home"; home.mkdir()
            env = patch.dict(os.environ, {"USERPROFILE": str(home), "HOME": str(home),
                                          "STRATUS_RUNTIME_ROOT": str(Path(temp) / "rt")})
            env.start()
            paths = [patch.object(registry, "CONFIG_DIR", home / ".config" / "stratus"),
                     patch.object(registry, "REGISTRY_PATH", home / ".config" / "stratus" / "servers.json"),
                     patch.object(registry, "ACTIVE_PATH", home / ".config" / "stratus" / "active.json"),
                     patch("core.security.identity.identity_path", return_value=home / "device.json"),
                     patch.object(Path, "home", return_value=home)]
            for item in paths: item.start()
            try:
                result = {"mode": "host", "name": "Flow Class", "selection": {"mount": str(Path(temp) / "drive"), "uuid": "custom"},
                          "token": "pw1234", "preset": "medium", "visibility": {"mode": "all"}}
                (Path(temp) / "drive").mkdir()
                started = time.monotonic()
                storage, message = setup.start_from_result(ROOT, result)
                self.assertLess(time.monotonic() - started, 60)
                self.assertIn("is running", message)
                running = registry.running_server()
                self.assertIsNotNone(running, "the server runs in the background")

                async def look():
                    app = SetupTUI(lambda: [], start_on="servers", select=str(storage), message=message)
                    async with app.run_test(size=(180, 45)) as pilot:
                        self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, ServerPicker)
                                                     and app.screen.query_one("#server-table").row_count == 1, 120))
                        table = app.screen.query_one("#server-table")
                        return [str(cell) for cell in table.get_row_at(table.cursor_row)]

                row = asyncio.run(look())
                self.assertEqual(row[0], "Flow Class")
                self.assertIn("running", row[1])
            finally:
                running = registry.running_server()
                if running:
                    from core.platform.session import Session
                    session = Session("127.0.0.1", running["port"], "pw1234", timeout=5)
                    try: session.call("stop_server")
                    finally: session.close()
                    for _ in range(40):
                        if not registry.running_server(): break
                        time.sleep(0.25)
                for item in paths: item.stop()
                env.stop()

    def test_starting_from_my_servers_ends_the_same_way(self):
        captured = {}
        servers = [{"name": "Class A", "storage": tempfile.mkdtemp(), "port": 5050, "token": "x",
                    "visibility": {"mode": "all"}}]
        with patch("core.system.registry.known_servers", return_value=servers), \
             patch("core.system.registry.running_server", return_value=None), \
             patch("core.system.network.network_choices", return_value=WIFI), \
             patch("core.system.wifi.networks_in_range", return_value=[]):
            app = SetupTUI(lambda: [])

            async def run():
                async with app.run_test(size=(170, 50)) as pilot:
                    await pilot.pause()
                    await pilot.click("#open-server")
                    self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, ServerPicker)))
                    await pilot.click("#start")          # no picker: it uses the network the laptop is on
                    await pilot.pause()
            asyncio.run(run())
        self.assertEqual(app.result["mode"], "open")
        with patch("core.interface.setup.start_in_background", side_effect=lambda *a, **k: captured.update(args=a) or "ok") as start, \
             patch("core.interface.setup.remember_visibility"):
            from core.interface import setup
            storage, message = setup.start_from_result(ROOT, app.result)
        self.assertEqual(Path(storage), Path(servers[0]["storage"]))
        start.assert_called_once()


class NetworkListTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.patcher = patch("core.security.identity.identity_path", return_value=Path(self.temp.name) / "d.json")
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop(); self.temp.cleanup()

    async def open_host_screen(self, pilot, app):
        await pilot.pause(); await pilot.click("#host")
        chooser = app.screen.query_one(NetworkChooser)
        self.assertTrue(await settle(pilot, lambda: not chooser.scanning, 200))
        listing = app.screen.query_one("#network-list")
        return chooser, [str(listing.get_option_at_index(i).prompt) for i in range(listing.option_count)]

    async def test_connected_networks_and_nearby_wifi_are_all_listed(self):
        app = SetupTUI(lambda: [])
        with patch("core.system.network.network_choices", return_value=WIFI), \
             patch("core.system.wifi.networks_in_range", return_value=NEARBY):
            async with app.run_test(size=(150, 55)) as pilot:
                chooser, labels = await self.open_host_screen(pilot, app)
        self.assertFalse(any("hotspot" in text.lower() for text in labels), "the laptop hotspot option is gone")
        self.assertIn("Wi-Fi · Campus", labels[0]); self.assertIn("connected", labels[0])
        self.assertTrue(any("Library" in text and "Enter to connect" in text for text in labels))
        self.assertFalse(any("Campus" in text and "Enter to connect" in text for text in labels),
                         "the connected network is not offered twice")

    async def test_a_nearby_network_must_be_joined_before_creating(self):
        app = SetupTUI(lambda: [])
        with patch("core.system.network.network_choices", return_value=WIFI), \
             patch("core.system.wifi.networks_in_range", return_value=NEARBY):
            async with app.run_test(size=(150, 55)) as pilot:
                chooser, labels = await self.open_host_screen(pilot, app)
                listing = app.screen.query_one("#network-list")
                listing.highlighted = next(i for i, text in enumerate(labels) if "Library" in text)
                self.assertIn("Connect to Library first", chooser.problem())

    async def test_without_networkmanager_it_says_so(self):
        app = SetupTUI(lambda: [])
        with patch("core.system.network.network_choices", return_value=WIFI), \
             patch("core.system.wifi.networks_in_range", return_value=[]), \
             patch("core.system.wifi.available", return_value=False):
            async with app.run_test(size=(150, 55)) as pilot:
                chooser, labels = await self.open_host_screen(pilot, app)
        self.assertTrue(any("nmcli" in text for text in labels), labels)

    async def test_no_network_offers_nearby_wifi(self):
        app = SetupTUI(lambda: [])
        with patch("core.system.network.network_choices", return_value=[]), \
             patch("core.system.wifi.networks_in_range", return_value=NEARBY[:1]):
            async with app.run_test(size=(150, 55)) as pilot:
                chooser, labels = await self.open_host_screen(pilot, app)
        self.assertIn("not on any network yet", labels[0])
        self.assertTrue(any("Library" in text for text in labels))


class ScanTests(unittest.TestCase):
    def test_a_fresh_scan_is_asked_for_when_listing(self):
        with patch.object(wifi, "available", return_value=True), patch.object(wifi, "_nmcli") as nmcli:
            nmcli.return_value.stdout = ""
            wifi.networks_in_range()
        self.assertIn("--rescan", nmcli.call_args_list[0].args)
        self.assertEqual(nmcli.call_args_list[0].args[-1], "yes")


if __name__ == "__main__": unittest.main()
