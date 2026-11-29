"""Regressions from the November audit: own servers missing from Nearby,
servers from older Stratus builds shown without a machine, stale process ids,
and member-facing answers that said too much."""
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.system import discovery


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0)); return probe.getsockname()[1]


class OwnServerIsListedTests(unittest.TestCase):
    """A VMware guest on a bridged adapter never hears its own broadcast, so
    the server running on it was missing from its own Nearby list."""

    def setUp(self):
        self.port = free_udp_port()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=discovery.serve_discovery, args=("1", 5050, self.port, self.stop),
                                       kwargs={"extra": {"server_id": "own", "host_name": "OoO"}}, daemon=True)
        self.thread.start()
        # Wait until it is bound: a probe sent before that is simply lost.
        for _ in range(40):
            if discovery.sweep(["127.0.0.1"], self.port, 0.1): break

    def tearDown(self):
        self.stop.set(); self.thread.join(timeout=3)

    def test_own_addresses_leave_out_loopback_and_repeats(self):
        interfaces = [{"interface": "lo", "address": "127.0.0.1"},
                      {"interface": "ens33", "address": "192.168.1.15"},
                      {"interface": "ens33", "address": "192.168.1.15"},
                      {"interface": "x", "address": ""}]
        with patch("core.system.network.local_interfaces", return_value=interfaces):
            self.assertEqual(discovery.own_addresses(), ["192.168.1.15"])

    def test_the_server_on_this_laptop_is_asked_directly(self):
        with patch.object(discovery, "own_addresses", return_value=["127.0.0.1"]):
            found = discovery.discover_here(self.port, timeout=0.6)
        self.assertEqual([item["name"] for item in found], ["1"])
        self.assertEqual(found[0]["found_by"], "this laptop")

    def test_the_wide_search_asks_this_laptop_first_even_with_no_broadcast(self):
        with patch.object(discovery, "discover", return_value=[]), \
             patch.object(discovery, "neighbours", return_value=[]), \
             patch.object(discovery, "candidate_addresses", return_value=[]), \
             patch.object(discovery, "own_addresses", return_value=["127.0.0.1"]):
            found = discovery.discover_everywhere(self.port, timeout=1.0)
        self.assertEqual([item["name"] for item in found], ["1"])


class ListingLabelTests(unittest.TestCase):
    def describe(self, item, mine=None):
        from core.interface.app import JoinScreen
        return JoinScreen.describe_server(item, mine)

    def test_a_server_from_an_older_build_says_so(self):
        # What 192.168.1.2 really answered: a pre-machine-name Stratus server.
        text = self.describe({"name": "My Stratus Server", "host": "192.168.1.2", "control_port": 5050,
                              "network_title": "Wi-Fi · A2 1303_5G", "approval": "", "locked": ""})
        self.assertIn("older Stratus version", text)

    def test_this_laptop_wins_over_the_older_build_label(self):
        text = self.describe({"name": "1", "host": "192.168.1.15", "control_port": 5050}, {"192.168.1.15"})
        self.assertIn("this laptop", text)
        self.assertNotIn("older", text)

    def test_a_current_server_shows_its_machine(self):
        text = self.describe({"name": "2", "host": "192.168.1.3", "control_port": 5050,
                              "server_id": "abc", "host_name": "Slushhhh"})
        self.assertIn("Slushhhh", text)
        self.assertNotIn("older", text)


class StaleProcessIdTests(unittest.TestCase):
    def test_a_process_that_is_not_a_server_does_not_count(self):
        from core.system import linux
        # This test runner is alive but is not a Stratus server.
        self.assertTrue(linux.process_exists(os.getpid()))
        self.assertFalse(linux.is_stratus_server(os.getpid()))

    def test_running_server_ignores_a_reused_pid(self):
        from core.system import registry
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(registry, "ACTIVE_PATH", Path(temp) / "active.json"), \
             patch.object(registry, "remember", lambda item: None):
            registry.set_active({"name": "Ghost", "storage": "/mnt/g", "port": 5050, "pid": os.getpid()})
            self.assertIsNone(registry.running_server())


class MemberAnswersTests(unittest.TestCase):
    def setUp(self):
        from core.platform.database import Database
        from core.system.deployment import DeploymentManager
        from core.server import ControlHandler, ThreadedServer
        from tests.test_control_integration import identity
        self.temp = tempfile.TemporaryDirectory(); root = Path(self.temp.name)
        database = Database(root / "platform" / "stratus.db")
        self.server = ThreadedServer(("127.0.0.1", 0), ControlHandler)
        self.server.token = "test"; self.server.upload_dir = root / "uploads"; self.server.upload_dir.mkdir()
        self.server.max_upload = 1024 * 1024; self.server.manager = DeploymentManager(root, database, 8300, 8399)
        self.server.admin_device = "device-host"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True); self.thread.start()
        self.host, _ = identity("device-host", "host@linux")
        self.member, _ = identity("device-member", "member@linux")
        database.create({"id": "app1", "owner": "device-member", "name": "site", "runtime": "static",
                         "source_path": "/home/host/secret/path", "data_path": "/home/host/data",
                         "port": 8301, "start_command": "python -m http.server", "auto_start": 0})

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.server.manager.database.close(); self.temp.cleanup()

    def call(self, device, action, **extra):
        from core.platform.protocol import receive_message, send_message
        request = {"token": "test", "device": device, "action": action}; request.update(extra)
        with socket.create_connection(self.server.server_address) as connection:
            send_message(connection, request); reply = receive_message(connection)
        self.assertTrue(reply["ok"], reply.get("error")); return reply["data"]

    def test_members_do_not_see_host_paths_or_commands(self):
        rows = self.call(self.member, "apps")
        self.assertEqual(rows[0]["name"], "site")
        self.assertEqual(rows[0]["port"], 8301)
        for key in ("source_path", "data_path", "start_command", "pid"): self.assertNotIn(key, rows[0])

    def test_the_host_still_sees_everything(self):
        rows = self.call(self.host, "apps")
        self.assertEqual(rows[0]["source_path"], "/home/host/secret/path")

    def test_a_group_without_a_name_gets_one(self):
        self.call(self.member, "devices")
        group = self.call(self.member, "group_create", name=None, members=[])
        self.assertEqual(group["name"], "Group")
        group = self.call(self.member, "group_create", name="   ", members=[])
        self.assertEqual(group["name"], "Group")


if __name__ == "__main__":
    unittest.main()
