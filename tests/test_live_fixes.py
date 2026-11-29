"""Regressions from two laptops on one Wi-Fi (and a LAN cable between them).

* A server that stopped, or was renamed, stayed on the Join screen forever.
* The sender saw their own chat message twice.
* A Drive upload, a project request, a friend request or a new group reached
  the others only after they left the server and joined again.
* The host never saw a member's project request in their workspace's Apps.
* An open server still asked for a join code, a port and a password.
* A server put on the LAN cable was still visible and joinable over the Wi-Fi.
"""
import base64
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from core.platform.database import Database
from core.security.e2ee import encrypt
from core.system import discovery
from core.system.discovery import GOODBYE_MESSAGE, ServerList, announcement, parse_announcement, server_key


def identity(name: str) -> dict:
    from core.security.identity import load_or_create_identity
    with tempfile.TemporaryDirectory() as temp:
        with patch("core.security.identity.identity_path", return_value=Path(temp) / f"{name}.json"):
            made = load_or_create_identity()
    made["display_name"] = name
    return made


# ------------------------------------------------------------- 1. discovery


class ServerListTests(unittest.TestCase):
    def item(self, **extra):
        return {"name": "1", "host": "192.168.1.15", "control_port": 5050, **extra}

    def test_a_server_that_stops_answering_leaves_the_list(self):
        found = ServerList(ttl=8)
        found.note(self.item(server_id="abc"), now=100)
        self.assertEqual(len(found.current(now=105)), 1)
        self.assertEqual(found.current(now=109), [], "a stopped server stayed listed")

    def test_a_server_heard_again_stays(self):
        found = ServerList(ttl=8)
        for now in range(100, 140, 2): found.note(self.item(server_id="abc"), now=now)
        self.assertEqual(len(found.current(now=141)), 1)

    def test_one_server_heard_on_two_addresses_is_listed_once(self):
        found = ServerList()
        found.note(self.item(server_id="abc", host="192.168.1.15"), now=1)
        found.note(self.item(server_id="abc", host="10.42.0.1"), now=1.5)
        self.assertEqual(len(found.current(now=2)), 1)

    def test_two_servers_on_one_address_and_port_never_merge_by_id(self):
        found = ServerList()
        found.note(self.item(server_id="one", host="192.168.1.2"), now=1)
        found.note(self.item(server_id="two", host="192.168.1.3", name="2"), now=1)
        self.assertEqual({item["name"] for item in found.current(now=2)}, {"1", "2"})

    def test_a_rename_replaces_the_old_name(self):
        found = ServerList()
        found.note(self.item(server_id="abc", name="My Stratus Server"), now=1)
        self.assertTrue(found.note(self.item(server_id="abc", name="1"), now=2))
        self.assertEqual([item["name"] for item in found.current(now=3)], ["1"])

    def test_an_old_address_entry_gives_way_to_the_same_server_with_an_id(self):
        found = ServerList()
        found.note(self.item(), now=1)                          # a probe answer from an older build
        found.note(self.item(server_id="abc"), now=2)
        self.assertEqual(len(found.current(now=3)), 1)

    def test_a_goodbye_removes_the_server_at_once(self):
        found = ServerList()
        found.note(self.item(server_id="abc"), now=1)
        self.assertTrue(found.note(self.item(server_id="abc", gone=True), now=2))
        self.assertEqual(found.current(now=2), [])

    def test_the_bound_address_wins_when_heard_two_ways(self):
        found = ServerList()
        found.note(self.item(server_id="abc", host="10.0.0.5", seen_on="wlp2s0", bound_address="192.168.1.15"), now=1)
        found.note(self.item(server_id="abc", host="192.168.1.15", seen_on="enp3s0", bound_address="192.168.1.15"), now=2)
        listed = found.current(now=3)[0]
        self.assertEqual((listed["host"], listed["seen_on"]), ("192.168.1.15", "enp3s0"))
        found.note(self.item(server_id="abc", host="10.0.0.5", seen_on="wlp2s0", bound_address="192.168.1.15"), now=4)
        listed = found.current(now=5)[0]
        self.assertEqual((listed["host"], listed["seen_on"]), ("192.168.1.15", "enp3s0"))

    def test_keys(self):
        self.assertEqual(server_key({"server_id": "x", "host": "a", "control_port": 1}), "id:x")
        self.assertEqual(server_key({"host": "a", "control_port": 1}), "at:a:1")


class BeaconTests(unittest.TestCase):
    def test_the_beacon_carries_id_machine_and_interface(self):
        data = announcement("1", 5050, {"server_id": "abc", "host_name": "OoO", "interface": "ens33",
                                        "bound_address": "192.168.1.15"})
        item = parse_announcement(data, "192.168.1.15")
        self.assertEqual((item["server_id"], item["host_name"], item["interface"], item["bound_address"]),
                         ("abc", "OoO", "ens33", "192.168.1.15"))
        self.assertNotIn("gone", item)

    def test_a_goodbye_is_parsed_as_gone(self):
        item = parse_announcement(announcement("1", 5050, {"server_id": "abc"}, kind=GOODBYE_MESSAGE), "10.0.0.1")
        self.assertTrue(item["gone"])

    def test_extra_fields_cannot_change_the_kind(self):
        data = announcement("1", 5050, {"kind": "something-else"})
        self.assertIsNotNone(parse_announcement(data, "10.0.0.1"))

    def test_a_stopping_server_says_goodbye(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0)); port = probe.getsockname()[1]
        heard: list[dict] = []
        listen_stop, announce_stop = threading.Event(), threading.Event()
        interfaces = [{"interface": "lo", "address": "127.0.0.1", "prefix": 8, "broadcast": "127.255.255.255",
                       "network": "127.0.0.0/8"}]
        with patch("core.system.network.local_interfaces", return_value=interfaces):
            listener = threading.Thread(target=discovery.listen_for_announcements,
                                        args=(heard.append, listen_stop), kwargs={"port": port}, daemon=True)
            listener.start(); time.sleep(0.3)
            announcer = threading.Thread(target=discovery.announce_forever,
                                         args=("Lab", 5050, announce_stop),
                                         kwargs={"port": port, "interval": 0.2, "extra": {"server_id": "abc"}},
                                         daemon=True)
            announcer.start()
            deadline = time.monotonic() + 5
            while not heard and time.monotonic() < deadline: time.sleep(0.05)
            announce_stop.set(); announcer.join(3)
            deadline = time.monotonic() + 3
            while not any(item.get("gone") for item in heard) and time.monotonic() < deadline: time.sleep(0.05)
            listen_stop.set(); listener.join(3)
        self.assertTrue(heard and not heard[0].get("gone"))
        self.assertTrue(any(item.get("gone") for item in heard), "no goodbye was heard")
        self.assertEqual(heard[0].get("seen_on"), "lo", "the interface it was heard on is recorded")


# --------------------------------------------------- 7. one interface only


class InterfaceIsolationTests(unittest.TestCase):
    TWO_ON_ONE_NETWORK = [
        {"interface": "wlp2s0", "address": "192.168.1.20", "prefix": 24, "broadcast": "192.168.1.255",
         "network": "192.168.1.0/24"},
        {"interface": "enp3s0", "address": "192.168.1.21", "prefix": 24, "broadcast": "192.168.1.255",
         "network": "192.168.1.0/24"},
    ]

    def test_each_interface_is_its_own_choice_even_on_one_network(self):
        from core.system import network
        kinds = {"wlp2s0": "wifi", "enp3s0": "ethernet"}
        with patch.object(network, "local_interfaces", return_value=self.TWO_ON_ONE_NETWORK), \
             patch.object(network, "classify_interface", side_effect=lambda name: kinds[name]), \
             patch.object(network, "_wifi_name", return_value="A2 1303_5G"):
            choices = network.network_choices()
        self.assertEqual(len(choices), 2)
        self.assertEqual({item["interface"] for item in choices}, {"wlp2s0", "enp3s0"})
        cable = next(item for item in choices if item["interface"] == "enp3s0")
        self.assertIn("LAN cable", cable["title"]); self.assertIn("192.168.1.21", cable["label"])
        self.assertIn("enp3s0", cable["label"])

    def test_two_cables_on_one_network_are_told_apart(self):
        from core.system import network
        cables = [dict(self.TWO_ON_ONE_NETWORK[0], interface="ens33"), dict(self.TWO_ON_ONE_NETWORK[1], interface="ens34")]
        with patch.object(network, "local_interfaces", return_value=cables):
            titles = [item["title"] for item in network.network_choices()]
        self.assertEqual(len(set(titles)), 2, titles)

    def test_a_saved_choice_means_its_interface_not_the_first_on_that_network(self):
        from core.system.network import matching_choice
        self.assertEqual(matching_choice(self.TWO_ON_ONE_NETWORK, {"network": "192.168.1.0/24", "interface": "enp3s0"}), 1)
        self.assertEqual(matching_choice(self.TWO_ON_ONE_NETWORK, {"network": "192.168.1.0/24", "address": "192.168.1.21"}), 1)
        self.assertEqual(matching_choice(self.TWO_ON_ONE_NETWORK, {"network": "192.168.1.0/24"}), 0)

    def test_the_interface_is_kept_and_passed_to_the_server(self):
        from core.interface.setup import visibility_arguments
        from core.system.network import normalise_visibility
        setting = {"mode": "network", "network": "192.168.1.0/24", "address": "192.168.1.21",
                   "interface": "enp3s0", "title": "LAN cable"}
        self.assertEqual(normalise_visibility(setting)["interface"], "enp3s0")
        self.assertEqual(normalise_visibility(dict(setting, interface="bad name; rm"))["interface"], "")
        with patch("core.system.network.local_interfaces", return_value=self.TWO_ON_ONE_NETWORK):
            flags = visibility_arguments(setting)
        self.assertEqual(flags[flags.index("--network-interface") + 1], "enp3s0")

    def test_announcements_go_out_of_the_chosen_interface_only(self):
        with patch("core.system.network.local_interfaces", return_value=self.TWO_ON_ONE_NETWORK):
            both = discovery._announce_targets(["192.168.1.0/24"])
            cable = discovery._announce_targets(["192.168.1.0/24"], "enp3s0", "192.168.1.21")
        self.assertEqual(len(both), 2)
        self.assertEqual([source for source, _ in cable], ["192.168.1.21"])

    def test_a_probe_from_another_interface_is_not_answered(self):
        with patch("core.system.network.interface_index", return_value=3), \
             patch("core.system.network.interface_name", side_effect=lambda index: {2: "wlp2s0", 1: "lo"}.get(index, "")):
            self.assertTrue(discovery.arrived_elsewhere(2, "enp3s0"))
            self.assertFalse(discovery.arrived_elsewhere(3, "enp3s0"))
            self.assertFalse(discovery.arrived_elsewhere(1, "enp3s0"), "the laptop asking itself")
            self.assertFalse(discovery.arrived_elsewhere(2, None), "no interface chosen: every one answers")

    def handler(self, peer: str, local: str, interface: str = "enp3s0"):
        from core.server import ControlHandler

        class Socket:
            def getsockname(self): return (local, 5050)

        class Fake(ControlHandler):
            def __init__(self):
                self.client_address = (peer, 40000)
                self.request = Socket()
                self.server = type("S", (), {"visibility": {"mode": "network", "network": "192.168.1.0/24",
                                                            "address": "192.168.1.21", "interface": interface},
                                             "visible_networks": []})()
        return Fake()

    def test_a_connection_to_the_wifi_address_is_refused(self):
        self.assertFalse(self.handler("192.168.1.30", "192.168.1.20").arrived_on_chosen_interface())

    def test_a_connection_from_a_device_on_the_wifi_is_refused_even_to_the_cable_address(self):
        with patch("core.system.network.neighbour_devices", return_value={"wlp2s0"}):
            self.assertFalse(self.handler("192.168.1.30", "192.168.1.21").arrived_on_chosen_interface())

    def test_a_connection_over_the_cable_is_accepted(self):
        with patch("core.system.network.neighbour_devices", return_value={"enp3s0"}):
            self.assertTrue(self.handler("192.168.1.30", "192.168.1.21").arrived_on_chosen_interface())

    def test_the_hosts_own_tools_on_loopback_still_work(self):
        self.assertTrue(self.handler("127.0.0.1", "127.0.0.1").arrived_on_chosen_interface())


# ------------------------------------------------- 3, 4, 6. live updates


class LiveUpdateTests(unittest.TestCase):
    """Every change wakes the members who are waiting, not only chat messages."""

    @classmethod
    def setUpClass(cls):
        from core.server import ControlHandler, ThreadedServer
        from core.system.deployment import DeploymentManager
        cls.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        storage = Path(cls.temp.name) / "server"
        cls.env = patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(Path(cls.temp.name) / "runtimes")}); cls.env.start()
        cls.database = Database(storage / "platform" / "stratus.db")
        cls.host, cls.alice, cls.bob = identity("host"), identity("alice"), identity("bob")
        cls.server = ThreadedServer(("127.0.0.1", 0), ControlHandler)
        cls.server.token = "pw"
        cls.server.upload_dir = storage / "uploads"; cls.server.upload_dir.mkdir(parents=True)
        cls.server.max_upload = 10 * 1024 * 1024
        cls.server.admin_device = cls.host["id"]
        cls.server.manager = DeploymentManager(storage, cls.database, 8960, 8969)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = cls.server.server_address[1]
        cls.sessions = {}
        for who in (cls.host, cls.alice, cls.bob):
            cls.sessions[who["display_name"]] = cls.session(who); cls.sessions[who["display_name"]].call("hello")

    @classmethod
    def tearDownClass(cls):
        for item in cls.sessions.values(): item.close()
        cls.server.shutdown(); cls.server.server_close(); cls.database.close(); cls.env.stop(); cls.temp.cleanup()

    @classmethod
    def session(cls, who):
        from core.platform.session import Session
        return Session("127.0.0.1", cls.port, "pw", identity=who, timeout=5)

    def wakes(self, who: str, change) -> bool:
        """Whether `change()` wakes a member of `who` already waiting for news."""
        waiter = self.session(getattr(self, who))
        try:
            version = waiter.call("chat_wait", since=-1, timeout=0.1)["version"]
            woke = {}
            thread = threading.Thread(target=lambda: woke.update(waiter.call("chat_wait", since=version, timeout=5)))
            thread.start(); time.sleep(0.3)
            started = time.monotonic()
            change()
            thread.join(6)
            return woke.get("version", version) != version and time.monotonic() - started < 2
        finally:
            waiter.close()

    def everyone(self):
        return self.sessions["host"].call("recipients")

    def test_a_drive_upload_wakes_the_other_members(self):
        def upload():
            file_id = uuid.uuid4().hex
            people = self.everyone()
            self.sessions["alice"].call("drive_upload", id=file_id, scope="public",
                                        encrypted_name=encrypt(b"notes.pdf", people, file_id.encode()),
                                        payload=encrypt(b"%PDF", people, file_id.encode()))
        self.assertTrue(self.wakes("bob", upload), "bob only saw the upload after rejoining")

    def test_a_project_request_wakes_the_host_and_is_on_their_list(self):
        from core.client import bundle_project
        host, alice = self.sessions["host"], self.sessions["alice"]
        host.call("set-policy", changes={"require_approval": 1, "guest_deploy_enabled": 1})
        archive = base64.b64encode(bundle_project(ROOT / "tests" / "fixtures" / "projects" / "portfolio-site")).decode()
        sent = {}
        self.assertTrue(self.wakes("host", lambda: sent.update(
            alice.call("deploy", archive=archive, runtime="static", app_name="Portfolio"))))
        self.assertEqual(sent["status"], "PENDING_APPROVAL")
        waiting = host.call("deployment_requests")
        self.assertIn(sent["request_id"], [item["id"] for item in waiting])
        # And after the host leaves and joins again: it comes from storage.
        again = self.session(self.host)
        try: self.assertIn(sent["request_id"], [item["id"] for item in again.call("deployment_requests")])
        finally: again.close()
        host.call("deny_deployment", request_id=sent["request_id"], reason="test")

    def test_a_friend_request_wakes_the_person_asked(self):
        self.assertTrue(self.wakes("bob", lambda: self.sessions["alice"].call("friend_request", device_id=self.bob["id"])))
        relations = {item["id"]: item for item in self.sessions["bob"].call("friends")}
        self.assertIn(self.alice["id"], relations)

    def test_a_new_group_wakes_its_members(self):
        self.assertTrue(self.wakes("bob", lambda: self.sessions["alice"].call(
            "group_create", name="Lab", members=[self.bob["id"]])))

    def test_a_new_person_wakes_everyone(self):
        newcomer = self.session(identity("carol"))
        try: self.assertTrue(self.wakes("host", lambda: newcomer.call("hello")))
        finally: newcomer.close()

    def test_reading_wakes_nobody(self):
        self.assertFalse(self.wakes("bob", lambda: self.sessions["alice"].call("drive_list")))

    def test_a_message_for_an_old_member_list_is_refused_with_words_the_app_retries_on(self):
        from core.interface.app import stale_recipients
        old = [item for item in self.everyone() if item["id"] in {self.alice["id"], self.bob["id"]}]
        with self.assertRaises(RuntimeError) as caught:
            self.sessions["alice"].call("chat_send", conversation_id="general",
                                        payload=encrypt(b"hi", old, b"general"))
        self.assertTrue(stale_recipients(caught.exception), str(caught.exception))

    def test_the_host_joining_by_the_laptops_own_address_is_still_the_host(self):
        from core.server import ControlHandler

        class Fake(ControlHandler):
            def __init__(self, address, own):
                self.client_address = (address, 40000)
                self.server = type("S", (), {"admin_device": "device-host", "own_addresses": frozenset(own)})()

        self.assertTrue(Fake("192.168.1.15", {"192.168.1.15"}).is_host({"id": "device-host"}))
        self.assertFalse(Fake("192.168.1.16", {"192.168.1.15"}).is_host({"id": "device-host"}))
        self.assertFalse(Fake("192.168.1.15", {"192.168.1.15"}).is_host({"id": "device-guest"}))


# --------------------------------------------------------- 2, 4, 5. screens


class ScreenTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.patcher = patch("core.security.identity.identity_path", return_value=Path(self.temp.name) / "device.json")
        self.patcher.start()
        self.quiet = patch("core.system.discovery.listen_for_announcements"); self.quiet.start()

    def tearDown(self):
        self.quiet.stop(); self.patcher.stop(); self.temp.cleanup()

    async def test_a_message_fetched_twice_is_shown_once(self):
        from test_tui import FakeClient, settle
        from core.interface.app import ChatPane, ClientTUI
        client = FakeClient()
        client.add_message("wht do u mean by that")
        app = ClientTUI(client)
        async with app.run_test(size=(140, 45)) as pilot:
            pane = app.screen.query_one(ChatPane)
            log = pane.query_one("#messages")
            self.assertTrue(await settle(pilot, lambda: any("wht do u mean" in str(line.text) for line in log.lines)))
            # The live wake-up, the regular check and the sender's own refresh
            # all bring back the same new message.
            client.add_message("wtf")
            rows = client.call("chat_messages", conversation_id="general", after=1)
            pane.render_messages("general", rows); pane.render_messages("general", rows)
            pane.render_messages("general", client.call("chat_messages", conversation_id="general", after=0))
            await pilot.pause()
            text = [str(line.text) for line in log.lines]
        self.assertEqual(sum(1 for line in text if line.strip() == "wtf"), 1, text)
        self.assertEqual(sum(1 for line in text if "wht do u mean by that" in line), 1, text)
        self.assertFalse(any("No messages yet" in line for line in text))

    async def test_the_first_message_replaces_the_empty_note(self):
        from test_tui import FakeClient, settle
        from core.interface.app import ChatPane, ClientTUI
        client = FakeClient()
        app = ClientTUI(client)
        async with app.run_test(size=(140, 45)) as pilot:
            pane = app.screen.query_one(ChatPane)
            log = pane.query_one("#messages")
            self.assertTrue(await settle(pilot, lambda: any("No messages yet" in str(line.text) for line in log.lines)))
            client.add_message("hello")
            pane.render_messages("general", client.call("chat_messages", conversation_id="general", after=0))
            await pilot.pause()
            text = [str(line.text) for line in log.lines]
        self.assertFalse(any("No messages yet" in line for line in text), text)

    async def test_the_host_sees_project_requests_in_apps(self):
        from test_tui import FakeClient, settle
        from core.interface.app import AppsPane, ClientTUI
        client = FakeClient()
        client.whoami = {"is_admin": True}
        waiting = []
        original = client.call
        def call(action, **extra):
            if action == "deployment_requests": return list(waiting)
            return original(action, **extra)
        client.call = call
        app = ClientTUI(client)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            await pilot.click("#go-apps")
            pane = app.screen.query_one(AppsPane)
            table = pane.query_one("#approvals")
            self.assertTrue(await settle(pilot, lambda: pane.query_one("#host-approvals").display))
            waiting.append({"id": 7, "app_name": "Portfolio", "display_name": "slushhhh@Slushhhh", "runtime": "static",
                            "upload_bytes": 2048, "created_at": "2026-11-29 09:00:00"})
            pane.live_refresh()
            self.assertTrue(await settle(pilot, lambda: table.row_count == 1), "the request never appeared")
            self.assertIn("Portfolio", str(table.get_row_at(0)[1]))

    async def test_a_member_does_not_see_the_hosts_approvals(self):
        from test_tui import FakeClient
        from core.interface.app import AppsPane, ClientTUI
        app = ClientTUI(FakeClient())
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            await pilot.click("#go-apps")
            for _ in range(10): await pilot.pause()
            self.assertFalse(app.screen.query_one(AppsPane).query_one("#host-approvals").display)

    async def test_the_dashboard_shows_a_request_sent_while_it_is_open(self):
        from test_tui import FakeClient, settle
        from core.interface.app import AdminTUI, ApprovalsPanel
        client = FakeClient()
        waiting = []
        original = client.call
        client.call = lambda action, **extra: list(waiting) if action == "deployment_requests" else original(action, **extra)
        app = AdminTUI(client.call, {"name": "Test", "storage": "/mnt/test", "port": 5050})
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            panel = app.screen.query_one(ApprovalsPanel)
            waiting.append({"id": 3, "app_name": "Calculator", "display_name": "alice", "runtime": "python",
                            "upload_bytes": 100, "created_at": "2026-11-29 09:00:00"})
            app.screen.action_reload()
            self.assertTrue(await settle(pilot, lambda: panel.query_one("DataTable").row_count == 1))

    async def test_an_open_server_joins_at_once_and_a_locked_one_asks_only_for_its_password(self):
        from test_tui import settle
        from core.interface.app import ClientTUI, JoinScreen, Prompt
        found = [{"name": "1", "host": "192.168.1.15", "control_port": 5050, "server_id": "a"},
                 {"name": "Locked", "host": "192.168.1.3", "control_port": 5050, "server_id": "b", "locked": "yes"}]
        joined = []
        with patch("core.system.discovery.discover", return_value=found), \
             patch("core.system.discovery.discover_everywhere", return_value=found), \
             patch("core.system.discovery.sweep", return_value={}), \
             patch.object(JoinScreen, "connect", lambda screen, host, port, token, listed=None:
                          joined.append((host, token))):
            app = ClientTUI()
            async with app.run_test(size=(140, 45)) as pilot:
                screen = app.screen
                listing = screen.query_one("#server-list")
                self.assertTrue(await settle(pilot, lambda: listing.option_count == 2))
                names = [screen.servers[index]["name"] for index in range(2)]
                listing.focus(); listing.highlighted = names.index("1")
                await pilot.press("enter"); await pilot.pause()
                self.assertEqual(joined, [("192.168.1.15", "")])
                self.assertIsInstance(app.screen, JoinScreen)
                listing.highlighted = names.index("Locked")
                await pilot.press("enter"); await pilot.pause()
                self.assertIsInstance(app.screen, Prompt, "a locked server must ask for its password")
                self.assertEqual(len(app.screen.query("Input")), 1, "only the password is asked for")
                app.screen.query_one("Input").value = "secret"
                await pilot.press("enter"); await pilot.pause()
                self.assertEqual(joined[-1], ("192.168.1.3", "secret"))

    async def test_an_open_listing_that_wants_a_password_asks_for_it(self):
        from test_tui import settle
        from core.interface.app import ClientTUI, JoinScreen, Prompt
        found = [{"name": "Old", "host": "192.168.1.9", "control_port": 5050}]

        def refuse(host, port, token):
            raise RuntimeError("authentication failed")

        with patch("core.system.discovery.discover", return_value=found), \
             patch("core.system.discovery.discover_everywhere", return_value=found), \
             patch("core.system.discovery.sweep", return_value={}), \
             patch("core.platform.session.probe", side_effect=refuse):
            app = ClientTUI()
            async with app.run_test(size=(140, 45)) as pilot:
                listing = app.screen.query_one("#server-list")
                self.assertTrue(await settle(pilot, lambda: listing.option_count == 1))
                listing.focus(); await pilot.press("enter")
                self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, Prompt)))

    async def test_the_list_names_the_machine_address_and_interface(self):
        from core.interface.app import JoinScreen
        text = JoinScreen.describe_server({"name": "My Stratus Server", "host": "192.168.1.2", "control_port": 5050,
                                           "network_title": "Wi-Fi · A2 1303_5G", "host_name": "slush-laptop",
                                           "seen_on": "ens33"})
        for part in ("192.168.1.2", "slush-laptop", "seen on ens33"): self.assertIn(part, text)


if __name__ == "__main__":
    unittest.main()
