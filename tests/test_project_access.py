"""Who may see and open a project: only its owner, chosen friends and groups, or everyone.

Enforced on the server, not only in the screens: the Apps list is filtered,
links are one-time tickets checked by the access proxy in front of each
project, every request is checked against the current setting, and members
only ever reach the running project, never its files.
"""
import base64
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from core.platform.database import Database, normalise_access
from core.platform.session import Session
from test_host_requests import make_identity, portfolio_archive


def http_get(port: int, path: str, cookie: str = "") -> tuple[int, dict, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
        headers = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n"
        if cookie: headers += f"Cookie: {cookie}\r\n"
        connection.sendall((headers + "\r\n").encode())
        data = b""
        while True:
            chunk = connection.recv(65536)
            if not chunk: break
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ")[1])
    found = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        found.setdefault(name.strip().lower(), value.strip())
    return status, found, body


class AccessRules(unittest.TestCase):
    """The database's rule, read live from friendships and group membership."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "stratus.db")
        for name in ("alice", "bob", "carol", "dave"):
            person = make_identity(name)
            self.db.register_device(person)
        self.db.friend_request("device-alice", "device-bob"); self.db.friend_respond("device-bob", "device-alice", True)
        self.db.create_group("group-lab", "Lab", "device-alice", ["device-carol"])

    def tearDown(self):
        self.db.close(); self.temp.cleanup()

    def item(self, access):
        return {"id": "x", "owner": "device-alice", "access": access}

    def test_access_is_normalised(self):
        self.assertEqual(normalise_access(None)["mode"], "public")
        self.assertEqual(normalise_access({"mode": "nonsense"})["mode"], "public")
        self.assertEqual(normalise_access({"mode": "shared"})["mode"], "private", "nobody chosen is private")
        self.assertEqual(normalise_access({"mode": "private", "friends": ["device-bob"]})["friends"], [])
        self.assertEqual(normalise_access('{"mode": "shared", "groups": ["g"]}')["groups"], ["g"])

    def test_private_is_the_owner_and_the_host_only(self):
        item = self.item({"mode": "private"})
        self.assertTrue(self.db.can_open("device-alice", item))
        self.assertTrue(self.db.can_open("device-host", item, is_admin=True))
        for other in ("device-bob", "device-carol", "device-dave"): self.assertFalse(self.db.can_open(other, item))

    def test_chosen_friends_and_groups(self):
        item = self.item({"mode": "shared", "friends": ["device-bob"], "groups": ["group-lab"]})
        self.assertTrue(self.db.can_open("device-bob", item))
        self.assertTrue(self.db.can_open("device-carol", item))
        self.assertFalse(self.db.can_open("device-dave", item))

    def test_a_chosen_person_who_is_not_a_friend_gets_nothing(self):
        self.assertFalse(self.db.can_open("device-dave", self.item({"mode": "shared", "friends": ["device-dave"]})))

    def test_leaving_the_group_takes_access_away_at_once(self):
        item = self.item({"mode": "shared", "groups": ["group-lab"]})
        self.assertTrue(self.db.can_open("device-carol", item))
        self.db.remove_group_member("group-lab", "device-carol", "device-alice")
        self.assertFalse(self.db.can_open("device-carol", item))

    def test_public_is_everyone(self):
        self.assertTrue(self.db.can_open("device-dave", self.item({"mode": "public"})))


class AccessEndToEnd(unittest.TestCase):
    """A real server with the access proxy, a running project and four people."""

    @classmethod
    def setUpClass(cls):
        from core.server import ControlHandler, ThreadedServer
        from core.system.deployment import DeploymentManager
        from core.system.proxy import AppProxy
        cls.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.env = patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(Path(cls.temp.name) / "runtimes")}); cls.env.start()
        storage = Path(cls.temp.name) / "server"
        cls.db = Database(storage / "platform" / "stratus.db")
        cls.host, cls.alice, cls.bob, cls.carol = (make_identity(name) for name in ("host", "alice", "bob", "carol"))
        cls.server = ThreadedServer(("127.0.0.1", 0), ControlHandler)
        cls.server.token = ""
        cls.server.upload_dir = storage / "uploads"; cls.server.upload_dir.mkdir(parents=True)
        cls.server.max_upload = 10 * 1024 * 1024
        cls.server.admin_device = cls.host["id"]
        cls.server.manager = DeploymentManager(storage, cls.db, 8940, 8949)
        cls.server.proxy = AppProxy(lambda device, deployment_id: cls.db.can_open(
            device, cls.db.get(deployment_id), is_admin=device == cls.host["id"]), bind="127.0.0.1")
        cls.server.manager.proxy = cls.server.proxy
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = cls.server.server_address[1]
        cls.s = {}
        for who in (cls.host, cls.alice, cls.bob, cls.carol):
            cls.s[who["display_name"]] = Session("127.0.0.1", cls.port, "", identity=who, timeout=10)
            cls.s[who["display_name"]].call("hello")
        cls.s["host"].call("set-policy", changes={"guest_deploy_enabled": 1, "require_approval": 0,
                                                  "allowed_runtimes": ["static", "python", "node"]})
        cls.s["alice"].call("friend_request", device_id=cls.bob["id"])
        cls.s["bob"].call("friend_respond", device_id=cls.alice["id"], accept=True)
        cls.group = cls.s["alice"].call("group_create", name="Lab", members=[cls.carol["id"]])["id"]
        sent = cls.s["alice"].call("deploy", archive=portfolio_archive(), runtime="static", app_name="Portfolio",
                                   access={"mode": "shared", "friends": [cls.bob["id"]]})
        cls.deployment = None
        for _ in range(160):
            row = next(item for item in cls.s["alice"].call("my_requests") if item["id"] == sent["request_id"])
            if row["status"] in {"RUNNING", "FAILED"}: break
            time.sleep(0.25)
        if row["status"] != "RUNNING": raise RuntimeError(f"the project did not run: {row.get('note')}")
        cls.deployment = row["deployment_id"]
        cls.item = cls.db.get(cls.deployment)

    @classmethod
    def tearDownClass(cls):
        try: cls.server.manager.stop_all()
        except Exception: pass
        cls.server.proxy.close_all()
        for session in cls.s.values(): session.close()
        cls.server.shutdown(); cls.server.server_close(); cls.db.close(); cls.env.stop(); cls.temp.cleanup()

    def set_access(self, access):
        return self.s["alice"].call("set_access", id=self.deployment, access=access)

    def tearDown(self):
        self.set_access({"mode": "shared", "friends": [self.bob["id"]]})

    def listed(self, who: str) -> bool:
        return any(item["id"] == self.deployment for item in self.s[who].call("apps"))

    def enter(self, who: str) -> str:
        """Open the project as `who` and return the cookie header the proxy set."""
        link = self.s[who].call("app_link", id=self.deployment)
        status, headers, _ = http_get(link["port"], link["path"])
        self.assertEqual(status, 302)
        return headers["set-cookie"].split(";")[0]

    # ------------------------------------------------------------ listing

    def test_the_apps_list_shows_a_project_only_to_those_allowed(self):
        self.assertTrue(self.listed("alice")); self.assertTrue(self.listed("bob")); self.assertTrue(self.listed("host"))
        self.assertFalse(self.listed("carol"))

    def test_members_get_neither_the_files_nor_the_list_of_people(self):
        row = next(item for item in self.s["bob"].call("apps") if item["id"] == self.deployment)
        for key in ("source_path", "data_path", "start_command", "pid", "internal_port"): self.assertNotIn(key, row)
        self.assertEqual(row["access"], {"mode": "shared"})
        with self.assertRaises(RuntimeError): self.s["bob"].call("logs", id=self.deployment)

    # -------------------------------------------------------------- proxy

    def test_the_project_listens_on_this_laptop_only_behind_the_proxy(self):
        env = self.server.manager.environment(self.db.get(self.deployment))
        self.assertEqual(env["HOST"], "127.0.0.1")
        self.assertEqual(int(env["PORT"]), self.db.get(self.deployment)["internal_port"])
        self.assertNotEqual(int(env["PORT"]), self.item["port"])

    def test_without_a_ticket_the_proxy_refuses(self):
        status, _, body = http_get(self.item["port"], "/")
        self.assertEqual(status, 401)
        self.assertNotIn(b"Portfolio", body)

    def test_an_allowed_member_gets_the_running_project(self):
        cookie = self.enter("bob")
        status, _, body = http_get(self.item["port"], "/", cookie)
        self.assertEqual(status, 200)
        self.assertGreater(len(body), 0)

    def test_someone_not_allowed_gets_no_link(self):
        with self.assertRaises(RuntimeError) as caught: self.s["carol"].call("app_link", id=self.deployment)
        self.assertIn("not shared with you", str(caught.exception))

    def test_a_ticket_works_once(self):
        link = self.s["bob"].call("app_link", id=self.deployment)
        self.assertEqual(http_get(link["port"], link["path"])[0], 302)
        self.assertEqual(http_get(link["port"], link["path"])[0], 403)

    def test_a_cookie_for_another_project_or_made_up_is_refused(self):
        self.assertEqual(http_get(self.item["port"], "/", f"stratus_{self.deployment}=made-up")[0], 401)

    # ------------------------------------------------------ changing access

    def test_only_the_owner_or_host_changes_access(self):
        with self.assertRaises(RuntimeError): self.s["bob"].call("set_access", id=self.deployment, access={"mode": "public"})
        self.s["host"].call("set_access", id=self.deployment, access={"mode": "shared", "friends": [self.bob["id"]]})

    def test_making_it_private_cuts_off_an_open_session_at_once(self):
        cookie = self.enter("bob")
        self.assertEqual(http_get(self.item["port"], "/", cookie)[0], 200)
        self.set_access({"mode": "private"})
        self.assertEqual(http_get(self.item["port"], "/", cookie)[0], 403)
        self.assertFalse(self.listed("bob"))
        self.assertTrue(self.listed("alice"))

    def test_a_group_opens_it_to_its_members_and_public_to_everyone(self):
        self.set_access({"mode": "shared", "groups": [self.group]})
        self.assertTrue(self.listed("carol")); self.assertFalse(self.listed("bob"))
        self.assertEqual(http_get(self.item["port"], "/", self.enter("carol"))[0], 200)
        self.set_access({"mode": "public"})
        self.assertTrue(self.listed("bob")); self.assertTrue(self.listed("carol"))

    def test_a_change_wakes_the_members_waiting_for_news(self):
        waiter = Session("127.0.0.1", self.port, "", identity=self.bob, timeout=10)
        try:
            version = waiter.call("chat_wait", since=-1, timeout=0.1)["version"]
            woke = {}
            thread = threading.Thread(target=lambda: woke.update(waiter.call("chat_wait", since=version, timeout=5)))
            thread.start(); time.sleep(0.3)
            self.set_access({"mode": "public"})
            thread.join(6)
            self.assertNotEqual(woke.get("version", version), version)
        finally:
            waiter.close()

    def test_the_host_still_sees_every_request_for_approval(self):
        self.s["host"].call("set-policy", changes={"require_approval": 1})
        try:
            sent = self.s["carol"].call("deploy", archive=portfolio_archive(), runtime="static", app_name="Secret",
                                        access={"mode": "private"})
            waiting = self.s["host"].call("deployment_requests")
            self.assertIn(sent["request_id"], [item["id"] for item in waiting])
            self.s["host"].call("deny_deployment", request_id=sent["request_id"], reason="test")
        finally:
            self.s["host"].call("set-policy", changes={"require_approval": 0})


class AccessScreens(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.ident = patch("core.security.identity.identity_path", return_value=Path(self.temp.name) / "device.json")
        self.ident.start()
        self.quiet = patch("core.system.discovery.listen_for_announcements"); self.quiet.start()

    def tearDown(self):
        self.quiet.stop(); self.ident.stop(); self.temp.cleanup()

    async def test_the_run_dialog_offers_private_chosen_and_public(self):
        from textual.app import App
        from textual.widgets import Select, SelectionList
        from core.interface.app import AccessChooser, DeployDialog
        app = App()
        async with app.run_test(size=(150, 60)) as pilot:
            dialog = DeployDialog(0, [{"id": "device-bob", "display_name": "Bob"}], [{"id": "group-lab", "name": "Lab"}])
            app.push_screen(dialog); await pilot.pause()
            chooser = dialog.query_one(AccessChooser)
            self.assertEqual(chooser.value()["mode"], "public")
            chooser.query_one("#access-mode", Select).value = "private"; await pilot.pause()
            self.assertEqual(chooser.value(), {"mode": "private", "friends": [], "groups": []})
            chooser.query_one("#access-mode", Select).value = "shared"; await pilot.pause()
            self.assertTrue(chooser.query_one("#access-targets").display)
            self.assertIsNone(chooser.value(), "chosen with nobody ticked is not allowed")
            targets = chooser.query_one("#access-targets", SelectionList)
            targets.select("friend:device-bob"); targets.select("group:group-lab"); await pilot.pause()
            self.assertEqual(chooser.value(), {"mode": "shared", "friends": ["device-bob"], "groups": ["group-lab"]})

    async def test_the_owner_changes_access_from_apps(self):
        from test_tui import FakeClient, settle
        from core.interface.app import AccessDialog, AppsPane, ClientTUI
        client = FakeClient()
        app = ClientTUI(client)
        async with app.run_test(size=(170, 50)) as pilot:
            await pilot.click("#go-apps")
            pane = app.screen.query_one(AppsPane)
            self.assertTrue(await settle(pilot, lambda: pane.query_one("#apps").row_count == 1, attempts=120))
            pane.query_one("#access").press()
            self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, AccessDialog)))
            app.screen.dismiss({"mode": "private", "friends": [], "groups": []})
            self.assertTrue(await settle(pilot, lambda: any(action == "set_access" for action, _ in client.sent), attempts=120))
            sent = next(extra for action, extra in client.sent if action == "set_access")
            self.assertEqual(sent, {"id": "app1", "access": {"mode": "private", "friends": [], "groups": []}})

    async def test_someone_elses_project_cannot_be_changed(self):
        from test_tui import FakeClient, settle
        from core.interface.app import AccessDialog, AppsPane, ClientTUI
        client = FakeClient()
        original = client.call
        client.call = lambda action, **extra: ([{"id": "app2", "name": "theirs", "owner": "device-other", "status": "RUNNING",
                                                 "port": 8002, "runtime": "static", "access": {"mode": "public"}}]
                                               if action == "apps" else original(action, **extra))
        app = ClientTUI(client)
        async with app.run_test(size=(170, 50)) as pilot:
            await pilot.click("#go-apps")
            pane = app.screen.query_one(AppsPane)
            self.assertTrue(await settle(pilot, lambda: pane.query_one("#apps").row_count == 1, attempts=120))
            pane.query_one("#access").press()
            for _ in range(5): await pilot.pause()
            self.assertNotIsInstance(app.screen, AccessDialog)

    async def test_open_asks_the_server_for_a_link(self):
        from test_tui import FakeClient, settle
        from core.interface.app import AppsPane, ClientTUI
        client = FakeClient()
        original = client.call
        client.call = lambda action, **extra: ({"port": 8001, "path": "/__stratus/enter?t=abc"} if action == "app_link"
                                               else original(action, **extra))
        opened = []
        with patch("core.interface.app.open_in_browser", side_effect=lambda url: opened.append(url) or True):
            app = ClientTUI(client)
            async with app.run_test(size=(170, 50)) as pilot:
                await pilot.click("#go-apps")
                pane = app.screen.query_one(AppsPane)
                self.assertTrue(await settle(pilot, lambda: pane.query_one("#apps").row_count == 1, attempts=120))
                pane.open_app()
                self.assertTrue(await settle(pilot, lambda: bool(opened), attempts=120))
        self.assertEqual(opened[0], "http://192.168.1.50:8001/__stratus/enter?t=abc")


if __name__ == "__main__":
    unittest.main()
