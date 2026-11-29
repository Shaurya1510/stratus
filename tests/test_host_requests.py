"""Project requests reach the host, and members can join a server hosted on this laptop.

Regression tests for three live faults:

* The host's own workspace, opened from My Servers or the dashboard, was a
  session whose "hello" answer had been thrown away, so it did not know it was
  the host: the projects members sent never appeared for approval, and so they
  never ran.
* A member's join to a server behind ufw (default: drop) waited and then said
  "TimeoutError", with nothing in the server's log, while the network check
  reported the firewall as inactive because `ufw status` needs root.
* Drive uploads go to the place chosen on the left, not to a second menu.
"""
import base64
import io
import os
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from core.platform.database import Database
from core.platform.session import Session


def make_identity(name: str) -> dict:
    from core.security.e2ee import generate_ecdh_keypair, generate_keypair
    private, public = generate_keypair()
    ecdh_private, ecdh_public = generate_ecdh_keypair()
    return {"id": f"device-{name}", "display_name": name, "hostname": name, "platform": "linux",
            "secret": f"secret-{name}", "encryption_private_key": private, "encryption_public_key": public,
            "ecdh_private_key": ecdh_private, "ecdh_public_key": ecdh_public}


class RealServer:
    """A real control server on a real socket, with a host and a member."""

    def __init__(self, temp: str, token: str = ""):
        from core.server import ControlHandler, ThreadedServer
        from core.system.deployment import DeploymentManager
        storage = Path(temp) / "server"
        self.database = Database(storage / "platform" / "stratus.db")
        self.server = ThreadedServer(("127.0.0.1", 0), ControlHandler)
        self.server.token = token
        self.server.upload_dir = storage / "uploads"; self.server.upload_dir.mkdir(parents=True)
        self.server.max_upload = 10 * 1024 * 1024
        self.server.manager = DeploymentManager(storage, self.database, 8970, 8979)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port = self.server.server_address[1]

    def close(self) -> None:
        self.server.shutdown(); self.server.server_close(); self.database.close()


def portfolio_archive() -> str:
    from core.client import bundle_project
    return base64.b64encode(bundle_project(ROOT / "tests" / "fixtures" / "projects" / "portfolio-site")).decode()


class HostSeesRequestsEndToEnd(unittest.IsolatedAsyncioTestCase):
    """submit → stored → the host's workspace lists it → approve → it runs → the member sees RUNNING."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.env = patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(Path(self.temp.name) / "runtimes")})
        self.env.start()
        # The host's identity is this laptop's own device file, as in the real app.
        self.ident = patch("core.security.identity.identity_path", return_value=Path(self.temp.name) / "device.json")
        self.ident.start()
        self.quiet = patch("core.system.discovery.listen_for_announcements"); self.quiet.start()
        from core.security.identity import load_or_create_identity
        self.host_identity = load_or_create_identity()
        self.real = RealServer(self.temp.name)
        self.real.server.admin_device = self.host_identity["id"]
        self.real.database.update_policy({"guest_deploy_enabled": 1, "require_approval": 1})
        self.member = Session("127.0.0.1", self.real.port, "", identity=make_identity("member"), timeout=10)
        self.member.whoami = self.member.call("hello")

    def tearDown(self):
        self.member.close()
        try: self.real.server.manager.stop_all()
        except Exception: pass
        self.real.close(); self.quiet.stop(); self.ident.stop(); self.env.stop(); self.temp.cleanup()

    def test_the_host_session_from_my_servers_knows_it_is_the_host(self):
        from core.interface.app import host_session
        session = host_session({"port": self.real.port, "token": ""})
        try:
            self.assertIsNotNone(session)
            self.assertTrue(session.whoami.get("is_admin"),
                            "the host's own workspace did not know it was the host, so it hid the requests")
        finally:
            session.close()

    async def test_a_members_project_reaches_the_hosts_workspace_and_runs_once_approved(self):
        from test_tui import settle
        from core.interface.app import AppsPane, ClientTUI, host_session
        sent = self.member.call("deploy", archive=portfolio_archive(), runtime="static", app_name="Portfolio")
        self.assertEqual(sent["status"], "PENDING_APPROVAL")
        self.assertEqual([row["status"] for row in self.member.call("my_requests")], ["PENDING"])

        # Exactly how My Servers → Workspace opens it.
        session = host_session({"port": self.real.port, "token": ""})
        app = ClientTUI(client=session)
        try:
            async with app.run_test(size=(150, 48)) as pilot:
                await pilot.pause()
                await pilot.click("#go-apps")
                pane = app.screen.query_one(AppsPane)
                table = pane.query_one("#approvals")
                self.assertTrue(await settle(pilot, lambda: pane.query_one("#host-approvals").display and table.row_count == 1,
                                             attempts=150), "the host never saw the member's project")
                self.assertIn("Portfolio", str(table.get_row_at(0)[1]))
        finally:
            session.close()

        host = host_session({"port": self.real.port, "token": ""})
        try: self.assertEqual(host.call("approve_deployment", request_id=sent["request_id"])["status"], "QUEUED")
        finally: host.close()
        status = ""
        for _ in range(120):
            row = self.member.call("my_requests")[0]; status = row["status"]
            if status in {"RUNNING", "FAILED"}: break
            time.sleep(0.25)
        self.assertEqual(status, "RUNNING", row.get("note"))
        self.assertTrue(row.get("port"))


class HostDetection(unittest.TestCase):
    """The host is the host however they joined their own server."""

    def handler(self, peer: str, local: str, own=(), admin="device-host"):
        from core.server import ControlHandler
        handler = object.__new__(ControlHandler)
        handler.client_address = (peer, 40000)
        handler.request = SimpleNamespace(getsockname=lambda: (local, 5050))
        handler.server = SimpleNamespace(own_addresses=frozenset(own), admin_device=admin)
        return handler

    def test_a_connection_from_this_machines_own_address_is_the_host_even_if_the_list_is_stale(self):
        # The address list is taken at start-up; the laptop's address can change after it.
        self.assertTrue(self.handler("192.168.1.15", "192.168.1.15").is_host({"id": "device-host"}))
        self.assertTrue(self.handler("::ffff:192.168.1.15", "::ffff:192.168.1.15").is_host({"id": "device-host"}))

    def test_another_computer_is_never_the_host(self):
        self.assertFalse(self.handler("192.168.1.3", "192.168.1.15").is_host({"id": "device-host"}))

    def test_the_wrong_device_on_this_machine_is_not_the_host(self):
        self.assertFalse(self.handler("127.0.0.1", "127.0.0.1").is_host({"id": "device-app"}))
        self.assertFalse(self.handler("192.168.1.15", "192.168.1.15").is_host({"id": "device-app"}))


class AppsPaneAsksTheServer(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.ident = patch("core.security.identity.identity_path", return_value=Path(self.temp.name) / "device.json")
        self.ident.start()
        self.quiet = patch("core.system.discovery.listen_for_announcements"); self.quiet.start()

    def tearDown(self):
        self.quiet.stop(); self.ident.stop(); self.temp.cleanup()

    async def test_a_session_without_whoami_still_shows_the_host_their_requests(self):
        from test_tui import FakeClient, settle
        from core.interface.app import AppsPane, ClientTUI
        client = FakeClient()                      # no whoami kept on the session
        waiting = [{"id": 4, "app_name": "Calculator", "display_name": "vm member", "runtime": "python",
                    "upload_bytes": 100, "created_at": "2026-11-29 09:00:00"}]
        original = client.call

        def call(action, **extra):
            if action == "whoami": return {"id": "device-test", "is_admin": True}
            if action == "deployment_requests": return list(waiting)
            return original(action, **extra)
        client.call = call
        app = ClientTUI(client)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            await pilot.click("#go-apps")
            pane = app.screen.query_one(AppsPane)
            self.assertTrue(await settle(pilot, lambda: pane.query_one("#approvals").row_count == 1, attempts=120))
            self.assertTrue(pane.query_one("#host-approvals").display)

    async def test_requests_already_waiting_are_announced_when_the_host_opens_apps(self):
        from test_tui import FakeClient, settle
        from core.interface.app import ClientTUI
        client = FakeClient(); client.whoami = {"is_admin": True}
        original = client.call
        client.call = lambda action, **extra: ([{"id": 9, "app_name": "Quiz", "display_name": "alice", "runtime": "node",
                                                 "upload_bytes": 1, "created_at": "2026-11-29 09:00:00"}]
                                               if action == "deployment_requests" else original(action, **extra))
        app = ClientTUI(client)
        notices = []
        original_notify = app.notify
        app.notify = lambda message, **kw: (notices.append(str(message)), original_notify(message, **kw))[1]
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.click("#go-apps")
            self.assertTrue(await settle(pilot, lambda: any("waiting for your approval" in text for text in notices),
                                         attempts=120), notices)

    async def test_one_failing_list_does_not_hide_the_hosts_approvals(self):
        from test_tui import FakeClient, settle
        from core.interface.app import AppsPane, ClientTUI
        client = FakeClient(); client.whoami = {"is_admin": True}
        original = client.call

        def call(action, **extra):
            if action == "apps": raise RuntimeError("apps listing failed")
            if action == "deployment_requests": return [{"id": 2, "app_name": "Site", "display_name": "bob",
                                                         "runtime": "static", "upload_bytes": 1, "created_at": ""}]
            return original(action, **extra)
        client.call = call
        app = ClientTUI(client)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.click("#go-apps")
            pane = app.screen.query_one(AppsPane)
            self.assertTrue(await settle(pilot, lambda: pane.query_one("#approvals").row_count == 1, attempts=120))

    async def test_a_member_is_told_plainly_when_their_project_was_not_sent(self):
        from test_tui import FakeClient, settle
        from core.interface.app import AppsPane, ClientTUI, Notice
        client = FakeClient()
        original = client.call

        def call(action, **extra):
            if action == "deploy": raise RuntimeError("guest application hosting is disabled by the host")
            return original(action, **extra)
        client.call = call
        app = ClientTUI(client)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.click("#go-apps")
            pane = app.screen.query_one(AppsPane)
            pane.upload_project(ROOT / "tests" / "fixtures" / "projects" / "portfolio-site",
                                {"name": "Portfolio", "runtime": "static", "summary": ""})
            self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, Notice), attempts=120))
            self.assertEqual(app.screen.notice_title, "PROJECT NOT SENT")
            self.assertIn("hosting is disabled", app.screen.message)


class FirewallAndListening(unittest.TestCase):
    def write(self, name: str, text: str) -> Path:
        path = Path(self.temp.name) / name; path.write_text(text, encoding="utf-8"); return path

    def setUp(self): self.temp = tempfile.TemporaryDirectory()
    def tearDown(self): self.temp.cleanup()

    def test_ufw_on_with_a_dropping_default_is_reported_with_the_fix(self):
        from core.server import firewall_warning
        conf = self.write("ufw.conf", "# comment\nENABLED=yes\nLOGLEVEL=low\n")
        defaults = self.write("ufw", 'IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\n')
        text = firewall_warning(5050, 5051, conf, defaults)
        self.assertIn("sudo ufw allow 5050/tcp", text)
        self.assertIn("5051/udp", text)

    def test_no_warning_when_ufw_is_off_accepting_or_absent(self):
        from core.server import firewall_warning
        self.assertEqual(firewall_warning(5050, 5051, self.write("a.conf", "ENABLED=no\n"), Path("/nonexistent")), "")
        self.assertEqual(firewall_warning(5050, 5051, self.write("b.conf", "ENABLED=yes\n"),
                                          self.write("d", 'DEFAULT_INPUT_POLICY="ACCEPT"\n')), "")
        self.assertEqual(firewall_warning(5050, 5051, Path("/nonexistent/ufw.conf")), "")

    def test_netcheck_does_not_call_a_root_only_ufw_inactive(self):
        script = (ROOT / "shell" / "netcheck.sh").read_text(encoding="utf-8")
        self.assertNotIn("ufw status 2>/dev/null | awk", script)
        self.assertIn("ENABLED=yes", script)

    def test_the_server_listens_only_once_it_is_ready(self):
        source = (ROOT / "core" / "server.py").read_text(encoding="utf-8")
        self.assertIn("bind_and_activate=False", source)
        self.assertLess(source.index("server.manager.restore_auto_start()"), source.index("server.server_activate()"))


class IsolationIsLoggedAndAnswered(unittest.TestCase):
    def test_a_refused_connection_is_logged_and_told_why_not_left_hanging(self):
        import socket
        from core.server import ControlHandler, ThreadedServer
        from core.platform.protocol import receive_message, send_message
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        server = ThreadedServer(("127.0.0.1", 0), ControlHandler)
        try:
            server.token = ""
            server.manager = SimpleNamespace(database=SimpleNamespace(get_policy=lambda: {"allowed_networks": ["10.99.0.0/16"]}))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            output = io.StringIO()
            # Loopback is always let in, so stand in for a peer outside the allowed range.
            with redirect_stdout(output), patch("core.system.network.address_allowed", return_value=False):
                connection = socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=5)
                send_message(connection, {"action": "hello", "token": ""})
                reply = receive_message(connection)
                connection.close()
                time.sleep(0.2)
            self.assertFalse(reply["ok"])
            self.assertIn("not permitted", reply["error"])
            self.assertIn("Refused a connection from 127.0.0.1", output.getvalue())
        finally:
            server.shutdown(); server.server_close(); temp.cleanup()


class DriveUploadsGoWhereTheLeftPanelSays(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.ident = patch("core.security.identity.identity_path", return_value=Path(self.temp.name) / "device.json")
        self.ident.start()
        self.quiet = patch("core.system.discovery.listen_for_announcements"); self.quiet.start()
        self.source = Path(self.temp.name) / "notes.txt"; self.source.write_text("lecture notes", encoding="utf-8")

    def tearDown(self):
        self.quiet.stop(); self.ident.stop(); self.temp.cleanup()

    def client(self):
        from test_tui import FakeClient
        client = FakeClient()
        self.bob = client.add_person("device-bob", "Bob"); self.carol = client.add_person("device-carol", "Carol")
        client.add_group("group-lab", "Lab Team")
        original = client.call

        def call(action, **extra):
            if action == "friends": return [dict(self.bob, relation="friend", since="2026-11-28 09:00:00")]
            if action == "group_recipients": return [client.me, self.carol]
            return original(action, **extra)
        client.call = call
        return client

    async def upload_in(self, kind: str):
        from test_tui import settle
        from textual.widgets import Static
        from core.interface.app import ClientTUI, DrivePane
        client = self.client()
        app = ClientTUI(client)
        async with app.run_test(size=(170, 50)) as pilot:
            await pilot.pause()
            drive = app.screen.query_one(DrivePane)
            self.assertTrue(await settle(pilot, lambda: any(view["kind"] == "group" for view in drive.views)))
            drive.view = next(view for view in drive.views if view["kind"] == kind)
            drive.update_target_label(); await pilot.pause()
            label = str(drive.query_one("#drive-target", Static).render())
            drive.query_one("#file-path").value = str(self.source)
            drive.upload()
            self.assertTrue(await settle(pilot, lambda: any(action == "drive_upload" for action, _ in client.sent),
                                         attempts=150))
        sent = next(extra for action, extra in client.sent if action == "drive_upload")
        return label, sent

    async def test_my_drive_is_for_me_alone(self):
        label, sent = await self.upload_in("mine")
        self.assertIn("Uploading to: My drive", label)
        self.assertEqual(sent["scope"], "private")
        self.assertEqual(set(sent["payload"]["envelopes"]), {"device-test"})

    async def test_everyone_is_for_every_member(self):
        label, sent = await self.upload_in("public")
        self.assertIn("Uploading to: Everyone", label)
        self.assertEqual(sent["scope"], "public")
        self.assertEqual(set(sent["payload"]["envelopes"]), {"device-test", "device-bob", "device-carol"})

    async def test_a_friend_is_shared_with_that_friend_only(self):
        label, sent = await self.upload_in("friend")
        self.assertIn("Uploading to: @ Bob", label)
        self.assertEqual(sent["scope"], "shared")
        self.assertEqual(set(sent["payload"]["envelopes"]), {"device-test", "device-bob"})

    async def test_a_group_is_for_that_group(self):
        label, sent = await self.upload_in("group")
        self.assertIn("Uploading to: # Lab Team", label)
        self.assertEqual(sent["scope"], "group:group-lab")
        self.assertEqual(set(sent["payload"]["envelopes"]), {"device-test", "device-carol"})


if __name__ == "__main__":
    unittest.main()
