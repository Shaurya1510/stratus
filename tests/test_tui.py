import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from textual.widgets import Button, DataTable, Input

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.security.e2ee import encrypt, generate_ecdh_keypair, generate_keypair
from core.interface.app import (AdminTUI, ChatPane, ClientTUI, DeleteServer, DrivePane, JoinScreen, ServerPicker,
                                SetupTUI, WorkspaceScreen, day_label, human_size, local_path)


class FakeClient:
    """A host that answers like the real one, so decryption paths are exercised."""

    host = "192.168.1.50"
    server_name = "Test Server"
    latency_ms = 3.0

    def __init__(self):
        private, public = generate_keypair()
        ecdh_private, ecdh_public = generate_ecdh_keypair()
        self.identity = {"id": "device-test", "display_name": "test@linux", "hostname": "linux", "platform": "linux",
                         "encryption_private_key": private, "encryption_public_key": public,
                         "ecdh_private_key": ecdh_private, "ecdh_public_key": ecdh_public}
        self.me = {"id": "device-test", "display_name": "test@linux", "encryption_public_key": public, "ecdh_public_key": ecdh_public}
        self.sent = []
        self.messages = []
        self.files = []
        self.others = []
        self.groups = []

    def add_message(self, body: str, conversation: str = "general"):
        payload = encrypt(body.encode(), [self.me], conversation.encode())
        self.messages.append({"id": len(self.messages) + 1, "sender_device_id": "device-test",
                              "sender_name": "test@linux", "created_at": "2026-08-29 10:00:00", "payload": payload})

    def add_file(self, name: str, scope: str = "private", partner: dict | None = None):
        file_id = format(len(self.files) + 1, "032x")
        audience = [self.me] if partner is None else [self.me, partner]
        self.files.append({"id": file_id, "owner_device_id": "device-test", "owner_name": "test@linux",
                           "scope": scope, "ciphertext_bytes": 2048, "created_at": "2026-08-29 10:00:00",
                           "encrypted_name": encrypt(name.encode(), audience, file_id.encode()),
                           "payload": encrypt(b"content", audience, file_id.encode())})

    def add_person(self, device_id: str, name: str):
        _, public = generate_ecdh_keypair()
        person = {"id": device_id, "display_name": name, "ecdh_public_key": public}
        self.others.append(person)
        return person

    def add_group(self, group_id: str, name: str):
        self.groups.append({"id": group_id, "name": name, "type": "group"})
        return self.groups[-1]

    def call(self, action, **extra):
        self.sent.append((action, extra))
        if action == "policy": return {"guest_deploy_enabled": 1, "require_approval": 1, "max_apps_per_device": 2,
                                       "max_upload_mb": 10, "max_data_mb": 500, "max_memory_mb": 256,
                                       "max_cpu_percent": 25, "inactivity_minutes": 60}
        if action == "recipients": return [self.me] + self.others
        if action == "devices": return [dict(self.me, hostname="linux", platform="linux", first_seen="2026-08-29 09:00:00",
                                             last_seen="2026-08-29 10:00:00", approved=1, blocked=0)]
        if action in {"apps", "list"}: return [{"id": "app1", "name": "class-quiz", "owner": "device-test",
                                                "status": "RUNNING", "port": 8001, "runtime": "python"}]
        if action == "chat_messages": return [row for row in self.messages if row["id"] > int(extra.get("after", 0))]
        if action == "chat_overview": return {"general": {"last_id": len(self.messages), "total": len(self.messages)}}
        if action == "drive_list": return self.files
        if action == "drive_get": return next(item for item in self.files if item["id"] == extra["id"])
        if action == "groups": return self.groups
        if action == "deployment_requests": return []
        return {"status": "ok"}

    def cached(self, action, **extra): return self.call(action, **extra)


WIFI = [{"interface": "Wi-Fi", "address": "192.168.1.2", "prefix": 24, "broadcast": "192.168.1.255",
         "network": "192.168.1.0/24", "kind": "wifi", "ssid": "Campus", "title": "Wi-Fi · Campus",
         "label": "Wi-Fi · Campus  (192.168.1.2 on 192.168.1.0/24)"}]


async def settle(pilot, check, attempts: int = 60):
    """Wait for a background worker to finish without a fixed sleep."""
    for _ in range(attempts):
        await pilot.pause()
        if check(): return True
        await asyncio.sleep(0.02)
    return False


class HelperTests(unittest.TestCase):
    def test_human_size(self):
        self.assertEqual(human_size(0), "0 B")
        self.assertEqual(human_size(2048), "2.0 KB")

    def test_local_path_accepts_dragged_uri_and_quotes(self):
        self.assertEqual(local_path("'/home/me/a file.pdf'").name, "a file.pdf")
        self.assertEqual(local_path("file:///home/me/a%20file.pdf").name, "a file.pdf")


class TuiTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.patcher = patch("core.security.identity.identity_path", return_value=Path(self.temp.name) / "device.json")
        self.patcher.start()
        # Servers really running on this network would otherwise announce themselves into these tests.
        self.quiet = patch("core.system.discovery.listen_for_announcements"); self.quiet.start()

    def tearDown(self):
        self.quiet.stop(); self.patcher.stop(); self.temp.cleanup()

    async def test_client_dashboard_and_chat_screen_mount(self):
        app = ClientTUI(FakeClient())
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            self.assertIsInstance(app.screen, WorkspaceScreen)
            self.assertIsNotNone(app.screen.query_one("#composer"))

    async def test_chat_decrypts_history_and_sends_encrypted(self):
        client = FakeClient(); client.add_message("hello from the vm")
        app = ClientTUI(client)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            self.assertTrue(await settle(pilot, lambda: any(action == "chat_messages" for action, _ in client.sent)))
            screen = app.screen.query_one(ChatPane)
            screen.query_one("#composer").focus()
            screen.query_one("#composer").value = "reply from the test"
            await pilot.press("enter")
            sent = None
            self.assertTrue(await settle(pilot, lambda: any(action == "chat_send" for action, _ in client.sent)))
            for action, extra in client.sent:
                if action == "chat_send": sent = extra
            self.assertEqual(sent["conversation_id"], "general")
            self.assertIn("device-test", sent["payload"]["envelopes"])
            self.assertNotIn("reply from the test", str(sent["payload"]))

    async def test_chat_groups_a_run_and_dates_the_conversation(self):
        client = FakeClient()
        client.add_message("first line"); client.add_message("second line")
        app = ClientTUI(client)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            screen = app.screen.query_one(ChatPane)
            self.assertTrue(await settle(pilot, lambda: screen.last >= 2))
            written = "\n".join(
                segment.text for line in screen.query_one("#messages").lines for segment in line._segments)
            # The sender is named once for the run, and the day is announced once.
            self.assertEqual(written.count("test@linux"), 1, written)
            self.assertEqual(written.count(day_label("2026-08-29 10:00:00")), 1, written)
            self.assertIn("first line", written)
            self.assertIn("second line", written)
            # The header says who can read the conversation.
            self.assertIn("readable by", str(screen.query_one("#conversation-title").content))

    async def test_chat_shows_an_attachment_as_an_attachment(self):
        client = FakeClient()
        client.add_message("[Encrypted attachment: report.pdf · Drive ID " + "a" * 32 + "]")
        app = ClientTUI(client)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            screen = app.screen.query_one(ChatPane)
            self.assertTrue(await settle(pilot, lambda: screen.last >= 1))
            written = "\n".join(
                segment.text for line in screen.query_one("#messages").lines for segment in line._segments)
            self.assertIn("attachment", written)
            self.assertIn("report.pdf", written)
            self.assertNotIn("Drive ID", written)

    def test_message_markup_cannot_be_injected(self):
        body = ChatPane.message_body(None, "[bold red]not a style[/]")
        self.assertIn(r"\[bold red]", body)

    async def test_drive_lists_decrypted_names(self):
        client = FakeClient(); client.add_file("Projects/report.pdf")
        app = ClientTUI(client)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            await pilot.click("#go-drive")
            screen = app.screen.query_one(DrivePane)
            table = screen.query_one("#files")
            self.assertTrue(await settle(pilot, lambda: table.row_count > 0))
            self.assertEqual(str(table.get_row_at(0)[0]), "Projects/report.pdf")

    async def test_drive_views_filter_the_table(self):
        client = FakeClient()
        bob = client.add_person("device-bob", "bob@linux")
        client.add_group("group-lab", "Lab Team")
        client.add_file("my-notes.txt", "private")
        client.add_file("slides.pdf", "public")
        client.add_file("for-bob.zip", "direct", partner=bob)
        client.add_file("team-plan.md", "group:group-lab")

        app = ClientTUI(client)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause()
            await pilot.click("#go-drive")
            screen = app.screen.query_one(DrivePane)
            table = screen.query_one("#files")
            # My drive opens first: every file of mine that is not for everyone.
            self.assertTrue(await settle(pilot, lambda: table.row_count == 3))

            views = screen.query_one("#view-list")
            labels = [str(views.get_option_at_index(i).prompt) for i in range(views.option_count)]
            self.assertTrue(any("My drive" in text and "(3)" in text for text in labels), labels)
            self.assertTrue(any("Everyone" in text and "(1)" in text for text in labels), labels)
            self.assertTrue(any("Lab Team" in text and "(1)" in text for text in labels), labels)
            self.assertFalse(any("All files" in text for text in labels), labels)

            # Selecting a view narrows the table to just that slice.
            everyone = next(i for i, text in enumerate(labels) if "Everyone" in text)
            screen.view = screen.views[everyone]
            screen.render_files(screen.rows)
            await pilot.pause()
            self.assertEqual(table.row_count, 1)
            self.assertEqual(str(table.get_row_at(0)[0]), "slides.pdf")

    async def test_drive_names_who_a_file_is_shared_with(self):
        client = FakeClient()
        bob = client.add_person("device-bob", "bob@linux")
        client.add_group("group-lab", "Lab Team")
        client.add_file("for-bob.zip", "direct", partner=bob)
        client.add_file("team-plan.md", "group:group-lab")

        app = ClientTUI(client)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause()
            await pilot.click("#go-drive")
            table = app.screen.query_one("#files")
            self.assertTrue(await settle(pilot, lambda: table.row_count == 2))
            shared_with = {str(table.get_row_at(index)[2]) for index in range(2)}
            self.assertIn("@ bob@linux", shared_with)
            self.assertIn("# Lab Team", shared_with)


    async def test_apps_and_members_screens_render(self):
        client = FakeClient()
        app = ClientTUI(client)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            await pilot.click("#go-apps")
            table = app.screen.query_one("#apps")
            self.assertTrue(await settle(pilot, lambda: table.row_count > 0))
            self.assertIn("8001", str(table.get_row_at(0)[3]))
            await pilot.click("#go-members")
            members = app.screen.query_one("#members")
            self.assertTrue(await settle(pilot, lambda: members.row_count > 0))

    async def test_join_screen_lists_discovered_servers(self):
        """Choosing an open server joins it at once: no form, no password box."""
        found = [{"name": "Classroom", "host": "192.168.1.7", "control_port": 5050}]
        joined = []
        # discover_here is stubbed too: a real server running on the machine
        # under test would otherwise be listed first.
        with patch("core.system.discovery.discover", return_value=found), \
             patch("core.system.discovery.discover_here", return_value=[]), \
             patch.object(JoinScreen, "connect", lambda screen, host, port, token, listed=None:
                          joined.append((host, port, token))):
            app = ClientTUI()
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                screen = app.screen
                self.assertIsInstance(screen, JoinScreen)
                listing = screen.query_one("#server-list")
                self.assertTrue(await settle(pilot, lambda: listing.option_count > 0))
                listing.focus()
                await pilot.pause()
                await pilot.press("enter")
                await pilot.pause()
                self.assertEqual(joined, [("192.168.1.7", 5050, "")])
                self.assertIsInstance(app.screen, JoinScreen, "a form or prompt opened for an open server")
                # The manual form is left alone: it is for private servers.
                self.assertEqual(screen.query_one("#join-host").value, "")

    async def test_a_server_found_quickly_is_never_taken_off_the_screen(self):
        """The search runs in two phases and the second must only ever add.

        The wider phase re-runs broadcast internally, and UDP loses packets, so
        a server that answered a second ago can easily fail to answer again.
        Replacing the list rather than merging it took a server off the screen
        the user was about to click, and put "no servers answered" in its place.
        """
        quick = [{"name": "Friend's Server", "host": "192.168.43.99", "control_port": 5050}]
        with patch("core.system.discovery.discover", return_value=quick),\
             patch("core.system.discovery.discover_everywhere", return_value=[]),\
             patch("core.system.network.local_interfaces", return_value=[]):
            app = ClientTUI()
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                listing = app.screen.query_one("#server-list")
                self.assertTrue(await settle(pilot, lambda: listing.option_count == 1))
                for _ in range(20): await pilot.pause(0.05)
                shown = [str(listing.get_option_at_index(index).prompt)
                         for index in range(listing.option_count)]
                status = str(app.screen.query_one("#join-status").content)

        self.assertTrue(any("Friend's Server" in line for line in shown), shown)
        self.assertNotIn("still searching", status.lower())

    async def test_a_failing_wide_search_keeps_what_was_already_found(self):
        quick = [{"name": "Friend's Server", "host": "192.168.43.99", "control_port": 5050}]
        with patch("core.system.discovery.discover", return_value=quick),\
             patch("core.system.discovery.discover_everywhere", side_effect=OSError("gone")),\
             patch("core.system.network.local_interfaces", return_value=[]):
            app = ClientTUI()
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                listing = app.screen.query_one("#server-list")
                self.assertTrue(await settle(pilot, lambda: listing.option_count == 1))
                for _ in range(20): await pilot.pause(0.05)
                status = str(app.screen.query_one("#join-status").content)
                count = listing.option_count

        self.assertEqual(count, 1, "the server was lost when the wider search failed")
        self.assertNotIn("still searching", status.lower(),
                         "the status never settled after the search ended")

    async def test_a_server_found_by_both_searches_is_listed_once(self):
        both = [{"name": "Friend's Server", "host": "192.168.43.99", "control_port": 5050}]
        with patch("core.system.discovery.discover", return_value=list(both)),\
             patch("core.system.discovery.discover_everywhere", return_value=list(both)),\
             patch("core.system.network.local_interfaces", return_value=[]):
            app = ClientTUI()
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                listing = app.screen.query_one("#server-list")
                self.assertTrue(await settle(pilot, lambda: listing.option_count >= 1))
                for _ in range(20): await pilot.pause(0.05)
                count = listing.option_count
        self.assertEqual(count, 1, "one server was listed twice")

    async def test_an_empty_search_names_this_devices_own_network(self):
        """"Nothing found" is useless on its own.

        Showing this device's address lets two people compare in one glance:
        if the first three numbers differ they are on separate networks, which
        is the commonest cause and one no amount of searching can fix.
        """
        interfaces = [{"interface": "eth0", "address": "192.168.226.130", "prefix": 24,
                       "broadcast": "192.168.226.255", "network": "192.168.226.0/24"}]
        with patch("core.system.discovery.discover", return_value=[]),\
             patch("core.system.discovery.discover_everywhere", return_value=[]),\
             patch("core.system.network.local_interfaces", return_value=interfaces):
            app = ClientTUI()
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                screen = app.screen
                listing = screen.query_one("#server-list")
                self.assertTrue(await settle(pilot, lambda: listing.option_count > 0))
                shown = "\n".join(str(listing.get_option_at_index(index).prompt)
                                  for index in range(listing.option_count))
                status = str(screen.query_one("#join-status").content)

        self.assertIn("192.168.226.130", shown)
        self.assertIn("192.168.226.0/24", shown)
        self.assertIn("eth0", shown)
        # The two causes the user cannot deduce on their own.
        self.assertIn("NAT", shown)
        self.assertIn("Bridged", shown)
        self.assertIn("hotspot", shown.lower())
        # And the way forward, which always works.
        self.assertIn("manually", (shown + status).lower())

    async def test_the_diagnosis_never_offers_a_fake_server_to_select(self):
        """The explanation is rendered into the server list, so none of those
        lines may be selectable — choosing one would index into an empty list."""
        with patch("core.system.discovery.discover", return_value=[]),\
             patch("core.system.discovery.discover_everywhere", return_value=[]),\
             patch("core.system.network.local_interfaces", return_value=[]):
            app = ClientTUI()
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                listing = app.screen.query_one("#server-list")
                self.assertTrue(await settle(pilot, lambda: listing.option_count > 0))
                disabled = [listing.get_option_at_index(index).disabled
                            for index in range(listing.option_count)]
        self.assertTrue(all(disabled), "an explanation line could be selected as a server")

    async def test_admin_dashboard_applies_a_preset(self):
        client = FakeClient()
        app = AdminTUI(client.call, {"name": "Test", "storage": "/mnt/test", "port": 5050})
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            self.assertIsNotNone(app.screen.query_one("#preset"))
            app.screen.query_one("#preset").value = "medium"
            await pilot.pause()
            changes = [extra for action, extra in client.sent if action == "set-policy"]
            self.assertTrue(changes)
            # The preset is worked out from this laptop, not a fixed table.
            from core.system.presets import presets_for
            expected = presets_for(app.screen.capabilities()["machine"])["medium"]
            self.assertEqual(changes[0]["changes"]["max_memory_mb"], expected["max_memory_mb"])
            self.assertEqual(changes[0]["changes"]["max_apps_per_device"], expected["max_apps_per_device"])


    async def test_setup_collects_a_host_choice_and_warns_about_exfat(self):
        drives = [{"label": "Backup HDD", "model": "", "path": "/dev/sdb1", "filesystem": "exfat", "mount": "/mnt/hdd",
                   "free": 12 * 1024 ** 3, "size": 500 * 1024 ** 3, "removable": True, "rotational": True, "uuid": "A1B2"}]
        app = SetupTUI(lambda: drives)
        with patch("core.system.network.network_choices", return_value=WIFI):
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause()
                await pilot.click("#host")
                table = app.screen.query_one("#storage-table")
                self.assertTrue(await settle(pilot, lambda: table.row_count > 0))
                self.assertIn("exfat", app.screen.warning.lower())
                app.screen.query_one("#server-name").value = "Lecture Hall"
                self.assertFalse(app.screen.query_one("#password-box").display, "no password box for an open server")
                app.screen.query_one("#admission").value = "password+approve"
                await pilot.pause()
                self.assertTrue(app.screen.query_one("#password-box").display)
                app.screen.query_one("#server-token").value = "secret"
                app.screen.query_one("#server-token2").value = "secret"
                app.screen.query_one("#create").press()
                await pilot.pause()
        self.assertEqual(app.result["mode"], "host")
        self.assertEqual(app.result["name"], "Lecture Hall")
        self.assertEqual(app.result["token"], "secret")
        self.assertTrue(app.result["visibility"]["approve_joins"])
        self.assertEqual(app.result["visibility"]["network"], "192.168.1.0/24")
        self.assertEqual(app.result["selection"]["mount"], "/mnt/hdd")
        self.assertEqual(app.result["preset"], "medium")

    async def test_setup_refuses_a_private_server_without_a_password(self):
        drives = [{"label": "Disk", "path": "C:\\", "filesystem": "NTFS", "mount": "C:\\", "free": 9 * 1024 ** 3,
                   "size": 99 * 1024 ** 3, "removable": False, "rotational": False, "uuid": "1"}]
        app = SetupTUI(lambda: drives)
        with patch("core.system.network.network_choices", return_value=WIFI):
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause()
                await pilot.click("#host")
                self.assertTrue(await settle(pilot, lambda: app.screen.query_one("#storage-table").row_count > 0))
                app.screen.query_one("#listing").value = "private"
                await pilot.pause()
                app.screen.query_one("#create").press()
                await pilot.pause()
                self.assertIsNone(app.result, "a private open server was accepted")

    async def test_setup_says_when_no_network_is_connected(self):
        app = SetupTUI(lambda: [])
        with patch("core.system.network.network_choices", return_value=[]), \
             patch("core.system.wifi.networks_in_range", return_value=[]):
            async with app.run_test(size=(140, 50)) as pilot:
                await pilot.pause()
                await pilot.click("#host")
                await pilot.pause()
                listing = app.screen.query_one("#network-list")
                text = " ".join(str(listing.get_option_at_index(i).prompt) for i in range(listing.option_count))
                self.assertIn("not on any network", text)
                self.assertNotIn("All networks", text)

    async def test_setup_can_choose_join(self):
        app = SetupTUI(lambda: [])
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            await pilot.click("#join")
            await pilot.pause()
        self.assertEqual(app.result["mode"], "join")


    async def test_start_screen_offers_existing_servers_when_there_are_some(self):
        servers = [{"name": "Class A", "storage": "/mnt/a", "port": 5050, "token": "x"}]
        with patch("core.system.registry.known_servers", return_value=servers):
            app = SetupTUI(lambda: [])
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                self.assertTrue(app.screen.query("#open-server"), "no button to open an existing server")
                await pilot.click("#open-server")
                await pilot.pause()
                self.assertIsInstance(app.screen, ServerPicker)

    async def test_start_screen_offers_my_servers_even_when_there_are_none(self):
        with patch("core.system.registry.known_servers", return_value=[]):
            app = SetupTUI(lambda: [])
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                self.assertIn("(0)", str(app.screen.query_one("#open-server", Button).label))
                self.assertTrue(app.screen.query("#host"))
                await pilot.click("#open-server")
                self.assertTrue(await settle(pilot, lambda: isinstance(app.screen, ServerPicker)))
                self.assertIn("No servers yet", str(app.screen.query_one("#picker-status").content))

    async def test_removing_a_server_does_not_bring_it_back(self):
        """The bug this covers: the start screen captured its list once, so a
        server removed in the picker reappeared the next time it was opened."""
        remaining = [
            {"name": "Class A", "storage": "/mnt/a/StratusData/servers/a", "port": 5050},
            {"name": "Class B", "storage": "/mnt/b/StratusData/servers/b", "port": 5050},
        ]
        def known(): return list(remaining)
        def forget(storage):
            remaining[:] = [item for item in remaining if item["storage"] != storage]

        with patch("core.system.registry.known_servers", side_effect=known),\
             patch("core.system.registry.forget", side_effect=forget),\
             patch("core.system.registry.running_server", return_value=None):
            app = SetupTUI(lambda: [])
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                await pilot.click("#open-server")
                await pilot.pause()
                picker = app.screen
                self.assertEqual(picker.query_one(DataTable).row_count, 2)

                picker.do_forget(remaining[0])
                await pilot.pause()
                self.assertEqual(picker.query_one(DataTable).row_count, 1)

                # Back out and open the picker again: the removal must have stuck.
                app.pop_screen()
                await pilot.pause()
                self.assertIn("(1)", str(app.screen.query_one("#open-server", Button).label))
                await pilot.click("#open-server")
                await pilot.pause()
                self.assertEqual(app.screen.query_one(DataTable).row_count, 1)

    async def test_deleting_needs_the_name_typed_exactly(self):
        server = {"name": "Class A", "storage": "/mnt/a/StratusData/servers/a", "port": 5050}
        app = SetupTUI(lambda: [])
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            outcome = []
            app.push_screen(DeleteServer(server, {"devices": 3, "applications": 1, "size_bytes": 2048}),
                            outcome.append)
            await pilot.pause()
            screen = app.screen
            self.assertIsInstance(screen, DeleteServer)

            # A near miss must not delete anything.
            screen.query_one("#delete-name", Input).value = "Class"
            screen.attempt()
            await pilot.pause()
            self.assertEqual(outcome, [])
            self.assertIsInstance(app.screen, DeleteServer)

            screen.query_one("#delete-name", Input).value = "Class A"
            screen.attempt()
            await pilot.pause()
            self.assertEqual(outcome, [True])

    async def test_picker_refuses_to_delete_the_running_server(self):
        servers = [{"name": "Live", "storage": "/mnt/a/StratusData/servers/a", "port": 5050}]
        running = {"name": "Live", "storage": "/mnt/a/StratusData/servers/a", "pid": 4242}
        with patch("core.system.registry.known_servers", return_value=servers),\
             patch("core.system.registry.running_server", return_value=running):
            app = SetupTUI(lambda: [])
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                await pilot.click("#open-server")
                await pilot.pause()
                await pilot.click("#delete")
                await pilot.pause()
                # No confirmation appears at all: the refusal happens first.
                self.assertIsInstance(app.screen, ServerPicker)

    async def test_picker_lists_servers_and_marks_a_disconnected_drive(self):
        servers = [
            {"name": "On the laptop", "storage": "/mnt/here/StratusData/servers/a", "port": 5050},
            {"name": "On a USB stick", "storage": "/mnt/gone/StratusData/servers/b", "port": 5050},
        ]
        with patch("core.system.registry.known_servers", return_value=servers),              patch("core.system.registry.running_server", return_value=None):
            app = SetupTUI(lambda: [])
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                await pilot.click("#open-server")
                await pilot.pause()
                table = app.screen.query_one("#server-table")
                self.assertTrue(await settle(pilot, lambda: table.row_count == 2))
                rows = [str(table.get_row_at(index)) for index in range(2)]
                self.assertTrue(any("drive not connected" in row for row in rows))

    async def test_picker_refuses_to_start_a_second_server(self):
        servers = [{"name": "Class A", "storage": "/mnt/a", "port": 5050}]
        running = {"name": "Already Running", "storage": "/mnt/b", "pid": 1234}
        with patch("core.system.registry.known_servers", return_value=servers),              patch("core.system.registry.running_server", return_value=running):
            app = SetupTUI(lambda: [])
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                await pilot.click("#open-server")
                await settle(pilot, lambda: app.screen.query("#server-table") != [])
                await pilot.click("#start")
                await pilot.pause()
                # It must not have exited with a start instruction.
                self.assertIsNone(app.result)


if __name__ == "__main__": unittest.main()


class PipelineScreenTests(unittest.IsolatedAsyncioTestCase):
    """The Send screen's report, the member's pipeline view and the host's fit check."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.patcher = patch("core.security.identity.identity_path", return_value=Path(self.temp.name) / "device.json")
        self.patcher.start()
        self.quiet = patch("core.system.discovery.listen_for_announcements"); self.quiet.start()

    def tearDown(self):
        self.quiet.stop(); self.patcher.stop(); self.temp.cleanup()

    async def test_the_send_screen_shows_the_detection_report_and_the_limit(self):
        from textual.app import App
        from textual.widgets import Static
        from core.interface.app import DeployDialog
        app = App()
        async with app.run_test(size=(150, 50)) as pilot:
            dialog = DeployDialog(160); app.push_screen(dialog); await pilot.pause()
            dialog.query_one("#project-path", Input).value = str(Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "projects" / "java-unit-converter")
            text = ""
            for _ in range(40):
                await pilot.pause(); text = str(dialog.query_one("#manifest-preview", Static).render())
                if "Resources" in text: break
            self.assertIn("Java (1)", text); self.assertIn("UnitConverter", text)
            self.assertIn("this needs about 192 MB, so the host has to allow more", text)

    async def test_the_send_screen_offers_a_choice_when_a_folder_holds_several_apps(self):
        from textual.app import App
        from textual.widgets import OptionList
        from core.interface.app import DeployDialog
        root = Path(self.temp.name) / "two"
        (root / "site").mkdir(parents=True); (root / "site" / "index.html").write_text("<h1>a</h1>")
        (root / "calc").mkdir(); (root / "calc" / "app.py").write_text("import os\nos.environ['PORT']\n")
        app = App()
        async with app.run_test(size=(150, 50)) as pilot:
            dialog = DeployDialog(); app.push_screen(dialog); await pilot.pause()
            dialog.query_one("#project-path", Input).value = str(root); await pilot.pause()
            self.assertTrue(dialog.query_one("#candidate-list", OptionList).display)
            self.assertEqual(sorted(item["path"].name for item in dialog.candidates), ["calc", "site"])
            self.assertEqual(dialog.chosen().parent, root)

    async def test_the_member_sees_each_stage_and_the_link(self):
        from core.interface.app import pipeline_text
        running = {"status": "RUNNING", "stages": [{"stage": "QUEUED", "seconds": 0.1}, {"stage": "BUILDING", "seconds": 1.2},
                                                    {"stage": "STARTING", "seconds": 0.6}, {"stage": "CHECKING", "seconds": 0.5}]}
        self.assertEqual(pipeline_text(running),
                         "Queued 0.1s → Building 1.2s → Starting 0.6s → Health check 0.5s → [#7ee2a8]● Running[/]")
        self.assertTrue(pipeline_text({"status": "FAILED", "stages": []}).endswith("Failed[/]"))
        client = FakeClient()
        original = client.call
        def call(action, **extra):
            if action == "my_requests":
                return [dict(running, id=1, app_name="Calculator", port=8005, note=""),
                        {"id": 2, "app_name": "Broken", "status": "FAILED", "stages": [], "note": "Syntax error in calc.py at line 3"}]
            return original(action, **extra)
        client.call = call
        app = ClientTUI(client)
        async with app.run_test(size=(160, 50)) as pilot:
            await pilot.pause()
            from core.interface.app import AppsPane
            pane = app.screen.query_one(AppsPane)
            table = pane.query_one("#my-requests", DataTable)
            self.assertTrue(await settle(pilot, lambda: table.row_count == 2))
            rows = [[str(cell) for cell in table.get_row_at(index)] for index in range(2)]
            self.assertIn("http://192.168.1.50:8005", rows[0][2])
            self.assertIn("Syntax error in calc.py at line 3", rows[1][2])

    async def test_the_host_review_offers_more_ram_or_blocks_a_too_big_project(self):
        from textual.app import App
        from core.interface.app import DeploymentReview
        base = {"request": {"app_name": "Converter", "display_name": "Alice"}, "detected": "Detected: Java program",
                "estimate": {"text": "Needs about 110 MB RAM; recommended 192 MB"}, "files": [], "flags": [], "notes": []}
        app = App()
        async with app.run_test(size=(150, 50)) as pilot:
            over = DeploymentReview(dict(base, fit={"verdict": "over_limit", "allow_mb": 192,
                                                    "text": "Needs more than your limit: give it about 192 MB"}))
            results = []
            app.push_screen(over, results.append); await pilot.pause()
            self.assertEqual(str(over.query_one("#allow", Button).label), "Allow 192 MB for this project")
            over.query_one("#allow", Button).press(); await pilot.pause()
            self.assertEqual(results, ["allow:192"])
            big = DeploymentReview(dict(base, fit={"verdict": "too_big", "allow_mb": 0,
                                                   "text": "Too big for this laptop: needs ~2048 MB, only 900 MB free"}))
            app.push_screen(big, results.append); await pilot.pause()
            self.assertFalse(big.query("#approve"))
            big.query_one("#deny", Button).press(); await pilot.pause()
            self.assertEqual(results[-1], "deny:Too big for this laptop: needs ~2048 MB, only 900 MB free")


class FriendsAndDriveScreenTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.patcher = patch("core.security.identity.identity_path", return_value=Path(self.temp.name) / "device.json")
        self.patcher.start()
        self.quiet = patch("core.system.discovery.listen_for_announcements"); self.quiet.start()

    def tearDown(self):
        self.quiet.stop(); self.patcher.stop(); self.temp.cleanup()

    def client(self):
        client = FakeClient()
        bob = client.add_person("device-bob", "Bob"); carol = client.add_person("device-carol", "Carol")
        original = client.call
        def call(action, **extra):
            if action == "friends":
                return [dict(carol, relation="incoming", since="2026-11-28 10:00:00"),
                        dict(bob, relation="friend", since="2026-11-28 09:00:00")]
            return original(action, **extra)
        client.call = call
        return client

    async def test_the_friends_section_lists_friends_and_requests(self):
        from core.interface.app import FriendsPane
        client = self.client()
        app = ClientTUI(client)
        async with app.run_test(size=(170, 50)) as pilot:
            await pilot.pause()
            app.screen.action_section("friends"); await pilot.pause()
            pane = app.screen.query_one(FriendsPane)
            table = pane.query_one("#friends", DataTable)
            self.assertTrue(await settle(pilot, lambda: table.row_count == 2))
            rows = [[str(cell) for cell in table.get_row_at(index)] for index in range(2)]
            self.assertEqual(rows[0][0], "Carol"); self.assertIn("wants to be your friend", rows[0][1])
            self.assertEqual(rows[1][0], "Bob"); self.assertIn("friend", rows[1][1])
            # Accept Carol's request.
            table.move_cursor(row=0)
            pane.query_one("#friend-accept", Button).press(); await pilot.pause()
            self.assertIn(("friend_respond", {"device_id": "device-carol", "accept": True}), client.sent)

    async def test_the_drive_has_my_drive_everyone_and_each_friend(self):
        client = self.client()
        app = ClientTUI(client)
        async with app.run_test(size=(170, 50)) as pilot:
            await pilot.pause()
            drive = app.screen.query_one(DrivePane)
            self.assertTrue(await settle(pilot, lambda: any(view["kind"] == "friend" for view in drive.views)))
            labels = [view["label"] for view in drive.views]
            self.assertEqual(labels[:2], ["My drive", "Everyone"])
            self.assertNotIn("Shared with me", labels)
            self.assertIn("Bob", labels)
            self.assertNotIn("Carol", labels)          # not a friend yet
            # No destination menu: the place open on the left is where an upload goes.
            from textual.widgets import Select, Static
            self.assertFalse(drive.query("#drive-scope"))
            self.assertFalse(drive.query(Select))
            self.assertIn("Uploading to: My drive", str(drive.query_one("#drive-target", Static).render()))
            self.assertIsNotNone(drive.query_one("#browse-file", Button))

    async def test_the_send_screen_takes_a_zip_and_has_browse_buttons(self):
        import zipfile
        from textual.app import App
        from textual.widgets import Static
        from core.interface.app import DeployDialog
        archive = Path(self.temp.name) / "calc.zip"
        examples = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "projects" / "python-calculator"
        with zipfile.ZipFile(archive, "w") as bundle:
            for name in ("calculator.py", "schema.sql"): bundle.write(examples / name, f"python-calculator/{name}")
        app = App()
        async with app.run_test(size=(150, 50)) as pilot:
            dialog = DeployDialog(); app.push_screen(dialog); await pilot.pause()
            self.assertIsNotNone(dialog.query_one("#browse-folder", Button))
            self.assertIsNotNone(dialog.query_one("#browse-zip", Button))
            dialog.query_one("#project-path", Input).value = str(archive)
            text = ""
            for _ in range(40):
                await pilot.pause(); text = str(dialog.query_one("#manifest-preview", Static).render())
                if "Resources" in text: break
            self.assertIn("calculator.py", text); self.assertIn("schema.sql", text)
            self.assertTrue(dialog.chosen().is_dir())


class DriveSpacesTests(unittest.IsolatedAsyncioTestCase):
    """Friends and groups are shared spaces in the Drive, with a search box; downloads ask where to save."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.patcher = patch("core.security.identity.identity_path", return_value=Path(self.temp.name) / "device.json")
        self.patcher.start()
        self.quiet = patch("core.system.discovery.listen_for_announcements"); self.quiet.start()

    def tearDown(self):
        self.quiet.stop(); self.patcher.stop(); self.temp.cleanup()

    def client(self):
        client = FakeClient()
        self.bob = client.add_person("device-bob", "Bob"); client.add_person("device-carol", "Carol")
        client.add_group("group-lab", "Lab Team")
        original = client.call
        def call(action, **extra):
            if action == "friends": return [dict(self.bob, relation="friend", since="2026-11-28 09:00:00")]
            return original(action, **extra)
        client.call = call
        return client

    async def test_friends_and_groups_are_listed_and_searchable(self):
        client = self.client()
        app = ClientTUI(client)
        async with app.run_test(size=(170, 50)) as pilot:
            await pilot.pause()
            drive = app.screen.query_one(DrivePane)
            self.assertTrue(await settle(pilot, lambda: any(view["kind"] == "friend" for view in drive.views)))
            listing = drive.query_one("#view-list")
            prompts = [str(listing.get_option_at_index(i).prompt) for i in range(listing.option_count)]
            self.assertTrue(any("FRIENDS" in text for text in prompts) and any("GROUPS" in text for text in prompts), prompts)
            drive.query_one("#space-search", Input).value = "bo"; await pilot.pause()
            labels = [view["label"] for view in drive.views]
            self.assertIn("Bob", labels); self.assertNotIn("Lab Team", labels)
            self.assertIn("My drive", labels, "the fixed places always stay")
            drive.query_one("#space-search", Input).value = "lab"; await pilot.pause()
            self.assertEqual([view["label"] for view in drive.views if view["kind"] in {"friend", "group"}], ["Lab Team"])

    async def test_a_file_uploaded_in_a_friends_space_is_for_that_friend(self):
        from textual.widgets import Static
        client = self.client()
        source = Path(self.temp.name) / "notes.txt"; source.write_text("lecture notes", encoding="utf-8")
        app = ClientTUI(client)
        async with app.run_test(size=(170, 50)) as pilot:
            await pilot.pause()
            drive = app.screen.query_one(DrivePane)
            self.assertTrue(await settle(pilot, lambda: any(view["kind"] == "friend" for view in drive.views)))
            drive.view = next(view for view in drive.views if view["kind"] == "friend")
            drive.update_target_label(); await pilot.pause()
            self.assertIn("Uploading to: @ Bob", str(drive.query_one("#drive-target", Static).render()))
            drive.query_one("#file-path", Input).value = str(source)
            drive.upload()
            self.assertTrue(await settle(pilot, lambda: any(action == "drive_upload" for action, _ in client.sent), attempts=120))
            sent = next(extra for action, extra in client.sent if action == "drive_upload")
            self.assertEqual(sent["scope"], "shared")
            self.assertEqual(set(sent["payload"]["envelopes"]), {"device-test", "device-bob"})

    async def test_the_friends_list_can_be_searched(self):
        from core.interface.app import FriendsPane
        client = self.client()
        carol = client.others[1]
        original = client.call
        client.call = lambda action, **extra: ([dict(self.bob, relation="friend", since=""), dict(carol, relation="incoming", since="")]
                                              if action == "friends" else original(action, **extra))
        app = ClientTUI(client)
        async with app.run_test(size=(170, 50)) as pilot:
            await pilot.pause()
            app.screen.action_section("friends"); await pilot.pause()
            pane = app.screen.query_one(FriendsPane)
            table = pane.query_one("#friends", DataTable)
            self.assertTrue(await settle(pilot, lambda: table.row_count == 2))
            pane.query_one("#friend-search", Input).value = "car"; await pilot.pause()
            self.assertEqual(table.row_count, 1)
            self.assertEqual(str(table.get_row_at(0)[0]), "Carol")


class SaveAsTests(unittest.TestCase):
    def test_the_save_dialog_starts_at_the_suggested_file(self):
        from core.interface import app as module
        target = Path.home() / "Downloads" / "notes.txt"
        with patch.dict("os.environ", {"DISPLAY": ":0"}), patch("shutil.which", side_effect=lambda name: name == "zenity"):
            command = module.save_command(target)
        self.assertEqual(command[:3], ["zenity", "--file-selection", "--save"])
        self.assertIn(f"--filename={target}", command)
        with patch.dict("os.environ", {"DISPLAY": "", "WAYLAND_DISPLAY": ""}):
            self.assertIsNone(module.save_command(target))
