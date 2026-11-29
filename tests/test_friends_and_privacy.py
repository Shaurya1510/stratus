"""Friends, sharing with chosen people, laptop-sized presets, project zips, and an
end-to-end encryption check that reads what the server really stores."""
import base64
import json
import sys
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.platform import platform_api
from core.platform.database import Database
from core.security.e2ee import decrypt, encrypt, generate_ecdh_keypair, generate_keypair


def person(device_id: str) -> tuple[dict, dict]:
    legacy_private, legacy_public = generate_keypair()
    private, public = generate_ecdh_keypair()
    public_part = {"id": device_id, "display_name": device_id.split("-")[-1].title(),
                   "encryption_public_key": legacy_public, "ecdh_public_key": public}
    return public_part, {"id": device_id, "encryption_private_key": legacy_private, "ecdh_private_key": private}


class Server(unittest.TestCase):
    """A database with Alice, Bob and Carol on it."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self.temp.name) / "server"
        self.database = Database(self.root / "platform" / "stratus.db")
        self.people, self.keys = {}, {}
        for name in ("alice", "bob", "carol"):
            public, private = person(f"device-{name}")
            self.database.register_device({"id": public["id"], "display_name": public["display_name"], "hostname": "h",
                                           "platform": "linux", "secret": "s-" + name,
                                           "encryption_public_key": public["encryption_public_key"],
                                           "ecdh_public_key": public["ecdh_public_key"]})
            self.people[name], self.keys[name] = public, private

    def tearDown(self):
        self.database.close(); self.temp.cleanup()

    def ids(self, *names): return {self.people[name]["id"] for name in names}

    def upload(self, owner: str, scope: str, readers: list[str], content: bytes, name: str = "notes.txt") -> str:
        file_id = uuid.uuid4().hex
        recipients = [self.people[item] for item in readers]
        return platform_api.store_file(self.database, self.people[owner]["id"], scope,
                                       encrypt(name.encode(), recipients, file_id.encode()),
                                       encrypt(content, recipients, file_id.encode()), file_id)


class FriendTests(Server):
    def test_a_request_waits_until_it_is_accepted(self):
        alice, bob = self.people["alice"]["id"], self.people["bob"]["id"]
        self.assertEqual(self.database.friend_request(alice, bob), "PENDING")
        self.assertEqual([(item["id"], item["relation"]) for item in self.database.friends(bob)], [(alice, "incoming")])
        self.assertEqual([(item["id"], item["relation"]) for item in self.database.friends(alice)], [(bob, "outgoing")])
        self.assertEqual(self.database.friend_ids(alice), set())
        self.database.friend_respond(bob, alice, accept=True)
        self.assertEqual(self.database.friend_ids(alice), {bob})
        self.assertEqual(self.database.friend_ids(bob), {alice})

    def test_asking_back_accepts_and_declining_removes(self):
        alice, bob, carol = (self.people[name]["id"] for name in ("alice", "bob", "carol"))
        self.database.friend_request(alice, bob)
        self.assertEqual(self.database.friend_request(bob, alice), "ACCEPTED")
        self.database.friend_request(carol, alice)
        self.database.friend_respond(alice, carol, accept=False)
        self.assertEqual(self.database.friends(carol), [])
        with self.assertRaises(ValueError): self.database.friend_respond(alice, carol, accept=True)
        with self.assertRaises(ValueError): self.database.friend_request(alice, alice)
        self.database.unfriend(bob, alice)
        self.assertEqual(self.database.friend_ids(alice), set())

    def test_files_can_be_shared_with_friends_and_group_members_only(self):
        alice, bob, carol = (self.people[name]["id"] for name in ("alice", "bob", "carol"))
        # Not friends yet: refused.
        with self.assertRaises(ValueError):
            self.upload("alice", "shared", ["alice", "bob"], b"x")
        self.database.friend_request(alice, bob); self.database.friend_respond(bob, alice, True)
        file_id = self.upload("alice", "shared", ["alice", "bob"], b"for bob")
        self.assertIn(file_id, {item["id"] for item in self.database.encrypted_files(bob)})
        self.assertNotIn(file_id, {item["id"] for item in self.database.encrypted_files(carol)})
        self.assertIsNone(self.database.encrypted_file(file_id, carol))
        # Carol is not a friend, so adding her is refused...
        with self.assertRaises(ValueError):
            self.upload("alice", "shared", ["alice", "bob", "carol"], b"x")
        # ...until she is in a group with Alice.
        self.database.create_group("group-study", "Study", alice, [carol])
        self.upload("alice", "shared", ["alice", "bob", "carol"], b"for the study group and bob")
        with self.assertRaises(ValueError):
            self.upload("alice", "shared", ["alice"], b"nobody else")


class EncryptionAtRestTests(Server):
    """What the server stores is ciphertext only; only the chosen devices can open it."""

    SECRET = b"PLAINTEXT-MARKER-7f3a correct horse battery staple"

    def stored_bytes(self) -> bytes:
        # Everything the server keeps: the database (with its journal) and every stored object.
        data = b""
        for path in self.root.rglob("*"):
            if path.is_file(): data += path.read_bytes()
        return data

    def assert_no_plaintext(self):
        stored = self.stored_bytes()
        self.assertNotIn(self.SECRET, stored)
        self.assertNotIn(base64.b64encode(self.SECRET), stored)
        self.assertNotIn(b"secret-plan.txt", stored)

    def test_chat_messages_are_stored_encrypted_for_each_reader(self):
        alice, bob, carol = (self.people[name]["id"] for name in ("alice", "bob", "carol"))
        everyone = [self.people[name] for name in ("alice", "bob", "carol")]
        platform_api.send_message(self.database, "general", alice, encrypt(self.SECRET, everyone, b"general"))
        direct = "direct:" + ":".join(sorted([alice, bob]))
        platform_api.send_message(self.database, direct, alice,
                                  encrypt(self.SECRET, [self.people["alice"], self.people["bob"]], direct.encode()))
        group = self.database.create_group("group-x", "X", alice, [carol])
        platform_api.send_message(self.database, group["id"], alice,
                                  encrypt(self.SECRET, [self.people["alice"], self.people["carol"]], group["id"].encode()))
        self.assert_no_plaintext()
        # The 1:1 message: Bob can read it, Carol is not even handed a copy.
        bob_rows = platform_api.messages(self.database, direct, bob)
        self.assertEqual(decrypt(bob_rows[0]["payload"], self.keys["bob"], direct.encode()), self.SECRET)
        self.assertEqual(platform_api.messages(self.database, direct, carol), [])
        # The group message is sealed for exactly its members, each with their own wrapped key.
        row = platform_api.messages(self.database, group["id"], carol)[0]
        self.assertEqual(set(row["payload"]["envelopes"]), {alice, carol})
        wrapped = [json.dumps(item, sort_keys=True) for item in row["payload"]["envelopes"].values()]
        self.assertEqual(len(set(wrapped)), 2)
        with self.assertRaises(Exception):
            decrypt(row["payload"], self.keys["bob"], group["id"].encode())
        # Sealing for the wrong people is refused by the server.
        with self.assertRaises(ValueError):
            platform_api.send_message(self.database, group["id"], alice, encrypt(b"x", everyone, group["id"].encode()))

    def test_drive_files_are_stored_encrypted_in_every_place(self):
        alice, bob = self.people["alice"]["id"], self.people["bob"]["id"]
        self.database.friend_request(alice, bob); self.database.friend_respond(bob, alice, True)
        private = self.upload("alice", "private", ["alice"], self.SECRET, "secret-plan.txt")
        shared = self.upload("alice", "shared", ["alice", "bob"], self.SECRET, "secret-plan.txt")
        public = self.upload("alice", "public", ["alice", "bob", "carol"], self.SECRET, "secret-plan.txt")
        self.assert_no_plaintext()
        objects = list((self.root / "drive" / "objects").glob("*.bin"))
        self.assertEqual(len(objects), 3)
        # Readers decrypt; everyone else cannot even list the file.
        item = self.database.encrypted_file(shared, bob)
        self.assertEqual(decrypt(item["payload"], self.keys["bob"], shared.encode()), self.SECRET)
        self.assertEqual(decrypt(item["encrypted_name"], self.keys["bob"], shared.encode()), b"secret-plan.txt")
        self.assertIsNone(self.database.encrypted_file(private, bob))
        self.assertIsNone(self.database.encrypted_file(shared, self.people["carol"]["id"]))
        everyone_item = self.database.encrypted_file(public, self.people["carol"]["id"])
        self.assertEqual(decrypt(everyone_item["payload"], self.keys["carol"], public.encode()), self.SECRET)
        # A copy of the ciphertext moved to another file id does not open (the id is bound in).
        with self.assertRaises(Exception):
            decrypt(item["payload"], self.keys["bob"], private.encode())


class PresetTests(unittest.TestCase):
    def test_this_kind_of_laptop_gets_far_more_than_the_old_fixed_high(self):
        from core.system.presets import presets_for
        big = presets_for({"cpu": 24, "ram_mb": 31865, "free_mb": 18000, "disk_free_mb": 1_150_000})
        self.assertGreaterEqual(big["high"]["max_memory_mb"], 2048)
        self.assertGreater(big["high"]["max_apps_per_device"], 4)
        for key in ("max_memory_mb", "max_cpu_percent", "max_apps_per_device", "storage_per_member_mb"):
            self.assertLess(big["low"][key], big["high"][key] + 1)
            self.assertLessEqual(big["medium"][key], big["high"][key])

    def test_a_small_laptop_gets_less_and_nothing_goes_past_the_machine(self):
        from core.system.presets import MAX_PROJECT_MB, presets_for
        small = presets_for({"cpu": 4, "ram_mb": 8192, "free_mb": 2500, "disk_free_mb": 50_000})
        big = presets_for({"cpu": 24, "ram_mb": 31865, "free_mb": 18000, "disk_free_mb": 1_150_000})
        self.assertLess(small["high"]["max_memory_mb"], big["high"]["max_memory_mb"])
        for preset in small.values():
            self.assertLessEqual(preset["max_memory_mb"], 8192 // 2)
            self.assertLessEqual(preset["max_cpu_percent"], 4 * 100)
            self.assertLessEqual(preset["max_upload_mb"], MAX_PROJECT_MB)

    def test_without_readings_the_fixed_presets_are_used(self):
        from core.system.presets import PRESETS, presets_for
        self.assertEqual(presets_for({}), PRESETS)

    def test_every_row_is_explained(self):
        from core.system.presets import EXPLANATIONS, PRESETS, describe_policy
        for what, _ in describe_policy(PRESETS["medium"]):
            self.assertIn(what, EXPLANATIONS)


class ProjectZipTests(unittest.TestCase):
    def test_a_zipped_project_is_unpacked_and_detected(self):
        from core.interface.app import unpack_project_zip
        from core.system.detect import detect_project
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "calc.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.write(ROOT / "tests" / "fixtures" / "projects" / "python-calculator" / "calculator.py", "python-calculator/calculator.py")
                bundle.write(ROOT / "tests" / "fixtures" / "projects" / "python-calculator" / "schema.sql", "python-calculator/schema.sql")
            folder = unpack_project_zip(archive)
            plan = detect_project(folder)
            self.assertEqual((plan["runtime"], plan["entry"], plan["subfolder"]), ("python", "calculator.py", "python-calculator"))

    def test_a_zip_that_writes_outside_its_folder_is_refused(self):
        from core.interface.app import unpack_project_zip
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "evil.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("../../escaped.txt", "x")
            with self.assertRaises(ValueError):
                unpack_project_zip(archive)


class TerminalOnlyTests(unittest.TestCase):
    def test_the_browser_apps_are_gone(self):
        self.assertFalse((ROOT / "web").exists())
        self.assertFalse((ROOT / "core" / "security" / "browser_access.py").exists())
        source = (ROOT / "core" / "server.py").read_text(encoding="utf-8")
        for action in ("app_ticket", "store_key_blob", "install_builtins"):
            self.assertNotIn(f'"{action}"', source)


if __name__ == "__main__":
    unittest.main()


class LaptopMathsTests(unittest.TestCase):
    """The preset maths on the laptops people actually have."""

    LAPTOPS = {
        "8 GB, 4 threads": {"cpu": 4, "ram_mb": 8192, "free_mb": 4500, "disk_free_mb": 200_000},
        "16 GB, 8 threads": {"cpu": 8, "ram_mb": 16384, "free_mb": 9000, "disk_free_mb": 400_000},
        "31 GB, 24 threads": {"cpu": 24, "ram_mb": 31865, "free_mb": 21500, "disk_free_mb": 1_150_000},
        "64 GB, 24 threads": {"cpu": 24, "ram_mb": 65536, "free_mb": 48000, "disk_free_mb": 2_000_000},
    }

    def test_the_host_keeps_a_reserve_by_size(self):
        from core.system.presets import reserve_mb, reserve_threads
        self.assertEqual([reserve_mb(mb) for mb in (4096, 8192, 16384, 31865, 65536)], [512, 1024, 1536, 2048, 2048])
        self.assertEqual([reserve_threads(n) for n in (4, 8, 24)], [1, 1, 2])

    def test_custom_may_use_everything_left_after_the_reserve(self):
        from core.system.presets import available
        room = available(self.LAPTOPS["31 GB, 24 threads"])
        self.assertEqual((room["ram_mb"], room["cpu_percent"]), (21500 - 2048, 2200))
        room = available(self.LAPTOPS["8 GB, 4 threads"])
        self.assertEqual((room["ram_mb"], room["cpu_percent"]), (4500 - 1024, 300))
        self.assertEqual(available({"cpu": 2, "ram_mb": 4096, "free_mb": 300})["ram_mb"], 0)

    def test_presets_are_a_share_of_total_ram(self):
        from core.system.presets import presets_for
        expected_high = {"8 GB, 4 threads": 1280, "16 GB, 8 threads": 2560, "31 GB, 24 threads": 5120, "64 GB, 24 threads": 10496}
        for name, machine in self.LAPTOPS.items():
            with self.subTest(laptop=name):
                presets = presets_for(machine)
                self.assertEqual(presets["high"]["max_memory_mb"], expected_high[name])
                for key in ("max_memory_mb", "max_cpu_percent", "max_apps_per_device"):
                    self.assertLessEqual(presets["low"][key], presets["medium"][key])
                    self.assertLessEqual(presets["medium"][key], presets["high"][key])
                room = machine["free_mb"] - {8192: 1024, 16384: 1536}.get(machine["ram_mb"], 2048)
                self.assertLessEqual(presets["high"]["max_memory_mb"], room)
                self.assertLessEqual(presets["high"]["max_cpu_percent"], (machine["cpu"] - (1 if machine["cpu"] <= 8 else 2)) * 100)
                self.assertGreaterEqual(presets["low"]["max_cpu_percent"], 50)

    def test_a_busy_laptop_caps_the_presets_at_what_is_free(self):
        from core.system.presets import presets_for
        busy = presets_for({"cpu": 24, "ram_mb": 31865, "free_mb": 3000, "disk_free_mb": 1_000_000})
        self.assertLessEqual(busy["high"]["max_memory_mb"], 3000 - 2048)

    def test_the_maths_is_shown_in_plain_words(self):
        from core.system.presets import maths_lines
        lines = maths_lines(self.LAPTOPS["31 GB, 24 threads"])
        self.assertEqual(lines[0], "31.1 GB total, 21 GB free now, 2 GB kept for you → up to 19 GB RAM for projects")
        self.assertEqual(lines[1], "24 CPU cores, 2 kept for you → up to 22 cores for projects")

    def test_custom_refuses_more_than_is_left(self):
        from core.interface.app import CustomPolicy
        machine = self.LAPTOPS["31 GB, 24 threads"]
        form = CustomPolicy({}, {"machine": machine, "cpu": 24, "ram_mb": 31865, "free_mb": 21500, "disk_free": 10**12})
        values = {"max_memory_mb": 19452, "max_cpu_percent": 2200, "max_apps_per_device": 1, "max_members": 1,
                  "storage_per_member_mb": 100, "daily_upload_mb": 0, "max_upload_mb": 10, "max_data_mb": 100,
                  "require_approval": 1, "allowed_runtimes": ["python"]}
        self.assertEqual(form.problems(values)[0], [])
        errors = form.problems(dict(values, max_memory_mb=19453, max_cpu_percent=2201))[0]
        self.assertTrue(any("at most 19452 MB" in item for item in errors), errors)
        self.assertTrue(any("22 cores" in item for item in errors), errors)


class PlainWordsTests(unittest.TestCase):
    def test_cpu_is_shown_in_cores_and_sizes_in_gb(self):
        from core.system.presets import cores, describe_policy, gb
        self.assertEqual([cores(25), cores(100), cores(550), cores(2200)], ["0.25 cores", "1 core", "5.5 cores", "22 cores"])
        self.assertEqual([gb(256), gb(1024), gb(5120), gb(14336)], ["256 MB", "1 GB", "5 GB", "14 GB"])
        rows = dict(describe_policy({"max_memory_mb": 5120, "max_cpu_percent": 550, "storage_per_member_mb": 14336,
                                     "daily_upload_mb": 0, "max_upload_mb": 12, "allowed_runtimes": ["python"]}))
        self.assertEqual((rows["RAM per app"], rows["CPU per app"], rows["Storage per member"]), ("5 GB", "5.5 cores", "14 GB"))
        self.assertEqual(rows["Daily upload per member"], "no limit")
