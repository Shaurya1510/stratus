"""Chat, friends and Drive end to end: a real control server and three people talking through it."""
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
sys.path.insert(0, str(ROOT))

from core.platform.database import Database
from core.security.e2ee import decrypt, encrypt


def identity(name: str) -> dict:
    from core.security.identity import load_or_create_identity
    with tempfile.TemporaryDirectory() as temp:
        with patch("core.security.identity.identity_path", return_value=Path(temp) / f"{name}.json"):
            made = load_or_create_identity()
    made["display_name"] = name
    return made


class CollaborationTests(unittest.TestCase):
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
        cls.server.manager = DeploymentManager(storage, cls.database, 8970, 8979)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = cls.server.server_address[1]
        cls.sessions = {}
        for who in (cls.host, cls.alice, cls.bob):
            cls.sessions[who["display_name"]] = cls.session(who); cls.sessions[who["display_name"]].call("hello")

    @classmethod
    def tearDownClass(cls):
        for s in cls.sessions.values(): s.close()
        cls.server.shutdown(); cls.server.server_close(); cls.database.close(); cls.env.stop(); cls.temp.cleanup()

    @classmethod
    def session(cls, who):
        from core.platform.session import Session
        return Session("127.0.0.1", cls.port, "pw", identity=who, timeout=5)

    def people(self, *names):
        everyone = self.sessions["host"].call("recipients")
        ids = {getattr(self, name)["id"] for name in names}
        return [item for item in everyone if item["id"] in ids]

    def send(self, sender, conversation, text, readers):
        self.sessions[sender].call("chat_send", conversation_id=conversation,
                                   payload=encrypt(text.encode(), self.people(*readers), conversation.encode()))

    def read(self, reader, conversation):
        me = getattr(self, reader)
        return [decrypt(row["payload"], me, conversation.encode()).decode()
                for row in self.sessions[reader].call("chat_messages", conversation_id=conversation, after=0)]

    def upload(self, owner, scope, readers, content, name):
        file_id = uuid.uuid4().hex
        self.sessions[owner].call("drive_upload", id=file_id, scope=scope,
                                  encrypted_name=encrypt(name.encode(), self.people(*readers), file_id.encode()),
                                  payload=encrypt(content, self.people(*readers), file_id.encode()))
        return file_id

    def visible(self, who):
        return {item["id"] for item in self.sessions[who].call("drive_list")}

    # ------------------------------------------------------------------ chat
    def test_a_general_chat_reaches_everyone_and_wakes_waiters(self):
        version = self.sessions["bob"].call("chat_wait", since=-1, timeout=0.1)["version"]
        woke = {}
        def wait(): woke["version"] = self.sessions_bob_wait.call("chat_wait", since=version, timeout=5)["version"]
        self.__class__.sessions_bob_wait = self.session(self.bob)
        waiter = threading.Thread(target=wait); waiter.start(); time.sleep(0.3)
        started = time.monotonic()
        self.send("alice", "general", "hello everyone", ["host", "alice", "bob"])
        waiter.join(5)
        self.assertGreater(woke.get("version", -1), version, "the waiting member is woken")
        self.assertLess(time.monotonic() - started, 2)
        for reader in ("host", "alice", "bob"):
            self.assertIn("hello everyone", self.read(reader, "general"))
        self.sessions_bob_wait.close()

    def test_b_direct_messages_are_only_for_the_two(self):
        conversation = "direct:" + ":".join(sorted([self.alice["id"], self.bob["id"]]))
        self.send("alice", conversation, "just for bob", ["alice", "bob"])
        self.assertEqual(self.read("bob", conversation), ["just for bob"])
        self.assertEqual(self.sessions["host"].call("chat_messages", conversation_id=conversation, after=0), [])
        with self.assertRaises(RuntimeError):     # sealed for someone outside the pair: refused
            self.send("alice", conversation, "x", ["alice", "bob", "host"])

    def test_c_groups_only_reach_their_members(self):
        group = self.sessions["alice"].call("group_create", name="Lab", members=[self.bob["id"]])
        self.send("alice", group["id"], "group hello", ["alice", "bob"])
        self.assertEqual(self.read("bob", group["id"]), ["group hello"])
        self.assertNotIn(group["id"], [item["id"] for item in self.sessions["host"].call("groups")])

    # ------------------------------------------------------------------ friends + drive
    def test_d_friends_must_accept_before_sharing(self):
        alice, bob = self.sessions["alice"], self.sessions["bob"]
        with self.assertRaises(RuntimeError):
            self.upload("alice", "shared", ["alice", "host"], b"x", "x.txt")
        alice.call("friend_request", device_id=self.bob["id"])
        self.assertEqual([item["relation"] for item in bob.call("friends")], ["incoming"])
        bob.call("friend_respond", device_id=self.alice["id"], accept=True)
        self.assertEqual([item["relation"] for item in alice.call("friends")], ["friend"])
        # Both directions of the friend's space work.
        to_bob = self.upload("alice", "shared", ["alice", "bob"], b"notes for bob", "notes.txt")
        to_alice = self.upload("bob", "shared", ["alice", "bob"], b"reply from bob", "reply.txt")
        for who in ("alice", "bob"):
            self.assertTrue({to_bob, to_alice} <= self.visible(who))
        self.assertFalse({to_bob, to_alice} & self.visible("host"))
        item = bob.call("drive_get", id=to_bob)
        self.assertEqual(decrypt(item["payload"], self.bob, to_bob.encode()), b"notes for bob")
        self.assertEqual(decrypt(item["encrypted_name"], self.bob, to_bob.encode()), b"notes.txt")

    def test_e_private_everyone_and_group_files(self):
        private = self.upload("alice", "private", ["alice"], b"mine", "mine.txt")
        public = self.upload("alice", "public", ["host", "alice", "bob"], b"for all", "all.txt")
        group = self.sessions["bob"].call("group_create", name="Team", members=[self.alice["id"]])
        in_group = self.upload("bob", "group:" + group["id"], ["alice", "bob"], b"team file", "team.txt")
        self.assertIn(private, self.visible("alice")); self.assertNotIn(private, self.visible("bob"))
        for who in ("host", "alice", "bob"): self.assertIn(public, self.visible(who))
        self.assertIn(in_group, self.visible("alice")); self.assertNotIn(in_group, self.visible("host"))

    def test_f_only_the_owner_renames_or_deletes(self):
        file_id = self.upload("alice", "public", ["host", "alice", "bob"], b"draft", "draft.txt")
        new_name = encrypt(b"final.txt", self.people("host", "alice", "bob"), file_id.encode())
        with self.assertRaises(RuntimeError): self.sessions["bob"].call("drive_rename", id=file_id, encrypted_name=new_name)
        self.sessions["alice"].call("drive_rename", id=file_id, encrypted_name=new_name)
        item = self.sessions["bob"].call("drive_get", id=file_id)
        self.assertEqual(decrypt(item["encrypted_name"], self.bob, file_id.encode()), b"final.txt")
        with self.assertRaises(RuntimeError):                            # not the owner: refused
            self.sessions["bob"].call("drive_delete", id=file_id)
        self.assertIn(file_id, self.visible("bob"))
        self.sessions["alice"].call("drive_delete", id=file_id)
        self.assertNotIn(file_id, self.visible("bob"))

    def test_g_attachments_in_chat_are_drive_files_for_the_conversation(self):
        conversation = "direct:" + ":".join(sorted([self.alice["id"], self.host["id"]]))
        file_id = self.upload("alice", "direct", ["alice", "host"], b"%PDF-1.4 slides", "slides.pdf")
        self.send("alice", conversation, f"[Encrypted attachment: slides.pdf · Drive ID {file_id}]", ["alice", "host"])
        self.assertIn(file_id, self.visible("host")); self.assertNotIn(file_id, self.visible("bob"))
        self.assertIn(file_id, self.read("host", conversation)[0])


if __name__ == "__main__":
    unittest.main()
