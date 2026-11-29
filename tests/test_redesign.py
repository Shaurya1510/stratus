"""The redesign: detection, storage limits, membership, policy, demos.

These run the real database and the real control server in-process, so the
rules are checked the way a member would hit them.
"""
import base64
import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.platform.database import Database
from core.security.e2ee import encrypt
from core.system.detect import detect_project, find_database
from core.system.presets import PRESETS, describe_policy


def make(folder: Path, files: dict) -> Path:
    for name, body in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return folder


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = Path(self.temp.name)

    def tearDown(self): self.temp.cleanup()

    def project(self, name: str, files: dict) -> Path:
        return make(self.root / name, files)

    def test_a_static_site(self):
        plan = detect_project(self.project("site", {"index.html": "<h1>hi</h1>", "style.css": ""}))
        self.assertEqual(plan["runtime"], "static")
        self.assertIn("http.server $PORT", plan["start"])

    def test_a_flask_app_that_reads_port(self):
        plan = detect_project(self.project("flask", {
            "app.py": "import os\nfrom flask import Flask\napp = Flask(__name__)\n"
                      "app.run(port=int(os.environ['PORT']))\n",
            "requirements.txt": "flask\n"}))
        self.assertEqual((plan["runtime"], plan["kind"], plan["start"]), ("python", "Python Flask app", "python3 app.py"))
        self.assertIn("installs 1 package(s)", plan["summary"])

    def test_a_flask_app_without_run_is_started_by_flask(self):
        plan = detect_project(self.project("flask2", {"main.py": "from flask import Flask\nserver = Flask(__name__)\n"}))
        self.assertIn("flask --app main:server run", plan["start"])
        self.assertIn("$PORT", plan["start"])

    def test_a_fastapi_app(self):
        plan = detect_project(self.project("api", {"main.py": "from fastapi import FastAPI\napi = FastAPI()\n",
                                                   "requirements.txt": "fastapi\nuvicorn\n"}))
        self.assertEqual(plan["start"], "python3 -m uvicorn main:api --host 0.0.0.0 --port $PORT")

    def test_a_node_app_with_npm_start(self):
        plan = detect_project(self.project("node", {"package.json": '{"scripts": {"start": "node index.js"}}',
                                                    "index.js": ""}))
        self.assertEqual((plan["runtime"], plan["start"]), ("node", "npm start"))

    def test_a_java_program_is_compiled_then_run(self):
        plan = detect_project(self.project("java", {
            "src/app/Hello.java": "package app;\npublic class Hello { public static void main(String[] a) {} }"}))
        self.assertEqual(plan["runtime"], "java")
        self.assertTrue(plan["build"].startswith("javac -d build"))
        self.assertEqual(plan["start"], "java -cp build app.Hello")

    def test_java_without_a_jdk_says_the_host_downloads_one(self):
        # A missing JDK no longer refuses the project: the host fetches a portable one.
        folder = self.project("java2", {"Main.java": "public class Main { public static void main(String[] a) {} }"})
        with patch("core.system.detect.shutil.which", return_value=None):
            plan = detect_project(folder)
        self.assertFalse(any("JDK" in problem for problem in plan["problems"]))
        self.assertTrue(any("JDK" in note for note in plan["notes"]))

    def test_sql_becomes_a_database(self):
        folder = self.project("db", {"app.py": "import os\nPORT=os.environ['PORT']\n", "sql/seed.sql": "",
                                      "schema.sql": "CREATE TABLE t(x);"})
        self.assertEqual(find_database(folder), "schema.sql")
        self.assertIn("database from schema.sql", detect_project(folder)["summary"])

    def test_stratus_yaml_still_wins(self):
        plan = detect_project(self.project("yaml", {"stratus.yaml": "name: Mine\nruntime: static\nstart: python -m http.server $PORT\n",
                                                    "app.py": "print()"}))
        self.assertEqual((plan["name"], plan["runtime"]), ("Mine", "static"))

    def test_an_unrecognisable_folder_is_explained(self):
        with self.assertRaises(ValueError) as caught:
            detect_project(self.project("empty", {"notes.txt": "hello"}))
        self.assertIn("could not tell how to run", str(caught.exception))

    def test_there_is_a_demo_for_every_runtime(self):
        runtimes = {detect_project(folder)["runtime"] for folder in (ROOT / "tests" / "fixtures" / "projects").iterdir() if folder.is_dir()}
        self.assertEqual(runtimes, {"static", "python", "node", "java"})
        names = sorted(folder.name for folder in (ROOT / "tests" / "fixtures" / "projects").iterdir() if folder.is_dir())
        self.assertEqual(names, ["java-unit-converter", "node-todo", "portfolio-site", "python-calculator"])
        calculator = detect_project(ROOT / "tests" / "fixtures" / "projects" / "python-calculator")
        self.assertEqual((calculator["database"], calculator["entry"]), ("schema.sql", "calculator.py"))
        for folder in (ROOT / "tests" / "fixtures" / "projects").iterdir():
            if folder.is_dir(): self.assertFalse((folder / "stratus.yaml").exists(), folder.name)


class PolicyTests(unittest.TestCase):
    def test_presets_say_what_they_allow(self):
        rows = dict(describe_policy(PRESETS["medium"]))
        self.assertEqual(rows["RAM per app"], "256 MB")
        self.assertEqual(rows["Members"], "30")
        self.assertEqual(rows["Daily upload per member"], "200 MB")
        self.assertIn("Java", rows["Projects that can run"])
        self.assertEqual(dict(describe_policy(PRESETS["high"]))["Members"], "no limit")

    def test_the_database_accepts_the_new_limits_and_rejects_nonsense(self):
        with tempfile.TemporaryDirectory() as temp:
            database = Database(Path(temp) / "platform" / "stratus.db")
            try:
                policy = database.update_policy(PRESETS["low"])
                self.assertEqual((policy["max_members"], policy["storage_per_member_mb"]), (10, 200))
                with self.assertRaises(ValueError): database.update_policy({"daily_upload_mb": -1})
                with self.assertRaises(ValueError): database.update_policy({"max_members": "lots"})
                with self.assertRaises(ValueError): database.update_policy({"allowed_runtimes": ["cobol"]})
            finally:
                database.close()


def identity(name: str) -> dict:
    from core.security.identity import load_or_create_identity
    with tempfile.TemporaryDirectory() as temp:
        with patch("core.security.identity.identity_path", return_value=Path(temp) / f"{name}.json"):
            made = load_or_create_identity()
    made["display_name"] = name
    return made


class LiveServerTests(unittest.TestCase):
    """A real control server on a free port, with a host and two members."""

    @classmethod
    def setUpClass(cls):
        from core.server import ControlHandler, ThreadedServer
        from core.system.deployment import DeploymentManager
        cls.temp = tempfile.TemporaryDirectory()
        storage = Path(cls.temp.name) / "server"
        cls.env = patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(Path(cls.temp.name) / "runtimes")})
        cls.env.start()
        cls.database = Database(storage / "platform" / "stratus.db")
        cls.host, cls.alice, cls.bob = identity("host"), identity("alice"), identity("bob")
        cls.server = ThreadedServer(("127.0.0.1", 0), ControlHandler)
        cls.server.token = "pw"
        cls.server.upload_dir = storage / "uploads"; cls.server.upload_dir.mkdir(parents=True)
        cls.server.max_upload = 10 * 1024 * 1024
        cls.server.admin_device = cls.host["id"]
        cls.server.manager = DeploymentManager(storage, cls.database, 8950, 8960)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close(); cls.database.close(); cls.env.stop(); cls.temp.cleanup()

    def session(self, who: dict):
        from core.platform.session import Session
        return Session("127.0.0.1", self.port, "pw", identity=who, timeout=5)

    def upload(self, client, who: dict, size: int):
        import uuid
        me = [item for item in client.call("recipients") if item["id"] == who["id"]]
        file_id = uuid.uuid4().hex
        return client.call("drive_upload", id=file_id, scope="private",
                           encrypted_name=encrypt(b"f.bin", me, file_id.encode()),
                           payload=encrypt(os.urandom(size), me, file_id.encode()))

    def test_a_storage_limits_and_usage(self):
        host = self.session(self.host)
        host.call("set-policy", changes={"storage_per_member_mb": 1, "daily_upload_mb": 0})
        alice = self.session(self.alice)
        try:
            self.upload(alice, self.alice, 600_000)
            with self.assertRaises(RuntimeError) as caught:
                self.upload(alice, self.alice, 600_000)
            self.assertIn("storage limit reached", str(caught.exception))
            usage = alice.call("my_usage")
            self.assertGreater(usage["used_bytes"], 500_000)
            self.assertEqual(usage["allowed_bytes"], 1024 * 1024)
            host.call("set-policy", changes={"storage_per_member_mb": 50, "daily_upload_mb": 1})
            with self.assertRaises(RuntimeError) as caught:
                self.upload(alice, self.alice, 600_000)
            self.assertIn("daily upload limit", str(caught.exception))
            self.assertIn(self.alice["id"], host.call("members_usage"))
        finally:
            host.call("set-policy", changes={"storage_per_member_mb": 500, "daily_upload_mb": 0})
            alice.close(); host.close()

    def test_b_kick_cuts_the_session_and_they_can_ask_again(self):
        host, bob = self.session(self.host), self.session(self.bob)
        try:
            bob.call("hello")
            with self.assertRaises(RuntimeError): bob.call("kick_member", device_id=self.host["id"])
            host.call("kick_member", device_id=self.bob["id"])
            with self.assertRaises(RuntimeError) as caught: bob.call("whoami")
            self.assertIn("removed you", str(caught.exception))
            # Asking again puts them at the door; the host lets them back in.
            again = self.session(self.bob)
            with self.assertRaises(RuntimeError) as caught: again.call("hello")
            self.assertIn("waiting for the host", str(caught.exception))
            again.close()
            self.assertIn(self.bob["id"], [item["id"] for item in host.call("join_requests")])
            host.call("decide_join", device_id=self.bob["id"], accept=True)
            again = self.session(self.bob)
            self.assertFalse(again.call("hello")["is_admin"])
            again.close()
            host.call("ban_member", device_id=self.bob["id"])
            banned = self.session(self.bob)
            with self.assertRaises(RuntimeError): banned.call("hello")
            banned.close()
            host.call("unban_member", device_id=self.bob["id"])
            back = self.session(self.bob)
            self.assertEqual(back.call("hello")["display_name"], "bob")
            back.close()
        finally:
            host.close(); bob.close()

    def test_c_the_host_is_marked_and_members_show_online(self):
        host = self.session(self.host)
        try:
            self.assertTrue(host.call("hello")["is_admin"])
            rows = {item["id"]: item for item in host.call("devices")}
            self.assertTrue(rows[self.host["id"]]["is_host"])
            self.assertTrue(rows[self.host["id"]]["online"])
            info = host.call("host_info")
            self.assertGreater(info["cpu_threads"], 0)
            self.assertGreater(info["total_mb"], 0)
        finally:
            host.close()

    def test_d_a_full_server_refuses_new_members(self):
        host = self.session(self.host)
        host.call("set-policy", changes={"max_members": 1})
        stranger = self.session(identity("stranger"))
        try:
            with self.assertRaises(RuntimeError) as caught: stranger.call("hello")
            self.assertIn("server is full", str(caught.exception))
            self.assertTrue(host.call("hello")["is_admin"], "the host always gets in")
        finally:
            host.call("set-policy", changes={"max_members": 0}); stranger.close(); host.close()

    def test_e_groups_can_lose_and_gain_members(self):
        host, alice = self.session(self.host), self.session(self.alice)
        try:
            alice.call("hello")
            group = host.call("group_create", name="Lab", members=[self.alice["id"]])
            with self.assertRaises(RuntimeError):
                alice.call("group_remove_member", group_id=group["id"], device_id=self.host["id"])
            host.call("group_remove_member", group_id=group["id"], device_id=self.alice["id"])
            self.assertNotIn(group["id"], [item["id"] for item in alice.call("groups")])
            host.call("group_add_member", group_id=group["id"], device_id=self.alice["id"])
            self.assertIn(group["id"], [item["id"] for item in alice.call("groups")])
        finally:
            host.close(); alice.close()

    def test_f_a_member_project_waits_for_approval_when_the_host_asks(self):
        from core.client import bundle_project
        host, alice = self.session(self.host), self.session(self.alice)
        try:
            host.call("set-policy", changes={"require_approval": 1, "guest_deploy_enabled": 1})
            archive = base64.b64encode(bundle_project(ROOT / "tests" / "fixtures" / "projects" / "python-calculator")).decode()
            sent = alice.call("deploy", archive=archive, runtime="python", app_name="Calculator")
            self.assertEqual(sent["status"], "PENDING_APPROVAL")
            review = host.call("review_deployment", request_id=sent["request_id"])
            self.assertIn("database from schema.sql", review["detected"])
            self.assertNotIn("windows", review)
            self.assertEqual(alice.call("my_requests")[0]["status"], "PENDING")
        finally:
            host.close(); alice.close()


class DatabaseFromSqlTests(unittest.TestCase):
    def test_the_schema_runs_once_into_the_app_data_folder(self):
        from core.system.deployment import DeploymentManager
        with tempfile.TemporaryDirectory() as temp:
            storage = Path(temp) / "server"
            with patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(Path(temp) / "runtimes")}):
                database = Database(storage / "platform" / "stratus.db")
                try:
                    manager = DeploymentManager(storage, database, 8970, 8971)
                    source = make(Path(temp) / "src", {"schema.sql": "CREATE TABLE notes(body TEXT); INSERT INTO notes VALUES('hi');"})
                    log = Path(temp) / "build.log"
                    manager.prepare_database("abc", {"database": "schema.sql"}, source, log)
                    import sqlite3
                    from contextlib import closing
                    target = manager.database_path("abc")
                    with closing(sqlite3.connect(target)) as connection:
                        self.assertEqual(connection.execute("SELECT body FROM notes").fetchall(), [("hi",)])
                    manager.prepare_database("abc", {"database": "schema.sql"}, source, log)   # not run twice
                    with closing(sqlite3.connect(target)) as connection:
                        self.assertEqual(connection.execute("SELECT COUNT(*) FROM notes").fetchone()[0], 1)
                    env = manager.environment({"id": "abc", "port": 1, "data_path": temp, "owner": "x",
                                               "runtime": "python", "source_path": str(source)})
                    self.assertEqual(env["DATABASE_PATH"], str(target))
                    self.assertTrue(env["DATABASE_URL"].startswith("sqlite:///"))
                finally:
                    database.close()


if __name__ == "__main__": unittest.main()
