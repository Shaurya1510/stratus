"""Dependencies are found and fetched as soon as a project is sent; code Stratus can't run is refused at once."""
import base64
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.platform.database import Database
from core.system import detect
from core.system.detect import dependencies, detect_project, unsupported_reason


def project(files: dict) -> Path:
    folder = Path(tempfile.mkdtemp())
    for name, text in files.items():
        path = folder / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text(text, encoding="utf-8")
    return folder


class RejectionTests(unittest.TestCase):
    def refused(self, files, expected):
        with self.assertRaises(ValueError) as caught: detect_project(project(files))
        self.assertIn(expected, str(caught.exception))
        return str(caught.exception)

    def test_unsupported_languages_are_named(self):
        message = self.refused({"main.go": "package main", "go.mod": "module x"}, "Go projects aren't supported")
        self.assertIn("Stratus runs websites, Python, Node.js and Java", message)
        self.refused({"src/main.rs": "fn main(){}", "Cargo.toml": "[package]"}, "Rust projects")
        self.refused({"main.cpp": "int main(){}", "calc.hpp": ""}, "C/C++ projects")
        self.refused({"main.c": "int main(){}"}, "C/C++ projects")
        self.refused({"index.php": "<?php echo 1;"}, "PHP projects")
        self.refused({"app.rb": "puts 1", "Gemfile": ""}, "Ruby projects")
        self.refused({"Program.cs": "class P{}", "app.csproj": "<Project/>"}, ".NET (C#) projects")

    def test_empty_and_unknown_folders(self):
        self.refused({}, "empty")
        self.refused({"notes.txt": "hello"}, "could not tell how to run this folder")

    def test_a_website_with_one_stray_file_still_runs(self):
        plan = detect_project(project({"index.html": "<h1>x</h1>", "style.css": "", "tools/hello.go": "package main", "tools/run.js": ""}))
        self.assertEqual(plan["runtime"], "static")
        self.assertEqual(unsupported_reason(project({"app.py": "print(1)", "helper.py": "", "x.c": ""})), "")

    def test_desktop_window_apps_are_refused(self):
        plan = detect_project(project({"app.py": "import tkinter\nif __name__ == '__main__': pass\n"}))
        self.assertTrue(any("desktop window" in problem for problem in plan["problems"]))

    def test_java_library_that_is_not_included(self):
        plan = detect_project(project({"Main.java": "import com.google.gson.Gson;\npublic class Main { public static void main(String[] a){} }"}))
        self.assertTrue(any("com.google.gson" in problem and "lib/" in problem for problem in plan["problems"]))

    def test_java_jars_go_on_the_class_path(self):
        folder = project({"Main.java": "import com.google.gson.Gson;\npublic class Main { public static void main(String[] a){} }"})
        (folder / "lib").mkdir(); (folder / "lib" / "gson.jar").write_bytes(b"PK")
        plan = detect_project(folder)
        self.assertEqual(plan["problems"], []) if detect.shutil.which("javac") else None
        self.assertIn("-cp lib/gson.jar", plan["build"]); self.assertIn("build:lib/gson.jar", plan["start"])
        self.assertIn("lib/gson.jar", plan["dependencies"]["packages"])


class DependencyTests(unittest.TestCase):
    def test_requirements_txt(self):
        found = dependencies(project({"app.py": "", "requirements.txt": "flask==3.0\n# comment\nrequests>=2 ; python_version>'3'\n-r more.txt\n"}), "python")
        self.assertEqual(found, {"tool": "pip", "packages": ["flask", "requests"], "source": "requirements.txt"})

    def test_pyproject(self):
        found = dependencies(project({"app.py": "", "pyproject.toml": '[project]\nname="x"\ndependencies = ["fastapi>=0.1", "uvicorn"]\n'}), "python")
        self.assertEqual(found["packages"], ["fastapi", "uvicorn"]); self.assertEqual(found["source"], "pyproject.toml")

    def test_imports_are_scanned_and_named_for_pip(self):
        code = ("import os, json\nimport requests\nfrom PIL import Image\nimport cv2\nimport numpy as np\n"
                "from helpers import tool\nfrom . import local\nimport yaml\n")
        found = dependencies(project({"app.py": code, "helpers.py": ""}), "python")
        self.assertEqual(found["packages"], ["requests", "pillow", "opencv-python", "numpy", "pyyaml"])
        self.assertEqual(found["source"], "imports in the code")

    def test_node_package_json_and_require_scan(self):
        found = dependencies(project({"package.json": '{"dependencies": {"express": "^4.19.2"}}', "server.js": ""}), "node")
        self.assertEqual(found["packages"], ["express"]); self.assertEqual(found["install"], ["express@^4.19.2"])
        found = dependencies(project({"server.js": "const fs=require('fs'); const e=require('express'); "
                                                    "const x=require('./x'); import y from '@scope/pkg/sub';"}), "node")
        self.assertEqual(found["packages"], ["express", "@scope/pkg"])

    def test_the_report_lists_them(self):
        plan = detect_project(project({"app.py": "import requests\nimport os\nos.environ['PORT']\nif __name__ == '__main__': pass\n"}))
        self.assertIn("installs 1 package(s)", plan["summary"])
        self.assertIn("Dependencies: 1 from imports in the code: requests", detect.report_lines(plan))


class PrefetchTests(unittest.TestCase):
    def test_downloads_count_up_and_offline_packages_are_named(self):
        from core.system import prefetch
        with tempfile.TemporaryDirectory() as temp:
            fetch = prefetch.Prefetch(Path(temp) / "1", {"tool": "pip", "packages": ["flask", "nosuchpkg"]})
            def fake(command, **kwargs):
                code = 1 if command[-1] == "nosuchpkg" else 0
                return subprocess.CompletedProcess(command, code, b"", b"")
            with patch.object(prefetch.subprocess, "run", side_effect=fake), \
                 patch.object(prefetch, "installed_on_host", return_value=False):
                fetch.start(); fetch.wait(10)
            status = fetch.status()
            self.assertEqual((status["state"], status["done"], status["total"]), ("offline", 2, 2))
            self.assertIn("nosuchpkg", status["text"]); self.assertIn("no internet", status["text"])

    def test_already_installed_packages_count_as_ready(self):
        from core.system import prefetch
        with tempfile.TemporaryDirectory() as temp:
            fetch = prefetch.Prefetch(Path(temp) / "1", {"tool": "pip", "packages": ["flask"]})
            def fake(command, **kwargs): return subprocess.CompletedProcess(command, 0 if "venv" in command else 1, b"", b"")
            with patch.object(prefetch.subprocess, "run", side_effect=fake), \
                 patch.object(prefetch, "installed_on_host", return_value=True):
                fetch.start(); fetch.wait(10)
            self.assertEqual(fetch.status()["state"], "ready"); self.assertIn("already on this laptop", fetch.status()["text"])

    def test_progress_text_while_downloading(self):
        from core.system.prefetch import Prefetch
        fetch = Prefetch(Path(tempfile.mkdtemp()), {"tool": "pip", "packages": ["a", "b", "c"]})
        fetch.state = "downloading"; fetch.done = ["a", "b"]
        self.assertEqual(fetch.status()["text"], "Downloading 3 package(s)… 2/3")

    def test_nothing_to_fetch_is_ready_at_once(self):
        from core.system.prefetch import Prefetch
        self.assertEqual(Prefetch(Path(tempfile.mkdtemp()), {"tool": "jdk", "packages": ["JDK"]}).start().state, "ready")


class BuildUsesTheDownloadsTests(unittest.TestCase):
    def test_imports_become_requirements_and_pip_uses_the_downloads(self):
        from core.system.deployment import DeploymentManager
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp, \
             patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(Path(temp) / "rt")}):
            database = Database(Path(temp) / "s" / "platform" / "stratus.db")
            manager = DeploymentManager(Path(temp) / "s", database, 9600, 9610); manager.sandboxed = False
            source = Path(temp) / "s" / "deployments" / "d1" / "source"; source.mkdir(parents=True)
            (source / "app.py").write_text("import requests\n", encoding="utf-8")
            downloads = Path(temp) / "staging" / "7"; (downloads / "pip").mkdir(parents=True)
            stages, commands = [], []
            def fake(command, **kwargs):
                commands.append(command); return subprocess.CompletedProcess(command, 0, "", "")
            with patch("core.system.deployment.subprocess.run", side_effect=fake):
                manager.build("d1", {"runtime": "python", "name": "x", "start": "python3 app.py"}, source, source.parent,
                              guest=False, prefetched=downloads, progress=stages.append)
            database.close()
            self.assertIn("requests", (source / "requirements.txt").read_text(encoding="utf-8"))
            pip = next(command for command in commands if "install" in command)
            self.assertIn("--find-links", pip)
            self.assertTrue(pip[pip.index("--find-links") + 1].endswith(os.path.join("d1", "prefetch", "pip")))
            self.assertEqual(stages, ["INSTALLING"])


def identity(name):
    from core.security.identity import load_or_create_identity
    with tempfile.TemporaryDirectory() as temp:
        with patch("core.security.identity.identity_path", return_value=Path(temp) / f"{name}.json"):
            made = load_or_create_identity()
    made["display_name"] = name
    return made


class ServerTests(unittest.TestCase):
    """A real control server: refusals never reach the queue; a waiting project starts downloading."""

    @classmethod
    def setUpClass(cls):
        from core.server import ControlHandler, ThreadedServer
        from core.system.deployment import DeploymentManager
        cls.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        storage = Path(cls.temp.name) / "server"
        cls.env = patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(Path(cls.temp.name) / "rt")}); cls.env.start()
        cls.database = Database(storage / "platform" / "stratus.db")
        cls.database.update_policy({"require_approval": 1, "guest_deploy_enabled": 1})
        cls.host, cls.alice = identity("host"), identity("alice")
        cls.server = ThreadedServer(("127.0.0.1", 0), ControlHandler)
        cls.server.token = "pw"; cls.server.upload_dir = storage / "uploads"; cls.server.upload_dir.mkdir(parents=True)
        cls.server.max_upload = 10 * 1024 * 1024; cls.server.admin_device = cls.host["id"]
        cls.server.manager = DeploymentManager(storage, cls.database, 8980, 8989)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        from core.platform.session import Session
        port = cls.server.server_address[1]
        cls.host_session = Session("127.0.0.1", port, "pw", identity=cls.host, timeout=10); cls.host_session.call("hello")
        cls.alice_session = Session("127.0.0.1", port, "pw", identity=cls.alice, timeout=10); cls.alice_session.call("hello")

    @classmethod
    def tearDownClass(cls):
        cls.host_session.close(); cls.alice_session.close()
        cls.server.shutdown(); cls.server.server_close(); cls.database.close(); cls.env.stop(); cls.temp.cleanup()

    def send(self, files, name):
        from core.client import bundle_project
        archive = base64.b64encode(bundle_project(project(files))).decode()
        return self.alice_session.call("deploy", archive=archive, runtime="static", app_name=name)

    def test_unsupported_code_never_reaches_the_host(self):
        before = len(self.host_session.call("deployment_requests"))
        with self.assertRaises(RuntimeError) as caught: self.send({"main.go": "package main", "go.mod": "module x"}, "go")
        self.assertIn("Go projects aren't supported", str(caught.exception))
        with self.assertRaises(RuntimeError) as caught: self.send({"main.cpp": "int main(){}"}, "cpp")
        self.assertIn("C/C++ projects aren't supported", str(caught.exception))
        with self.assertRaises(RuntimeError): self.send({"app.py": "import tkinter\nif __name__ == '__main__': pass\n"}, "gui")
        self.assertEqual(len(self.host_session.call("deployment_requests")), before)
        self.assertEqual(list(self.server.upload_dir.iterdir()), [], "a refused upload is not kept")

    def test_a_waiting_project_downloads_its_packages_and_a_denial_deletes_them(self):
        from core.system import prefetch
        gate = threading.Event()
        def fake(command, **kwargs):
            if "download" in command: gate.wait(10); Path(command[command.index("--dest") + 1]).mkdir(parents=True, exist_ok=True)
            return subprocess.CompletedProcess(command, 0, b"", b"")
        with patch.object(prefetch.subprocess, "run", side_effect=fake):
            reply = self.send({"weather.py": "import requests, os\nos.environ['PORT']\nif __name__ == '__main__': pass\n"}, "weather")
            self.assertEqual(reply["status"], "PENDING_APPROVAL")
            self.assertEqual(reply["dependencies"]["packages"], ["requests"])
            request_id = reply["request_id"]
            mine = next(row for row in self.alice_session.call("my_requests") if row["id"] == request_id)
            self.assertEqual(mine["prefetch"]["text"], "Downloading 1 package(s)… 0/1")
            review = self.host_session.call("review_deployment", request_id=request_id)
            self.assertEqual(review["needs"]["packages"], ["requests"])
            gate.set()
            for _ in range(50):
                if self.server.prefetch_status(request_id).get("state") == "ready": break
                time.sleep(0.1)
            self.assertEqual(self.server.prefetch_status(request_id)["state"], "ready")
            staging = self.server.staging_root() / str(request_id)
            self.assertTrue(staging.exists())
            self.host_session.call("deny_deployment", request_id=request_id, reason="not now")
        self.assertFalse(staging.exists(), "the downloads are deleted when the host says no")
        self.assertEqual(self.server.prefetch_status(request_id), {})


if __name__ == "__main__":
    unittest.main()
