"""Upload a folder → detected, built, started, health-checked, linked; errors in plain words."""
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.platform.database import Database
from core.system.deployment import explain_failure, suggest_memory
from core.system.detect import detect_project, estimate_resources, find_candidates, fit_check, report_lines


def make(folder: Path, files: dict) -> Path:
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return folder


class DetectionLayoutTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = Path(self.temp.name)

    def tearDown(self): self.temp.cleanup()

    def project(self, name, files): return make(self.root / name, files)

    def test_a_project_inside_one_subfolder_is_found(self):
        plan = detect_project(self.project("wrap", {"my-app/app.py": "import os\nprint(os.environ['PORT'])\n"}))
        self.assertEqual((plan["runtime"], plan["subfolder"]), ("python", "my-app"))

    def test_a_site_under_public_is_served_from_public(self):
        plan = detect_project(self.project("pub", {"public/index.html": "<h1>hi</h1>"}))
        self.assertEqual(plan["runtime"], "static")
        self.assertIn("public", plan["subfolder"] + plan["start"])

    def test_a_node_project_with_only_a_build_script_is_built_then_served(self):
        package = {"name": "site", "scripts": {"build": "node build.js"}}
        plan = detect_project(self.project("built", {"package.json": json.dumps(package), "build.js": "",
                                                     "src/index.html": "<h1>x</h1>"}))
        self.assertEqual(plan["build"], "npm run build")
        self.assertIn("dist", plan["start"])

    def test_a_python_file_with_main_is_the_entry_point(self):
        plan = detect_project(self.project("main", {"helpers.py": "X = 1\n",
                                                    "calc.py": "if __name__ == \"__main__\":\n    print(1)\n"}))
        self.assertEqual(plan["entry"], "calc.py")
        self.assertIn("__main__", " ".join(plan["reasons"]))

    def test_a_readme_saying_how_to_run_it_is_used(self):
        plan = detect_project(self.project("readme", {"one.py": "print(1)\n", "two.py": "print(2)\n",
                                                      "README.md": "Run it with `python two.py`\n"}))
        self.assertEqual(plan["entry"], "two.py")

    def test_java_main_is_found_and_compiled(self):
        plan = detect_project(self.project("java", {"src/Hello.java": "public class Hello { public static void main(String[] a) {} }"}))
        self.assertEqual(plan["runtime"], "java")
        self.assertIn("javac", plan["build"]); self.assertIn("Hello", plan["start"])

    def test_maven_with_dependencies_says_it_cannot_build_offline(self):
        plan = detect_project(self.project("maven", {
            "pom.xml": "<project><dependencies><dependency><artifactId>x</artifactId></dependency></dependencies></project>",
            "src/main/java/App.java": "public class App { public static void main(String[] a) {} }"}))
        self.assertTrue(plan["problems"])
        self.assertIn("offline", " ".join(plan["problems"]).lower() + " ".join(plan["notes"]).lower())

    def test_a_folder_with_several_apps_offers_each(self):
        folder = self.project("many", {"site/index.html": "<h1>a</h1>", "api/server.js": "require('http')",
                                       "api/package.json": json.dumps({"scripts": {"start": "node server.js"}})})
        names = sorted(item["path"].name for item in find_candidates(folder))
        self.assertEqual(names, ["api", "site"])

    def test_an_unsupported_language_is_named(self):
        with self.assertRaises(ValueError) as caught:
            detect_project(self.project("go", {"main.go": "package main"}))
        self.assertIn("Go", str(caught.exception)); self.assertIn("projects aren't supported", str(caught.exception))

    def test_the_report_names_languages_framework_entry_and_confidence(self):
        plan = detect_project(ROOT / "tests" / "fixtures" / "projects" / "python-calculator")
        text = "\n".join(report_lines(plan))
        for words in ("Python (1)", "SQL (1)", "calculator.py", "schema.sql", "Confidence: high", "Resources:"):
            self.assertIn(words, text)

    def test_the_four_test_projects_are_each_a_different_kind(self):
        kinds = {name: detect_project(ROOT / "tests" / "fixtures" / "projects" / name)["runtime"]
                 for name in ("portfolio-site", "python-calculator", "node-todo", "java-unit-converter")}
        self.assertEqual(kinds, {"portfolio-site": "static", "python-calculator": "python",
                                 "node-todo": "node", "java-unit-converter": "java"})


class EstimateAndFitTests(unittest.TestCase):
    def estimate(self, name):
        folder = ROOT / "tests" / "fixtures" / "projects" / name
        return estimate_resources(folder, detect_project(folder))

    def test_a_jvm_needs_more_than_a_static_site(self):
        self.assertGreater(self.estimate("java-unit-converter")["ram_mb"], self.estimate("portfolio-site")["ram_mb"] * 3)

    def test_the_recommendation_has_a_margin_in_32_mb_steps(self):
        for name in ("portfolio-site", "python-calculator", "node-todo", "java-unit-converter"):
            estimate = self.estimate(name)
            self.assertGreaterEqual(estimate["recommended_mb"], estimate["ram_mb"] * 1.5)
            self.assertEqual(estimate["recommended_mb"] % 32, 0)
            self.assertIn(f"Needs about {estimate['ram_mb']} MB RAM; recommended {estimate['recommended_mb']} MB", estimate["text"])

    def test_dependencies_and_frameworks_raise_the_estimate(self):
        with tempfile.TemporaryDirectory() as temp:
            plain = make(Path(temp) / "a", {"app.py": "print()"})
            flask = make(Path(temp) / "b", {"app.py": "from flask import Flask\n", "requirements.txt": "flask\nrequests\n"})
            self.assertGreater(estimate_resources(flask, detect_project(flask))["ram_mb"],
                               estimate_resources(plain, detect_project(plain))["ram_mb"])

    def test_fits(self):
        self.assertEqual(fit_check({"recommended_mb": 96}, 256, 4000),
                         {"verdict": "fits", "allow_mb": 0, "text": "Fits within your limit (256 MB)"})

    def test_over_the_limit_offers_an_allowance(self):
        fit = fit_check({"recommended_mb": 384}, 256, 4000)
        self.assertEqual((fit["verdict"], fit["allow_mb"]), ("over_limit", 384))
        self.assertEqual(fit["text"], "Needs more than your limit: give it about 384 MB")

    def test_too_big_for_the_laptop_cannot_be_approved(self):
        fit = fit_check({"recommended_mb": 2048}, 256, 900)
        self.assertEqual(fit["verdict"], "too_big")
        self.assertEqual(fit["text"], "Too big for this laptop: needs ~2048 MB, only 900 MB free for projects")


class PlainErrorTests(unittest.TestCase):
    def test_python_syntax_error_names_file_and_line(self):
        tail = 'Traceback (most recent call last):\n  File "/home/alice/calc/calculator.py", line 12\n    def broken(\n' \
               '              ^\nSyntaxError: \'(\' was never closed'
        message = explain_failure(tail, "start")
        self.assertTrue(message.startswith("Syntax error in calculator.py at line 12"))
        self.assertIn("Details from the app's log:", message)

    def test_java_compile_error_names_file_and_line(self):
        message = explain_failure("UnitConverter.java:21: error: ';' expected", "build")
        self.assertTrue(message.startswith("Java compile error in UnitConverter.java at line 21"))

    def test_node_syntax_error_names_file_and_line(self):
        message = explain_failure("/home/alice/app/server.js:7\n  oops(\nSyntaxError: Unexpected end of input", "start")
        self.assertTrue(message.startswith("Syntax error in server.js at line 7"))

    def test_missing_python_package(self):
        self.assertIn("Python package 'flask'", explain_failure("ModuleNotFoundError: No module named 'flask'", "start"))

    def test_missing_node_module(self):
        self.assertIn("Node.js module 'express'", explain_failure("Error: Cannot find module 'express'", "start"))

    def test_out_of_memory_says_how_much_to_try(self):
        self.assertEqual(suggest_memory(256), 384)
        message = explain_failure("MemoryError", "crash", 256)
        self.assertTrue(message.startswith("Ran out of memory at 256 MB; it needs more, try about 384 MB."))
        self.assertIn("Ran out of memory at 256 MB", explain_failure("java.lang.OutOfMemoryError: Java heap space", "crash", 256))

    def test_port_already_taken(self):
        self.assertIn("port that is already taken", explain_failure("Error: listen EADDRINUSE :::3000", "start"))

    def test_java_not_installed(self):
        self.assertIn("Java is not installed", explain_failure("/bin/sh: 1: javac: not found", "build"))
        self.assertIn("Java is not installed", explain_failure("bash: line 1: java: command not found", "start"))

    def test_unknown_problems_still_say_which_stage(self):
        self.assertTrue(explain_failure("", "crash").startswith("The app stopped by itself"))
        self.assertTrue(explain_failure("", "build").startswith("Building the project failed"))


class StageTests(unittest.TestCase):
    def test_stages_are_recorded_with_their_timings(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
            database = Database(Path(temp) / "stratus.db")
            database.register_device({"id": "device-a", "display_name": "Alice", "hostname": "h", "platform": "linux", "secret": "s",
                                      "ecdh_public_key": "k"})
            request_id = database.create_deployment_request("device-a", "Calc", "python", 10, "x.zip")
            database.request_stage(request_id, "QUEUED")
            database.request_stage(request_id, "BUILDING", 0.2)
            database.request_stage(request_id, "STARTING", 1.5)
            database.request_stage(request_id, "CHECKING", 0.3)
            database.request_stage(request_id, "RUNNING", 0.8, note="", deployment_id="abc")
            row = database.requests_for("device-a")[0]
            self.assertEqual(row["status"], "RUNNING")
            self.assertEqual([item["stage"] for item in row["stages"]], ["QUEUED", "BUILDING", "STARTING", "CHECKING"])
            self.assertEqual([item.get("seconds") for item in row["stages"]], [0.2, 1.5, 0.3, 0.8])
            self.assertEqual(database.recent_requests()[0]["id"], request_id)
            database.close()


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("python3"), "runs real processes on Linux")
class RealPipelineTests(unittest.TestCase):
    """Build, start and health-check real projects in a throwaway home."""

    def setUp(self):
        from core.system.deployment import DeploymentManager
        self.temp = tempfile.TemporaryDirectory(); root = Path(self.temp.name)
        self.env = patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(root / "rt")}); self.env.start()
        self.database = Database(root / "server" / "platform" / "stratus.db")
        self.manager = DeploymentManager(root / "server", self.database, 9310, 9330)
        self.manager.HEALTH_TIMEOUT = 8
        self.root = root

    def tearDown(self):
        for item in self.database.list_all():
            try: self.manager.stop(item["id"])
            except Exception: pass
        self.env.stop()
        self.database.close()
        try: self.temp.cleanup()
        except OSError: pass

    def send(self, name: str, files: dict) -> tuple[dict, list]:
        from core.client import bundle_project
        folder = make(self.root / "projects" / name, files)
        archive = self.root / f"{name}.tar.gz"
        archive.write_bytes(bundle_project(folder))
        stages = []
        return self.manager.deploy("system", archive, name, progress=stages.append), stages

    def test_a_working_app_goes_through_every_stage_and_answers(self):
        import urllib.request
        item, stages = self.send("calc", {"calc.py": (ROOT / "tests" / "fixtures" / "projects" / "python-calculator" / "calculator.py").read_text(encoding="utf-8"),
                                          "schema.sql": (ROOT / "tests" / "fixtures" / "projects" / "python-calculator" / "schema.sql").read_text(encoding="utf-8")})
        self.assertEqual(stages, ["BUILDING", "STARTING", "CHECKING"])
        self.assertEqual(item["status"], "RUNNING")
        with urllib.request.urlopen(f"http://127.0.0.1:{item['port']}/", timeout=5) as reply:
            self.assertEqual(reply.status, 200)

    def test_a_syntax_error_is_reported_with_file_and_line(self):
        with self.assertRaises(RuntimeError) as caught:
            self.send("broken", {"app.py": "import os\n\ndef oops(:\n    pass\n"})
        self.assertTrue(str(caught.exception).startswith("Syntax error in app.py at line 3"), str(caught.exception))
        self.assertIn("Details from the app's log:", str(caught.exception))

    def test_an_app_that_never_opens_its_port_is_explained(self):
        with self.assertRaises(RuntimeError) as caught:
            self.send("silent", {"app.py": "import time\nwhile True: time.sleep(1)\n"})
        self.assertIn("never opened its port", str(caught.exception))
        self.assertIn("PORT environment variable", str(caught.exception))

    def test_an_app_that_crashes_on_start_says_so(self):
        with self.assertRaises(RuntimeError) as caught:
            self.send("crash", {"app.py": "raise SystemExit('database password missing')\n"})
        self.assertIn("database password missing", str(caught.exception))

    def test_an_app_only_on_127_0_0_1_is_caught(self):
        lan = next((address for address in socket.gethostbyname_ex(socket.gethostname())[2]
                    if not address.startswith("127.")), "")
        if not lan: self.skipTest("this laptop has no LAN address")
        self.manager.lan_address = lan
        code = ("import os\nfrom http.server import HTTPServer, SimpleHTTPRequestHandler\n"
                "HTTPServer(('127.0.0.1', int(os.environ['PORT'])), SimpleHTTPRequestHandler).serve_forever()\n")
        with self.assertRaises(RuntimeError) as caught:
            self.send("local", {"app.py": code})
        self.assertIn("only listens on this laptop (127.0.0.1)", str(caught.exception))

    def test_a_crash_is_restarted_once_then_failed(self):
        # Runs long enough to pass the health check, then dies on its own every time.
        code = ("import os, threading, time\nfrom http.server import ThreadingHTTPServer, BaseHTTPRequestHandler\n"
                "class H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200); self.end_headers()\n"
                "threading.Thread(target=ThreadingHTTPServer(('0.0.0.0', int(os.environ['PORT'])), H).serve_forever, daemon=True).start()\n"
                "time.sleep(3)\nprint('Traceback (most recent call last):\\nMemoryError', flush=True)\nos._exit(1)\n")
        item, _ = self.send("flaky", {"app.py": code})
        self.assertEqual(item["status"], "RUNNING")
        time.sleep(4.5)
        after_first = self.manager.status(item["id"])
        self.assertEqual(after_first["status"], "RUNNING")          # restarted once
        self.assertEqual(int(after_first["restarts"]), 1)
        time.sleep(4.5)
        final = self.manager.status(item["id"])
        self.assertEqual(final["status"], "FAILED")
        self.assertIn("Ran out of memory at", final["last_error"])

    def test_stopping_the_server_stops_its_apps(self):
        from core.system import linux
        item, _ = self.send("site2", {"index.html": "<h1>hi</h1>"})
        pid = self.database.get(item["id"])["pid"]
        self.assertEqual(self.manager.stop_all(), 1)
        self.assertFalse(linux.process_exists(pid))
        after = self.database.get(item["id"])
        self.assertEqual((after["status"], after["desired_state"]), ("STOPPED", "RUNNING"))

    def test_raising_memory_gives_the_app_its_own_allowance(self):
        item, _ = self.send("site", {"index.html": "<h1>hi</h1>"})
        restarted = self.manager.raise_memory(item["id"], 384)
        self.assertEqual(restarted["status"], "RUNNING")
        self.assertEqual(self.manager.memory_limit(self.database.get(item["id"])), 384)
        with self.assertRaises(ValueError) as caught:
            self.manager.raise_memory(item["id"], 10_000_000)
        self.assertIn("Too big for this laptop", str(caught.exception))


if __name__ == "__main__":
    unittest.main()


class ManifestQuoteTests(unittest.TestCase):
    def test_quotes_inside_a_command_are_kept(self):
        from core.system.deployment import parse_manifest
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "stratus.yaml").write_text('name: Conv\nruntime: java\nbuild: javac -d build "Main.java"\n'
                                                      'start: "java -cp build Main"\n', encoding="utf-8")
            fields = parse_manifest(Path(temp))
        self.assertEqual(fields["build"], 'javac -d build "Main.java"')
        self.assertEqual(fields["start"], "java -cp build Main")


class LinuxHostErrorTests(unittest.TestCase):
    def test_a_missing_system_library_is_named(self):
        message = explain_failure("node: error while loading shared libraries: libatomic.so.1: cannot open shared object file", "start")
        self.assertTrue(message.startswith("node cannot start on the host: the system library libatomic.so.1 is missing"))

    def test_node_not_installed(self):
        self.assertIn("Node.js is not installed", explain_failure("sh: 1: npm: not found", "start"))
