"""Projects still run when Ubuntu blocks the full systemd box, the real reason is kept, and names are right."""
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.platform.database import Database
from core.system import sandbox

FIXTURES = ROOT / "tests" / "fixtures" / "projects"


class ProbeTests(unittest.TestCase):
    def setUp(self): sandbox._MODE = None
    def tearDown(self): sandbox._MODE = None

    def test_full_box_when_systemd_can_hide_the_home(self):
        with patch.object(sandbox, "available", return_value=True), patch.object(sandbox, "_try_unit", return_value=True), \
             tempfile.TemporaryDirectory() as temp:
            self.assertEqual(sandbox.mode(Path(temp)), "full")

    def test_limits_only_when_namespaces_are_blocked(self):
        with patch.object(sandbox, "available", return_value=True), patch.object(sandbox, "_try_unit", side_effect=[False, True]), \
             tempfile.TemporaryDirectory() as temp:
            self.assertEqual(sandbox.mode(Path(temp)), "limits")
        self.assertIn("apparmor_restrict_unprivileged_userns=0", sandbox.describe_mode("limits"))

    def test_no_box_without_systemd(self):
        with patch.object(sandbox, "available", return_value=False):
            self.assertEqual(sandbox.mode(), "none")

    def test_the_probe_is_done_once(self):
        with patch.object(sandbox, "available", return_value=True), patch.object(sandbox, "_try_unit", return_value=True) as probe, \
             tempfile.TemporaryDirectory() as temp:
            sandbox.mode(Path(temp)); sandbox.mode(Path(temp))
        self.assertEqual(probe.call_count, 1)

    def test_builds_bind_the_project_back_into_the_hidden_home(self):
        properties = sandbox.build_properties(Path("/home/u/srv/deployments/x/source"), Path("/home/u/.local/share/stratus/runtimes/x"))
        self.assertIn("ProtectHome=tmpfs", properties)
        self.assertIn("BindPaths=/home/u/srv/deployments/x/source", properties)
        self.assertIn("BindPaths=/home/u/.local/share/stratus/runtimes/x", properties)

    def test_the_app_output_goes_to_its_log(self):
        launch = sandbox.build_command("abc", "python3 app.py", {"PORT": "8000"}, [], Path("/src"), log=Path("/srv/runtime.log"))
        self.assertIn("StandardOutput=append:/srv/runtime.log", launch)
        self.assertIn("StandardError=append:/srv/runtime.log", launch)


class FallbackStartTests(unittest.TestCase):
    def setUp(self):
        from core.system.deployment import DeploymentManager
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); root = Path(self.temp.name)
        self.env = patch.dict(os.environ, {"STRATUS_RUNTIME_ROOT": str(root / "rt")}); self.env.start()
        self.database = Database(root / "server" / "platform" / "stratus.db")
        self.manager = DeploymentManager(root / "server", self.database, 9500, 9510)
        self.manager.sandboxed, self.manager._box = True, "full"
        source = root / "server" / "deployments" / "d1" / "source"; source.mkdir(parents=True)
        data = root / "server" / "app-data" / "d1"; data.mkdir(parents=True)
        self.item = {"id": "d1", "owner": "device-a", "source_path": str(source), "data_path": str(data), "port": 9500,
                     "runtime": "python", "name": "calc", "memory_mb": 0}
        self.log = source.parent / "runtime.log"

    def tearDown(self):
        self.database.close(); self.env.stop(); self.temp.cleanup()

    def test_a_blocked_box_falls_back_to_limits_and_says_so(self):
        started = subprocess.CompletedProcess([], 0, "", "")
        with patch("core.system.deployment.subprocess.run", return_value=started) as run, \
             patch.object(sandbox, "main_pid", side_effect=[None, 4321]), patch.object(sandbox, "is_active", return_value=True), \
             patch.object(sandbox, "journal", return_value="Failed to set up mount namespacing: Permission denied"), \
             patch.object(sandbox, "stop_unit"), patch("core.system.deployment.time.sleep"):
            pid = self.manager.start_confined(self.item, "python3 app.py", {"PORT": "9500"}, self.log)
        self.assertEqual(pid, 4321)
        first, second = run.call_args_list[0].args[0], run.call_args_list[1].args[0]
        self.assertIn("ProtectHome=tmpfs", first); self.assertNotIn("ProtectHome=tmpfs", second)
        self.assertIn("MemoryMax=256M", second)
        self.assertIn("RAM and CPU limits", self.log.read_text(encoding="utf-8"))

    def test_a_real_crash_keeps_systemds_reason_in_the_log(self):
        started = subprocess.CompletedProcess([], 0, "", "")
        self.manager._box = "limits"
        with patch("core.system.deployment.subprocess.run", return_value=started), \
             patch.object(sandbox, "main_pid", return_value=None), \
             patch.object(sandbox, "journal", return_value='File "app.py", line 3\nSyntaxError: invalid syntax'), \
             patch.object(sandbox, "stop_unit"), patch("core.system.deployment.time.sleep"):
            pid = self.manager.start_confined(self.item, "python3 app.py", {}, self.log)
        self.assertIsNone(pid)
        from core.system.deployment import explain_failure, log_tail
        self.assertTrue(explain_failure(log_tail(self.log, 15), "start").startswith("Syntax error in app.py at line 3"))

    def test_member_projects_run_with_a_warning_when_there_is_no_systemd(self):
        self.manager.sandboxed, self.manager._box = False, "none"
        pid = self.manager.start_plain(self.item, "sleep 5", {}, self.log, guest=True)
        try:
            self.assertTrue(pid)
            self.assertIn("no systemd user session", self.log.read_text(encoding="utf-8"))
        finally:
            from core.system import linux
            linux.stop_process_tree(pid)


class ProjectNameTests(unittest.IsolatedAsyncioTestCase):
    async def check(self, path, expected):
        from textual.app import App
        from textual.widgets import Input
        from core.interface.app import DeployDialog
        app = App()
        async with app.run_test(size=(150, 50)) as pilot:
            dialog = DeployDialog(); app.push_screen(dialog); await pilot.pause()
            dialog.query_one("#project-path", Input).value = str(path)
            for _ in range(40):
                await pilot.pause()
                if dialog.candidates: break
            self.assertEqual(dialog.project_name(), expected)

    async def test_a_java_project_is_not_called_src(self):
        await self.check(FIXTURES / "java-unit-converter", "java-unit-converter")

    async def test_a_zip_is_named_after_the_zip(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "my-calculator.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                for name in ("calculator.py", "schema.sql"):
                    bundle.write(FIXTURES / "python-calculator" / name, f"python-calculator/{name}")
            await self.check(archive, "my-calculator")


class PickerFallbackTests(unittest.IsolatedAsyncioTestCase):
    async def test_the_built_in_browser_opens_when_there_is_no_zenity(self):
        from textual.app import App
        from textual.widgets import Button, Input
        from core.interface import app as module
        with patch.object(module, "choose_path", return_value=None):
            app = App()
            async with app.run_test(size=(150, 50)) as pilot:
                dialog = module.DeployDialog(); app.push_screen(dialog); await pilot.pause()
                dialog.query_one("#browse-folder", Button).press()
                for _ in range(40):
                    await pilot.pause()
                    if isinstance(app.screen, module.PathPicker): break
                self.assertIsInstance(app.screen, module.PathPicker)
                picker = app.screen
                picker.remember(FIXTURES); picker.query_one("#choose", Button).press()
                for _ in range(20): await pilot.pause()
                self.assertEqual(dialog.query_one("#project-path", Input).value, str(FIXTURES))


if __name__ == "__main__":
    unittest.main()
