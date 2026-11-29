"""Regressions found running every showcase project on Ubuntu."""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.system import sandbox
from core.system.detect import detect_project


class SourceTreeIsNotAWrapper(unittest.TestCase):
    def test_java_in_a_lone_src_folder_builds_from_the_project_root(self):
        folder = Path(tempfile.mkdtemp())
        try:
            (folder / "src").mkdir()
            (folder / "src" / "UnitConverter.java").write_text(
                "public class UnitConverter { public static void main(String[] a) {} }", encoding="utf-8")
            plan = detect_project(folder)
            self.assertIn('"src/UnitConverter.java"', plan["build"])
            self.assertEqual(plan["subfolder"], "")
        finally:
            shutil.rmtree(folder)

    def test_a_real_wrapper_folder_is_still_looked_into(self):
        folder = Path(tempfile.mkdtemp())
        try:
            (folder / "my-site").mkdir()
            (folder / "my-site" / "index.html").write_text("<h1>hi</h1>", encoding="utf-8")
            self.assertEqual(detect_project(folder)["subfolder"], "my-site")
        finally:
            shutil.rmtree(folder)


class BoxProbeChecksTheBoxWorks(unittest.TestCase):
    def setUp(self): sandbox._MODE = None
    def tearDown(self): sandbox._MODE = None

    def test_probe_uses_the_project_properties_and_a_hidden_canary(self):
        seen = []
        def fake(properties, command):
            seen.append((properties, command)); return False
        with tempfile.TemporaryDirectory() as temp, patch.object(sandbox, "available", return_value=True), \
                patch.object(sandbox, "_try_unit", side_effect=fake):
            sandbox.mode(Path(temp) / "probe")
        properties, command = seen[0]
        self.assertIn("PrivateDevices=yes", properties)
        self.assertIn("ProtectHome=tmpfs", properties)
        self.assertIn("! test -e", command[-1])
        self.assertIn("probe-canary", command[-1])


if __name__ == "__main__": unittest.main()


class PortableRuntimes(unittest.TestCase):
    def test_downloaded_runtimes_go_first_on_path(self):
        from core.system import runtimes
        with tempfile.TemporaryDirectory() as temp, patch.object(runtimes, "PORTABLE", Path(temp)), \
                patch.dict("os.environ", {"PATH": "/usr/bin:/bin"}):
            (Path(temp) / "node" / "bin").mkdir(parents=True)
            runtimes.apply_path()
            import os
            self.assertTrue(os.environ["PATH"].startswith(str(Path(temp) / "node" / "bin")))

    def test_nothing_is_downloaded_when_the_runtime_is_there(self):
        from core.system import runtimes
        with patch.object(runtimes, "present", return_value=True), patch.object(runtimes, "fetch") as fetch:
            self.assertTrue(runtimes.ensure("java"))
            fetch.assert_not_called()

    def test_a_failed_download_is_reported_not_raised(self):
        from core.system import runtimes
        with patch.object(runtimes, "present", return_value=False), \
                patch.object(runtimes, "fetch", side_effect=OSError("offline")):
            self.assertFalse(runtimes.ensure("node", log=lambda *_: None))

    def test_a_missing_jdk_is_not_a_reason_to_refuse(self):
        from core.system import runtimes
        folder = Path(tempfile.mkdtemp())
        try:
            (folder / "Main.java").write_text("public class Main { public static void main(String[] a) {} }", encoding="utf-8")
            with patch.object(runtimes, "present", return_value=False):
                plan = detect_project(folder)
            self.assertEqual(plan["problems"], [])
            self.assertTrue(any("portable JDK" in note for note in plan["notes"]))
        finally:
            shutil.rmtree(folder)

    def test_the_box_shows_the_portable_runtimes(self):
        from core.system import runtimes
        with tempfile.TemporaryDirectory() as temp, patch.object(runtimes, "PORTABLE", Path(temp)):
            properties = sandbox.confinement_properties(Path(temp), Path(temp), None)
            self.assertIn(f"BindReadOnlyPaths={temp}", properties)
            self.assertIn(f"BindReadOnlyPaths={temp}", sandbox.build_properties(Path(temp), Path(temp)))
