"""Explorer integration, one-time setup helpers, logs and config."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from accli import windows_mount
from accli.windows_mount import explorer, setup
from accli.windows_mount.parsing import mountpoints2_subkeys

from fake_windows import FakeWindows


class TestExplorerLabels(unittest.TestCase):
    def setUp(self):
        self.win = FakeWindows()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(windows_mount.use_system(self.win))

    def test_label_registry_shell_rename_and_notifications(self):
        explorer.label_drive(self.win, "W:\\", label="mykola-playground", host="localhost", notify=False)
        self.assertEqual(self.win.labels, {k: "Accelerator (mykola-playground)" for k in mountpoints2_subkeys("localhost")})
        self.assertEqual((self.win.powershell, self.win.events), ([], []))

        explorer.label_drive(self.win, "W:", label="p")  # drive not there yet: no shell rename
        self.assertEqual(self.win.powershell, [])
        self.assertEqual(self.win.events, [("item_updated", "W:\\"), ("broadcast", "W", True)])

        self.win.add_nfs_drive("W", "127.0.0.1")
        explorer.label_drive(self.win, "W:\\", label="o'reilly")
        script = self.win.powershell[0]
        self.assertIn("Shell.Application", script)
        self.assertIn("NameSpace('W:\\')", script)
        self.assertIn("$ns.Self.Name = 'Accelerator (o''reilly)'", script)

    def test_clearing_labels_touches_only_loopback_shares(self):
        self.win.labels.update({
            "##127.0.0.1#!": "a", "##127.228.63.71#!#": "b", "##localhost#!": "c",
            "##fileserver#share": "keep", "##hdrive#home$#u141": "keep", "CPC": "keep",
        })
        explorer.clear_loopback_labels(self.win)
        self.assertEqual(set(self.win.labels), {"##fileserver#share", "##hdrive#home$#u141", "CPC"})

        self.win.labels.update({"##127.0.0.1#!": "a", "##127.0.0.2#!": "b"})
        explorer.clear_loopback_labels(self.win, hosts=("127.0.0.1", "fileserver"))
        self.assertIn("##127.0.0.2#!", self.win.labels)
        self.assertNotIn("##127.0.0.1#!", self.win.labels)
        self.assertIn("##fileserver#share", self.win.labels)


class TestSetupHelpers(unittest.TestCase):
    def test_extracts_helper_scripts_from_the_shipped_setup_script(self):
        setup_path = setup.locate_setup_nfs_script()
        self.assertIsNotNone(setup_path)
        mount_tpl, umount_tpl = windows_mount.extract_helper_scripts_from_setup(setup_path)
        self.assertIn("exit $LASTEXITCODE", mount_tpl)
        self.assertNotIn("`$LASTEXITCODE", mount_tpl)
        self.assertIn("$cfg.xet_cache_dir", mount_tpl)
        self.assertIn("--uid", mount_tpl)
        self.assertIn('Stop-Process -Name "nfsclnt"', umount_tpl)

    def test_sync_updates_existing_helpers_only(self):
        mount_tpl, umount_tpl = windows_mount.extract_helper_scripts_from_setup(setup.locate_setup_nfs_script())
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_dir = Path(tmpdir)
            (cfg_dir / "run-mount-helper.ps1").write_text("# stale\n", encoding="utf-8")
            (cfg_dir / "run-umount-helper.ps1").write_text("# stale\n", encoding="utf-8")
            windows_mount.sync_windows_nfs_helper_scripts(config_dir=cfg_dir)
            self.assertEqual((cfg_dir / "run-mount-helper.ps1").read_text(encoding="utf-8"), mount_tpl)
            self.assertEqual((cfg_dir / "run-umount-helper.ps1").read_text(encoding="utf-8"), umount_tpl)
        with tempfile.TemporaryDirectory() as tmpdir:
            windows_mount.sync_windows_nfs_helper_scripts(config_dir=Path(tmpdir))
            self.assertEqual(list(Path(tmpdir).iterdir()), [])

    def test_kernel_driver_check_uses_the_service_state_and_tries_to_start_it(self):
        win = FakeWindows()
        with windows_mount.use_system(win):
            self.assertTrue(windows_mount.is_nfs_kernel_driver_active())
            win.services["NfsRdr"] = False
            self.assertFalse(windows_mount.is_nfs_kernel_driver_active())
            win.admin = True
            self.assertTrue(windows_mount.is_nfs_kernel_driver_active())

    def test_audit_reads_every_flag_and_tolerates_a_failed_powershell(self):
        win = FakeWindows()
        with windows_mount.use_system(win):
            with mock.patch.object(win, "run_powershell", return_value=mock.Mock(
                returncode=0, stdout="NFS:True;REG:True;ANON:False;CACHE:True;TASK:True;CERT:False\r\n"
            )):
                self.assertEqual(
                    setup._audit(win, "abc"),
                    {"NFS": True, "REG": True, "ANON": False, "CACHE": True, "TASK": True, "CERT": False},
                )
            with mock.patch.object(win, "run_powershell", return_value=None), contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(any(setup._audit(win, "abc").values()))


class TestLogsAndConfig(unittest.TestCase):
    def test_read_windows_log_text_handles_utf16_and_utf8(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            utf16_log = Path(tmpdir) / "mount.log"
            utf16_log.write_bytes("2026-11-28 INFO NFS mount active\r\n".encode("utf-16"))
            decoded = windows_mount.read_windows_log_text(utf16_log)
            self.assertIn("NFS mount active", decoded)
            self.assertNotIn("\x00", decoded)
            utf8_log = Path(tmpdir) / "mount_utf8.log"
            utf8_log.write_bytes(b"\xef\xbb\xbfINFO hello utf8\n")
            self.assertEqual(windows_mount.read_windows_log_text(utf8_log), "INFO hello utf8\n")

    def test_load_windows_mount_config_handles_missing_valid_and_corrupt(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_dir = Path(tmpdir)
            self.assertIsNone(windows_mount.load_windows_mount_config(cfg_dir))
            cfg_file = cfg_dir / "mount_config.json"
            cfg_file.write_text('{"mount_point": "X:", "project_slug": "demo"}', encoding="utf-8")
            self.assertEqual(windows_mount.load_windows_mount_config(cfg_dir)["mount_point"], "X:")
            cfg_file.write_text("{not valid json", encoding="utf-8")
            self.assertIsNone(windows_mount.load_windows_mount_config(cfg_dir))
            cfg_file.write_text('["not", "a", "dict"]', encoding="utf-8")
            self.assertIsNone(windows_mount.load_windows_mount_config(cfg_dir))


if __name__ == "__main__":
    unittest.main()
