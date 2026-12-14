import contextlib
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from accli import windows_mount


class TestProbeMountedWindowsDrive(unittest.TestCase):
    def test_non_empty_root_succeeds_immediately(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", return_value=["data.csv"]))
            sleep_mock = stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))

            ok, stale, err = windows_mount.probe_mounted_windows_drive("W:\\", timeout_secs=5.0, poll_interval=0.5)

        self.assertTrue(ok)
        self.assertFalse(stale)
        self.assertEqual(err, "")
        sleep_mock.assert_not_called()

    def test_empty_root_confirmed_after_clean_probes(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", return_value=[]))
            stat_mock = stack.enter_context(mock.patch.object(windows_mount.os, "stat", return_value=mock.Mock()))
            stack.enter_context(
                mock.patch.object(windows_mount, "_windows_dir_enumeration_missing_dot_entries", return_value=False)
            )
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))

            ok, stale, err = windows_mount.probe_mounted_windows_drive("W:\\", timeout_secs=5.0, poll_interval=0.5)

        self.assertTrue(ok)
        self.assertFalse(stale)
        self.assertEqual(err, "")
        self.assertEqual(stat_mock.call_count, windows_mount.NFS_EMPTY_DRIVE_CONFIRM_PROBES)

    def test_daemon_stopping_mid_probe_fails_with_clear_reason(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", return_value=[]))
            stack.enter_context(mock.patch.object(windows_mount.os, "stat", return_value=mock.Mock()))
            stack.enter_context(
                mock.patch.object(windows_mount, "_windows_dir_enumeration_missing_dot_entries", return_value=False)
            )
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))

            ok, stale, err = windows_mount.probe_mounted_windows_drive("W:\\", timeout_secs=1.0, poll_interval=0.5)

        self.assertFalse(ok)
        self.assertFalse(stale)
        self.assertIn("daemon stopped", err.lower())

    def test_oserror_detail_is_preserved(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=True))
            stack.enter_context(
                mock.patch.object(
                    windows_mount.os,
                    "listdir",
                    side_effect=OSError("The network path was not found"),
                )
            )
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))

            ok, stale, err = windows_mount.probe_mounted_windows_drive("W:\\", timeout_secs=1.0, poll_interval=0.5)

        self.assertFalse(ok)
        self.assertFalse(stale)
        self.assertIn("The network path was not found", err)

    def test_stale_nfs_handle_fails_fast_without_sleeping(self):
        stale_err = OSError(9, "The handle is invalid")
        stale_err.winerror = 6
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", side_effect=stale_err))
            sleep_mock = stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))

            ok, stale, err = windows_mount.probe_mounted_windows_drive("W:\\", timeout_secs=5.0, poll_interval=0.5)

        self.assertFalse(ok)
        self.assertTrue(stale)
        self.assertIn("The handle is invalid", err)
        sleep_mock.assert_not_called()

    def test_empty_root_without_dot_entries_is_reported_stale(self):
        # Stale NfsRdr V_NET_ROOT: stat works, os.listdir() returns [], daemon is running,
        # and raw enumeration consistently has no '.' across confirmation probes.
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", return_value=[]))
            stack.enter_context(mock.patch.object(windows_mount.os, "stat", return_value=mock.Mock()))
            stack.enter_context(
                mock.patch.object(windows_mount, "_windows_dir_enumeration_missing_dot_entries", return_value=True)
            )
            daemon_mock = stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            sleep_mock = stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))

            ok, stale, err = windows_mount.probe_mounted_windows_drive("W:\\", timeout_secs=5.0, poll_interval=0.5)

        self.assertFalse(ok)
        self.assertTrue(stale)
        self.assertIn("stale", err.lower())
        self.assertIn(windows_mount._STALE_EMPTY_ROOT_MARKER, err)
        self.assertEqual(daemon_mock.call_count, windows_mount.NFS_EMPTY_DRIVE_CONFIRM_PROBES)
        self.assertEqual(sleep_mock.call_count, windows_mount.NFS_EMPTY_DRIVE_CONFIRM_PROBES - 1)

    def test_daemon_stopped_takes_precedence_over_missing_dot_entries(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", return_value=[]))
            stack.enter_context(mock.patch.object(windows_mount.os, "stat", return_value=mock.Mock()))
            dot_mock = stack.enter_context(
                mock.patch.object(windows_mount, "_windows_dir_enumeration_missing_dot_entries", return_value=True)
            )
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))

            ok, stale, err = windows_mount.probe_mounted_windows_drive("W:\\", timeout_secs=1.0, poll_interval=0.5)

        self.assertFalse(ok)
        self.assertFalse(stale)
        self.assertIn("daemon stopped", err.lower())
        dot_mock.assert_not_called()

    def test_transient_missing_dot_entries_recovers_on_next_poll(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=True))
            stack.enter_context(
                mock.patch.object(windows_mount.os, "listdir", side_effect=[[], ["data.csv"]])
            )
            stack.enter_context(mock.patch.object(windows_mount.os, "stat", return_value=mock.Mock()))
            stack.enter_context(
                mock.patch.object(windows_mount, "_windows_dir_enumeration_missing_dot_entries", return_value=True)
            )
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            sleep_mock = stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))

            ok, stale, err = windows_mount.probe_mounted_windows_drive("W:\\", timeout_secs=5.0, poll_interval=0.5)

        self.assertTrue(ok)
        self.assertFalse(stale)
        self.assertEqual(err, "")
        self.assertEqual(sleep_mock.call_count, 1)


class TestDirEnumerationMissingDotEntries(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Win32 FindFirstFileW only")
    def test_healthy_directories_are_not_flagged(self):
        with tempfile.TemporaryDirectory() as empty_dir:
            self.assertFalse(windows_mount._windows_dir_enumeration_missing_dot_entries(empty_dir))
            self.assertFalse(windows_mount._windows_dir_enumeration_missing_dot_entries(empty_dir + "\\"))

    def test_returns_false_when_win32_api_unavailable(self):
        with mock.patch("ctypes.WinDLL", side_effect=OSError("no kernel32"), create=True):
            self.assertFalse(windows_mount._windows_dir_enumeration_missing_dot_entries("W:\\"))

    @unittest.skipUnless(sys.platform == "win32", "Win32 ctypes.wintypes only")
    def test_invalid_handle_error_codes(self):
        from ctypes import wintypes

        invalid_handle = wintypes.HANDLE(-1).value
        cases = [
            (2, True),   # ERROR_FILE_NOT_FOUND
            (6, True),   # ERROR_INVALID_HANDLE
            (18, True),  # ERROR_NO_MORE_FILES
            (3, False),  # ERROR_PATH_NOT_FOUND
            (5, False),  # ERROR_ACCESS_DENIED
        ]
        for err_code, expected in cases:
            with self.subTest(err_code=err_code):
                fake_kernel32 = mock.MagicMock()
                fake_kernel32.FindFirstFileW.return_value = invalid_handle
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch("ctypes.WinDLL", return_value=fake_kernel32, create=True))
                    stack.enter_context(mock.patch("ctypes.get_last_error", return_value=err_code, create=True))
                    result = windows_mount._windows_dir_enumeration_missing_dot_entries("W:\\")
                self.assertEqual(result, expected)
                fake_kernel32.FindClose.assert_not_called()

    @unittest.skipUnless(sys.platform == "win32", "Win32 ctypes.wintypes only")
    def test_valid_handle_closes_handle_and_returns_false(self):
        fake_kernel32 = mock.MagicMock()
        fake_kernel32.FindFirstFileW.return_value = 12345
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("ctypes.WinDLL", return_value=fake_kernel32, create=True))
            stack.enter_context(mock.patch("ctypes.get_last_error", return_value=0, create=True))
            result = windows_mount._windows_dir_enumeration_missing_dot_entries("W:\\")
        self.assertFalse(result)
        fake_kernel32.FindClose.assert_called_once_with(12345)


class TestMapWindowsNetworkDrive(unittest.TestCase):
    def _base_patches(self, stack):
        stack.enter_context(mock.patch.object(windows_mount, "_load_stale_windows_nfs_hosts", return_value=set()))
        stack.enter_context(mock.patch.object(windows_mount, "_save_stale_windows_nfs_hosts"))
        stack.enter_context(mock.patch.object(windows_mount, "cleanup_stale_rdp_namespace_entries"))
        stack.enter_context(mock.patch.object(windows_mount, "configure_windows_nfs_drive_cache"))
        label_mock = stack.enter_context(mock.patch.object(windows_mount, "configure_windows_explorer_drive_label"))
        stack.enter_context(mock.patch.object(windows_mount, "cleanup_stuck_windows_mount_processes"))
        umount_idle_mock = stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_umount_idle"))
        stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))
        return label_mock, umount_idle_mock

    def test_mount_uses_10s_soft_timeout_and_succeeds_on_non_empty_drive(self):
        with contextlib.ExitStack() as stack:
            label_mock, _ = self._base_patches(stack)
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "is_tcp_port_open", return_value=True))
            run_mock = stack.enter_context(
                mock.patch.object(
                    windows_mount.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout="W: is now successfully connected", stderr=""),
                )
            )
            stack.enter_context(mock.patch.object(windows_mount, "probe_mounted_windows_drive", return_value=(True, False, "")))

            ok, msg = windows_mount.map_windows_network_drive("W:", max_attempts=2, label="mykola-playground")

        self.assertTrue(ok)
        self.assertIn("successfully connected", msg)
        mount_cmd = run_mock.call_args.args[0]
        self.assertIn(f"timeout={windows_mount.NFS_MOUNT_SOFT_TIMEOUT_SECS}", mount_cmd)
        self.assertIn(f"retry={windows_mount.NFS_MOUNT_RETRIES}", mount_cmd)
        self.assertEqual(run_mock.call_args.kwargs["timeout"], windows_mount.NFS_MOUNT_CMD_TIMEOUT_SECS)
        self.assertEqual(label_mock.call_count, 2)
        self.assertEqual(
            label_mock.call_args_list,
            [
                mock.call("W:\\", "mykola-playground", host="127.0.0.1", notify=False),
                mock.call("W:\\", "mykola-playground", host="127.0.0.1"),
            ],
        )

    def test_empty_project_mount_succeeds(self):
        with contextlib.ExitStack() as stack:
            self._base_patches(stack)
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "is_tcp_port_open", return_value=True))
            stack.enter_context(
                mock.patch.object(
                    windows_mount.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout="OK", stderr=""),
                )
            )
            stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", return_value=[]))
            stack.enter_context(mock.patch.object(windows_mount.os, "stat", return_value=mock.Mock()))
            stack.enter_context(
                mock.patch.object(windows_mount, "_windows_dir_enumeration_missing_dot_entries", return_value=False)
            )

            ok, _ = windows_mount.map_windows_network_drive("W:", max_attempts=1, label="empty-proj")

        self.assertTrue(ok)

    def test_probe_oserror_surfaced_in_error_message(self):
        def fake_run(cmd, **kwargs):
            if cmd[0].endswith("mount.exe"):
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="OK", stderr="")
            if cmd[:2] == ["schtasks", "/run"]:
                return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="Access denied")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with contextlib.ExitStack() as stack:
            _, umount_idle_mock = self._base_patches(stack)
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "is_tcp_port_open", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount.subprocess, "run", side_effect=fake_run))
            stack.enter_context(
                mock.patch.object(
                    windows_mount,
                    "probe_mounted_windows_drive",
                    return_value=(False, False, "The semaphore timeout period has expired"),
                )
            )

            ok, err = windows_mount.map_windows_network_drive("W:", max_attempts=1, label="mykola-playground")

        self.assertFalse(ok)
        self.assertIn("The semaphore timeout period has expired", err)
        # Only the pre-attempt wait_for_nfs_umount_idle(max_polls=10) should run;
        # post-failure wait_for_nfs_umount_idle(max_polls=16) must be skipped when schtasks returns 1.
        self.assertEqual(umount_idle_mock.call_count, 1)
        self.assertEqual(umount_idle_mock.call_args.kwargs.get("max_polls"), 10)

    def test_waits_for_portmapper_when_daemon_running_but_port_closed(self):
        with contextlib.ExitStack() as stack:
            self._base_patches(stack)
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "is_tcp_port_open", return_value=False))
            wait_pm_mock = stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_portmapper", return_value=True))
            stack.enter_context(
                mock.patch.object(
                    windows_mount.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout="OK", stderr=""),
                )
            )
            stack.enter_context(mock.patch.object(windows_mount, "probe_mounted_windows_drive", return_value=(True, False, "")))

            ok, _ = windows_mount.map_windows_network_drive("W:", max_attempts=1, label="proj")

        self.assertTrue(ok)
        wait_pm_mock.assert_called_once_with(
            windows_mount.NFS_PORTMAPPER_HOST,
            windows_mount.NFS_PORTMAPPER_PORT,
            windows_mount.NFS_PORTMAPPER_WAIT_SECS,
        )


class TestExplorerDriveLabel(unittest.TestCase):
    def _make_fake_winreg_and_ctypes(self):
        written_values = []
        sh_events = []

        class FakeKey:
            def __init__(self, path):
                self.path = path

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        fake_winreg = types.SimpleNamespace(
            HKEY_CURRENT_USER=object(),
            KEY_SET_VALUE=0x0002,
            REG_SZ=1,
            CreateKeyEx=lambda root, path, reserved, access: FakeKey(path),
            SetValueEx=lambda key, name, reserved, reg_type, value: written_values.append((key.path, name, value)),
        )

        class FakeSHChangeNotify:
            argtypes = None
            restype = None

            def __call__(self, event_id, flags, item1, item2):
                sh_events.append((event_id, flags, item1, item2))

        fake_sh_notify = FakeSHChangeNotify()
        fake_ctypes = types.SimpleNamespace(
            c_long="c_long",
            c_uint="c_uint",
            c_void_p="c_void_p",
            c_wchar_p=lambda val: ("c_wchar_p", val),
            windll=types.SimpleNamespace(shell32=types.SimpleNamespace(SHChangeNotify=fake_sh_notify)),
        )
        return fake_winreg, fake_ctypes, written_values, sh_events, fake_sh_notify

    def test_sets_registry_skips_shell_when_drive_missing_and_notifies(self):
        fake_winreg, fake_ctypes, written_values, sh_events, fake_sh_notify = self._make_fake_winreg_and_ctypes()

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(sys.modules, {"winreg": fake_winreg, "ctypes": fake_ctypes}))
            stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=False))
            run_mock = stack.enter_context(mock.patch.object(windows_mount.subprocess, "run"))
            broadcast_mock = stack.enter_context(mock.patch.object(windows_mount, "_broadcast_windows_drive_change"))

            windows_mount.configure_windows_explorer_drive_label("W:", label="mykola-playground")

        self.assertEqual(
            written_values,
            [
                ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\##127.0.0.1#!", "_LabelFromReg", "Accelerator (mykola-playground)"),
                ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\##127.0.0.1#!#", "_LabelFromReg", "Accelerator (mykola-playground)"),
            ],
        )
        run_mock.assert_not_called()
        self.assertEqual([ev[0] for ev in sh_events], [0x00002000])
        self.assertEqual(fake_sh_notify.argtypes, ["c_long", "c_uint", "c_void_p", "c_void_p"])
        broadcast_mock.assert_called_once_with("W:\\", arrival=True)

    def test_notify_false_writes_host_registry_only(self):
        fake_winreg, fake_ctypes, written_values, sh_events, _ = self._make_fake_winreg_and_ctypes()

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(sys.modules, {"winreg": fake_winreg, "ctypes": fake_ctypes}))
            stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=True))
            run_mock = stack.enter_context(mock.patch.object(windows_mount.subprocess, "run"))
            broadcast_mock = stack.enter_context(mock.patch.object(windows_mount, "_broadcast_windows_drive_change"))

            windows_mount.configure_windows_explorer_drive_label(
                "W:\\", label="mykola-playground", host="localhost", notify=False
            )

        self.assertEqual(
            written_values,
            [
                ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\##localhost#!", "_LabelFromReg", "Accelerator (mykola-playground)"),
                ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\##localhost#!#", "_LabelFromReg", "Accelerator (mykola-playground)"),
            ],
        )
        run_mock.assert_not_called()
        self.assertEqual(sh_events, [])
        broadcast_mock.assert_not_called()

    def test_updates_live_shell_name_when_drive_exists_and_escapes_quotes(self):
        fake_winreg, fake_ctypes, written_values, sh_events, _ = self._make_fake_winreg_and_ctypes()

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(sys.modules, {"winreg": fake_winreg, "ctypes": fake_ctypes}))
            stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=True))
            run_mock = stack.enter_context(
                mock.patch.object(
                    windows_mount.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
                )
            )
            broadcast_mock = stack.enter_context(mock.patch.object(windows_mount, "_broadcast_windows_drive_change"))

            windows_mount.configure_windows_explorer_drive_label("W:\\", label="o'reilly")

        self.assertEqual(len(written_values), 2)
        run_mock.assert_called_once()
        ps_cmd = run_mock.call_args.args[0][-1]
        self.assertIn("Shell.Application", ps_cmd)
        self.assertIn("NameSpace('W:\\')", ps_cmd)
        self.assertIn("$ns.Self.Name = 'Accelerator (o''reilly)'", ps_cmd)
        self.assertEqual([ev[0] for ev in sh_events], [0x00002000])
        broadcast_mock.assert_called_once_with("W:\\", arrival=True)


class TestSetupHelperExtractionAndSync(unittest.TestCase):
    def test_extract_helper_scripts_from_real_setup_ps1(self):
        setup_path = windows_mount.locate_setup_nfs_script()
        self.assertIsNotNone(setup_path)

        mount_tpl, umount_tpl = windows_mount.extract_helper_scripts_from_setup(setup_path)
        self.assertIsNotNone(mount_tpl)
        self.assertIsNotNone(umount_tpl)

        self.assertIn("exit $LASTEXITCODE", mount_tpl)
        self.assertNotIn("`$LASTEXITCODE", mount_tpl)
        self.assertIn("$cfg.xet_cache_dir", mount_tpl)
        self.assertIn('Stop-Process -Name "nfsclnt"', umount_tpl)

    def test_sync_windows_nfs_helper_scripts_updates_existing_helpers_only(self):
        setup_path = windows_mount.locate_setup_nfs_script()
        mount_tpl, umount_tpl = windows_mount.extract_helper_scripts_from_setup(setup_path)

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_dir = Path(tmpdir)
            mount_helper = cfg_dir / "run-mount-helper.ps1"
            umount_helper = cfg_dir / "run-umount-helper.ps1"
            mount_helper.write_text("# stale mount helper\n", encoding="utf-8")
            umount_helper.write_text("# stale umount helper\n", encoding="utf-8")

            windows_mount.sync_windows_nfs_helper_scripts(config_dir=cfg_dir)

            self.assertEqual(mount_helper.read_text(encoding="utf-8"), mount_tpl)
            self.assertEqual(umount_helper.read_text(encoding="utf-8"), umount_tpl)

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_dir = Path(tmpdir)
            windows_mount.sync_windows_nfs_helper_scripts(config_dir=cfg_dir)
            self.assertFalse((cfg_dir / "run-mount-helper.ps1").exists())
            self.assertFalse((cfg_dir / "run-umount-helper.ps1").exists())


class TestLogDecodingAndAuditFixes(unittest.TestCase):
    def test_read_windows_log_text_handles_utf16le_and_utf8(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            utf16_log = Path(tmpdir) / "mount.log"
            utf16_log.write_bytes("2026-11-28 INFO NFS mount active\r\n".encode("utf-16"))
            decoded = windows_mount.read_windows_log_text(utf16_log)
            self.assertIn("NFS mount active", decoded)
            self.assertNotIn("\x00", decoded)

            utf8_log = Path(tmpdir) / "mount_utf8.log"
            utf8_log.write_bytes(b"\xef\xbb\xbfINFO hello utf8\n")
            self.assertEqual(windows_mount.read_windows_log_text(utf8_log), "INFO hello utf8\n")

    def test_check_for_updates_handles_prereleases_and_final_versions(self):
        from accli import version_checker

        def _fake_urlopen(latest_ver):
            resp = mock.MagicMock()
            resp.status = 200
            resp.read.return_value = f'{{"info": {{"version": "{latest_ver}"}}}}'.encode("utf-8")
            cm = mock.MagicMock()
            cm.__enter__.return_value = resp
            return cm

        cases = [
            ("v2.3.0", "2.3.1rc1", True),
            ("2.3.1rc1", "2.3.1rc2", True),
            ("2.3.1rc2", "v2.3.1", True),
            ("v2.3.1", "2.3.1rc2", False),
            ("v2.3.1", "2.3.1", False),
        ]
        for current, latest, expected_update in cases:
            with mock.patch.object(version_checker.urllib.request, "urlopen", return_value=_fake_urlopen(latest)):
                has_update, returned_ver = version_checker.check_for_updates(current_version=current)
            self.assertEqual(has_update, expected_update, f"{current} vs {latest}")
            self.assertEqual(returned_ver, latest if expected_update else None)

    def test_token_getters_return_none_on_empty_db(self):
        from accli import token as token_mod

        with tempfile.TemporaryDirectory() as tmpdir:
            empty_db = str(Path(tmpdir) / "data.json")
            with mock.patch.object(token_mod, "get_db_path", return_value=empty_db):
                self.assertIsNone(token_mod.get_token())
                self.assertIsNone(token_mod.get_github_app_token())
                self.assertIsNone(token_mod.get_project_slug())
                self.assertIsNone(token_mod.get_server_url())


class TestWindowsMountOrchestration(unittest.TestCase):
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

    def test_resolve_windows_stop_mount_point_validates_active_config(self):
        import typer

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_dir = Path(tmpdir)
            (cfg_dir / "mount_config.json").write_text('{"mount_point": "X:"}', encoding="utf-8")

            # Default picks active mount from config
            self.assertEqual(windows_mount.resolve_windows_stop_mount_point(None, config_dir=cfg_dir), Path("X:"))

            # Invalid drive string raises Exit(1)
            with self.assertRaises(typer.Exit) as ctx:
                windows_mount.resolve_windows_stop_mount_point(Path("not_a_drive"), config_dir=cfg_dir)
            self.assertEqual(ctx.exception.exit_code, 1)

            # Mismatched drive while daemon is running raises Exit(1)
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
                stack.enter_context(mock.patch.object(windows_mount, "is_windows_drive_mapped", return_value=False))
                with self.assertRaises(typer.Exit) as ctx2:
                    windows_mount.resolve_windows_stop_mount_point(Path("W:"), config_dir=cfg_dir)
                self.assertEqual(ctx2.exception.exit_code, 1)

            # Stale config when daemon is stopped still allows unmapping requested drive
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=False))
                stack.enter_context(mock.patch.object(windows_mount, "is_windows_drive_mapped", return_value=False))
                self.assertEqual(
                    windows_mount.resolve_windows_stop_mount_point(Path("w"), config_dir=cfg_dir),
                    Path("W:"),
                )

    def test_uac_fallback_escapes_binary_path_and_propagates_cache_env(self):
        with contextlib.ExitStack() as stack:
            run_mock = stack.enter_context(
                mock.patch.object(
                    windows_mount.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
                )
            )
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_portmapper", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "map_windows_network_drive", return_value=(True, "OK")))
            stack.enter_context(mock.patch.object(windows_mount, "start_nfs_watcher"))

            windows_mount._start_windows_mount_via_uac(
                project_slug="demo",
                mount_point_abs=Path("W:"),
                hf_mount_bin=Path("C:/Users/o'reilly/.accli/bin/hf-mount-nfs.exe"),
                args=["C:/Users/o'reilly/.accli/bin/hf-mount-nfs.exe", "bucket", "demo", "W:"],
                env={
                    "ACCELERATOR_MOUNT": "1",
                    "HF_XET_CACHE": "C:/ProgramData/accli/cache/xet/prod",
                    "HF_HOME": "C:/ProgramData/accli/cache",
                    "XDG_CACHE_HOME": "C:/ProgramData/accli/cache",
                },
            )

        ps_cmd = run_mock.call_args.args[0][-1]
        self.assertIn("o''reilly", ps_cmd)
        self.assertIn("$env:HF_XET_CACHE='C:/ProgramData/accli/cache/xet/prod'", ps_cmd)
        self.assertIn("$env:HF_HOME='C:/ProgramData/accli/cache'", ps_cmd)
        self.assertIn("$env:XDG_CACHE_HOME='C:/ProgramData/accli/cache'", ps_cmd)
        self.assertIn("$env:HF_MOUNT_SKIP_AUTO_MOUNT='1'", ps_cmd)

    def test_resolve_hf_mount_binary_cache_path_and_missing(self):
        import typer
        from accli import cli

        with tempfile.TemporaryDirectory() as tmpdir:
            cached = Path(tmpdir) / "hf-mount"
            cached.write_text("bin", encoding="utf-8")
            with mock.patch.object(cli.mount_downloader, "get_binary_path", return_value=cached):
                self.assertEqual(cli._resolve_hf_mount_binary("hf-mount"), cached)

            missing = Path(tmpdir) / "missing-bin"
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(cli.mount_downloader, "get_binary_path", return_value=missing))
                stack.enter_context(mock.patch("shutil.which", return_value=str(cached)))
                self.assertEqual(cli._resolve_hf_mount_binary("hf-mount"), cached)

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(cli.mount_downloader, "get_binary_path", return_value=missing))
                stack.enter_context(mock.patch("shutil.which", return_value=None))
                with self.assertRaises(typer.Exit) as ctx:
                    cli._resolve_hf_mount_binary("hf-mount")
                self.assertEqual(ctx.exception.exit_code, 1)


class TestPersistentWindowsNfsCleanup(unittest.TestCase):
    def _make_fake_winreg(self, entries):
        """Build a minimal in-memory winreg module for HKCU\\Network\\<letter> tests."""
        deleted = []

        class FakeKey:
            def __init__(self, values):
                self.values = values

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        def open_key(root, subkey, reserved=0, access=0):
            if subkey not in entries:
                raise FileNotFoundError(subkey)
            return FakeKey(entries[subkey])

        def query_value(key, name):
            if name not in key.values:
                raise FileNotFoundError(name)
            return key.values[name], 1

        def delete_key(root, subkey):
            if subkey not in entries:
                raise FileNotFoundError(subkey)
            del entries[subkey]
            deleted.append(subkey)

        fake_winreg = types.SimpleNamespace(
            HKEY_CURRENT_USER=object(),
            KEY_READ=0x20019,
            OpenKey=open_key,
            QueryValueEx=query_value,
            DeleteKey=delete_key,
        )
        return fake_winreg, deleted

    def test_is_windows_drive_mapped_detects_unavailable_persistent_mapping(self):
        fake_winreg, _ = self._make_fake_winreg(
            {"Network\\W": {"RemotePath": "\\\\localhost\\!", "ProviderName": "NFS Network"}}
        )
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(sys.modules, {"winreg": fake_winreg}))
            stack.enter_context(mock.patch.object(windows_mount, "_is_windows_logical_drive_present", return_value=False))
            self.assertTrue(windows_mount.is_windows_drive_mapped("W:"))
            self.assertFalse(windows_mount.is_windows_drive_mapped("X:"))

    def test_remove_persistent_loopback_nfs_drive_key_only_removes_loopback_nfs(self):
        entries = {
            "Network\\W": {"RemotePath": "\\\\localhost\\!", "ProviderName": "NFS Network"},
            "Network\\X": {"RemotePath": "\\\\127.42.19.7\\!", "ProviderName": "NFS Network"},
            "Network\\A": {"RemotePath": "\\\\100.72.130.104\\C$", "ProviderName": "Microsoft Windows Network"},
            "Network\\N": {"RemotePath": "\\\\fileserver\\share", "ProviderName": "NFS Network"},
        }
        fake_winreg, deleted = self._make_fake_winreg(entries)
        with mock.patch.dict(sys.modules, {"winreg": fake_winreg}):
            self.assertTrue(windows_mount._remove_persistent_loopback_nfs_drive_key("W:"))
            self.assertTrue(windows_mount._remove_persistent_loopback_nfs_drive_key("X:"))
            self.assertFalse(windows_mount._remove_persistent_loopback_nfs_drive_key("A:"))
            self.assertFalse(windows_mount._remove_persistent_loopback_nfs_drive_key("N:"))
        self.assertEqual(deleted, ["Network\\W", "Network\\X"])
        self.assertIn("Network\\A", entries)
        self.assertIn("Network\\N", entries)

    def test_normalize_windows_drive_letter_rejects_non_ascii(self):
        self.assertEqual(windows_mount._normalize_windows_drive_letter("w:\\"), "W")
        self.assertIsNone(windows_mount._normalize_windows_drive_letter("Ä:"))

    def test_stop_runs_umount_when_net_use_returns_zero_but_persistent_nfs_remains(self):
        mapped = {"W": True}
        commands = []

        def fake_run(cmd, *args, **kwargs):
            commands.append(cmd)
            if cmd[:3] == ["net", "use", "W:"]:
                # Simulate Windows quirk: net use reports success without deleting HKCU\Network\W
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="W: was deleted successfully.\n", stderr="")
            if cmd[0] == "C:\\Windows\\System32\\umount.exe":
                mapped["W"] = False
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="Ready", stderr="")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_admin", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "stop_nfs_watcher"))
            stack.enter_context(mock.patch.object(windows_mount, "_is_windows_logical_drive_present", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_drive_mapped", side_effect=lambda _d: mapped["W"]))
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "has_scheduled_task", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stuck_windows_mount_processes"))
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_umount_idle"))
            stack.enter_context(mock.patch.object(windows_mount, "_is_persistent_loopback_nfs_drive", return_value=False))
            broadcast_mock = stack.enter_context(mock.patch.object(windows_mount, "_broadcast_windows_drive_change"))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))
            stack.enter_context(mock.patch.object(windows_mount.subprocess, "run", side_effect=fake_run))

            windows_mount.stop_windows_mount(Path("W:"))

        # Should not revive accli-mount-nfs for an already-disconnected persistent drive
        self.assertNotIn(["schtasks", "/run", "/tn", "accli-mount-nfs"], commands)
        self.assertIn(["C:\\Windows\\System32\\umount.exe", "-f", "W:"], commands)
        broadcast_mock.assert_called_once_with("W:\\", arrival=False)

    def test_stop_runs_umount_when_net_use_times_out(self):
        mapped = {"W": True}
        commands = []

        def fake_run(cmd, *args, **kwargs):
            commands.append(cmd)
            if cmd[:3] == ["net", "use", "W:"]:
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)
            if cmd[0] == "C:\\Windows\\System32\\umount.exe":
                mapped["W"] = False
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="Ready", stderr="")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_admin", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "stop_nfs_watcher"))
            stack.enter_context(mock.patch.object(windows_mount, "_is_windows_logical_drive_present", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_drive_mapped", side_effect=lambda _d: mapped["W"]))
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "has_scheduled_task", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stuck_windows_mount_processes"))
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_umount_idle"))
            stack.enter_context(mock.patch.object(windows_mount, "_is_persistent_loopback_nfs_drive", return_value=False))
            broadcast_mock = stack.enter_context(mock.patch.object(windows_mount, "_broadcast_windows_drive_change"))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))
            stack.enter_context(mock.patch.object(windows_mount.subprocess, "run", side_effect=fake_run))

            windows_mount.stop_windows_mount(Path("W:"))

        self.assertIn(["C:\\Windows\\System32\\umount.exe", "-f", "W:"], commands)
        broadcast_mock.assert_called_once_with("W:\\", arrival=False)

    def test_stop_does_not_claim_success_if_drive_remains_mapped(self):
        def fake_run(cmd, *args, **kwargs):
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="W: was deleted successfully.\n", stderr="")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_admin", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "stop_nfs_watcher"))
            stack.enter_context(mock.patch.object(windows_mount, "_is_windows_logical_drive_present", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_drive_mapped", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "has_scheduled_task", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stuck_windows_mount_processes"))
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_umount_idle"))
            broadcast_mock = stack.enter_context(mock.patch.object(windows_mount, "_broadcast_windows_drive_change"))
            print_mock = stack.enter_context(mock.patch.object(windows_mount, "print"))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))
            stack.enter_context(mock.patch.object(windows_mount.subprocess, "run", side_effect=fake_run))

            windows_mount.stop_windows_mount(Path("W:"))

        broadcast_mock.assert_not_called()
        printed = " ".join(str(call.args[0]) for call in print_mock.call_args_list if call.args)
        self.assertNotIn("Mount stopped successfully", printed)
        self.assertIn("Attempted to unmount", printed)

    def test_map_error_85_falls_back_to_umount_when_net_use_leaves_drive_mapped(self):
        commands = []
        mount_calls = 0

        def fake_run(cmd, *args, **kwargs):
            nonlocal mount_calls
            commands.append(cmd)
            if cmd[0].endswith("mount.exe"):
                mount_calls += 1
                if mount_calls == 1:
                    return subprocess.CompletedProcess(
                        args=cmd, returncode=1, stdout="", stderr="Network Error - 85: The local device name is already in use."
                    )
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="W: is now successfully connected", stderr="")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount, "_load_stale_windows_nfs_hosts", return_value=set()))
            stack.enter_context(mock.patch.object(windows_mount, "_save_stale_windows_nfs_hosts"))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stale_rdp_namespace_entries"))
            stack.enter_context(mock.patch.object(windows_mount, "configure_windows_nfs_drive_cache"))
            stack.enter_context(mock.patch.object(windows_mount, "configure_windows_explorer_drive_label"))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stuck_windows_mount_processes"))
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_umount_idle"))
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "is_tcp_port_open", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_portmapper", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_drive_mapped", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "_is_windows_logical_drive_present", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "_is_persistent_loopback_nfs_drive", return_value=True))
            remove_key_mock = stack.enter_context(mock.patch.object(windows_mount, "_remove_persistent_loopback_nfs_drive_key", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "probe_mounted_windows_drive", return_value=(True, False, "")))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))
            stack.enter_context(mock.patch.object(windows_mount.subprocess, "run", side_effect=fake_run))

            ok, _ = windows_mount.map_windows_network_drive("W:", max_attempts=2, label="demo")

        self.assertTrue(ok)
        self.assertIn(["C:\\Windows\\System32\\umount.exe", "-f", "W:"], commands)
        remove_key_mock.assert_called_once_with("W:")

    def test_admin_mount_skips_auto_mount_and_maps_with_soft_mount(self):
        fake_proc = mock.MagicMock()
        fake_proc.pid = 4321
        fake_proc.poll.return_value = None
        caller_env = {"ACC_ENDPOINT": "https://accelerator.iiasa.ac.at"}

        with tempfile.TemporaryDirectory() as tmp:
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(windows_mount.Path, "home", return_value=Path(tmp)))
                stack.enter_context(mock.patch.object(windows_mount, "configure_windows_nfs_drive_cache"))
                stack.enter_context(mock.patch.object(windows_mount, "configure_windows_explorer_drive_label"))
                popen_mock = stack.enter_context(mock.patch.object(windows_mount.subprocess, "Popen", return_value=fake_proc))
                portmapper_mock = stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_portmapper", return_value=True))
                map_mock = stack.enter_context(mock.patch.object(windows_mount, "map_windows_network_drive", return_value=(True, "ok")))
                watcher_mock = stack.enter_context(mock.patch.object(windows_mount, "start_nfs_watcher"))

                windows_mount._start_windows_mount_as_admin(
                    project_slug="demo",
                    mount_point_abs=Path("W:"),
                    args=["hf-mount-nfs.exe", "bucket", "demo", "W:"],
                    env=caller_env,
                )

        spawn_env = popen_mock.call_args.kwargs["env"]
        self.assertEqual(spawn_env["HF_MOUNT_SKIP_AUTO_MOUNT"], "1")
        self.assertNotIn("HF_MOUNT_SKIP_AUTO_MOUNT", caller_env)
        portmapper_mock.assert_called_once_with(
            windows_mount.NFS_PORTMAPPER_HOST,
            windows_mount.NFS_PORTMAPPER_PORT,
            windows_mount.NFS_PORTMAPPER_WAIT_SECS,
        )
        map_mock.assert_called_once_with(
            Path("W:"),
            5,
            label="demo",
            use_scheduled_task=False,
            nfs_hosts=None,
            portmapper_host=windows_mount.NFS_PORTMAPPER_HOST,
        )
        watcher_mock.assert_called_once_with("W:", interval=30)
        fake_proc.terminate.assert_not_called()

    def test_admin_mount_terminates_daemon_if_drive_mapping_fails(self):
        fake_proc = mock.MagicMock()
        fake_proc.pid = 4321
        fake_proc.poll.return_value = None

        with tempfile.TemporaryDirectory() as tmp:
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(windows_mount.Path, "home", return_value=Path(tmp)))
                stack.enter_context(mock.patch.object(windows_mount, "configure_windows_nfs_drive_cache"))
                stack.enter_context(mock.patch.object(windows_mount, "configure_windows_explorer_drive_label"))
                stack.enter_context(mock.patch.object(windows_mount.subprocess, "Popen", return_value=fake_proc))
                stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_portmapper", return_value=True))
                stack.enter_context(mock.patch.object(windows_mount, "map_windows_network_drive", return_value=(False, "mount failed")))
                watcher_mock = stack.enter_context(mock.patch.object(windows_mount, "start_nfs_watcher"))

                with self.assertRaises(windows_mount.typer.Exit) as ctx:
                    windows_mount._start_windows_mount_as_admin(
                        project_slug="demo",
                        mount_point_abs=Path("W:"),
                        args=["hf-mount-nfs.exe", "bucket", "demo", "W:"],
                        env={},
                    )

        self.assertEqual(ctx.exception.exit_code, 1)
        fake_proc.terminate.assert_called_once()
        watcher_mock.assert_not_called()

    def test_admin_mount_exits_when_daemon_crashes_before_portmapper(self):
        fake_proc = mock.MagicMock()
        fake_proc.pid = 4321
        fake_proc.poll.return_value = 2
        fake_proc.returncode = 2

        with tempfile.TemporaryDirectory() as tmp:
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(windows_mount.Path, "home", return_value=Path(tmp)))
                stack.enter_context(mock.patch.object(windows_mount, "configure_windows_nfs_drive_cache"))
                stack.enter_context(mock.patch.object(windows_mount, "configure_windows_explorer_drive_label"))
                stack.enter_context(mock.patch.object(windows_mount.subprocess, "Popen", return_value=fake_proc))
                stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_portmapper", return_value=False))
                map_mock = stack.enter_context(mock.patch.object(windows_mount, "map_windows_network_drive"))

                with self.assertRaises(windows_mount.typer.Exit) as ctx:
                    windows_mount._start_windows_mount_as_admin(
                        project_slug="demo",
                        mount_point_abs=Path("W:"),
                        args=["hf-mount-nfs.exe", "bucket", "demo", "W:"],
                        env={},
                    )

        self.assertEqual(ctx.exception.exit_code, 1)
        map_mock.assert_not_called()
        fake_proc.terminate.assert_not_called()

    def test_admin_mount_terminates_daemon_on_portmapper_timeout(self):
        fake_proc = mock.MagicMock()
        fake_proc.pid = 4321
        fake_proc.poll.return_value = None

        with tempfile.TemporaryDirectory() as tmp:
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(windows_mount.Path, "home", return_value=Path(tmp)))
                stack.enter_context(mock.patch.object(windows_mount, "configure_windows_nfs_drive_cache"))
                stack.enter_context(mock.patch.object(windows_mount, "configure_windows_explorer_drive_label"))
                stack.enter_context(mock.patch.object(windows_mount.subprocess, "Popen", return_value=fake_proc))
                stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_portmapper", return_value=False))
                map_mock = stack.enter_context(mock.patch.object(windows_mount, "map_windows_network_drive"))

                with self.assertRaises(windows_mount.typer.Exit) as ctx:
                    windows_mount._start_windows_mount_as_admin(
                        project_slug="demo",
                        mount_point_abs=Path("W:"),
                        args=["hf-mount-nfs.exe", "bucket", "demo", "W:"],
                        env={},
                    )

        self.assertEqual(ctx.exception.exit_code, 1)
        fake_proc.terminate.assert_called_once()
        map_mock.assert_not_called()

    def test_is_persistent_loopback_nfs_drive_edge_cases(self):
        entries = {
            "Network\\A": {"RemotePath": "\\\\127.0.0.1\\!\\", "ProviderName": "NFS network"},
            "Network\\B": {"RemotePath": "\\\\LOCALHOST.\\!", "ProviderName": "NFS Network"},
            "Network\\C": {"RemotePath": "\\\\127.999.0.1\\!", "ProviderName": "NFS Network"},
            "Network\\D": {"RemotePath": "\\\\127.0.0.1\\other", "ProviderName": "NFS Network"},
            "Network\\E": {"RemotePath": "\\\\127.0.0.1\\!"},
            "Network\\F": {"ProviderName": "NFS Network"},
        }
        fake_winreg, _ = self._make_fake_winreg(entries)
        with mock.patch.dict(sys.modules, {"winreg": fake_winreg}):
            self.assertTrue(windows_mount._is_persistent_loopback_nfs_drive("A:"))
            self.assertTrue(windows_mount._is_persistent_loopback_nfs_drive("B:"))
            self.assertFalse(windows_mount._is_persistent_loopback_nfs_drive("C:"))
            self.assertFalse(windows_mount._is_persistent_loopback_nfs_drive("D:"))
            self.assertFalse(windows_mount._is_persistent_loopback_nfs_drive("E:"))
            self.assertFalse(windows_mount._is_persistent_loopback_nfs_drive("F:"))

    def test_stop_removes_registry_key_when_umount_leaves_disconnected_loopback_nfs(self):
        entries = {"Network\\W": {"RemotePath": "\\\\127.0.0.1\\!", "ProviderName": "NFS Network"}}
        fake_winreg, deleted = self._make_fake_winreg(entries)

        def fake_run(cmd, *args, **kwargs):
            if cmd[0] == "C:\\Windows\\System32\\umount.exe":
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="Ready", stderr="")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(sys.modules, {"winreg": fake_winreg}))
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_admin", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "stop_nfs_watcher"))
            stack.enter_context(mock.patch.object(windows_mount, "_is_windows_logical_drive_present", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "has_scheduled_task", return_value=True))
            cleanup_mock = stack.enter_context(mock.patch.object(windows_mount, "cleanup_stuck_windows_mount_processes"))
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_umount_idle"))
            broadcast_mock = stack.enter_context(mock.patch.object(windows_mount, "_broadcast_windows_drive_change"))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))
            stack.enter_context(mock.patch.object(windows_mount.subprocess, "run", side_effect=fake_run))

            windows_mount.stop_windows_mount(Path("W:"))

        self.assertEqual(deleted, ["Network\\W"])
        self.assertGreaterEqual(cleanup_mock.call_count, 2)
        broadcast_mock.assert_called_once_with("W:\\", arrival=False)

    def test_map_error_85_does_not_delete_registry_key_while_logical_drive_is_active(self):
        mount_calls = 0

        def fake_run(cmd, *args, **kwargs):
            nonlocal mount_calls
            if cmd[0].endswith("mount.exe"):
                mount_calls += 1
                if mount_calls == 1:
                    return subprocess.CompletedProcess(
                        args=cmd, returncode=1, stdout="", stderr="Network Error - 85: The local device name is already in use."
                    )
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="W: is now successfully connected", stderr="")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount, "_load_stale_windows_nfs_hosts", return_value=set()))
            stack.enter_context(mock.patch.object(windows_mount, "_save_stale_windows_nfs_hosts"))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stale_rdp_namespace_entries"))
            stack.enter_context(mock.patch.object(windows_mount, "configure_windows_nfs_drive_cache"))
            stack.enter_context(mock.patch.object(windows_mount, "configure_windows_explorer_drive_label"))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stuck_windows_mount_processes"))
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_umount_idle"))
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "is_tcp_port_open", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_portmapper", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_drive_mapped", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "_is_windows_logical_drive_present", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "_is_persistent_loopback_nfs_drive", return_value=True))
            cancel_mock = stack.enter_context(
                mock.patch.object(windows_mount, "_cancel_windows_network_connection", return_value=True)
            )
            remove_key_mock = stack.enter_context(mock.patch.object(windows_mount, "_remove_persistent_loopback_nfs_drive_key"))
            stack.enter_context(mock.patch.object(windows_mount, "probe_mounted_windows_drive", return_value=(True, False, "")))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))
            stack.enter_context(mock.patch.object(windows_mount.subprocess, "run", side_effect=fake_run))

            ok, _ = windows_mount.map_windows_network_drive("W:", max_attempts=2, label="demo")

        self.assertTrue(ok)
        cancel_mock.assert_called_once_with("W:")
        remove_key_mock.assert_not_called()

    def test_map_without_scheduled_task_never_invokes_schtasks_on_probe_failure(self):
        commands = []
        probe_calls = 0

        def fake_run(cmd, *args, **kwargs):
            commands.append(cmd)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="W: is now successfully connected", stderr="")

        def fake_probe(_drive_root):
            nonlocal probe_calls
            probe_calls += 1
            if probe_calls == 1:
                return False, False, "transient probe error"
            return True, False, ""

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount, "_load_stale_windows_nfs_hosts", return_value=set()))
            stack.enter_context(mock.patch.object(windows_mount, "_save_stale_windows_nfs_hosts"))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stale_rdp_namespace_entries"))
            stack.enter_context(mock.patch.object(windows_mount, "configure_windows_nfs_drive_cache"))
            stack.enter_context(mock.patch.object(windows_mount, "configure_windows_explorer_drive_label"))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stuck_windows_mount_processes"))
            umount_idle_mock = stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_umount_idle"))
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "is_tcp_port_open", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_portmapper", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "probe_mounted_windows_drive", side_effect=fake_probe))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))
            stack.enter_context(mock.patch.object(windows_mount.subprocess, "run", side_effect=fake_run))

            ok, _ = windows_mount.map_windows_network_drive("W:", max_attempts=2, label="demo", use_scheduled_task=False)

        self.assertTrue(ok)
        umount_idle_mock.assert_not_called()
        self.assertFalse(any(cmd and cmd[0] == "schtasks" for cmd in commands))

    def test_start_reclaims_disconnected_loopback_nfs_drive_letter(self):
        entries = {
            "Network\\W": {"RemotePath": "\\\\127.0.0.1\\!", "ProviderName": "NFS Network"},
            "Network\\X": {"RemotePath": "\\\\fileserver\\share", "ProviderName": "Microsoft Windows Network"},
        }
        fake_winreg, deleted = self._make_fake_winreg(entries)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(sys.modules, {"winreg": fake_winreg}))
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "_is_windows_logical_drive_present", return_value=False))
            cancel_mock = stack.enter_context(
                mock.patch.object(windows_mount, "_cancel_windows_network_connection", return_value=False)
            )

            self.assertEqual(windows_mount.find_available_windows_drive("W"), "W:")
            chosen = windows_mount.resolve_windows_start_mount_point(None)

        self.assertEqual(chosen, Path("W:"))
        cancel_mock.assert_called_once_with("W:")
        self.assertEqual(deleted, ["Network\\W"])
        # Non-accli disconnected SMB mapping on X: is still treated as in use
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(sys.modules, {"winreg": fake_winreg}))
            stack.enter_context(mock.patch.object(windows_mount, "_is_windows_logical_drive_present", return_value=False))
            self.assertTrue(windows_mount._is_drive_in_use_for_start("X"))

    def test_stop_wrong_drive_guard_rejects_disconnected_non_nfs_and_stale_other_letter_nfs(self):
        entries = {
            "Network\\X": {"RemotePath": "\\\\fileserver\\share", "ProviderName": "Microsoft Windows Network"},
            "Network\\Y": {"RemotePath": "\\\\127.0.0.1\\!", "ProviderName": "NFS Network"},
        }
        fake_winreg, _ = self._make_fake_winreg(entries)

        with tempfile.TemporaryDirectory() as tmp:
            config_dir = Path(tmp)
            (config_dir / "mount_config.json").write_text('{"mount_point": "W:"}', encoding="utf-8")
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(sys.modules, {"winreg": fake_winreg}))
                stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
                stack.enter_context(mock.patch.object(windows_mount, "_is_windows_logical_drive_present", return_value=False))

                for bad_drive in ("X:", "Y:"):
                    with self.assertRaises(windows_mount.typer.Exit) as ctx:
                        windows_mount.resolve_windows_stop_mount_point(Path(bad_drive), config_dir=config_dir)
                    self.assertEqual(ctx.exception.exit_code, 1)

    def test_stop_succeeds_with_warning_if_non_accli_persistent_key_remains(self):
        entries = {
            "Network\\W": {"RemotePath": "\\\\fileserver\\share", "ProviderName": "Microsoft Windows Network"},
        }
        fake_winreg, deleted = self._make_fake_winreg(entries)

        def fake_run(cmd, *args, **kwargs):
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="Ready", stderr="")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(sys.modules, {"winreg": fake_winreg}))
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_admin", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "stop_nfs_watcher"))
            stack.enter_context(mock.patch.object(windows_mount, "_is_windows_logical_drive_present", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "has_scheduled_task", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stuck_windows_mount_processes"))
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_umount_idle"))
            broadcast_mock = stack.enter_context(mock.patch.object(windows_mount, "_broadcast_windows_drive_change"))
            print_mock = stack.enter_context(mock.patch.object(windows_mount, "print"))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))
            stack.enter_context(mock.patch.object(windows_mount.subprocess, "run", side_effect=fake_run))

            windows_mount.stop_windows_mount(Path("W:"))

        self.assertEqual(deleted, [])
        broadcast_mock.assert_called_once_with("W:\\", arrival=False)
        printed = " ".join(str(call.args[0]) for call in print_mock.call_args_list if call.args)
        self.assertIn("Mount stopped successfully", printed)
        self.assertIn("Non-accli persistent network mapping remains", printed)


class TestHfMountV15Integration(unittest.TestCase):
    def test_windows_nfs_loopback_host_matches_hf_mount_fnv1a(self):
        # FNV-1a 32-bit of "w:" (0x77, 0x3a)
        h = 0x811C9DC5
        for b in b"w:":
            h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
        expected = f"127.{h & 0xFF}.{(h >> 8) & 0xFF}.{max((h >> 16) & 0xFF, 2)}"
        self.assertEqual(windows_mount.windows_nfs_loopback_host("W:"), expected)
        self.assertEqual(windows_mount.windows_nfs_loopback_host("w:"), expected)
        self.assertEqual(windows_mount.windows_nfs_loopback_host(Path("W:")), expected)
        self.assertNotEqual(
            windows_mount.windows_nfs_loopback_host("W:"),
            windows_mount.windows_nfs_loopback_host("X:"),
        )

    def test_hf_mount_version_loopback_mode_detection(self):
        self.assertTrue(windows_mount.hf_mount_uses_per_mount_loopback("v0.15.0-acc"))
        self.assertTrue(windows_mount.hf_mount_uses_per_mount_loopback("v0.14.0-acc"))
        self.assertTrue(windows_mount.hf_mount_uses_per_mount_loopback("v0.14.1"))
        self.assertTrue(windows_mount.hf_mount_uses_per_mount_loopback(None))
        self.assertFalse(windows_mount.hf_mount_uses_per_mount_loopback("v0.13.6-acc-pr140"))
        self.assertFalse(windows_mount.hf_mount_uses_per_mount_loopback("v0.6.5-acc-pr140-p16"))

        derived = windows_mount.windows_nfs_loopback_host("W:")
        self.assertEqual(windows_mount.windows_nfs_candidate_hosts("W:", "v0.15.0-acc"), (derived,))
        self.assertEqual(
            windows_mount.windows_nfs_candidate_hosts("W:", "v0.13.6-acc-pr140"),
            windows_mount.WINDOWS_NFS_LOOPBACK_HOSTS,
        )

    def test_map_windows_network_drive_uses_derived_loopback_host(self):
        derived = windows_mount.windows_nfs_loopback_host("W:")
        commands = []

        def fake_run(cmd, *args, **kwargs):
            commands.append(cmd)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="W: is now successfully connected", stderr="")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount, "_load_stale_windows_nfs_hosts", return_value=set()))
            stack.enter_context(mock.patch.object(windows_mount, "_save_stale_windows_nfs_hosts"))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stale_rdp_namespace_entries"))
            stack.enter_context(mock.patch.object(windows_mount, "configure_windows_nfs_drive_cache"))
            label_mock = stack.enter_context(mock.patch.object(windows_mount, "configure_windows_explorer_drive_label"))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stuck_windows_mount_processes"))
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_umount_idle"))
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            tcp_mock = stack.enter_context(mock.patch.object(windows_mount, "is_tcp_port_open", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "probe_mounted_windows_drive", return_value=(True, False, "")))
            stack.enter_context(mock.patch.object(windows_mount.subprocess, "run", side_effect=fake_run))

            ok, _ = windows_mount.map_windows_network_drive(
                "W:",
                max_attempts=2,
                label="demo",
                nfs_hosts=(derived,),
                portmapper_host=derived,
            )

        self.assertTrue(ok)
        tcp_mock.assert_called_once_with(derived, windows_mount.NFS_PORTMAPPER_PORT)
        mount_cmds = [c for c in commands if c and c[0].endswith("mount.exe")]
        self.assertEqual(len(mount_cmds), 1)
        self.assertIn(f"\\\\{derived}\\!", mount_cmds[0])
        self.assertEqual(label_mock.call_args.kwargs["host"], derived)

    def test_start_windows_mount_passes_uid_gid_zero_and_derived_host(self):
        derived = windows_mount.windows_nfs_loopback_host("W:")
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_admin", return_value=True))
            admin_mock = stack.enter_context(mock.patch.object(windows_mount, "_start_windows_mount_as_admin"))

            windows_mount.start_windows_mount(
                project_slug="demo",
                mount_point_abs=Path("W:"),
                mode="bucket",
                overlay=False,
                read_only=False,
                server_url="https://accelerator.iiasa.ac.at",
                token="tok",
                db_path="C:\\db.json",
                cache_base=Path("C:\\ProgramData\\accli\\cache"),
                server_xet_cache_dir=Path("C:\\ProgramData\\accli\\cache\\xet"),
                hf_mount_bin=Path("C:\\Users\\u\\.accli\\bin\\hf-mount-nfs.exe"),
                env={},
                binary_version="v0.15.0-acc",
            )

        kwargs = admin_mock.call_args.kwargs
        self.assertEqual(kwargs["nfs_hosts"], (derived,))
        self.assertEqual(kwargs["portmapper_host"], derived)
        args = kwargs["args"]
        uid_idx = args.index("--uid")
        gid_idx = args.index("--gid")
        self.assertEqual(args[uid_idx + 1], "0")
        self.assertEqual(args[gid_idx + 1], "0")
        self.assertLess(uid_idx, args.index("bucket"))

    def test_setup_ps1_helper_passes_uid_gid_zero_and_default_version_is_v15(self):
        from accli import mount_downloader

        self.assertEqual(mount_downloader.DEFAULT_VERSION, "v0.15.0-acc")
        setup_path = windows_mount.locate_setup_nfs_script()
        self.assertIsNotNone(setup_path)
        mount_helper, _ = windows_mount.extract_helper_scripts_from_setup(setup_path)
        self.assertIn('"--uid", "0"', mount_helper)
        self.assertIn('"--gid", "0"', mount_helper)

    def test_windows_nfs_loopback_host_clamps_last_octet_to_at_least_2(self):
        # Find a short input whose FNV-1a 3rd byte ((h >> 16) & 0xFF) is 0 or 1
        candidate = None
        for i in range(10000):
            s = f"test_{i}:"
            h = 0x811C9DC5
            for b in s.encode("utf-8"):
                h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
            if ((h >> 16) & 0xFF) < 2:
                candidate = s
                break
        self.assertIsNotNone(candidate)
        host = windows_mount.windows_nfs_loopback_host(candidate)
        self.assertEqual(int(host.split(".")[-1]), 2)

    def test_start_windows_mount_legacy_v13_uses_127_0_0_1_and_aliases(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_admin", return_value=True))
            admin_mock = stack.enter_context(mock.patch.object(windows_mount, "_start_windows_mount_as_admin"))

            windows_mount.start_windows_mount(
                project_slug="demo",
                mount_point_abs=Path("W:"),
                mode="bucket",
                overlay=False,
                read_only=False,
                server_url="https://accelerator.iiasa.ac.at",
                token="tok",
                db_path="C:\\db.json",
                cache_base=Path("C:\\ProgramData\\accli\\cache"),
                server_xet_cache_dir=Path("C:\\ProgramData\\accli\\cache\\xet"),
                hf_mount_bin=Path("C:\\Users\\u\\.accli\\bin\\hf-mount-nfs.exe"),
                env={},
                binary_version="v0.13.6-acc-pr140",
            )

        kwargs = admin_mock.call_args.kwargs
        self.assertEqual(kwargs["nfs_hosts"], windows_mount.WINDOWS_NFS_LOOPBACK_HOSTS)
        self.assertEqual(kwargs["portmapper_host"], "127.0.0.1")

    def test_task_scheduler_and_uac_paths_pass_derived_loopback_host(self):
        derived = windows_mount.windows_nfs_loopback_host("W:")

        # 1. Task Scheduler path
        with tempfile.TemporaryDirectory() as tmp:
            config_dir = Path(tmp)
            fake_bin = config_dir / "src-hf-mount-nfs.exe"
            fake_bin.write_bytes(b"bin")
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(windows_mount, "stage_windows_mount_binaries", return_value=fake_bin))
                stack.enter_context(
                    mock.patch.object(
                        windows_mount.subprocess,
                        "run",
                        return_value=subprocess.CompletedProcess(args=["schtasks"], returncode=0, stdout="", stderr=""),
                    )
                )
                stable_mock = stack.enter_context(mock.patch.object(windows_mount, "ensure_nfs_daemon_stable", return_value=True))
                map_mock = stack.enter_context(mock.patch.object(windows_mount, "map_windows_network_drive", return_value=(True, "ok")))
                stack.enter_context(mock.patch.object(windows_mount, "start_nfs_watcher"))

                ok = windows_mount._start_windows_mount_via_task(
                    project_slug="demo",
                    mount_point_abs=Path("W:"),
                    mode="bucket",
                    overlay=False,
                    read_only=False,
                    server_url="https://accelerator.iiasa.ac.at",
                    token="tok",
                    db_path="C:\\db.json",
                    server_xet_cache_dir=config_dir / "xet",
                    hf_mount_bin=fake_bin,
                    config_dir=config_dir,
                    nfs_hosts=(derived,),
                    portmapper_host=derived,
                )

        self.assertTrue(ok)
        stable_mock.assert_called_once_with(30.0, host=derived)
        map_mock.assert_called_once_with(
            Path("W:"), 5, label="demo", nfs_hosts=(derived,), portmapper_host=derived
        )

        # 2. UAC fallback path
        with contextlib.ExitStack() as stack:
            stack.enter_context(
                mock.patch.object(
                    windows_mount.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(args=["powershell"], returncode=0, stdout="", stderr=""),
                )
            )
            pm_mock = stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_portmapper", return_value=True))
            uac_map_mock = stack.enter_context(mock.patch.object(windows_mount, "map_windows_network_drive", return_value=(True, "ok")))
            stack.enter_context(mock.patch.object(windows_mount, "start_nfs_watcher"))

            windows_mount._start_windows_mount_via_uac(
                project_slug="demo",
                mount_point_abs=Path("W:"),
                hf_mount_bin=Path("C:\\hf-mount-nfs.exe"),
                args=["C:\\hf-mount-nfs.exe", "bucket", "demo", "W:"],
                env={},
                nfs_hosts=(derived,),
                portmapper_host=derived,
            )

        pm_mock.assert_called_once_with(derived, windows_mount.NFS_PORTMAPPER_PORT, windows_mount.NFS_PORTMAPPER_WAIT_SECS)
        uac_map_mock.assert_called_once_with(
            Path("W:"), 5, label="demo", use_scheduled_task=False, nfs_hosts=(derived,), portmapper_host=derived
        )

    def test_stop_unmaps_derived_and_legacy_loopback_unc_shares(self):
        derived = windows_mount.windows_nfs_loopback_host("W:")
        commands = []

        def fake_run(cmd, *args, **kwargs):
            commands.append(cmd)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="Ready", stderr="")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_admin", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "stop_nfs_watcher"))
            stack.enter_context(mock.patch.object(windows_mount, "_is_windows_logical_drive_present", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "is_windows_drive_mapped", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "_is_persistent_loopback_nfs_drive", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "_get_persistent_windows_network_drive", return_value=None))
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=False))
            stack.enter_context(mock.patch.object(windows_mount, "has_scheduled_task", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "cleanup_stuck_windows_mount_processes"))
            stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_umount_idle"))
            stack.enter_context(mock.patch.object(windows_mount, "_broadcast_windows_drive_change"))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))
            stack.enter_context(mock.patch.object(windows_mount.subprocess, "run", side_effect=fake_run))

            windows_mount.stop_windows_mount(Path("W:"))

        self.assertIn(["net", "use", f"\\\\{derived}\\!", "/delete", "/y"], commands)
        self.assertIn(["net", "use", "\\\\127.0.0.1\\!", "/delete", "/y"], commands)
        self.assertIn(["net", "use", "\\\\localhost\\!", "/delete", "/y"], commands)

    def test_ensure_nfs_daemon_stable_uses_custom_host(self):
        derived = windows_mount.windows_nfs_loopback_host("W:")
        with contextlib.ExitStack() as stack:
            pm_mock = stack.enter_context(mock.patch.object(windows_mount, "wait_for_nfs_portmapper", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
            stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))

            self.assertTrue(windows_mount.ensure_nfs_daemon_stable(30.0, host=derived))

        pm_mock.assert_called_once_with(derived, windows_mount.NFS_PORTMAPPER_PORT, 30.0)


if __name__ == "__main__":
    unittest.main()
