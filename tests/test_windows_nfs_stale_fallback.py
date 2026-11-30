from __future__ import annotations

import contextlib
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from accli import cli, windows_mount


def _completed(rc: int = 0, stdout: str = "", stderr: str = ""):
    return subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout, stderr=stderr)


def _stale_handle_error():
    err = OSError(9, "The handle is invalid")
    err.winerror = 6
    return err


class TestWindowsNfsStaleFallback(unittest.TestCase):
    def _mock_subprocess_run(self, mounted_hosts: list[str], umount_calls: list[list[str]]):
        def fake_run(cmd, *args, **kwargs):
            if cmd[0] == "C:\\Windows\\System32\\mount.exe":
                mounted_hosts.append(cmd[-2])
                return _completed(0, f"W: is now successfully connected to {cmd[-2]}")
            if cmd[0] == "schtasks" and "/run" in cmd and "accli-umount-nfs" in cmd:
                umount_calls.append(cmd)
                return _completed(0)
            if cmd[0] == "schtasks" and "/query" in cmd:
                return _completed(0, "Ready")
            if cmd[0] == "sc.exe" and "NfsClnt" in cmd:
                return _completed(0, "STATE : 4 RUNNING")
            return _completed(0)

        return fake_run

    def _enter_common_patches(self, stack, mounted_hosts, umount_calls, stale_hosts=None):
        stack.enter_context(
            mock.patch.object(
                windows_mount,
                "_load_stale_windows_nfs_hosts",
                return_value=set(stale_hosts) if stale_hosts else set(),
            )
        )
        save_mock = stack.enter_context(mock.patch.object(windows_mount, "_save_stale_windows_nfs_hosts"))
        stack.enter_context(mock.patch.object(windows_mount, "cleanup_stale_rdp_namespace_entries"))
        stack.enter_context(mock.patch.object(windows_mount, "configure_windows_nfs_drive_cache"))
        label_mock = stack.enter_context(mock.patch.object(windows_mount, "configure_windows_explorer_drive_label"))
        stack.enter_context(mock.patch.object(windows_mount, "cleanup_stuck_windows_mount_processes"))
        stack.enter_context(mock.patch.object(windows_mount, "is_nfs_daemon_running", return_value=True))
        stack.enter_context(mock.patch.object(windows_mount, "is_tcp_port_open", return_value=True))
        stack.enter_context(mock.patch.object(windows_mount.time, "sleep"))
        stack.enter_context(
            mock.patch.object(
                windows_mount.subprocess,
                "run",
                side_effect=self._mock_subprocess_run(mounted_hosts, umount_calls),
            )
        )
        stack.enter_context(mock.patch.object(windows_mount.os.path, "exists", return_value=True))
        return save_mock, label_mock

    def test_falls_back_to_localhost_on_stale_v_net_root(self):
        mounted_hosts: list[str] = []
        umount_calls: list[list[str]] = []
        listdir_calls = 0

        def fake_listdir(_path):
            nonlocal listdir_calls
            listdir_calls += 1
            if mounted_hosts[-1] == "\\\\127.0.0.1\\!":
                raise _stale_handle_error()
            return ["file1.txt"]

        with contextlib.ExitStack() as stack:
            save_mock, label_mock = self._enter_common_patches(stack, mounted_hosts, umount_calls)
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", side_effect=fake_listdir))
            ok, _ = cli.map_windows_network_drive(Path("W:"), 5, label="mykola-playground")

        self.assertTrue(ok)
        self.assertEqual(mounted_hosts, ["\\\\127.0.0.1\\!", "\\\\localhost\\!"])
        self.assertEqual(listdir_calls, 2)
        self.assertEqual(umount_calls, [])
        save_mock.assert_called_with({"127.0.0.1"})
        label_mock.assert_called_with("W:\\", "mykola-playground", host="localhost")

    def test_skips_known_stale_hosts_for_current_boot(self):
        mounted_hosts: list[str] = []
        umount_calls: list[list[str]] = []

        with contextlib.ExitStack() as stack:
            self._enter_common_patches(stack, mounted_hosts, umount_calls, stale_hosts={"127.0.0.1"})
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", return_value=["file1.txt"]))
            ok, _ = cli.map_windows_network_drive(Path("W:"), 5, label="mykola-playground")

        self.assertTrue(ok)
        self.assertEqual(mounted_hosts, ["\\\\localhost\\!"])
        self.assertEqual(umount_calls, [])

    def test_fails_fast_when_all_loopback_aliases_are_stale(self):
        mounted_hosts: list[str] = []
        umount_calls: list[list[str]] = []

        with contextlib.ExitStack() as stack:
            self._enter_common_patches(stack, mounted_hosts, umount_calls)
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", side_effect=_stale_handle_error()))
            ok, err = cli.map_windows_network_drive(Path("W:"), 5, label="mykola-playground")

        self.assertFalse(ok)
        self.assertEqual(
            mounted_hosts,
            [f"\\\\{h}\\!" for h in cli.WINDOWS_NFS_LOOPBACK_HOSTS],
        )
        self.assertEqual(umount_calls, [])
        self.assertIn("NfsRdr", err)

    def test_accepts_genuinely_empty_bucket(self):
        mounted_hosts: list[str] = []
        umount_calls: list[list[str]] = []

        with contextlib.ExitStack() as stack:
            self._enter_common_patches(stack, mounted_hosts, umount_calls)
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", return_value=[]))
            stack.enter_context(mock.patch.object(windows_mount.os, "stat", return_value=mock.Mock()))
            stack.enter_context(
                mock.patch.object(windows_mount, "_windows_dir_enumeration_missing_dot_entries", return_value=False)
            )
            ok, _ = cli.map_windows_network_drive(Path("W:"), 5, label="empty-project")

        self.assertTrue(ok)
        self.assertEqual(mounted_hosts, ["\\\\127.0.0.1\\!"])
        self.assertEqual(umount_calls, [])

    def test_falls_back_to_localhost_when_empty_root_lacks_dot_entries(self):
        mounted_hosts: list[str] = []
        umount_calls: list[list[str]] = []

        def fake_listdir(_path):
            if mounted_hosts[-1] == "\\\\127.0.0.1\\!":
                return []
            return ["file1.txt"]

        with contextlib.ExitStack() as stack:
            save_mock, label_mock = self._enter_common_patches(stack, mounted_hosts, umount_calls)
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", side_effect=fake_listdir))
            stack.enter_context(mock.patch.object(windows_mount.os, "stat", return_value=mock.Mock()))
            stack.enter_context(
                mock.patch.object(
                    windows_mount,
                    "_windows_dir_enumeration_missing_dot_entries",
                    side_effect=lambda _root: mounted_hosts[-1] == "\\\\127.0.0.1\\!",
                )
            )
            ok, _ = cli.map_windows_network_drive(Path("W:"), 5, label="mykola-playground")

        self.assertTrue(ok)
        self.assertEqual(mounted_hosts, ["\\\\127.0.0.1\\!", "\\\\localhost\\!"])
        self.assertEqual(umount_calls, [])
        save_mock.assert_called_with({"127.0.0.1"})
        label_mock.assert_called_with("W:\\", "mykola-playground", host="localhost")

    def test_accepts_empty_root_when_all_aliases_lack_dot_entries_without_poisoning_cache(self):
        mounted_hosts: list[str] = []
        umount_calls: list[list[str]] = []
        net_use_deletes: list[list[str]] = []

        base_fake_run = self._mock_subprocess_run(mounted_hosts, umount_calls)

        def tracking_run(cmd, *args, **kwargs):
            if cmd[:2] == ["net", "use"] and "/delete" in cmd:
                net_use_deletes.append(cmd)
            return base_fake_run(cmd, *args, **kwargs)

        with contextlib.ExitStack() as stack:
            save_mock, label_mock = self._enter_common_patches(stack, mounted_hosts, umount_calls)
            stack.enter_context(mock.patch.object(windows_mount.subprocess, "run", side_effect=tracking_run))
            stack.enter_context(mock.patch.object(windows_mount.os, "listdir", return_value=[]))
            stack.enter_context(mock.patch.object(windows_mount.os, "stat", return_value=mock.Mock()))
            stack.enter_context(
                mock.patch.object(windows_mount, "_windows_dir_enumeration_missing_dot_entries", return_value=True)
            )
            ok, _ = cli.map_windows_network_drive(Path("W:"), 5, label="empty-project")

        self.assertTrue(ok)
        self.assertEqual(
            mounted_hosts,
            [f"\\\\{h}\\!" for h in cli.WINDOWS_NFS_LOOPBACK_HOSTS],
        )
        # Only unmapped before switching to the next alias; final accepted mount stays mapped.
        self.assertEqual(len(net_use_deletes), len(cli.WINDOWS_NFS_LOOPBACK_HOSTS) - 1)
        self.assertEqual(umount_calls, [])
        save_mock.assert_not_called()
        label_mock.assert_called_with("W:\\", "empty-project", host=cli.WINDOWS_NFS_LOOPBACK_HOSTS[-1])


if __name__ == "__main__":
    unittest.main()
