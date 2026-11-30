import subprocess
import unittest
from pathlib import Path
from unittest import mock

from accli import cli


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

        with (
            mock.patch.object(cli, "_load_stale_windows_nfs_hosts", return_value=set()),
            mock.patch.object(cli, "_save_stale_windows_nfs_hosts") as save_mock,
            mock.patch.object(cli, "cleanup_stale_rdp_namespace_entries"),
            mock.patch.object(cli, "configure_windows_nfs_drive_cache"),
            mock.patch.object(cli, "configure_windows_explorer_drive_label") as label_mock,
            mock.patch.object(cli, "cleanup_stuck_windows_mount_processes"),
            mock.patch.object(cli, "is_nfs_daemon_running", return_value=True),
            mock.patch.object(cli.time, "sleep"),
            mock.patch("subprocess.run", side_effect=self._mock_subprocess_run(mounted_hosts, umount_calls)),
            mock.patch("os.path.exists", return_value=True),
            mock.patch("os.listdir", side_effect=fake_listdir),
        ):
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

        with (
            mock.patch.object(cli, "_load_stale_windows_nfs_hosts", return_value={"127.0.0.1"}),
            mock.patch.object(cli, "_save_stale_windows_nfs_hosts"),
            mock.patch.object(cli, "cleanup_stale_rdp_namespace_entries"),
            mock.patch.object(cli, "configure_windows_nfs_drive_cache"),
            mock.patch.object(cli, "configure_windows_explorer_drive_label"),
            mock.patch.object(cli, "cleanup_stuck_windows_mount_processes"),
            mock.patch.object(cli, "is_nfs_daemon_running", return_value=True),
            mock.patch.object(cli.time, "sleep"),
            mock.patch("subprocess.run", side_effect=self._mock_subprocess_run(mounted_hosts, umount_calls)),
            mock.patch("os.path.exists", return_value=True),
            mock.patch("os.listdir", return_value=["file1.txt"]),
        ):
            ok, _ = cli.map_windows_network_drive(Path("W:"), 5, label="mykola-playground")

        self.assertTrue(ok)
        self.assertEqual(mounted_hosts, ["\\\\localhost\\!"])
        self.assertEqual(umount_calls, [])

    def test_fails_fast_when_all_loopback_aliases_are_stale(self):
        mounted_hosts: list[str] = []
        umount_calls: list[list[str]] = []

        with (
            mock.patch.object(cli, "_load_stale_windows_nfs_hosts", return_value=set()),
            mock.patch.object(cli, "_save_stale_windows_nfs_hosts"),
            mock.patch.object(cli, "cleanup_stale_rdp_namespace_entries"),
            mock.patch.object(cli, "configure_windows_nfs_drive_cache"),
            mock.patch.object(cli, "configure_windows_explorer_drive_label"),
            mock.patch.object(cli, "cleanup_stuck_windows_mount_processes"),
            mock.patch.object(cli, "is_nfs_daemon_running", return_value=True),
            mock.patch.object(cli.time, "sleep"),
            mock.patch("subprocess.run", side_effect=self._mock_subprocess_run(mounted_hosts, umount_calls)),
            mock.patch("os.path.exists", return_value=True),
            mock.patch("os.listdir", side_effect=_stale_handle_error()),
        ):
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

        with (
            mock.patch.object(cli, "_load_stale_windows_nfs_hosts", return_value=set()),
            mock.patch.object(cli, "_save_stale_windows_nfs_hosts"),
            mock.patch.object(cli, "cleanup_stale_rdp_namespace_entries"),
            mock.patch.object(cli, "configure_windows_nfs_drive_cache"),
            mock.patch.object(cli, "configure_windows_explorer_drive_label"),
            mock.patch.object(cli, "cleanup_stuck_windows_mount_processes"),
            mock.patch.object(cli, "is_nfs_daemon_running", return_value=True),
            mock.patch.object(cli.time, "sleep"),
            mock.patch("subprocess.run", side_effect=self._mock_subprocess_run(mounted_hosts, umount_calls)),
            mock.patch("os.path.exists", return_value=True),
            mock.patch("os.listdir", return_value=[]),
        ):
            ok, _ = cli.map_windows_network_drive(Path("W:"), 5, label="empty-project")

        self.assertTrue(ok)
        self.assertEqual(mounted_hosts, ["\\\\127.0.0.1\\!"])
        self.assertEqual(umount_calls, [])


if __name__ == "__main__":
    unittest.main()
