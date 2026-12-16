"""Edge cases around ownership, partial failures and leftovers, run against ``FakeWindows``."""

import json
import unittest
from pathlib import Path

import typer

from accli import windows_mount
from accli.windows_mount import cleanup, ledger
from accli.windows_mount.constants import MOUNT_EXE, MOUNT_TASK, UMOUNT_TASK
from accli.windows_mount.ledger import MountRecord
from accli.windows_mount.parsing import loopback_host_for
from accli.windows_mount.state import DriveInspector, DriveState

from fake_windows import OTHER_SESSION, Drive, nfs_target
from test_windows_mount_lifecycle import W_HOST, FakeWindowsTestCase

SMB_H = "\\Device\\LanmanRedirector\\;H:000000000009f07d\\hdrive\\home$\\u141\\user"


class TestStopNeverTouchesWhatIsNotOurs(FakeWindowsTestCase):
    def test_refuses_foreign_letters_and_leaves_them_connected(self):
        cases = [
            ("the user's SMB home drive", lambda w: w.drives.__setitem__("H", Drive(targets=[SMB_H])), "H"),
            ("an NFS share on a real server", lambda w: w.add_nfs_drive("H", "fileserver.corp"), "H"),
            ("a disconnected SMB entry", lambda w: w.add_stale_persistent("H", "srv", provider="Microsoft Windows Network"), "H"),
            ("a local disk", lambda w: None, "C"),
            ("a live link mirrored from the other logon session", lambda w: w.add_nfs_drive("H", "127.0.0.1", tracked=False, session=OTHER_SESSION), "H"),
        ]
        for name, arrange, letter in cases:
            with self.subTest(name):
                self.setUp()
                arrange(self.win)
                before = (dict(self.win.drives), dict(self.win.persistent))
                with self.assertRaises(typer.Exit):
                    self.stop(f"{letter}:")
                self.assertEqual((self.win.drives, self.win.persistent), before)
                self.assertEqual(self.win.ran("net", "use"), [])
                self.assertIn("not an Accelerator mount", self.output.getvalue())

    def test_refusal_points_at_the_active_mount(self):
        self.start()
        self.win.drives["H"] = Drive(targets=[SMB_H])
        with self.assertRaises(typer.Exit):
            self.stop("H:")
        self.assertIn("accli mount stop W:", self.output.getvalue())
        self.assertIsNotNone(self.win.daemon, "the live mount keeps running")


class TestPartialFailures(FakeWindowsTestCase):
    def test_stacked_dos_definitions_lose_only_the_loopback_link(self):
        # DefineDosDevice can stack targets; removing ours re-exposes the one underneath.
        self.win.drives["W"] = Drive(targets=[SMB_H, nfs_target("W", "127.0.0.1")])
        self.assertEqual(cleanup.reclaim_all_orphaned(self.win), ["W:"])
        self.assertEqual(self.win.drives["W"].targets, [SMB_H])
        self.assertIs(DriveInspector(self.win).state("W"), DriveState.FOREIGN)
        self.assertEqual(windows_mount.find_available_windows_drive("W"), "X:")

    def test_failed_symlink_removal_is_not_reported_as_reclaimed(self):
        self.win.add_nfs_drive("W", "127.0.0.1", tracked=False)
        self.win.remove_dos_device = lambda letter, target: False
        self.assertEqual(cleanup.reclaim_all_orphaned(self.win), [])
        self.assertIs(DriveInspector(self.win).state("W"), DriveState.ORPHANED)

    def test_hanging_mount_exe_is_reported_and_its_tools_killed(self):
        self.win.start_daemon()
        self.win.mount_hangs = True
        ok, err = windows_mount.map_windows_network_drive("W:", max_attempts=2)
        self.assertFalse(ok)
        self.assertEqual(err, "mount.exe command timed out")
        self.assertEqual(len(self.win.ran(MOUNT_EXE, "-o")), 2)
        self.assertIn("mount.exe", self.win.killed_images)

    def test_unc_cleanup_that_hangs_behind_a_wedged_daemon_still_ends_clean(self):
        self.start()
        original = self.win._net_use_delete

        def net_use_delete(target):
            if target.startswith("\\\\") and self.win.daemon is not None:
                return None  # only the loopback UNC connection is stuck
            return original(target)

        self.win._net_use_delete = net_use_delete
        self.stop("W:")
        unc_calls = [c for c in self.win.ran("net", "use") if c[2].startswith("\\\\")]
        self.assertEqual(len(unc_calls), 1 + 4, "first UNC call hangs, then all are retried after the kill")
        self.assert_clean()

    def test_task_that_cannot_start_the_daemon_fails_the_start_and_cleans_up(self):
        self.win.daemon_crashes_on_start = True
        with self.assertRaises(typer.Exit):
            self.start()
        self.assertIn(("run_task", UMOUNT_TASK), self.win.events)
        self.assertIsNone(ledger.load(self.win))

    def test_no_free_letter_exits_with_a_message(self):
        for code in range(ord("D"), ord("Z") + 1):
            self.win.drives[chr(code)] = Drive(targets=["\\Device\\HarddiskVolume9"])
        with self.assertRaises(typer.Exit):
            windows_mount.resolve_windows_start_mount_point(None, config_dir=self.config_dir)
        self.assertIn("No available Windows drive letters", self.output.getvalue())

    def test_unknown_nfs_table_on_stop_revives_instead_of_removing(self):
        self.win.add_nfs_drive("W", W_HOST, tracked=False)
        self.win.nfs_table_unknown = True
        self.stop("W:")
        self.assertEqual(self.win.removed_dos_devices, [])
        self.assertIn(("run_task", MOUNT_TASK), self.win.events)
        self.assertNotIn("W", self.win.drives)


class TestLedger(FakeWindowsTestCase):
    def test_corrupt_or_foreign_records_are_harmless(self):
        path = self.win.user_state_dir() / ledger.LEDGER_FILENAME
        path.parent.mkdir(parents=True, exist_ok=True)
        for content in ("{not json", "[]", json.dumps({"drive": "W:"})):
            path.write_text(content, encoding="utf-8")
            self.assertIsNone(ledger.load(self.win), content)
        record = dict(drive="W:", host=W_HOST, project_slug="p", launch="task", future_field=1)
        path.write_text(json.dumps(record), encoding="utf-8")
        self.assertEqual(ledger.load(self.win).project_slug, "p", "unknown fields from newer accli are ignored")

    def test_stopping_another_letter_keeps_the_record(self):
        ledger.save(self.win, MountRecord(drive="X:", host=loopback_host_for("X:"), project_slug="p", launch="task"))
        self.win.add_stale_persistent("W", W_HOST)
        windows_mount.stop_windows_mount(Path("W:"))
        self.assertEqual(ledger.load(self.win).drive, "X:")

    def test_a_reused_daemon_pid_is_never_killed(self):
        ledger.save(self.win, MountRecord(drive="W:", host=W_HOST, project_slug="p", launch="admin", daemon_pid=777))
        self.win.processes[777] = "chrome.exe"
        self.win.admin = True
        self.win.tasks.clear()
        windows_mount.stop_windows_mount(Path("W:"))
        self.assertIn(777, self.win.processes)
        self.assertNotIn(777, self.win.terminated_pids)


class TestWatcher(FakeWindowsTestCase):
    def pid_file(self) -> Path:
        return self.win.user_state_dir() / "nfs_watcher.pid"

    def test_start_records_the_pid_and_stop_ends_only_a_python_watcher(self):
        windows_mount.start_nfs_watcher("W:", interval=30)
        pid = int(self.pid_file().read_text(encoding="utf-8"))
        cases = [("the watcher", "pythonw.exe", True), ("a reused PID", "explorer.exe", False)]
        for name, image, killed in cases:
            with self.subTest(name):
                self.pid_file().parent.mkdir(parents=True, exist_ok=True)
                self.pid_file().write_text(str(pid), encoding="utf-8")
                self.win.processes[pid] = image
                windows_mount.stop_nfs_watcher("W:")
                self.assertEqual(pid not in self.win.processes, killed)
                self.assertFalse(self.pid_file().exists())

    def test_garbage_pid_file_is_removed(self):
        self.pid_file().parent.mkdir(parents=True, exist_ok=True)
        self.pid_file().write_text("not-a-pid", encoding="utf-8")
        windows_mount.stop_nfs_watcher("W:")
        self.assertFalse(self.pid_file().exists())
        self.assertEqual(self.win.terminated_pids, [])


class TestStatusEdges(FakeWindowsTestCase):
    def test_daemon_without_a_record_or_table(self):
        self.win.start_daemon()
        self.win.nfs_client_table_text = lambda: None
        windows_mount.print_windows_mount_status()
        self.assertIn("hf-mount-nfs.exe process is running", self.output.getvalue())


if __name__ == "__main__":
    unittest.main()
