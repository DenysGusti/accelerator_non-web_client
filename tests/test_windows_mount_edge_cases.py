"""Edge cases around ownership, partial failures and leftovers, run against ``FakeWindows``."""

import json
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

import typer

from accli import windows_mount
from accli.windows_mount import cleanup, ledger
from accli.windows_mount.constants import MOUNT_EXE, MOUNT_TASK, UMOUNT_TASK
from accli.windows_mount.ledger import MountOptions, MountRecord
from accli.windows_mount.parsing import loopback_host_for
from accli.windows_mount.state import DriveInspector, DriveState, drive_state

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

    def test_no_argument_does_not_bypass_the_check(self):
        # No record and no config: stop defaults to W:, which here is the user's SMB drive.
        self.win.drives["W"] = Drive(targets=[SMB_H.replace(";H:", ";W:")])
        with self.assertRaises(typer.Exit):
            self.stop()
        self.assertIn("W", self.win.drives)
        self.assertEqual(self.win.ran("net", "use"), [])

    def test_a_mount_made_in_the_other_session_can_be_stopped(self):
        # Mounted from an elevated prompt, stopped from a normal one: linked connections mirror W:.
        self.win.start_daemon()
        self.win.add_nfs_drive("W", W_HOST, session=OTHER_SESSION)
        self.stop("W:")
        self.assertIsNone(self.win.daemon)
        self.assertNotIn("not an Accelerator mount", self.output.getvalue())

    def test_daemon_whose_letter_was_taken_over_can_still_be_stopped(self):
        # W: was mounted, then a login script mapped the user's SMB share to W:.
        self.start()
        smb_w = SMB_H.replace(";H:", ";W:")
        self.win.drives["W"] = Drive(targets=[smb_w])
        self.win.nfs_mounts.discard("W")
        self.stop()
        self.assertIsNone(self.win.daemon, "the daemon is ended")
        self.assertEqual(self.win.drives["W"].targets, [smb_w], "the SMB drive is left connected")
        self.assertEqual([c for c in self.win.ran("net", "use") if c[2] == "W:"], [])
        self.assertNotIn(("broadcast", "W", False), self.win.events)
        self.assertIsNone(ledger.load(self.win))
        self.assertIn("Mount stopped successfully", self.output.getvalue())

    def test_a_letter_is_taken_over_only_with_proof(self):
        # Without proof, W: may still be our mount (target unreadable) or another user's: refuse.
        smb_w = SMB_H.replace(";H:", ";W:")

        def target_unreadable(win):  # FOREIGN, but the NFS client still tracks W:
            win.drives["W"] = Drive(targets=[])

        def table_unknown(win):
            win.drives["W"] = Drive(targets=[smb_w])
            win.nfs_mounts.discard("W")
            win.nfs_table_unknown = True

        def not_this_users_mount(win):  # only ProgramData's config names W:
            win.drives["W"] = Drive(targets=[smb_w])
            win.nfs_mounts.discard("W")
            ledger.clear(win)

        def another_daemon(win):
            win.drives["W"] = Drive(targets=[smb_w])
            win.nfs_mounts.discard("W")
            win.start_daemon()

        for arrange in (target_unreadable, table_unknown, not_this_users_mount, another_daemon):
            with self.subTest(arrange.__name__):
                self.setUp()
                self.start()
                arrange(self.win)
                daemon = self.win.daemon
                for drive in (None, "W:"):
                    with self.assertRaises(typer.Exit):
                        self.stop(drive)
                self.assertIs(self.win.daemon, daemon, "the daemon is left running")
                self.assertEqual(self.win.terminated_pids, [])
                self.assertIn(f"schtasks /run /tn {UMOUNT_TASK}", " ".join(self.output.getvalue().split()), "a way out")

    def test_a_taken_over_letter_is_never_unmapped_even_if_the_proof_is_lost_meanwhile(self):
        self.start()
        smb_w = SMB_H.replace(";H:", ";W:")
        self.win.drives["W"] = Drive(targets=[smb_w])
        self.win.nfs_mounts.discard("W")
        mount_point = windows_mount.resolve_windows_stop_mount_point(None, config_dir=self.config_dir)
        self.win.nfs_table_unknown = True  # e.g. mount.exe times out behind a wedged NfsRdr
        windows_mount.stop_windows_mount(mount_point)
        self.assertEqual(self.win.drives["W"].targets, [smb_w], "the SMB drive is left connected")
        self.assertEqual([c for c in self.win.ran("net", "use") if c[2] == "W:"], [])
        self.assertIsNone(self.win.daemon)

    def test_refusal_points_at_the_active_mount(self):
        self.start()
        self.win.drives["H"] = Drive(targets=[SMB_H])
        with self.assertRaises(typer.Exit):
            self.stop("H:")
        self.assertIn("accli mount stop W:", self.output.getvalue())
        self.assertIsNotNone(self.win.daemon, "the live mount keeps running")


class TestPartialFailures(FakeWindowsTestCase):
    def test_inspector_queries_the_nfs_table_once(self):
        # mount.exe can take seconds behind a wedged redirector; an unknown table (None) is cached too.
        self.start()
        self.win.drives["X"] = Drive(targets=[nfs_target("X", "127.1.2.3")])
        for unknown in (False, True):
            with self.subTest(table_unknown=unknown):
                self.win.nfs_table_unknown = unknown
                with mock.patch.object(self.win, "nfs_client_mounts", wraps=self.win.nfs_client_mounts) as query:
                    inspector = DriveInspector(self.win)
                    for letter in ("W", "X", "W", "X"):
                        inspector.state(letter)
                self.assertEqual(query.call_count, 1)

    def test_stacked_dos_definitions_lose_only_the_loopback_link(self):
        # DefineDosDevice can stack targets; removing ours re-exposes the one underneath.
        self.win.drives["W"] = Drive(targets=[SMB_H, nfs_target("W", "127.0.0.1")])
        self.assertEqual(cleanup.reclaim_all_orphaned(self.win), ["W:"])
        self.assertEqual(self.win.drives["W"].targets, [SMB_H])
        self.assertIs(drive_state(self.win, "W"), DriveState.FOREIGN)
        self.assertEqual(windows_mount.find_available_windows_drive("W"), "X:")

    def test_failed_symlink_removal_is_not_reported_as_reclaimed(self):
        self.win.add_nfs_drive("W", "127.0.0.1", tracked=False)
        self.win.remove_dos_device = lambda letter, target: False
        self.assertEqual(cleanup.reclaim_all_orphaned(self.win), [])
        self.assertIs(drive_state(self.win, "W"), DriveState.ORPHANED)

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


class TestStartIsIdempotent(FakeWindowsTestCase):
    DEMO = MountOptions("demo", "https://acc.example")

    def start_again(self, options=DEMO, drive=None):
        """What `accli mount start` does when a mount runs: the no-op check, else the refusal."""
        mount_point = Path(drive) if drive else None
        with self.assertRaises(typer.Exit) as ctx:
            windows_mount.exit_if_already_mounted(options, mount_point)
            windows_mount.resolve_windows_start_mount_point(mount_point, config_dir=self.config_dir)
        return ctx.exception.exit_code

    def test_only_the_same_request_is_a_no_op(self):
        cases = [
            ("same request", self.DEMO, None, 0),
            ("same request, letter spelled out", self.DEMO, "w", 0),
            ("other letter", self.DEMO, "X:", 1),
            ("read-only requested", replace(self.DEMO, read_only=True), None, 1),
            ("overlay requested", replace(self.DEMO, overlay=True), None, 1),
            ("other server", replace(self.DEMO, server_url="https://other.example"), None, 1),
            ("other project", replace(self.DEMO, project_slug="other"), None, 1),
        ]
        for name, options, drive, exit_code in cases:
            with self.subTest(name):
                self.setUp()
                self.start(project="demo")
                mounts, daemon = len(self.win.ran(MOUNT_EXE)), self.win.daemon
                self.assertEqual(self.start_again(options, drive), exit_code)
                self.assertEqual(len(self.win.ran(MOUNT_EXE)), mounts, "nothing is mounted again")
                self.assertIs(self.win.daemon, daemon)
                self.assertIn("W", self.win.drives)

    def test_no_op_starts_a_watcher_without_stopping_or_killing_anything(self):
        # A watcher that still runs holds its mutex, so the new one exits by itself; killing by the
        # recorded PID could hit a reused PID (e.g. the user's own python.exe).
        self.start(project="demo")
        spawned = len([e for e in self.win.events if e[0] == "spawn_detached"])
        self.assertEqual(self.start_again(), 0)
        self.assertEqual(len([e for e in self.win.events if e[0] == "spawn_detached"]), spawned + 1)
        self.assertNotIn("signal_event", [e[0] for e in self.win.events])
        self.assertEqual(self.win.terminated_pids, [])

    def test_no_op_leaves_a_running_watcher_and_its_pid_file_alone(self):
        # A second copy would exit on the mutex but first overwrite the PID file with its own,
        # soon dead, PID, which a later stop could find reused by another python.exe.
        self.start(project="demo")
        pid_file = self.win.user_state_dir() / "nfs_watcher_W.pid"
        pid_before = pid_file.read_text(encoding="utf-8")
        self.win.live_events.add("Local\\accli_watcher_W_stop")
        spawned = len([e for e in self.win.events if e[0] == "spawn_detached"])
        self.assertEqual(self.start_again(), 0)
        self.assertEqual(len([e for e in self.win.events if e[0] == "spawn_detached"]), spawned)
        self.assertEqual(pid_file.read_text(encoding="utf-8"), pid_before)

    def test_a_mount_that_cannot_be_proven_working_is_refused(self):
        def table_unknown(win):
            win.nfs_table_unknown = True

        def daemon_serves_another_letter(win):
            win.start_daemon(host=loopback_host_for("X:"))

        def drive_gone(win):
            del win.drives["W"]

        def record_lost(win):  # e.g. mounted by an older version: only ProgramData's config remains
            ledger.clear(win)

        def daemon_replaced(win):  # restarted by something that did not update the record
            win.start_daemon()

        def daemon_not_recorded(win):
            record = ledger.load(win)
            ledger.save(win, replace(record, daemon_pid=None))

        cases = (table_unknown, daemon_serves_another_letter, drive_gone, record_lost, daemon_replaced, daemon_not_recorded)
        for arrange in cases:
            with self.subTest(arrange.__name__):
                self.setUp()
                self.start(project="demo")
                arrange(self.win)
                self.assertEqual(self.start_again(), 1)

    def test_cli_answers_before_any_network_step(self):
        from typer.testing import CliRunner

        from accli import cli

        def already_mounted(options, mount_point):
            raise typer.Exit(0)

        with mock.patch("platform.system", return_value="Windows"), \
                mock.patch.object(cli, "check_for_updates", return_value=(False, None)), \
                mock.patch.object(cli, "get_token", return_value="token"), \
                mock.patch.object(cli, "get_server_url", return_value="https://acc.example"), \
                mock.patch.object(cli.windows_mount, "exit_if_already_mounted", side_effect=already_mounted) as check, \
                mock.patch.object(cli, "validate_project_slug", side_effect=AssertionError("network")) as validate:
            plain = CliRunner().invoke(cli.app, ["mount", "start", "demo"])
            plain_options = check.call_args.args[0]
            read_only = CliRunner().invoke(cli.app, ["mount", "start", "demo", "--read-only"])
            read_only_options = check.call_args.args[0]
        self.assertEqual((plain.exit_code, read_only.exit_code), (0, 0), plain.output + read_only.output)
        self.assertEqual(plain_options, self.DEMO)
        self.assertEqual(read_only_options, replace(self.DEMO, read_only=True), "each flag reaches its own field")
        validate.assert_not_called()


class TestUpgradeFromOlderVersions(FakeWindowsTestCase):
    def write_config(self, **config):
        (self.config_dir / "mount_config.json").write_text(json.dumps(config), encoding="utf-8")

    def test_stop_without_a_record_uses_the_old_task_config(self):
        # Mounted by a version without the per-user record: only ProgramData's config knows the letter.
        self.win.start_daemon()
        self.win.add_nfs_drive("X", loopback_host_for("X:"))
        self.write_config(mount_point="X:", project_slug="p")
        self.assertEqual(self.stop(), Path("X:"))
        self.assert_clean("X")

    def test_folder_mount_point_in_an_old_config_does_not_crash_stop(self):
        self.write_config(mount_point="C:\\mnt\\proj", project_slug="p")
        self.assertEqual(self.stop(), Path("W:"))
        self.assertIn("Mount stopped successfully", self.output.getvalue())

    def test_old_legacy_host_mapping_is_cleaned(self):
        # Versions before the per-letter host mapped every drive to 127.0.0.1.
        self.win.add_stale_persistent("W", "127.0.0.1")
        self.stop("W:")
        self.assertNotIn("W", self.win.persistent)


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
        return self.win.user_state_dir() / "nfs_watcher_W.pid"

    def test_an_elevated_session_starts_no_watcher(self):
        # It could not refresh the user's Explorer, and a normal session could neither see nor stop it.
        self.win.admin = True
        windows_mount.start_nfs_watcher("W:", interval=30)
        self.assertNotIn("spawn_detached", [e[0] for e in self.win.events])
        self.assertFalse(self.pid_file().exists())
        self.assertIn("'accli mount stop', then 'accli mount start'", " ".join(self.output.getvalue().split()))

    def test_an_elevated_start_keeps_a_running_user_watcher_quietly(self):
        self.win.live_events.add("Local\\accli_watcher_W_stop")
        self.win.admin = True
        windows_mount.start_nfs_watcher("W:", interval=30)
        self.assertNotIn("spawn_detached", [e[0] for e in self.win.events])
        self.assertNotIn("does not refresh", self.output.getvalue(), "no false warning")

    def test_a_start_right_after_a_stop_gets_a_new_watcher(self):
        # The stop event lives until the old watcher has exited; stop waits for that.
        windows_mount.start_nfs_watcher("W:", interval=30)
        event = "Local\\accli_watcher_W_stop"
        self.win.live_events.add(event)
        exits_after = iter([True, True, False])  # still exiting for two polls
        with mock.patch.object(self.win, "signal_event", return_value=True), \
                mock.patch.object(self.win, "event_exists", side_effect=lambda name: name == event and next(exits_after, False)):
            windows_mount.stop_nfs_watcher("W:")
            spawned = len([e for e in self.win.events if e[0] == "spawn_detached"])
            windows_mount.start_nfs_watcher("W:", interval=30)
        self.assertEqual(len([e for e in self.win.events if e[0] == "spawn_detached"]), spawned + 1)

    def test_an_elevated_stop_also_ends_the_users_watcher(self):
        # Access is one-way: an elevated session can open and end the normal watcher.
        self.running_watcher()
        self.win.admin = True
        windows_mount.stop_nfs_watcher("W:")
        self.assertNotIn(self.EVENT, self.win.live_events, "signalled, and it exited")
        self.assertFalse(self.pid_file().exists())
        self.assertNotIn("administrator console", self.output.getvalue())

    def test_an_older_versions_elevated_watcher_is_reported_not_silently_kept(self):
        # Before the split, an elevated watcher used the normal names; a normal session cannot open them.
        self.win.live_events.add("Local\\accli_watcher_W_stop")
        self.win.elevated_events.add("Local\\accli_watcher_W_stop")
        self.pid_file().parent.mkdir(parents=True, exist_ok=True)
        self.pid_file().write_text("4242", encoding="utf-8")
        self.win.processes[4242] = "python.exe"  # e.g. the user's own Python, reusing a stale PID
        clock = self.win.clock
        windows_mount.stop_nfs_watcher("W:")
        self.assertEqual(self.win.terminated_pids, [], "nothing is killed by a PID it cannot vouch for")
        self.assertEqual(self.win.clock, clock, "and nothing is waited for")
        self.assertEqual(" ".join(self.output.getvalue().split()).count("still runs"), 1, "reported once")
        self.win.admin = True
        windows_mount.stop_nfs_watcher("W:")
        self.assertNotIn("Local\\accli_watcher_W_stop", self.win.live_events, "an elevated stop ends it")

    def test_stopping_one_drive_leaves_another_drives_watcher_alone(self):
        for admin in (False, True):
            with self.subTest(admin=admin):
                self.setUp()
                windows_mount.start_nfs_watcher("W:", interval=30)
                pid = int(self.pid_file().read_text(encoding="utf-8"))
                self.win.processes[pid] = "pythonw.exe"
                self.win.admin = admin
                windows_mount.stop_nfs_watcher("X:")
                self.assertNotIn(pid, self.win.terminated_pids)
                self.assertTrue(self.pid_file().is_file())

    EVENT = "Local\\accli_watcher_W_stop"

    def running_watcher(self, busy=False, image="pythonw.exe") -> int:
        windows_mount.start_nfs_watcher("W:", interval=30)
        pid = int(self.pid_file().read_text(encoding="utf-8"))
        self.win.live_events.add(self.EVENT)
        self.win.processes[pid] = image
        self.win.event_owners[pid] = self.EVENT
        if busy:
            self.win.busy_events.add(self.EVENT)
        return pid

    def test_a_watcher_that_exits_on_its_signal_is_never_killed(self):
        # After it exits, its PID may already belong to another program.
        pid = self.running_watcher()
        windows_mount.stop_nfs_watcher("W:")
        self.assertNotIn(self.EVENT, self.win.live_events)
        self.assertEqual(self.win.terminated_pids, [])
        self.assertFalse(self.pid_file().exists())
        self.assertIn(pid, self.win.processes, "the fake keeps the process; only a kill would remove it")

    def test_a_stop_right_after_a_start_waits_for_the_new_watcher(self):
        # The watcher creates its event only once its interpreter has started (0.3 s here).
        self.running_watcher()
        self.win.live_events.discard(self.EVENT)
        created_at, created = self.win.clock + 0.3, []
        real_exists, real_signal = self.win.event_exists, self.win.signal_event

        def watcher_starts():
            if not created and self.win.clock >= created_at:
                created.append(True)
                self.win.live_events.add(self.EVENT)

        def exists(name):
            watcher_starts()
            return real_exists(name)

        def signal(name):
            watcher_starts()
            return real_signal(name)

        with mock.patch.object(self.win, "event_exists", side_effect=exists), \
                mock.patch.object(self.win, "signal_event", side_effect=signal):
            windows_mount.stop_nfs_watcher("W:")
            self.win.clock += 5  # later: a watcher that was missed would be running now
            self.assertFalse(self.win.event_exists(self.EVENT), "the new watcher was stopped")
        self.assertEqual(self.win.terminated_pids, [])

    def test_a_busy_watcher_is_ended_by_pid_only_if_the_pid_is_still_a_watcher(self):
        cases = [("the watcher", "pythonw.exe", True), ("a reused PID", "explorer.exe", False)]
        for name, image, killed in cases:
            with self.subTest(name):
                self.setUp()
                pid = self.running_watcher(busy=True, image=image)
                windows_mount.stop_nfs_watcher("W:")
                self.assertEqual(pid in self.win.terminated_pids, killed)
                self.assertEqual(self.EVENT in self.win.live_events, not killed)
                self.assertEqual("still finishing" in self.output.getvalue(), not killed, "an unfinished stop is reported")
                self.assertFalse(self.pid_file().exists())

    def test_garbage_pid_file_is_removed(self):
        self.pid_file().parent.mkdir(parents=True, exist_ok=True)
        self.pid_file().write_text("not-a-pid", encoding="utf-8")
        windows_mount.stop_nfs_watcher("W:")
        self.assertFalse(self.pid_file().exists())
        self.assertEqual(self.win.terminated_pids, [])


class TestNoNeedlessWaitsOrPrompts(FakeWindowsTestCase):
    def setUp(self):
        super().setUp()
        self.win.tasks.clear()  # elevated / UAC setup: no scheduled tasks

    def test_reviving_without_the_task_does_not_wait_for_the_portmapper(self):
        self.win.add_nfs_drive("W", W_HOST)
        start = self.win.clock
        self.stop("W:")
        self.assertLess(self.win.clock - start, 5.0)

    def test_stop_with_no_daemon_shows_no_uac_prompt(self):
        self.win.add_stale_persistent("W", W_HOST)
        self.stop("W:")
        self.assertEqual(self.win.waited_for_person, [])


class TestStatusEdges(FakeWindowsTestCase):
    def test_daemon_without_a_record_or_table(self):
        self.win.start_daemon()
        self.win.nfs_client_table_text = lambda: None
        windows_mount.print_windows_mount_status()
        self.assertIn("hf-mount-nfs.exe process is running", self.output.getvalue())


if __name__ == "__main__":
    unittest.main()
