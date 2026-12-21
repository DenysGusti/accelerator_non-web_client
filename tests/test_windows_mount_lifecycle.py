"""
``accli mount start`` / ``stop`` / ``status`` on Windows, run end to end against ``FakeWindows``.

Each scenario sets up what Windows looks like, runs the real orchestration, and checks the
resulting state, not which helper functions were called.
"""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import typer

from accli import windows_mount
from accli.windows_mount import lifecycle, ledger
from accli.windows_mount.constants import (
    DAEMON_IMAGE,
    MOUNT_EXE,
    MOUNT_TASK,
    NFS_MOUNT_CMD_TIMEOUT_SECS,
    NFS_MOUNT_RETRIES,
    NFS_MOUNT_RSIZE_KB,
    NFS_MOUNT_SOFT_TIMEOUT_SECS,
    NFS_MOUNT_WSIZE_KB,
    NFS_PORTMAPPER_PORT,
    NFS_PORTMAPPER_WAIT_SECS,
    UMOUNT_EXE,
    UMOUNT_TASK,
)
from accli.windows_mount.parsing import LEGACY_LOOPBACK_HOSTS, loopback_host_for, mountpoints2_subkeys

from fake_windows import OTHER_SESSION, FakeWindows

W_HOST = loopback_host_for("W:")
X_HOST = loopback_host_for("X:")
DAEMON_ARGS = ["C:/bin/hf-mount-nfs.exe", "--uid", "0", "--gid", "0", "bucket", "demo", "W:"]


class FakeWindowsTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.config_dir = self.tmp / "ProgramData"
        self.config_dir.mkdir()
        self.win = FakeWindows(self.tmp)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(windows_mount.use_system(self.win))
        self.output = io.StringIO()
        stack.enter_context(contextlib.redirect_stdout(self.output))

    # ------------------------------------------------------------------ helpers

    def start(self, drive: str = "W:", project: str = "demo") -> Path:
        mount_point = windows_mount.resolve_windows_start_mount_point(Path(drive) if drive else None, config_dir=self.config_dir)
        hf_mount_bin = self.tmp / "hf-mount-nfs.exe"
        hf_mount_bin.write_bytes(b"bin")
        windows_mount.start_windows_mount(
            options=windows_mount.MountOptions(project_slug=project, server_url="https://acc.example"),
            mount_point_abs=mount_point,
            token="token",
            db_path=str(self.tmp / "db.json"),
            cache_base=self.tmp / "cache",
            server_xet_cache_dir=self.tmp / "xet",
            hf_mount_bin=hf_mount_bin,
            env={"ACC_TOKEN": "token"},
            config_dir=self.config_dir,
        )
        return mount_point

    def stop(self, drive=None) -> Path:
        mount_point = windows_mount.resolve_windows_stop_mount_point(Path(drive) if drive else None, config_dir=self.config_dir)
        windows_mount.stop_windows_mount(mount_point)
        return mount_point

    def assert_clean(self, letter: str = "W"):
        self.assertNotIn(letter, self.win.drives)
        self.assertNotIn(letter, self.win.persistent)
        self.assertIsNone(self.win.daemon)
        self.assertIsNone(ledger.load(self.win))
        self.assertIn("Mount stopped successfully", self.output.getvalue())


class TestStart(FakeWindowsTestCase):
    def test_task_path_maps_a_soft_mount_labels_it_and_records_it(self):
        mount_point = self.start(drive=None, project="mykola-playground")

        self.assertEqual(mount_point, Path("W:"))
        self.assertEqual(self.win.nfs_mounts, {"W"})
        self.assertIsNotNone(self.win.daemon)
        mount_cmd = self.win.ran(MOUNT_EXE, "-o")[0]
        self.assertIn(f"\\\\{W_HOST}\\!", mount_cmd)
        self.assertIn(f"timeout={NFS_MOUNT_SOFT_TIMEOUT_SECS}", mount_cmd)
        self.assertIn(f"retry={NFS_MOUNT_RETRIES}", mount_cmd)
        self.assertIn(f"rsize={NFS_MOUNT_RSIZE_KB}", mount_cmd)
        self.assertIn(f"wsize={NFS_MOUNT_WSIZE_KB}", mount_cmd)
        self.assertIn("mtype=soft", mount_cmd)
        for subkey in mountpoints2_subkeys(W_HOST):
            self.assertEqual(self.win.labels[subkey], "Accelerator (mykola-playground)")
        record = ledger.load(self.win)
        self.assertEqual((record.drive, record.host, record.project_slug, record.launch), ("W:", W_HOST, "mykola-playground", "task"))
        config = json.loads((self.config_dir / "mount_config.json").read_text(encoding="utf-8"))
        self.assertEqual((config["mount_point"], config["skip_auto_mount"]), ("W:", True))
        self.assertTrue(any(e[0] == "spawn_detached" for e in self.win.events), "watcher not started")

    def test_daemon_args_use_uid_and_gid_zero(self):
        self.win.tasks.clear()
        self.win.admin = True
        self.start()
        spawned = [e for e in self.win.events if e[0] == "spawn_daemon"][0]
        args, env = spawned[1], spawned[2]
        self.assertEqual(args[args.index("--uid") + 1], "0")
        self.assertEqual(args[args.index("--gid") + 1], "0")
        self.assertEqual(env["HF_MOUNT_SKIP_AUTO_MOUNT"], "1")

    def test_refuses_while_a_daemon_runs_and_names_the_active_mount(self):
        self.start(project="first")
        with self.assertRaises(typer.Exit) as ctx:
            windows_mount.resolve_windows_start_mount_point(None, config_dir=self.config_dir)
        self.assertEqual(ctx.exception.exit_code, 1)
        self.assertIn("for project 'first' at 'W:'", self.output.getvalue())


class TestStartPicksTheLetter(FakeWindowsTestCase):
    def test_letter_choice(self):
        smb = "\\Device\\LanmanRedirector\\;W:000000000009f07d\\srv\\share"

        def orphaned_after_sleep(win):  # issue #51
            win.add_nfs_drive("W", "127.0.0.1", tracked=False)
            win.add_nfs_drive("X", "localhost", tracked=False)

        def mirrored_from_other_session(win):  # EnableLinkedConnections: not ours to remove
            win.add_nfs_drive("W", "127.0.0.1", tracked=False, session=OTHER_SESSION)

        def nfs_table_unknown(win):
            win.add_nfs_drive("W", "127.0.0.1", tracked=False)
            win.nfs_table_unknown = True

        cases = [
            # (scenario, requested, expected, letters whose symlink is removed, W: entry kept)
            ("orphans are reclaimed, no drift", orphaned_after_sleep, None, "W:", ["W", "X"], False),
            ("foreign drive is skipped", lambda w: w.drives.__setitem__("W", w.drives["C"].__class__(targets=[smb])), None, "X:", [], False),
            ("stale accli entry is reused", lambda w: w.add_stale_persistent("W", "127.0.0.1"), None, "W:", [], False),
            ("stale SMB entry is kept", lambda w: w.add_stale_persistent("W", "srv", provider="Microsoft Windows Network"), None, "X:", [], True),
            ("busy explicit letter falls back", lambda w: w.add_nfs_drive("W", "fileserver.corp"), "w", "X:", [], False),
            ("other session's link is left", mirrored_from_other_session, None, "X:", [], False),
            ("unknown NFS table never reclaims", nfs_table_unknown, None, "X:", [], False),
        ]
        for name, arrange, requested, expected, removed, keeps_entry in cases:
            with self.subTest(name):
                self.setUp()
                arrange(self.win)
                chosen = windows_mount.resolve_windows_start_mount_point(Path(requested) if requested else None, config_dir=self.config_dir)
                self.assertEqual(chosen, Path(expected))
                self.assertEqual(sorted(self.win.removed_dos_devices), removed)
                self.assertEqual("W" in self.win.persistent, keeps_entry)

    def test_reclaiming_drops_only_the_orphans_labels(self):
        self.win.add_nfs_drive("W", "127.0.0.1", tracked=False)
        self.win.labels.update({"##127.0.0.1#!": "Accelerator (old)", "##fileserver#share": "Other"})
        windows_mount.resolve_windows_start_mount_point(None, config_dir=self.config_dir)
        self.assertEqual(set(self.win.labels), {"##fileserver#share"})
        self.assertIn("Reclaimed drive letter(s)", self.output.getvalue())


class TestMapDrive(FakeWindowsTestCase):
    def setUp(self):
        super().setUp()
        self.win.start_daemon()

    def test_mount_command_has_a_hard_timeout_above_the_rpc_budget(self):
        recorded = []
        original = self.win.run

        def run(cmd, timeout, capture=False):
            recorded.append((list(cmd), timeout))
            return original(cmd, timeout, capture)

        self.win.run = run
        ok, msg = windows_mount.map_windows_network_drive("W:", max_attempts=1, label="p")
        self.assertTrue(ok)
        self.assertIn("successfully connected", msg)
        self.assertEqual([t for c, t in recorded if c[:2] == [MOUNT_EXE, "-o"]], [NFS_MOUNT_CMD_TIMEOUT_SECS])

    def test_empty_project_mounts(self):
        self.win.project_files = []
        ok, _ = windows_mount.map_windows_network_drive("W:", max_attempts=1, label="empty")
        self.assertTrue(ok)

    def test_probe_error_is_reported_and_umount_reset_skipped_when_task_fails(self):
        self.win.probe_error = OSError(121, "The semaphore timeout period has expired")
        self.win.tasks.discard(UMOUNT_TASK)
        ok, err = windows_mount.map_windows_network_drive("W:", max_attempts=1, label="p")
        self.assertFalse(ok)
        self.assertIn("The semaphore timeout period has expired", err)
        waits = [e for e in self.win.events if e[0] == "wait_task_idle"]
        self.assertEqual(len(waits), 1, "only the pre-attempt wait runs when the umount task cannot start")

    def test_stale_handle_fails_fast_without_retrying_or_restarting_the_daemon(self):
        error = OSError(9, "The handle is invalid")
        error.winerror = 6
        self.win.probe_error = error
        ok, err = windows_mount.map_windows_network_drive("W:", max_attempts=5, label="p")
        self.assertFalse(ok)
        self.assertIn("stale Windows NFS handle", err)
        self.assertEqual(len(self.win.ran(MOUNT_EXE, "-o")), 1)
        self.assertFalse(any(e[0] == "run_task" for e in self.win.events))
        self.assertIn(["net", "use", "W:", "/delete", "/y"], self.win.commands)

    def test_letter_in_use_is_released_with_umount_fallback_then_mapped(self):
        # Error 85: W: still holds a dead mapping; `net use` "succeeds" but keeps HKCU\Network.
        self.win.add_nfs_drive("W", W_HOST, persistent=True)
        self.win.net_use_leaves_persistent = True
        ok, _ = windows_mount.map_windows_network_drive("W:", max_attempts=2, label="p")
        self.assertTrue(ok)
        self.assertTrue(self.win.ran(UMOUNT_EXE, "-f", "W:"))
        self.assertEqual(self.win.nfs_mounts, {"W"})

    def test_without_the_task_a_dead_daemon_fails_at_once(self):
        self.win.stop_daemon()
        ok, err = windows_mount.map_windows_network_drive("W:", max_attempts=5, use_scheduled_task=False)
        self.assertFalse(ok)
        self.assertIn("exited unexpectedly", err)
        self.assertFalse(any(e[0] == "run_task" for e in self.win.events))

    def test_without_the_task_probe_failure_never_runs_tasks(self):
        self.win.probe_error = OSError(5, "Access is denied")
        ok, _ = windows_mount.map_windows_network_drive("W:", max_attempts=2, use_scheduled_task=False)
        self.assertFalse(ok)
        self.assertFalse(any(e[0] in ("run_task", "wait_task_idle") for e in self.win.events))

    def test_waits_for_the_portmapper_on_the_derived_host_when_closed(self):
        self.win.portmapper_down = True
        with mock.patch.object(lifecycle, "wait_for_nfs_portmapper", return_value=True) as wait:
            windows_mount.map_windows_network_drive("W:", max_attempts=1)
        wait.assert_called_once_with(W_HOST, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS)


class TestProbe(FakeWindowsTestCase):
    def test_probe_outcomes(self):
        stale = OSError(9, "Bad file descriptor")
        cases = [
            # (scenario, files, daemon runs, probe error, ready, error contains, fake seconds waited)
            ("non-empty root is ready at once", ["data.csv"], False, None, True, "", 0),
            ("empty root needs two clean probes", [], True, None, True, "", 0.5),
            ("daemon gone while probing", [], False, None, False, "NFS daemon stopped while probing drive", None),
            ("OS error detail is kept", ["data.csv"], True, OSError(121, "The semaphore timeout period has expired"), False, "semaphore timeout", None),
            ("stale handle fails without waiting", ["data.csv"], True, stale, False, "stale Windows NFS handle", 0),
        ]
        for name, files, daemon, error, ready, message, waited in cases:
            with self.subTest(name):
                self.setUp()
                self.win.project_files = files
                self.win.add_nfs_drive("W", W_HOST)
                if daemon:
                    self.win.start_daemon()
                self.win.probe_error = error
                ok, err = windows_mount.probe_mounted_windows_drive("W:\\", timeout_secs=1, poll_interval=0.5)
                self.assertEqual(ok, ready)
                self.assertIn(message, err)
                if waited is not None:
                    self.assertEqual(self.win.clock, waited)


class TestElevatedAndUacStart(FakeWindowsTestCase):
    def setUp(self):
        super().setUp()
        self.win.tasks.clear()

    def test_elevated_start_records_the_daemon_pid(self):
        self.win.admin = True
        self.start()
        record = ledger.load(self.win)
        self.assertEqual((record.launch, record.daemon_pid), ("admin", self.win.daemon.pid))

    def test_elevated_start_fails_if_the_daemon_dies_before_binding(self):
        self.win.admin = True
        self.win.daemon_crashes_on_start = True
        with self.assertRaises(typer.Exit):
            self.start()
        self.assertIn("NFS daemon failed to start (exit code 1)", self.output.getvalue())

    def test_elevated_start_stops_the_daemon_on_portmapper_timeout(self):
        self.win.admin = True
        self.win.portmapper_down = True
        with self.assertRaises(typer.Exit):
            self.start()
        self.assertIsNone(self.win.daemon)
        self.assertIn("Timed out waiting for NFS daemon", self.output.getvalue())

    def test_elevated_start_stops_the_daemon_if_mapping_fails(self):
        self.win.admin = True
        self.win.mount_error = "Network Error - 53"
        with self.assertRaises(typer.Exit):
            self.start()
        self.assertIsNone(self.win.daemon)
        self.assertIsNone(ledger.load(self.win))

    def test_uac_command_escapes_paths_and_passes_cache_env(self):
        windows_mount.lifecycle._start_windows_mount_via_uac(
            self.win,
            options=windows_mount.MountOptions("demo"),
            mount_point_abs=Path("W:"),
            hf_mount_bin=Path("C:/Users/o'reilly/.accli/bin/hf-mount-nfs.exe"),
            args=["C:/Users/o'reilly/.accli/bin/hf-mount-nfs.exe", "bucket", "demo", "W:"],
            env={
                "ACCELERATOR_MOUNT": "1",
                "HF_XET_CACHE": "C:/ProgramData/accli/cache/xet/prod",
                "HF_HOME": "C:/ProgramData/accli/cache",
                "XDG_CACHE_HOME": "C:/ProgramData/accli/cache",
                "UNRELATED": "x",
            },
            config_dir=self.config_dir,
        )
        script = self.win.waited_for_person[0][-1]
        self.assertIn("o''reilly", script)
        self.assertIn("$env:HF_XET_CACHE='C:/ProgramData/accli/cache/xet/prod'", script)
        self.assertIn("$env:HF_HOME='C:/ProgramData/accli/cache'", script)
        self.assertIn("$env:XDG_CACHE_HOME='C:/ProgramData/accli/cache'", script)
        self.assertIn("$env:HF_MOUNT_SKIP_AUTO_MOUNT='1'", script)
        self.assertNotIn("UNRELATED", script)
        self.assertEqual(ledger.load(self.win).launch, "uac")

    def test_denied_uac_prompt_exits(self):
        self.win.uac_approved = False
        with self.assertRaises(typer.Exit):
            self.start()
        self.assertIn("elevation failed or was denied", self.output.getvalue())


class TestStop(FakeWindowsTestCase):
    def test_stop_after_start_leaves_nothing_behind(self):
        self.start(project="p")
        self.stop()
        self.assert_clean()
        self.assertEqual({k for k in self.win.labels}, set())
        self.assertIn(("broadcast", "W", False), self.win.events)

    def test_stop_is_idempotent(self):
        self.start()
        self.stop()
        self.output.truncate(0)
        self.stop("W:")
        self.assert_clean()

    def test_net_use_success_that_keeps_the_unavailable_entry_falls_back_to_umount(self):
        self.start()
        self.win.net_use_leaves_persistent = True
        self.win.add_stale_persistent("W", W_HOST)  # the live W: is also remembered in HKCU\\Network
        self.stop("W:")
        self.assertTrue(self.win.ran(UMOUNT_EXE, "-f", "W:"))
        self.assert_clean()

    def test_wedged_redirector_skips_session_calls_kills_the_daemon_then_finishes(self):
        # Issue #52: `net use` hangs behind an RPC the live daemon never answers.
        self.start()
        self.win.wedged = True
        self.stop("W:")

        net_use = self.win.position(("cmd", ["net", "use", "W:", "/delete", "/y"]))
        kill = self.win.position(("run_task", UMOUNT_TASK))
        umount = self.win.position(("cmd", [UMOUNT_EXE, "-f", "W:"]))
        self.assertLess(net_use, kill)
        self.assertLess(kill, umount, "umount must wait until the wedged daemon is gone")
        unc_before_kill = [e for e in self.win.timeline[:kill] if e[0] == "cmd" and e[1][:2] == ["net", "use"] and e[1][2].startswith("\\\\")]
        self.assertEqual(unc_before_kill, [], "no further session calls while NfsRdr is wedged")
        self.assert_clean()

    def test_never_claims_success_while_the_drive_is_still_there(self):
        self.start()
        self.win.wedged = True
        self.win.tasks.clear()  # no gateway, and the UAC prompt is refused: the daemon survives
        self.win.uac_approved = False
        self.stop("W:")
        self.assertIn("W", self.win.drives)
        self.assertIn("Attempted to unmount", self.output.getvalue())
        self.assertNotIn("Mount stopped successfully", self.output.getvalue())
        self.assertIsNotNone(ledger.load(self.win), "keep the record while the mount still exists")

    def test_orphaned_symlink_with_dead_daemon_is_removed_without_reviving_it(self):
        self.win.add_nfs_drive("W", W_HOST, tracked=False)
        self.stop("W:")
        self.assertEqual(self.win.removed_dos_devices, ["W"])
        self.assertNotIn(("run_task", MOUNT_TASK), self.win.events)
        self.assert_clean()

    def test_live_mount_with_dead_daemon_revives_it_to_unmount(self):
        self.win.add_nfs_drive("W", W_HOST)
        self.stop("W:")
        revive = self.win.events.index(("run_task", MOUNT_TASK))
        self.assertLess(revive, self.win.events.index(("run_task", UMOUNT_TASK)))
        self.assert_clean()

    def test_disconnected_unavailable_entry_is_removed(self):
        self.win.add_stale_persistent("W", W_HOST)
        self.win.net_use_leaves_persistent = True
        self.win.umount_fails = True
        self.stop("W:")
        self.assert_clean()

    def test_unmaps_the_derived_and_legacy_loopback_shares(self):
        self.start()
        self.stop("W:")
        deleted = [c[2] for c in self.win.ran("net", "use") if c[2].startswith("\\\\")]
        self.assertEqual(deleted, [f"\\\\{h}\\!" for h in (W_HOST, *LEGACY_LOOPBACK_HOSTS)])

    def test_elevated_stop_ends_the_recorded_daemon(self):
        self.win.tasks.clear()
        self.win.admin = True
        self.start()
        pid = self.win.daemon.pid
        self.win.daemon_crashes_on_start = True  # make sure nothing restarts it
        self.stop("W:")
        self.assertIn(pid, self.win.terminated_pids)
        self.assertIn(("end_task", MOUNT_TASK), self.win.events)
        self.assert_clean()


class TestResolveStop(FakeWindowsTestCase):
    def resolve(self, drive=None) -> Path:
        return windows_mount.resolve_windows_stop_mount_point(Path(drive) if drive else None, config_dir=self.config_dir)

    def write_config(self, mount_point: str):
        (self.config_dir / "mount_config.json").write_text(json.dumps({"mount_point": mount_point}), encoding="utf-8")

    def test_default_is_this_users_last_mount_then_the_task_config_then_w(self):
        self.assertEqual(self.resolve(), Path("W:"))
        self.write_config("Y:")
        self.assertEqual(self.resolve(), Path("Y:"))
        self.win.tasks.clear()
        self.win.admin = True  # the elevated path never writes the task config
        self.start(drive="X:")
        self.assertEqual(self.resolve(), Path("X:"))

    def test_guard_against_killing_the_daemon_of_another_letter(self):
        self.write_config("X:")
        with self.assertRaises(typer.Exit) as ctx:
            self.resolve("not_a_drive")
        self.assertEqual(ctx.exception.exit_code, 1)
        self.assertEqual(self.resolve("w"), Path("W:"), "no daemon: a stale config must not block")

        self.win.start_daemon()
        with self.assertRaises(typer.Exit):
            self.resolve("W:")
        self.assertIn("accli mount stop X:", self.output.getvalue())

        self.win.add_nfs_drive("W", W_HOST, tracked=False)
        self.assertEqual(self.resolve("w"), Path("W:"), "an active leftover drive may always be stopped")


class TestDaemonHelpers(FakeWindowsTestCase):
    def test_ensure_stable_waits_on_the_given_host_and_restarts_after_umnt_exit(self):
        hosts = []
        original = self.win.tcp_port_open

        def tcp_port_open(host, port, timeout=0.5):
            hosts.append(host)
            return original(host, port, timeout)

        self.win.tcp_port_open = tcp_port_open
        self.win.start_daemon()
        exits = {"left": 1}
        original_sleep = self.win.sleep

        def sleep(seconds):
            original_sleep(seconds)
            if exits["left"] and self.win.daemon is not None and self.win.clock > 3:
                exits["left"] -= 1
                self.win.stop_daemon()  # the daemon consumed a queued UMNT and exited

        self.win.sleep = sleep
        self.assertTrue(windows_mount.ensure_nfs_daemon_stable(30.0, host="127.9.9.9"))
        self.assertEqual(set(hosts), {"127.9.9.9"})
        self.assertIn(("run_task", MOUNT_TASK), self.win.events)

    def test_portmapper_wait_times_out_on_the_fake_clock(self):
        self.assertFalse(windows_mount.wait_for_nfs_portmapper("127.0.0.1", 111, 2.0))
        self.assertGreaterEqual(self.win.clock, 2.0)


class TestStatus(FakeWindowsTestCase):
    def test_reports_the_recorded_mount_and_the_nfs_table(self):
        self.start(project="proj")
        windows_mount.print_windows_mount_status()
        out = self.output.getvalue()
        self.assertIn("Project 'proj' at W:", out)
        self.assertIn("W:", out.split("Active NFS mounts on Windows:")[1])

    def test_reports_nothing_running(self):
        windows_mount.print_windows_mount_status()
        self.assertIn("No running mounts found", self.output.getvalue())
        self.assertNotIn(DAEMON_IMAGE, self.output.getvalue())


if __name__ == "__main__":
    unittest.main()
