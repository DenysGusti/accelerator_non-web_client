import contextlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import typer

from accli import mount_downloader, windows_winfsp, xet_cache


class TestWindowsWinFsp(unittest.TestCase):
    def test_mount_downloader_selects_winfsp_when_use_fuse_on_windows(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(mount_downloader.platform, "system", return_value="Windows"))
            avail_mock = stack.enter_context(mock.patch.object(mount_downloader, "is_binary_available", return_value=True))

            mount_downloader.ensure_binaries(version="v0.15.0-acc", use_fuse=True)
            avail_mock.assert_called_with("hf-mount-winfsp", "v0.15.0-acc")

            avail_mock.reset_mock()
            mount_downloader.ensure_binaries(version="v0.15.0-acc", use_fuse=False)
            avail_mock.assert_called_with("hf-mount-nfs", "v0.15.0-acc")

        with mock.patch.object(mount_downloader.platform, "system", return_value="Windows"):
            self.assertTrue(str(mount_downloader.get_binary_path("hf-mount-winfsp")).endswith("hf-mount-winfsp.exe"))

    def test_ensure_winfsp_installed_respects_no_prompt_exit_code_3(self):
        with mock.patch.object(windows_winfsp, "is_winfsp_installed", return_value=False):
            with self.assertRaises(typer.Exit) as ctx:
                windows_winfsp.ensure_winfsp_installed(no_prompt=True)
        self.assertEqual(ctx.exception.exit_code, 3)

    def test_resolve_start_mount_point_rejects_when_already_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "winfsp_mount.json"
            state_file.write_text(json.dumps({"pid": 1234, "mount_point": "W:", "project_slug": "demo"}), encoding="utf-8")
            with mock.patch.object(windows_winfsp, "is_winfsp_mount_running", return_value=True):
                with self.assertRaises(typer.Exit) as ctx:
                    windows_winfsp.resolve_winfsp_start_mount_point(None, state_file=state_file)
        self.assertEqual(ctx.exception.exit_code, 1)

    def test_resolve_start_mount_point_picks_default_or_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "winfsp_mount.json"
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(windows_winfsp, "is_winfsp_mount_running", return_value=False))
                stack.enter_context(mock.patch.object(windows_winfsp.windows_mount, "find_available_windows_drive", return_value="W:"))
                self.assertEqual(windows_winfsp.resolve_winfsp_start_mount_point(None, state_file=state_file), Path("W:"))

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(windows_winfsp, "is_winfsp_mount_running", return_value=False))
                stack.enter_context(mock.patch.object(windows_winfsp.windows_mount, "is_windows_drive_mapped", return_value=True))
                stack.enter_context(mock.patch.object(windows_winfsp.windows_mount, "find_available_windows_drive", return_value="X:"))
                self.assertEqual(windows_winfsp.resolve_winfsp_start_mount_point(Path("W:"), state_file=state_file), Path("X:"))

    def test_start_winfsp_mount_spawns_detached_and_writes_state(self):
        class FakeProc:
            pid = 4321
            returncode = None

            def poll(self):
                return None

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_file = tmp_path / "winfsp_mount.json"
            log_file = tmp_path / "winfsp_mount.log"

            with contextlib.ExitStack() as stack:
                popen_mock = stack.enter_context(mock.patch.object(windows_winfsp.subprocess, "Popen", return_value=FakeProc()))
                stack.enter_context(mock.patch.object(windows_winfsp.os.path, "exists", return_value=True))

                windows_winfsp.start_windows_winfsp_mount(
                    project_slug="demo-proj",
                    mount_point_abs=Path("W:"),
                    mode="bucket",
                    overlay=False,
                    read_only=True,
                    server_url="https://accelerator.iiasa.ac.at",
                    db_path=r"C:\Users\u\.accli\data.json",
                    cache_base=tmp_path / "cache",
                    hf_mount_bin=Path(r"C:\bin\hf-mount-winfsp.exe"),
                    env={"ACCELERATOR_MOUNT": "1"},
                    state_file=state_file,
                    log_file=log_file,
                )

            spawned_args = popen_mock.call_args.args[0]
            self.assertEqual(spawned_args[0], r"C:\bin\hf-mount-winfsp.exe")
            self.assertIn("--advanced-writes", spawned_args)
            self.assertIn("--read-only", spawned_args)
            self.assertIn("bucket", spawned_args)
            self.assertIn("demo-proj", spawned_args)
            self.assertIn("W:", spawned_args)
            self.assertEqual(popen_mock.call_args.kwargs["env"]["HF_MOUNT_VOLUME_LABEL"], "Accelerator (demo-proj)")

            saved = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(saved["pid"], 4321)
            self.assertEqual(saved["mount_point"], "W:")
            self.assertEqual(saved["project_slug"], "demo-proj")
            self.assertEqual(saved["backend"], "winfsp")

    def test_start_winfsp_mount_exits_early_when_daemon_crashes(self):
        class DeadProc:
            pid = 9999
            returncode = 1285

            def poll(self):
                return 1285

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_file = tmp_path / "winfsp_mount.json"
            log_file = tmp_path / "winfsp_mount.log"

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(windows_winfsp.subprocess, "Popen", return_value=DeadProc()))
                stack.enter_context(mock.patch.object(windows_winfsp.os.path, "exists", return_value=False))

                with self.assertRaises(typer.Exit) as ctx:
                    windows_winfsp.start_windows_winfsp_mount(
                        project_slug="demo-proj",
                        mount_point_abs=Path("W:"),
                        mode="bucket",
                        overlay=False,
                        read_only=False,
                        server_url="https://accelerator.iiasa.ac.at",
                        db_path=r"C:\Users\u\.accli\data.json",
                        cache_base=tmp_path / "cache",
                        hf_mount_bin=Path(r"C:\bin\hf-mount-winfsp.exe"),
                        env={},
                        state_file=state_file,
                        log_file=log_file,
                    )

            self.assertEqual(ctx.exception.exit_code, 1)
            self.assertFalse(state_file.exists())

    def test_stop_winfsp_mount_prefers_graceful_event_without_taskkill(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "winfsp_mount.json"
            state_file.write_text(json.dumps({"pid": 4321, "mount_point": "W:", "project_slug": "demo"}), encoding="utf-8")

            pid_checks = iter([True, False])
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(windows_winfsp, "is_pid_running", side_effect=lambda _p: next(pid_checks)))
                signal_mock = stack.enter_context(mock.patch.object(windows_winfsp, "_signal_winfsp_stop_event", return_value=True))
                run_mock = stack.enter_context(mock.patch.object(windows_winfsp.subprocess, "run"))
                stack.enter_context(mock.patch.object(windows_winfsp.os.path, "exists", return_value=False))

                stopped = windows_winfsp.stop_windows_winfsp_mount(Path("W:"), state_file=state_file)

            self.assertTrue(stopped)
            signal_mock.assert_called_once_with("W:")
            run_mock.assert_not_called()
            self.assertFalse(state_file.exists())

    def test_stop_winfsp_mount_stops_active_pid_and_clears_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "winfsp_mount.json"
            state_file.write_text(json.dumps({"pid": 4321, "mount_point": "W:", "project_slug": "demo"}), encoding="utf-8")

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(windows_winfsp, "is_pid_running", return_value=True))
                stack.enter_context(mock.patch.object(windows_winfsp, "_signal_winfsp_stop_event", return_value=False))
                run_mock = stack.enter_context(
                    mock.patch.object(
                        windows_winfsp.subprocess,
                        "run",
                        return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
                    )
                )
                stack.enter_context(mock.patch.object(windows_winfsp.os.path, "exists", return_value=False))

                stopped = windows_winfsp.stop_windows_winfsp_mount(Path("W:"), state_file=state_file)

            self.assertTrue(stopped)
            run_mock.assert_called_once()
            self.assertEqual(run_mock.call_args.args[0], ["taskkill", "/F", "/PID", "4321"])
            self.assertFalse(state_file.exists())

    def test_ensure_winfsp_installed_rejects_corrupted_msi_sha256(self):
        class FakeResp:
            def raise_for_status(self):
                pass

            def iter_content(self, chunk_size=65536):
                yield b"corrupted-msi-bytes"

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(windows_winfsp, "is_winfsp_installed", return_value=False))
            stack.enter_context(mock.patch.object(windows_winfsp.requests, "get", return_value=FakeResp()))
            run_mock = stack.enter_context(mock.patch.object(windows_winfsp.subprocess, "run"))

            with self.assertRaises(typer.Exit) as ctx:
                windows_winfsp.ensure_winfsp_installed(no_prompt=False)

        self.assertEqual(ctx.exception.exit_code, 1)
        run_mock.assert_not_called()

    def test_stop_winfsp_mount_rejects_wrong_drive_letter(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "winfsp_mount.json"
            state_file.write_text(json.dumps({"pid": 4321, "mount_point": "W:", "project_slug": "demo"}), encoding="utf-8")

            with mock.patch.object(windows_winfsp, "is_pid_running", return_value=True):
                with self.assertRaises(typer.Exit) as ctx:
                    windows_winfsp.stop_windows_winfsp_mount(Path("X:"), state_file=state_file)
            self.assertEqual(ctx.exception.exit_code, 1)

    def test_xet_cache_detects_winfsp_process_on_windows(self):
        def fake_run(cmd, *args, **kwargs):
            if "hf-mount-winfsp.exe" in cmd[-1]:
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="hf-mount-winfsp.exe   4321 Console\n", stderr="")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="INFO: No tasks", stderr="")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(xet_cache.platform, "system", return_value="Windows"))
            stack.enter_context(mock.patch.object(xet_cache.subprocess, "run", side_effect=fake_run))
            self.assertTrue(xet_cache._mount_running())


if __name__ == "__main__":
    unittest.main()
