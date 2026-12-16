"""The OS boundary: hard-timeout commands, the boundary rule, and the fake's fidelity to it."""

import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from accli.windows_mount import system as system_mod
from accli.windows_mount.system import WindowsSystem, ps_quote, run_with_hard_timeout, start_process_arguments

from fake_windows import FakeWindows

PACKAGE_DIR = Path(system_mod.__file__).parent


class TestBoundaryRule(unittest.TestCase):
    """Only system.py may touch the OS, so every call is bounded and every test can fake it."""

    FORBIDDEN = re.compile(r"^\s*(?:import|from)\s+(?:subprocess|ctypes|winreg|socket)\b|\btime\.sleep\(|\bos\.system\(", re.M)

    def test_no_module_but_system_touches_the_os(self):
        offenders = []
        for path in sorted(PACKAGE_DIR.glob("*.py")):
            if path.name == "system.py":
                continue
            for match in self.FORBIDDEN.finditer(path.read_text(encoding="utf-8")):
                offenders.append(f"{path.name}: {match.group(0).strip()}")
        self.assertEqual(offenders, [], "Route these through WindowsSystem (accli/windows_mount/system.py)")

    def test_only_the_person_waiting_call_runs_without_a_timeout(self):
        source = (PACKAGE_DIR / "system.py").read_text(encoding="utf-8")
        unbounded = [m.start() for m in re.finditer(r"subprocess\.(?:run|call|check_call|check_output)\(", source)]
        self.assertEqual(len(unbounded), 1)
        enclosing_def = source[source.rfind("\n    def ", 0, unbounded[0]):]
        self.assertTrue(enclosing_def.startswith("\n    def run_waiting_for_person("))

    def test_only_entry_points_fetch_the_system_and_only_once(self):
        # Public functions fetch the (swappable) system once; private helpers receive it.
        import ast

        offenders = []
        for path in sorted(PACKAGE_DIR.glob("*.py")):
            for fn in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(fn, ast.FunctionDef) and fn.name != "get_system":
                    calls = sum(1 for c in ast.walk(fn) if isinstance(c, ast.Call) and getattr(c.func, "id", None) == "get_system")
                    if calls > 1 or (calls and fn.name.startswith("_")):
                        offenders.append(f"{path.name}: {fn.name} ({calls}x)")
        self.assertEqual(offenders, [], "Pass `system` in instead")

    def test_fake_implements_every_public_method_with_the_same_parameters(self):
        for name, real in inspect.getmembers(WindowsSystem, inspect.isfunction):
            if name.startswith("_"):
                continue
            fake = getattr(FakeWindows, name, None)
            self.assertIsNotNone(fake, f"FakeWindows lacks {name}")
            self.assertEqual(
                list(inspect.signature(real).parameters),
                list(inspect.signature(fake).parameters),
                f"FakeWindows.{name} parameters differ",
            )


class TestRunWithHardTimeout(unittest.TestCase):
    def test_timeout_kills_without_communicate_or_second_wait(self):
        events = []

        class WedgedProc:
            def wait(self, timeout=None):
                events.append(("wait", timeout))
                raise subprocess.TimeoutExpired(cmd=["net", "use"], timeout=timeout)

            def kill(self):
                events.append(("kill",))

            def communicate(self, *args, **kwargs):
                raise AssertionError("communicate() blocks on a child stuck in NfsRdr")

        with mock.patch.object(system_mod.subprocess, "Popen", return_value=WedgedProc()) as popen:
            self.assertIsNone(run_with_hard_timeout(["net", "use", "W:", "/delete", "/y"], timeout=10))

        self.assertEqual(events, [("wait", 10), ("kill",)])
        self.assertEqual(popen.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(popen.call_args.kwargs["stdout"], subprocess.DEVNULL)
        self.assertEqual(popen.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_captures_output_through_files_not_pipes(self):
        def fake_popen(cmd, stdin=None, stdout=None, stderr=None, creationflags=0):
            self.assertNotEqual(stdout, subprocess.PIPE)
            stdout.write(b"out-text")
            stderr.write(b"err-text")
            stdout.flush()
            stderr.flush()
            return mock.Mock(wait=mock.Mock(return_value=2))

        with mock.patch.object(system_mod.subprocess, "Popen", side_effect=fake_popen):
            res = run_with_hard_timeout(["umount.exe", "-f", "W:"], timeout=5, capture_output=True)

        self.assertEqual((res.returncode, res.stdout, res.stderr), (2, "out-text", "err-text"))

    def test_interrupt_kills_the_child_and_launch_failure_returns_none(self):
        proc = mock.Mock(wait=mock.Mock(side_effect=KeyboardInterrupt))
        with mock.patch.object(system_mod.subprocess, "Popen", return_value=proc):
            with self.assertRaises(KeyboardInterrupt):
                run_with_hard_timeout(["net", "use"], timeout=5, capture_output=True)
        proc.kill.assert_called_once()

        with mock.patch.object(system_mod.subprocess, "Popen", side_effect=FileNotFoundError("mount.exe")):
            self.assertIsNone(run_with_hard_timeout(["C:\\missing\\mount.exe"], timeout=5, capture_output=True))

    def test_real_child_round_trip(self):
        res = run_with_hard_timeout([sys.executable, "-c", "import sys; print('ok'); sys.exit(3)"], timeout=30, capture_output=True)
        self.assertEqual((res.returncode, res.stdout.strip()), (3, "ok"))

    @unittest.skipUnless(sys.platform == "win32", "delete-on-close temp files are Windows semantics")
    def test_no_temp_file_leak_while_a_killed_child_still_holds_its_handles(self):
        # A child stuck in kernel NfsRdr I/O keeps its inherited handles after kill(); unlinking
        # would fail with WinError 32 and leave files in %TEMP%.
        temp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, temp_dir, True)
        with mock.patch.object(system_mod.tempfile, "tempdir", temp_dir):
            self.assertIsNone(
                run_with_hard_timeout([sys.executable, "-c", "import time; time.sleep(3)"], timeout=0.5, capture_output=True)
            )
            deadline = time.monotonic() + 10
            while os.listdir(temp_dir) and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertEqual(os.listdir(temp_dir), [])


class TestNfsClientMounts(unittest.TestCase):
    def test_unknown_when_not_installed_or_wedged_and_only_a_wedged_mount_exe_is_killed(self):
        for installed, expected_kills in ((False, []), (True, [mock.call("mount.exe")])):
            system = WindowsSystem()
            with mock.patch.object(system, "nfs_client_installed", return_value=installed), \
                    mock.patch.object(system, "run", return_value=None), mock.patch.object(system, "kill_processes") as kill:
                self.assertIsNone(system.nfs_client_mounts())
            self.assertEqual(kill.call_args_list, expected_kills)


@unittest.skipUnless(sys.platform == "win32", "real Win32 calls")
class TestRealWindowsSmoke(unittest.TestCase):
    """Read-only calls against this machine, to catch ctypes signature mistakes."""

    def test_queries_answer_sensibly(self):
        system = WindowsSystem()
        self.assertRegex(system.logon_session_id() or "", r"^[0-9a-f]{16}$")
        self.assertIn(os.environ.get("SystemDrive", "C:")[0].upper(), system.logical_drives())
        self.assertIn(os.getpid(), system.process_ids(system.process_image(os.getpid()) or "python.exe"))
        self.assertIsNone(system.service_running("accli-no-such-service"))
        self.assertFalse(system.task_exists("accli-no-such-task"))
        self.assertFalse(system.signal_event("Local\\accli-no-such-event"))

    def test_event_exists_also_when_access_is_denied(self):
        # Like an elevated watcher's stop event seen from a normal session: it exists, opening it is denied.
        base = f"Local\\accli_test_{os.getpid()}"
        self.create_event(base + "_open")
        self.create_event(base + "_denied", sddl="D:(D;;GA;;;WD)")
        system = WindowsSystem()
        self.assertFalse(system.event_exists(base + "_absent"))
        self.assertTrue(system.event_exists(base + "_open"))
        self.assertTrue(system.event_exists(base + "_denied"))

    def test_watcher_and_accli_agree_on_the_watchers_names(self):
        from accli import nfs_watcher
        from accli.windows_mount import watcher

        system = WindowsSystem()
        mutex, stop_event, pid_file = nfs_watcher.get_sync_names("W:")
        self.assertEqual((stop_event, pid_file), watcher._names(system, "W:", system.is_admin()))
        self.assertEqual(mutex, stop_event.replace("_stop", "_mutex"))

    def test_start_process_passes_every_argument_intact(self):
        # The UAC launch and the setup script go through Start-Process; paths under a profile like
        # "C:\\Users\\John Doe" must not split.
        args = ["C:\\Users\\John Doe\\db.json", "it's", 'say "hi"', "C:\\dir with space\\", "", "W:"]
        with tempfile.TemporaryDirectory(prefix="accli test ") as tmp:
            script, out = Path(tmp) / "show argv.py", Path(tmp) / "argv.json"
            script.write_text("import json, sys\nopen(sys.argv[1], 'w').write(json.dumps(sys.argv[2:]))\n", encoding="utf-8")
            command = (
                f"Start-Process -FilePath {ps_quote(sys.executable)} "
                f"-ArgumentList {start_process_arguments([script, out, *args])} -Wait -NoNewWindow"
            )
            subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command], timeout=60, check=True)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8")), args)

    def create_event(self, name, sddl=None):
        import ctypes

        class SecurityAttributes(ctypes.Structure):
            _fields_ = [("nLength", ctypes.c_ulong), ("lpSecurityDescriptor", ctypes.c_void_p), ("bInheritHandle", ctypes.c_int)]

        attributes = None
        if sddl is not None:
            descriptor = ctypes.c_void_p()
            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            self.assertTrue(advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None))
            attributes = ctypes.byref(SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, 0))
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateEventW.restype = ctypes.c_void_p
        handle = kernel32.CreateEventW(attributes, True, False, name)
        self.assertTrue(handle)
        self.addCleanup(kernel32.CloseHandle, ctypes.c_void_p(handle))


if __name__ == "__main__":
    unittest.main()
