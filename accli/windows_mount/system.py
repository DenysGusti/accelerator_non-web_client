"""
The only code in ``accli.windows_mount`` that touches Windows (enforced by a test).

* Commands run with a hard timeout and return ``None`` when it expires: anything that touches the
  NFS redirector can hang. ``run_waiting_for_person`` (UAC prompts) is the one exception.
* State comes from Win32 APIs or PowerShell objects, not from localized console text.
* Queries return empty / ``None`` instead of raising, also off Windows.

Tests swap the whole object for ``tests/fake_windows.py`` with :func:`use_system`.
"""

from __future__ import annotations

import contextlib
import locale
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Iterator, Mapping, Sequence

from . import parsing
from .constants import MOUNT_EXE, POWERSHELL_TIMEOUT_SECS, QUICK_COMMAND_TIMEOUT_SECS
from .parsing import PersistentMapping

CommandResult = subprocess.CompletedProcess
"""What :meth:`WindowsSystem.run` returns: ``returncode``, ``stdout``, ``stderr`` (text)."""

CREATE_NO_WINDOW = 0x08000000
_DETACHED_PROCESS = 0x00000008
_CREATE_NEW_PROCESS_GROUP = 0x00000200

_MOUNTPOINTS2_KEY = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2"
_NFS_PERSISTENT_KEY = "Software\\Microsoft\\ClientForNFS\\CurrentVersion\\Persistent"

_SERVICE_RUNNING = 4
_TH32CS_SNAPPROCESS = 0x00000002
_PROCESS_TERMINATE = 0x0001
_ERROR_ACCESS_DENIED = 5


def _creationflags(flags: int) -> int:
    return flags if os.name == "nt" else 0


def decode_console_output(data: bytes) -> str:
    """Decode console tool output using the Windows OEM code page (elsewhere: locale, then UTF-8)."""
    encoding = "oem" if os.name == "nt" else (locale.getpreferredencoding(False) or "utf-8")
    try:
        return data.decode(encoding, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def powershell_command(script: str) -> list[str]:
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]


def ps_quote(value: str) -> str:
    """Quote a value as a single-quoted PowerShell string literal."""
    return "'" + str(value).replace("'", "''") + "'"


def start_process_arguments(args: Sequence[str]) -> str:
    """
    ``Start-Process -ArgumentList`` value: one quoted command line. Given an array, PowerShell
    (5.1 and 7) joins it with spaces without quoting, so an argument with a space splits.
    """
    return ps_quote(subprocess.list2cmdline([str(a) for a in args]))


def run_with_hard_timeout(
    cmd: Sequence[str],
    timeout: float,
    capture_output: bool = False,
) -> subprocess.CompletedProcess | None:
    """
    Run ``cmd`` and give up after ``timeout`` seconds without ever blocking in
    ``Popen.communicate()`` / ``Popen.__exit__()``, which hang on Windows when the child is stuck
    in kernel ``NfsRdr`` I/O. Output is captured in anonymous delete-on-close temporary files (no
    pipes, so no pipe-drain deadlock); the OS removes them once a wedged child finally lets go.
    Returns ``None`` on timeout or if the command cannot be started.
    """
    out_file = err_file = None

    def _close_files() -> None:
        for f in (out_file, err_file):
            if f is not None:
                try:
                    f.close()
                except Exception:
                    pass

    try:
        if capture_output:
            out_file = tempfile.TemporaryFile()
            err_file = tempfile.TemporaryFile()
        proc = subprocess.Popen(
            list(cmd),
            stdin=subprocess.DEVNULL,
            stdout=out_file if capture_output else subprocess.DEVNULL,
            stderr=err_file if capture_output else subprocess.DEVNULL,
            creationflags=_creationflags(CREATE_NO_WINDOW),
        )
    except Exception:
        _close_files()
        return None

    try:
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_quietly(proc)
            return None
        except BaseException:
            # e.g. KeyboardInterrupt: do not leave the child running behind us.
            _kill_quietly(proc)
            raise

        def _read(f) -> str:
            if f is None:
                return ""
            try:
                f.seek(0)
                return decode_console_output(f.read())
            except Exception:
                return ""

        return subprocess.CompletedProcess(args=list(cmd), returncode=rc, stdout=_read(out_file), stderr=_read(err_file))
    finally:
        _close_files()


def _kill_quietly(proc: subprocess.Popen) -> None:
    try:
        proc.kill()
    except Exception:
        pass


class WindowsSystem:
    """Real Windows. See the module docstring for the rules every method follows."""

    # ------------------------------------------------------------------ clock

    def monotonic(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    # ------------------------------------------------------------------ commands

    def run(self, cmd: Sequence[str], timeout: float, capture: bool = False) -> subprocess.CompletedProcess | None:
        """Run a command with a hard timeout (see :func:`run_with_hard_timeout`)."""
        return run_with_hard_timeout(cmd, timeout, capture_output=capture)

    def run_powershell(
        self, script: str, timeout: float = POWERSHELL_TIMEOUT_SECS, capture: bool = True
    ) -> subprocess.CompletedProcess | None:
        return self.run(powershell_command(script), timeout, capture=capture)

    def run_waiting_for_person(self, cmd: Sequence[str]) -> subprocess.CompletedProcess:
        """
        Run a command that waits for a person (a UAC prompt, an elevated setup script), so it has
        no timeout. It never touches an NFS drive, so it cannot wedge in ``NfsRdr``.
        """
        return subprocess.run(list(cmd), capture_output=True, text=True, errors="replace")

    def spawn_daemon(self, args: Sequence[str], env: Mapping[str, str], log_path: Path) -> subprocess.Popen:
        """Start hf-mount-nfs.exe directly (elevated sessions only), logging to ``log_path``."""
        log_handle = None
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_handle = log_path.open("a", encoding="utf-8")
        except Exception:
            log_handle = None
        try:
            return subprocess.Popen(
                list(args),
                env=dict(env),
                stdin=subprocess.DEVNULL,
                stdout=log_handle if log_handle is not None else subprocess.DEVNULL,
                stderr=log_handle if log_handle is not None else subprocess.DEVNULL,
                creationflags=_creationflags(CREATE_NO_WINDOW),
            )
        finally:
            if log_handle is not None:
                log_handle.close()

    def spawn_detached(self, args: Sequence[str]) -> int | None:
        """Start a background helper that outlives accli; returns its PID."""
        try:
            proc = subprocess.Popen(
                list(args),
                creationflags=_creationflags(_DETACHED_PROCESS | CREATE_NO_WINDOW | _CREATE_NEW_PROCESS_GROUP),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
            )
            return proc.pid
        except Exception:
            return None

    # ------------------------------------------------------------------ processes

    def _process_table(self) -> dict[int, str]:
        """PID -> lower-case image name, from a Toolhelp snapshot (sees SYSTEM processes too)."""
        try:
            import ctypes
            from ctypes import wintypes

            class PROCESSENTRY32W(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD),
                    ("szExeFile", wintypes.WCHAR * 260),
                ]

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            kernel32.Process32FirstW.restype = wintypes.BOOL
            kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            kernel32.Process32NextW.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

            snapshot = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
            if not snapshot or snapshot == wintypes.HANDLE(-1).value:
                return {}
            table: dict[int, str] = {}
            try:
                entry = PROCESSENTRY32W()
                entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
                ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
                while ok:
                    table[int(entry.th32ProcessID)] = entry.szExeFile.lower()
                    ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
            finally:
                kernel32.CloseHandle(snapshot)
            return table
        except Exception:
            return {}

    def process_ids(self, image: str) -> list[int]:
        image = image.lower()
        return sorted(pid for pid, name in self._process_table().items() if name == image)

    def is_process_running(self, image: str) -> bool:
        return bool(self.process_ids(image))

    def process_image(self, pid: int) -> str | None:
        return self._process_table().get(int(pid))

    def terminate_process(self, pid: int) -> bool:
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
            kernel32.TerminateProcess.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            handle = kernel32.OpenProcess(_PROCESS_TERMINATE, False, int(pid))
            if not handle:
                return False
            try:
                return bool(kernel32.TerminateProcess(handle, 1))
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False

    def kill_processes(self, image: str) -> None:
        for pid in self.process_ids(image):
            self.terminate_process(pid)

    # ------------------------------------------------------------------ drives

    def logical_drives(self) -> set[str]:
        """Letters in Win32 ``GetLogicalDrives()`` (active drives, including orphaned symlinks)."""
        try:
            import ctypes

            mask = ctypes.WinDLL("kernel32").GetLogicalDrives()
        except Exception:
            return set()
        return {chr(ord("A") + i) for i in range(26) if mask & (1 << i)}

    def dos_device_targets(self, letter: str) -> list[str]:
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
            kernel32.QueryDosDeviceW.restype = wintypes.DWORD
            buf = ctypes.create_unicode_buffer(4096)
            count = kernel32.QueryDosDeviceW(f"{letter}:", buf, len(buf))
            if not count:
                return []
            return [entry for entry in buf[:count].split("\x00") if entry]
        except Exception:
            return []

    def remove_dos_device(self, letter: str, target: str) -> bool:
        """Remove exactly ``target`` from the user session's ``<letter>:`` symlink (no admin needed)."""
        try:
            import ctypes
            from ctypes import wintypes

            ddd_raw_target_path, ddd_remove_definition, ddd_exact_match_on_remove = 0x1, 0x2, 0x4
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.DefineDosDeviceW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR]
            kernel32.DefineDosDeviceW.restype = wintypes.BOOL
            flags = ddd_raw_target_path | ddd_remove_definition | ddd_exact_match_on_remove
            return bool(kernel32.DefineDosDeviceW(flags, f"{letter}:", target))
        except Exception:
            return False

    def persistent_mapping(self, letter: str) -> PersistentMapping | None:
        """The ``HKCU\\Network\\<letter>`` entry, or None."""
        try:
            import winreg

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"Network\\{letter}", 0, winreg.KEY_READ) as key:

                def _value(name: str) -> str:
                    try:
                        val, _ = winreg.QueryValueEx(key, name)
                        return val if isinstance(val, str) else ""
                    except OSError:
                        return ""

                return PersistentMapping(remote_path=_value("RemotePath"), provider_name=_value("ProviderName"))
        except Exception:
            return None

    def delete_persistent_mapping(self, letter: str) -> bool:
        try:
            import winreg

            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, f"Network\\{letter}")
            return True
        except Exception:
            return False

    def cancel_network_connection(self, letter: str) -> bool:
        """Force-cancel ``<letter>:`` in this session and the persistent profile (WNetCancelConnection2W)."""
        try:
            import ctypes
            from ctypes import wintypes

            mpr = ctypes.WinDLL("mpr")
            mpr.WNetCancelConnection2W.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.BOOL]
            mpr.WNetCancelConnection2W.restype = wintypes.DWORD
            connect_update_profile = 0x1
            return mpr.WNetCancelConnection2W(f"{letter}:", connect_update_profile, True) == 0
        except Exception:
            return False

    def nfs_client_installed(self) -> bool:
        return Path(MOUNT_EXE).is_file()

    def nfs_client_mounts(self) -> set[str] | None:
        """
        Letters the Windows NFS client tracks (``mount.exe``), or None when unknown: not installed,
        timed out behind a wedged ``NfsRdr``, failed, or printed a table we do not recognize.
        """
        if not self.nfs_client_installed():
            return None
        result = self.run([MOUNT_EXE], timeout=QUICK_COMMAND_TIMEOUT_SECS, capture=True)
        if result is None:
            self.kill_processes("mount.exe")
            return None
        if result.returncode != 0:
            return None
        return parsing.parse_nfs_client_mounts(result.stdout or "")

    def nfs_client_table_text(self) -> str | None:
        """``mount.exe`` output as printed, for ``accli mount status``."""
        result = self.run([MOUNT_EXE], timeout=QUICK_COMMAND_TIMEOUT_SECS, capture=True)
        if result is None or result.returncode != 0:
            return None
        return result.stdout

    def logon_session_id(self) -> str | None:
        """
        The current token's logon session LUID (``TokenStatistics.AuthenticationId``) as 16 lower-case
        hex digits: the form redirectors embed in DOS device targets. None if it cannot be read.
        """
        try:
            import ctypes
            from ctypes import wintypes

            class LUID(ctypes.Structure):
                _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

            class TOKEN_STATISTICS(ctypes.Structure):
                _fields_ = [
                    ("TokenId", LUID),
                    ("AuthenticationId", LUID),
                    ("ExpirationTime", ctypes.c_longlong),
                    ("TokenType", ctypes.c_int),
                    ("ImpersonationLevel", ctypes.c_int),
                    ("DynamicCharged", wintypes.DWORD),
                    ("DynamicAvailable", wintypes.DWORD),
                    ("GroupCount", wintypes.DWORD),
                    ("PrivilegeCount", wintypes.DWORD),
                    ("ModifiedId", LUID),
                ]

            token_query, token_statistics = 0x0008, 10
            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.GetCurrentProcess.argtypes = []
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
            advapi32.OpenProcessToken.restype = wintypes.BOOL
            advapi32.GetTokenInformation.argtypes = [
                wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
            ]
            advapi32.GetTokenInformation.restype = wintypes.BOOL

            token = wintypes.HANDLE()
            if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), token_query, ctypes.byref(token)):
                return None
            try:
                stats = TOKEN_STATISTICS()
                returned = wintypes.DWORD()
                if not advapi32.GetTokenInformation(
                    token, token_statistics, ctypes.byref(stats), ctypes.sizeof(stats), ctypes.byref(returned)
                ):
                    return None
            finally:
                kernel32.CloseHandle(token)
            luid = stats.AuthenticationId
            return f"{luid.HighPart & 0xFFFFFFFF:08x}{luid.LowPart & 0xFFFFFFFF:08x}"
        except Exception:
            return None

    def path_exists(self, path: Path) -> bool:
        return path.exists()

    def list_dir(self, path: Path) -> list[str]:
        return [entry.name for entry in path.iterdir()]

    def stat(self, path: Path) -> os.stat_result:
        return path.stat()

    # ------------------------------------------------------------------ services & scheduled tasks

    def service_running(self, name: str) -> bool | None:
        """True/False from ``QueryServiceStatus``; None if the service cannot be queried."""
        try:
            import ctypes
            from ctypes import wintypes

            class SERVICE_STATUS(ctypes.Structure):
                _fields_ = [(f, wintypes.DWORD) for f in (
                    "dwServiceType", "dwCurrentState", "dwControlsAccepted", "dwWin32ExitCode",
                    "dwServiceSpecificExitCode", "dwCheckPoint", "dwWaitHint",
                )]

            advapi32 = self._service_api()
            advapi32.QueryServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
            advapi32.QueryServiceStatus.restype = wintypes.BOOL
            with self._open_service(advapi32, name, access=0x0004) as handle:  # SERVICE_QUERY_STATUS
                if not handle:
                    return None
                status = SERVICE_STATUS()
                if not advapi32.QueryServiceStatus(handle, ctypes.byref(status)):
                    return None
                return status.dwCurrentState == _SERVICE_RUNNING
        except Exception:
            return None

    def start_service(self, name: str) -> bool:
        """Ask the SCM to start ``name`` (needs rights the caller may not have)."""
        try:
            from ctypes import wintypes

            advapi32 = self._service_api()
            advapi32.StartServiceW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID]
            advapi32.StartServiceW.restype = wintypes.BOOL
            with self._open_service(advapi32, name, access=0x0010) as handle:  # SERVICE_START
                return bool(handle) and bool(advapi32.StartServiceW(handle, 0, None))
        except Exception:
            return False

    @staticmethod
    def _service_api():
        import ctypes
        from ctypes import wintypes

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        advapi32.OpenSCManagerW.restype = wintypes.HANDLE
        advapi32.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
        advapi32.OpenServiceW.restype = wintypes.HANDLE
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL
        return advapi32

    @staticmethod
    @contextlib.contextmanager
    def _open_service(advapi32, name: str, access: int) -> Iterator[int | None]:
        scm = advapi32.OpenSCManagerW(None, None, 0x0001)  # SC_MANAGER_CONNECT
        if not scm:
            yield None
            return
        try:
            service = advapi32.OpenServiceW(scm, name, access)
            try:
                yield service
            finally:
                if service:
                    advapi32.CloseServiceHandle(service)
        finally:
            advapi32.CloseServiceHandle(scm)

    def task_exists(self, name: str) -> bool:
        result = self.run(["schtasks", "/query", "/tn", name], timeout=QUICK_COMMAND_TIMEOUT_SECS)
        return result is not None and result.returncode == 0

    def run_task(self, name: str) -> bool:
        result = self.run(["schtasks", "/run", "/tn", name], timeout=QUICK_COMMAND_TIMEOUT_SECS)
        return result is not None and result.returncode == 0

    def end_task(self, name: str) -> None:
        self.run(["schtasks", "/end", "/tn", name], timeout=QUICK_COMMAND_TIMEOUT_SECS)

    def wait_task_idle(self, name: str, timeout: float, require_running_service: str | None = None) -> bool:
        """
        Wait in one PowerShell process until scheduled task ``name`` is not running (and, if given,
        ``require_running_service`` is running). Task and service states are compared as enums, so
        this works on every Windows display language.
        """
        service_check = (
            f"((Get-Service -Name {ps_quote(require_running_service)} -ErrorAction SilentlyContinue).Status -eq 'Running')"
            if require_running_service
            else "$true"
        )
        script = (
            f"$deadline = (Get-Date).AddSeconds({float(timeout)}); "
            "do { "
            f"$t = Get-ScheduledTask -TaskName {ps_quote(name)} -ErrorAction SilentlyContinue; "
            f"if (((-not $t) -or ($t.State -ne 'Running')) -and {service_check}) {{ exit 0 }}; "
            "Start-Sleep -Milliseconds 500 "
            "} while ((Get-Date) -lt $deadline); exit 1"
        )
        result = self.run_powershell(script, timeout=timeout + POWERSHELL_TIMEOUT_SECS, capture=False)
        return result is not None and result.returncode == 0

    # ------------------------------------------------------------------ network & privilege

    def tcp_port_open(self, host: str, port: int, timeout: float = 0.5) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False

    def is_admin(self) -> bool:
        try:
            import ctypes

            return ctypes.WinDLL("shell32").IsUserAnAdmin() != 0
        except Exception:
            return False

    # ------------------------------------------------------------------ registry

    def configure_nfs_drive_cache(self, letter: str) -> None:
        """
        Disable NfsRdr's per-drive lookup/readdir/attribute caches (HKCU) so renamed or recreated
        directories never serve stale NFS file handles.
        """
        try:
            import winreg

            base = f"{_NFS_PERSISTENT_KEY}\\{letter}"
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, base, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "NFSLookup", 0, winreg.REG_DWORD, 0)
                winreg.SetValueEx(k, "NFSReaddir", 0, winreg.REG_DWORD, 0)
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, f"{base}\\Cache", 0, winreg.KEY_SET_VALUE) as ck:
                winreg.SetValueEx(ck, "FileAttributeCache", 0, winreg.REG_DWORD, 0)
                winreg.SetValueEx(ck, "AttributeTimeDelta", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(ck, "RemoteWriteCache", 0, winreg.REG_DWORD, 0)
        except Exception:
            pass

    def mountpoints2_subkeys(self) -> list[str]:
        try:
            import winreg

            names: list[str] = []
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _MOUNTPOINTS2_KEY, 0, winreg.KEY_READ) as base:
                index = 0
                while True:
                    try:
                        names.append(winreg.EnumKey(base, index))
                    except OSError:
                        return names
                    index += 1
        except Exception:
            return []

    def set_mountpoints2_label(self, subkey: str, label: str) -> None:
        try:
            import winreg

            path = f"{_MOUNTPOINTS2_KEY}\\{subkey}"
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "_LabelFromReg", 0, winreg.REG_SZ, label)
        except Exception:
            pass

    def remove_mountpoints2_label(self, subkey: str) -> None:
        """Delete ``_LabelFromReg`` and then the subkey itself if it is left empty."""
        try:
            import winreg
        except Exception:
            return
        path = f"{_MOUNTPOINTS2_KEY}\\{subkey}"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, "_LabelFromReg")
        except Exception:
            pass
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)  # fails while values/subkeys remain
        except Exception:
            pass

    # ------------------------------------------------------------------ Explorer notifications

    def notify_drive_removed(self, letter: str) -> None:
        self._sh_change_notify(0x00000080, f"{letter}:\\")  # SHCNE_DRIVEREMOVED

    def notify_item_updated(self, path: str) -> None:
        self._sh_change_notify(0x00002000, path)  # SHCNE_UPDATEITEM

    @staticmethod
    def _sh_change_notify(event: int, path: str) -> None:
        try:
            import ctypes

            shell32 = ctypes.WinDLL("shell32")
            shell32.SHChangeNotify.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
            shell32.SHChangeNotify.restype = None
            shcnf_pathw_flushnowait = 0x0005 | 0x2000
            shell32.SHChangeNotify(event, shcnf_pathw_flushnowait, ctypes.c_wchar_p(path), None)
        except Exception:
            pass

    def broadcast_drive_change(self, letter: str, arrival: bool) -> None:
        """
        Tell already-open Explorer windows ('This PC', navigation pane) that a network drive came or
        went (``WM_DEVICECHANGE`` + ``SHCNE_UPDATEDIR`` on This PC), instead of waiting for a refresh.
        """
        try:
            import ctypes
            from ctypes import wintypes

            class DEV_BROADCAST_VOLUME(ctypes.Structure):
                _fields_ = [
                    ("dbcv_size", wintypes.DWORD),
                    ("dbcv_devicetype", wintypes.DWORD),
                    ("dbcv_reserved", wintypes.DWORD),
                    ("dbcv_unitmask", wintypes.DWORD),
                    ("dbcv_flags", wintypes.WORD),
                ]

            volume = DEV_BROADCAST_VOLUME(
                ctypes.sizeof(DEV_BROADCAST_VOLUME),
                0x00000002,  # DBT_DEVTYP_VOLUME
                0,
                1 << (ord(letter) - ord("A")),
                0x0002,  # DBTF_NET
            )
            result = ctypes.c_size_t(0)
            user32 = ctypes.WinDLL("user32")
            user32.SendMessageTimeoutW.argtypes = [
                ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_void_p,
                ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p,
            ]
            user32.SendMessageTimeoutW.restype = ctypes.c_ssize_t
            user32.SendMessageTimeoutW(
                0xFFFF,  # HWND_BROADCAST
                0x0219,  # WM_DEVICECHANGE
                0x8000 if arrival else 0x8004,  # DBT_DEVICEARRIVAL / DBT_DEVICEREMOVECOMPLETE
                ctypes.byref(volume),
                0x0002,  # SMTO_ABORTIFHUNG
                500,
                ctypes.byref(result),
            )
        except Exception:
            pass
        try:
            import ctypes

            shell32 = ctypes.WinDLL("shell32")
            ole32 = ctypes.WinDLL("ole32")
            shell32.SHGetSpecialFolderLocation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
            shell32.SHGetSpecialFolderLocation.restype = ctypes.c_long
            shell32.SHChangeNotify.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
            shell32.SHChangeNotify.restype = None
            ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
            ole32.CoTaskMemFree.restype = None
            pidl = ctypes.c_void_p()
            if shell32.SHGetSpecialFolderLocation(None, 0x0011, ctypes.byref(pidl)) == 0 and pidl:  # CSIDL_DRIVES
                try:
                    shell32.SHChangeNotify(0x00001000, 0x2000, pidl, None)  # SHCNE_UPDATEDIR, IDLIST|FLUSHNOWAIT
                finally:
                    ole32.CoTaskMemFree(pidl)
        except Exception:
            pass

    def event_exists(self, name: str) -> bool:
        """Whether a named event exists in this logon session (a watcher holds its stop event)."""
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
            kernel32.OpenEventW.restype = wintypes.HANDLE
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            handle = kernel32.OpenEventW(0x00100000, False, name)  # SYNCHRONIZE
            if not handle:
                # An elevated watcher's event exists but cannot be opened from a normal session.
                return ctypes.get_last_error() == _ERROR_ACCESS_DENIED
            kernel32.CloseHandle(handle)
            return True
        except Exception:
            return False

    def signal_event(self, name: str) -> bool:
        """Set an existing named event (cooperative shutdown of the watcher). False if absent."""
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32")
            kernel32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
            kernel32.OpenEventW.restype = wintypes.HANDLE
            kernel32.SetEvent.argtypes = [wintypes.HANDLE]
            kernel32.SetEvent.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            handle = kernel32.OpenEventW(0x0002, False, name)  # EVENT_MODIFY_STATE
            if not handle:
                return False
            try:
                return bool(kernel32.SetEvent(handle))
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False

    # ------------------------------------------------------------------ per-user state

    def user_state_dir(self) -> Path:
        """``~/.accli``: where per-user mount state and the watcher PID live."""
        return Path.home() / ".accli"


_system: WindowsSystem = WindowsSystem()


def get_system() -> WindowsSystem:
    return _system


@contextlib.contextmanager
def use_system(system: WindowsSystem) -> Iterator[WindowsSystem]:
    """Swap the operating-system boundary (tests use ``tests/fake_windows.FakeWindows``)."""
    global _system
    previous, _system = _system, system
    try:
        yield system
    finally:
        _system = previous
