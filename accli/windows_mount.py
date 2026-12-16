"""Windows Client for NFS mount, daemon lifecycle, helper scripts, and Explorer integration."""

from __future__ import annotations

import json
import locale
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Optional, Set, Tuple

import typer
from rich import print

from . import internal_certs

PROGRAM_DATA_DIR = Path("C:/ProgramData/accli")
_LEGACY_WINDOWS_NFS_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "localhost.")
_LOOPBACK_IPV4_RE = re.compile(
    r"^127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)$"
)
_MRXNFS_DOS_TARGET_RE = re.compile(r"^\\Device\\MRxNfs\\;([^\\]+)\\([^\\]+)\\!\\?$", re.IGNORECASE)
# Redirector DOS targets embed "<letter>:<16-hex logon session LUID>" (e.g. ";W:000000000009f07d").
_DOS_TARGET_SESSION_PREFIX_RE = re.compile(r"^([a-zA-Z]):([0-9a-fA-F]{16})$")
_MOUNTPOINTS2_SUBKEY_RE = re.compile(r"^##([^#]+)#!#?$", re.IGNORECASE)
_MOUNT_EXE_SEPARATOR_RE = re.compile(r"^\s*-{10,}\s*$")
_MOUNT_EXE_DRIVE_ROW_RE = re.compile(r"^\s*([a-zA-Z]):(?:\s|$)")
DDD_RAW_TARGET_PATH = 0x00000001
DDD_REMOVE_DEFINITION = 0x00000002
DDD_EXACT_MATCH_ON_REMOVE = 0x00000004
SHCNE_DRIVEREMOVED = 0x00000080
SHCNF_PATHW = 0x0005
SHCNF_FLUSHNOWAIT = 0x2000
# Align soft-mount RPC timeout above hf-mount's 30s read_fetch_timeout so Windows NfsRdr does
# not abandon and retry requests while a CAS fetch is still in flight (issue #52).
NFS_MOUNT_SOFT_TIMEOUT_SECS = 35
NFS_MOUNT_RETRIES = 1
# Keep mount.exe command timeout above the worst-case soft-mount RPC budget (timeout * (retries + 1)).
NFS_MOUNT_CMD_TIMEOUT_SECS = NFS_MOUNT_SOFT_TIMEOUT_SECS * (NFS_MOUNT_RETRIES + 1) + 5
NFS_PORTMAPPER_PORT = 111
NFS_PORTMAPPER_WAIT_SECS = 15.0
NFS_DRIVE_PROBE_TIMEOUT_SECS = 15.0
NFS_EMPTY_DRIVE_CONFIRM_PROBES = 2
CREATE_NO_WINDOW = 0x08000000


# ---------------------------------------------------------------- Drive discovery


def windows_nfs_loopback_host(mount_point: Any) -> str:
    """
    Compute the deterministic Windows loopback IP that hf-mount-nfs (>= v0.14.0) binds for
    a given mount_point: FNV-1a 32-bit of mount_point.lower() -> 127.{b}.{c}.{max(d, 2)}.
    Matches `src/nfs.rs` in hf-mount.
    """
    h = 0x811C9DC5
    for byte in str(mount_point).lower().encode("utf-8"):
        h = ((h ^ byte) * 0x01000193) & 0xFFFFFFFF
    b = h & 0xFF
    c = (h >> 8) & 0xFF
    d = max((h >> 16) & 0xFF, 2)
    return f"127.{b}.{c}.{d}"


def _normalize_windows_drive_letter(drive: str) -> Optional[str]:
    """Return a single uppercase ASCII drive letter (A-Z) or None if drive is not a drive letter."""
    letter = drive.strip().rstrip(":\\/").upper()
    if len(letter) == 1 and letter.isascii() and letter.isalpha():
        return letter
    return None


def _get_persistent_windows_network_drive(drive: str) -> Optional[Tuple[str, str]]:
    """
    Return (remote_path, provider_name) if HKCU\\Network\\<letter> exists for the drive letter,
    or None if no persistent network mapping is registered (or on non-Windows platforms).
    """
    letter = _normalize_windows_drive_letter(drive)
    if letter is None:
        return None
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"Network\\{letter}", 0, winreg.KEY_READ) as key:
            remote_path = ""
            provider_name = ""
            try:
                val, _ = winreg.QueryValueEx(key, "RemotePath")
                if isinstance(val, str):
                    remote_path = val
            except OSError:
                pass
            try:
                val, _ = winreg.QueryValueEx(key, "ProviderName")
                if isinstance(val, str):
                    provider_name = val
            except OSError:
                pass
            return remote_path, provider_name
    except OSError:
        return None
    except Exception:
        return None


def _is_loopback_nfs_host(host: str) -> bool:
    """Return True if host is an accli Windows loopback NFS host (legacy or 127.0.0.0/8)."""
    normalized = host.strip().lower()
    if normalized in _LEGACY_WINDOWS_NFS_LOOPBACK_HOSTS:
        return True
    return bool(_LOOPBACK_IPV4_RE.match(normalized))


def _is_persistent_loopback_nfs_drive(drive: str) -> bool:
    """Return True if HKCU\\Network\\<letter> is a persistent accli loopback NFS mapping."""
    info = _get_persistent_windows_network_drive(drive)
    if info is None:
        return False
    remote_path, provider_name = info
    if provider_name.strip().lower() != "nfs network":
        return False
    normalized_remote = remote_path.strip().rstrip("\\").lower()
    m = re.match(r"^\\\\([^\\]+)\\!$", normalized_remote)
    if not m:
        return False
    return _is_loopback_nfs_host(m.group(1))


def _cancel_windows_network_connection(drive: str) -> bool:
    """
    Force-cancel a Windows network drive mapping in both the current logon session and the
    persistent profile (HKCU\\Network\\<letter>) via Win32 WNetCancelConnection2W.
    Returns True if the call succeeded (NO_ERROR = 0).
    """
    letter = _normalize_windows_drive_letter(drive)
    if letter is None:
        return False
    try:
        import ctypes
        from ctypes import wintypes

        mpr = ctypes.windll.mpr
        mpr.WNetCancelConnection2W.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.BOOL]
        mpr.WNetCancelConnection2W.restype = wintypes.DWORD
        # CONNECT_UPDATE_PROFILE (0x1) removes persistent profile entry; fForce=True forces disconnect.
        rc = mpr.WNetCancelConnection2W(f"{letter}:", 0x1, True)
        return rc == 0
    except Exception:
        return False


def _remove_persistent_loopback_nfs_drive_key(drive: str) -> bool:
    """Remove a stale HKCU\\Network\\<letter> key if it belongs to a loopback NFS Network share."""
    letter = _normalize_windows_drive_letter(drive)
    if letter is None or not _is_persistent_loopback_nfs_drive(letter):
        return False
    try:
        import winreg

        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, f"Network\\{letter}")
        return True
    except Exception:
        return False


def _is_windows_logical_drive_present(drive: str) -> bool:
    """Non-blocking check if a Windows drive letter is active in Win32 GetLogicalDrives()."""
    import ctypes

    letter = _normalize_windows_drive_letter(drive)
    if letter is None:
        return os.path.exists(drive)
    try:
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        return bool(bitmask & (1 << (ord(letter) - ord("A"))))
    except Exception:
        return os.path.exists(f"{letter}:\\")


def _extract_loopback_mrxnfs_host(target: str) -> Optional[str]:
    """
    If a QueryDosDeviceW target is an accli loopback MRxNfs redirector path
    (e.g. ``\\Device\\MRxNfs\\;W:000000000009f07d\\127.0.0.1\\!``), return the
    normalized loopback host; otherwise return None.
    """
    m = _MRXNFS_DOS_TARGET_RE.match(target.strip())
    if not m:
        return None
    host = m.group(2).strip().lower()
    return host if _is_loopback_nfs_host(host) else None


def _get_current_logon_session_id() -> Optional[str]:
    """
    Return the current process token's logon session LUID (TokenStatistics.AuthenticationId) as
    16 lowercase hex digits, in the format Windows redirectors embed in DOS device targets.
    Returns None if it cannot be determined.
    """
    try:
        import ctypes
        from ctypes import wintypes

        class _LUID(ctypes.Structure):
            _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

        class _TOKEN_STATISTICS(ctypes.Structure):
            _fields_ = [
                ("TokenId", _LUID),
                ("AuthenticationId", _LUID),
                ("ExpirationTime", ctypes.c_longlong),
                ("TokenType", ctypes.c_int),
                ("ImpersonationLevel", ctypes.c_int),
                ("DynamicCharged", wintypes.DWORD),
                ("DynamicAvailable", wintypes.DWORD),
                ("GroupCount", wintypes.DWORD),
                ("PrivilegeCount", wintypes.DWORD),
                ("ModifiedId", _LUID),
            ]

        TOKEN_QUERY = 0x0008
        TOKEN_STATISTICS_CLASS = 10
        # Private DLL instances so argtypes do not leak into ctypes.windll shared by other callers.
        advapi32 = ctypes.WinDLL("advapi32")
        kernel32 = ctypes.WinDLL("kernel32")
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
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
            return None
        try:
            stats = _TOKEN_STATISTICS()
            returned = wintypes.DWORD()
            if not advapi32.GetTokenInformation(
                token, TOKEN_STATISTICS_CLASS, ctypes.byref(stats), ctypes.sizeof(stats), ctypes.byref(returned)
            ):
                return None
        finally:
            kernel32.CloseHandle(token)
        luid = stats.AuthenticationId
        return f"{luid.HighPart & 0xFFFFFFFF:08x}{luid.LowPart & 0xFFFFFFFF:08x}"
    except Exception:
        return None


def _is_dos_target_owned_by_current_session(drive: str, target: str) -> bool:
    """
    Return False if a redirector DOS target was created for another drive letter or another logon
    session (e.g. mirrored into the elevated token by EnableLinkedConnections, where NfsClnt in this
    session does not list the mount). Such targets are not ours to reclaim. Unknown formats or an
    undeterminable session LUID return True so the NfsClnt check still decides.
    """
    m = _MRXNFS_DOS_TARGET_RE.match(target.strip())
    if not m:
        return False
    prefix = _DOS_TARGET_SESSION_PREFIX_RE.match(m.group(1).strip())
    if not prefix:
        return True
    letter = _normalize_windows_drive_letter(drive)
    if letter is not None and prefix.group(1).upper() != letter:
        return False
    current = _get_current_logon_session_id()
    return current is None or prefix.group(2).lower() == current


def _query_dos_device_targets(drive: str) -> list[str]:
    """Return the DOS device target path(s) for a Windows drive letter via QueryDosDeviceW."""
    letter = _normalize_windows_drive_letter(drive)
    if letter is None:
        return []
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        kernel32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        kernel32.QueryDosDeviceW.restype = wintypes.DWORD
        buf = ctypes.create_unicode_buffer(4096)
        count = kernel32.QueryDosDeviceW(f"{letter}:", buf, len(buf))
        if not count:
            return []
        return [entry for entry in buf[:count].split("\x00") if entry]
    except Exception:
        return []


def _get_loopback_mrxnfs_dos_target(drive: str) -> Optional[str]:
    """Return the first accli loopback MRxNfs DOS device target owned by this logon session, or None."""
    for target in _query_dos_device_targets(drive):
        if _extract_loopback_mrxnfs_host(target) is not None and _is_dos_target_owned_by_current_session(drive, target):
            return target
    return None


def _get_active_nfsclnt_drive_letters() -> Optional[Set[str]]:
    """
    Query Windows Client for NFS (mount.exe) for currently tracked drive letters.
    Uses ``_run_cmd_with_hard_timeout`` so a wedged ``NfsRdr`` cannot hang the caller.
    Returns a set of uppercase drive letters only when the table header/separator is positively
    recognized; otherwise returns None (unknown) so live mounts are never misclassified as orphaned.
    """
    mount_exe = "C:\\Windows\\System32\\mount.exe"
    result = _run_cmd_with_hard_timeout([mount_exe], timeout=5, capture_output=True)
    if result is None:
        # Only a launched-but-wedged mount.exe needs killing; if Client for NFS is not installed
        # (mount.exe missing), do not taskkill unrelated net.exe/mount.exe processes.
        if os.path.isfile(mount_exe):
            cleanup_stuck_windows_mount_processes()
        return None
    if result.returncode != 0:
        return None

    saw_separator = False
    drives: Set[str] = set()
    for line in (result.stdout or "").splitlines():
        if not saw_separator:
            if _MOUNT_EXE_SEPARATOR_RE.match(line):
                saw_separator = True
            continue
        m = _MOUNT_EXE_DRIVE_ROW_RE.match(line)
        if m:
            drives.add(m.group(1).upper())
    if not saw_separator:
        return None
    return drives


def _remove_dos_device_target(drive: str, target: str) -> bool:
    """Remove an exact raw DOS device symlink definition in the user session via DefineDosDeviceW."""
    letter = _normalize_windows_drive_letter(drive)
    if letter is None or not target:
        return False
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        kernel32.DefineDosDeviceW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR]
        kernel32.DefineDosDeviceW.restype = wintypes.BOOL
        flags = DDD_RAW_TARGET_PATH | DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE
        return bool(kernel32.DefineDosDeviceW(flags, f"{letter}:", target))
    except Exception:
        return False


def _notify_windows_drive_removed(drive: str) -> None:
    """Broadcast SHChangeNotify(SHCNE_DRIVEREMOVED) so Explorer drops a removed drive letter."""
    letter = _normalize_windows_drive_letter(drive)
    if letter is None:
        return
    try:
        import ctypes

        shell32 = ctypes.windll.shell32
        shell32.SHChangeNotify.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
        shell32.SHChangeNotify.restype = None
        path_ptr = ctypes.c_wchar_p(f"{letter}:\\")
        shell32.SHChangeNotify(SHCNE_DRIVEREMOVED, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, path_ptr, None)
    except Exception:
        pass


def _cleanup_orphaned_loopback_nfs_dos_device(
    drive: str,
    active_nfs_drives: Optional[Set[str]] = None,
) -> bool:
    """
    If ``drive`` has a DOS device symlink pointing to an accli loopback ``\\Device\\MRxNfs\\...``
    share but NfsClnt no longer tracks a mount on that letter, remove the orphaned symlink in the
    user session (no admin rights required) and notify Explorer.
    """
    letter = _normalize_windows_drive_letter(drive)
    if letter is None:
        return False
    target = _get_loopback_mrxnfs_dos_target(letter)
    if target is None:
        return False
    if active_nfs_drives is None:
        active_nfs_drives = _get_active_nfsclnt_drive_letters()
    if active_nfs_drives is None or letter in active_nfs_drives:
        return False
    if not _remove_dos_device_target(letter, target):
        return False
    _notify_windows_drive_removed(letter)
    host = _extract_loopback_mrxnfs_host(target)
    if host:
        _clear_windows_explorer_loopback_mountpoint_labels(hosts=(host,))
    return True


def _cleanup_all_orphaned_loopback_nfs_dos_devices() -> list[str]:
    """
    Scan active Windows logical drive letters for orphaned accli loopback MRxNfs DOS symlinks
    (present in QueryDosDeviceW but absent from NfsClnt) and remove them.
    Returns the list of reclaimed drive letters (e.g. ``["W:", "X:"]``).
    """
    candidates: list[tuple[str, str]] = []
    for code in range(ord("A"), ord("Z") + 1):
        letter = chr(code)
        if not _is_windows_logical_drive_present(letter):
            continue
        target = _get_loopback_mrxnfs_dos_target(letter)
        if target is not None:
            candidates.append((letter, target))
    if not candidates:
        return []

    active_nfs_drives = _get_active_nfsclnt_drive_letters()
    if active_nfs_drives is None:
        return []

    reclaimed: list[str] = []
    for letter, target in candidates:
        if letter in active_nfs_drives:
            continue
        if _remove_dos_device_target(letter, target):
            _notify_windows_drive_removed(letter)
            host = _extract_loopback_mrxnfs_host(target)
            if host:
                _clear_windows_explorer_loopback_mountpoint_labels(hosts=(host,))
            reclaimed.append(f"{letter}:")
    return reclaimed


def _is_stale_disconnected_loopback_nfs_drive(drive: str) -> bool:
    """Return True if drive is only a disconnected/Unavailable persistent accli loopback NFS entry."""
    return not _is_windows_logical_drive_present(drive) and _is_persistent_loopback_nfs_drive(drive)


def _cleanup_loopback_nfs_drive_mapping(drive: str) -> None:
    """
    Best-effort cleanup of a stale accli loopback NFS mapping.
    Uses Win32 WNetCancelConnection2W (CONNECT_UPDATE_PROFILE | force) whenever the persistent
    entry belongs to accli's loopback NFS share — even if the letter still appears in
    GetLogicalDrives() — and falls back to deleting the registry key only when no active
    logical drive remains.
    """
    if not _is_persistent_loopback_nfs_drive(drive):
        return
    _cancel_windows_network_connection(drive)
    if _is_stale_disconnected_loopback_nfs_drive(drive):
        _remove_persistent_loopback_nfs_drive_key(drive)


def is_windows_drive_mapped(drive: str) -> bool:
    """
    Non-blocking check if a Windows drive letter is currently mapped, including disconnected/
    Unavailable persistent network mappings stored in HKCU\\Network\\<letter>.
    """
    if _is_windows_logical_drive_present(drive):
        return True
    return _get_persistent_windows_network_drive(drive) is not None


def _is_drive_in_use_for_start(drive: str) -> bool:
    """
    Return True if a drive letter is occupied by an active drive or a non-accli persistent
    mapping. Disconnected persistent accli loopback NFS entries are reclaimable.
    """
    return is_windows_drive_mapped(drive) and not _is_stale_disconnected_loopback_nfs_drive(drive)


def find_available_windows_drive(preferred: str) -> str:
    """Finds an available Windows drive letter, starting with preferred, then checking others."""
    preferred = preferred.upper()
    if not _is_drive_in_use_for_start(preferred):
        return f"{preferred}:"

    # Search order: subsequent letters first, then previous descending to D
    search_order = ["X", "Y", "Z"] + [chr(x) for x in range(ord("V"), ord("D") - 1, -1)]
    for letter in search_order:
        if not _is_drive_in_use_for_start(letter):
            return f"{letter}:"

    raise RuntimeError("No available Windows drive letters found.")


# ---------------------------------------------------------------- Background watcher


def start_nfs_watcher(mount_point: str, interval: int) -> None:
    """Starts a lightweight background watcher in the user session that notifies Explorer when remote changes occur."""
    watcher_script = Path(__file__).parent / "nfs_watcher.py"
    if not watcher_script.is_file():
        return

    # Locate Python interpreter (prefer pythonw to run completely windowless if available)
    py_exec = sys.executable
    pythonw = Path(py_exec).parent / "pythonw.exe"
    executable = str(pythonw) if pythonw.is_file() else py_exec

    try:
        # DETACHED_PROCESS (0x00000008) | CREATE_NEW_PROCESS_GROUP (0x00000200) | CREATE_NO_WINDOW (0x08000000)
        creationflags = 0x08000008 | 0x00000200
        proc = subprocess.Popen(
            [executable, str(watcher_script), str(mount_point), str(interval)],
            creationflags=creationflags,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        pid_file = Path.home() / ".accli" / "nfs_watcher.pid"
        try:
            pid_file.parent.mkdir(parents=True, exist_ok=True)
            pid_file.write_text(str(proc.pid), encoding="utf-8")
        except Exception:
            pass
    except Exception:
        pass


def stop_nfs_watcher(mount_point: str) -> None:
    """Signals and stops any active background NFS watcher process."""
    import ctypes

    kernel32 = ctypes.windll.kernel32

    # 1. Graceful cooperative shutdown via Windows Named Event
    try:
        kernel32.OpenEventW.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_wchar_p]
        kernel32.OpenEventW.restype = ctypes.c_void_p
        kernel32.SetEvent.argtypes = [ctypes.c_void_p]
        kernel32.SetEvent.restype = ctypes.c_bool
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool
        event_modify_state = 0x0002
        drive = Path(mount_point).drive.upper().rstrip(":")
        tag = drive if drive else "DEFAULT"
        evt_name = f"Local\\accli_watcher_{tag}_stop"
        h_evt = kernel32.OpenEventW(event_modify_state, False, evt_name)
        if h_evt:
            kernel32.SetEvent(h_evt)
            kernel32.CloseHandle(h_evt)
            time.sleep(0.1)
    except Exception:
        pass

    # 2. Clean up user-scoped PID file
    pid_file = Path.home() / ".accli" / "nfs_watcher.pid"
    if pid_file.is_file():
        try:
            pid_str = pid_file.read_text(encoding="utf-8").strip()
            if pid_str and pid_str != str(os.getpid()):
                subprocess.run(["taskkill", "/F", "/PID", pid_str], capture_output=True)
        except Exception:
            pass
        try:
            pid_file.unlink()
        except Exception:
            pass


# ---------------------------------------------------------------- Process, RDP & daemon helpers


def _decode_console_output(data: bytes) -> str:
    """Decode console tool output using the Windows OEM code page (fallback: locale, then UTF-8)."""
    encoding = "oem" if os.name == "nt" else (locale.getpreferredencoding(False) or "utf-8")
    try:
        return data.decode(encoding, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def _run_cmd_with_hard_timeout(
    cmd: list[str],
    timeout: float,
    capture_output: bool = False,
) -> Optional[subprocess.CompletedProcess]:
    """
    Run a Windows unmount/network command with a hard wall-clock timeout that never blocks in
    ``Popen.communicate()`` or ``Popen.__exit__()`` if the child is stuck in unkillable kernel
    ``NfsRdr`` I/O. When ``capture_output=True``, stdout/stderr are redirected to anonymous
    delete-on-close temporary files (no pipes), so output is preserved without pipe-drain deadlocks
    and the files are removed by the OS once the (possibly still wedged) child releases its handles.
    Returns ``CompletedProcess`` on completion, or ``None`` on timeout/error.
    """
    out_file = None
    err_file = None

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
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=out_file if capture_output else subprocess.DEVNULL,
            stderr=err_file if capture_output else subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
    except Exception:
        _close_files()
        return None

    try:
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            return None
        except BaseException:
            # e.g. KeyboardInterrupt: do not leave the child running behind us.
            try:
                proc.kill()
            except Exception:
                pass
            raise

        def _read(f) -> str:
            if f is None:
                return ""
            try:
                f.seek(0)
                return _decode_console_output(f.read())
            except Exception:
                return ""

        stdout_text = _read(out_file)
        stderr_text = _read(err_file)
        return subprocess.CompletedProcess(args=cmd, returncode=rc, stdout=stdout_text, stderr=stderr_text)
    finally:
        _close_files()


def cleanup_stuck_windows_mount_processes() -> None:
    """Terminate any orphaned mount.exe / umount.exe / net.exe instances that block Windows NFS client."""
    try:
        subprocess.run(["taskkill", "/f", "/im", "mount.exe"], capture_output=True)
    except Exception:
        pass
    try:
        subprocess.run(["taskkill", "/f", "/im", "umount.exe"], capture_output=True)
        subprocess.run(["taskkill", "/f", "/im", "net.exe"], capture_output=True)
    except Exception:
        pass


def cleanup_stale_rdp_namespace_entries() -> None:
    """
    Remove disconnected/stale RDP redirected drive entries (\\\\tsclient\\<drive>) from the user's
    Explorer MyComputer Namespace registry key.
    When Windows Client for NFS (NfsClnt) is active, any dead \\\\tsclient\\<drive> shortcut in
    'This PC' fails in RDPNP and falls through Windows MUP to NfsClnt, which attempts to resolve
    'tsclient' via DNS/NetBIOS/RPC and freezes new Explorer 'This PC' views for 21+ seconds.
    """
    ps_script = (
        "$activeShares = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)\n"
        "net use 2>$null | ForEach-Object {\n"
        "    if ($_ -match '(\\\\\\\\tsclient\\\\[a-zA-Z0-9_$]+)') {\n"
        "        [void]$activeShares.Add($matches[1])\n"
        "    }\n"
        "}\n"
        "Get-ChildItem 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SessionInfo\\*\\MyComputer\\Namespace\\*' -ErrorAction SilentlyContinue | ForEach-Object {\n"
        "    $clsid = $_.PSChildName\n"
        "    $bag = Get-ItemProperty \"HKCU:\\Software\\Classes\\CLSID\\$clsid\\Instance\\InitPropertyBag\" -ErrorAction SilentlyContinue\n"
        "    if ($bag -and $bag.Target -and $bag.Target -match '^\\\\\\\\tsclient\\\\') {\n"
        "        if (-not $activeShares.Contains($bag.Target)) {\n"
        "            Remove-Item -LiteralPath $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    try:
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
    except Exception:
        pass


def is_nfs_daemon_running() -> bool:
    """Check if hf-mount-nfs.exe is currently running."""
    try:
        res = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq hf-mount-nfs.exe"],
            capture_output=True,
            text=True,
            errors="replace",
        )
        return res.stdout is not None and "hf-mount-nfs.exe" in res.stdout
    except Exception:
        return False


def is_nfs_kernel_driver_active() -> bool:
    """Check if the Windows Client for NFS kernel redirector driver (NfsRdr) is loaded and running."""
    if not shutil.which("mount.exe") and not os.path.isfile("C:\\Windows\\System32\\mount.exe"):
        return False
    try:
        res = subprocess.run(["sc.exe", "query", "NfsRdr"], capture_output=True, text=True, errors="replace")
        if res.stdout and "RUNNING" in res.stdout:
            return True
        # If stopped, try to start it
        subprocess.run(["sc.exe", "start", "NfsRdr"], capture_output=True)
        check = subprocess.run(["sc.exe", "query", "NfsRdr"], capture_output=True, text=True, errors="replace")
        return check.stdout is not None and "RUNNING" in check.stdout
    except Exception:
        return False


def is_tcp_port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    """Return True if a TCP connection to (host, port) succeeds immediately."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_for_nfs_portmapper(host: str, port: int, timeout: float) -> bool:
    """Poll until the NFS daemon's portmapper is accepting TCP connections and is stable."""
    start = time.time()
    consecutive_success = 0
    while time.time() - start < timeout:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                consecutive_success += 1
                if consecutive_success >= 2:
                    time.sleep(1.0)
                    return True
        except OSError:
            consecutive_success = 0
            time.sleep(0.3)
    return False


def ensure_nfs_daemon_stable(timeout: float, host: str) -> bool:
    """
    Ensure the NFS daemon starts and survives any delayed UMNT packet flushed by Windows NFS client.
    If the daemon exits due to UMNT, re-triggers the Task Scheduler task to start a fresh daemon.
    """
    for _attempt in range(3):
        if not wait_for_nfs_portmapper(host, NFS_PORTMAPPER_PORT, timeout):
            return False

        # Windows NFS client kernel redirector flushes delayed UMNT within 7-8 seconds of portmapper binding
        exited = False
        for _ in range(16):
            time.sleep(0.5)
            if not is_nfs_daemon_running():
                exited = True
                break

        if not exited:
            return True

        # Daemon consumed the queued UMNT packet and terminated cleanly. Re-trigger task.
        time.sleep(1.0)
        subprocess.run(["schtasks", "/run", "/tn", "accli-mount-nfs"], capture_output=True)

    return wait_for_nfs_portmapper(host, NFS_PORTMAPPER_PORT, timeout)


def wait_for_nfs_umount_idle(max_polls: int = 10, poll_interval: float = 0.5) -> None:
    """Wait until accli-umount-nfs is not running and the NfsClnt service reports RUNNING."""
    for _ in range(max_polls):
        umount_check = subprocess.run(
            ["schtasks", "/query", "/tn", "accli-umount-nfs"],
            capture_output=True,
            text=True,
            errors="replace",
        )
        clnt_check = subprocess.run(
            ["sc.exe", "query", "NfsClnt"],
            capture_output=True,
            text=True,
            errors="replace",
        )
        umount_idle = not umount_check.stdout or "Running" not in umount_check.stdout
        clnt_running = bool(clnt_check.stdout and "RUNNING" in clnt_check.stdout)
        if umount_idle and clnt_running:
            break
        time.sleep(poll_interval)


# ---------------------------------------------------------------- Diagnostics & helper scripts


def read_windows_log_text(log_path: Path) -> str:
    """Read a Windows log file that may be UTF-16LE (PowerShell 5.1 redirection) or UTF-8."""
    raw = log_path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if b"\x00" in raw[:64]:
        return raw.decode("utf-16-le", errors="replace").lstrip("\ufeff")
    return raw.decode("utf-8-sig", errors="replace")


def print_windows_mount_logs(max_lines: int = 15, config_dir: Path = PROGRAM_DATA_DIR) -> None:
    """Print recent lines from ProgramData mount logs to help diagnose Windows mount failures."""
    for log_name in ("mount_err.log", "mount.log"):
        log_path = config_dir / log_name
        try:
            if log_path.is_file():
                lines = read_windows_log_text(log_path).splitlines()
                tail = [line for line in lines[-max_lines:] if line.strip()]
                if tail:
                    print(f"[yellow]Recent {log_path}:[/yellow]")
                    print(f"[dim]{chr(10).join(tail)}[/dim]")
        except Exception:
            pass


def locate_setup_nfs_script() -> Optional[Path]:
    """Locate the static setup-nfs.ps1 script shipped with accli."""
    script_dir = Path(__file__).parent
    candidates = []
    if hasattr(sys, "_MEIPASS"):
        candidates.append(Path(sys._MEIPASS) / "setup-nfs.ps1")
    candidates.extend([script_dir / "setup-nfs.ps1", (script_dir / ".." / "accli" / "setup-nfs.ps1").resolve()])
    for path in candidates:
        if path.is_file():
            return path
    return None


def extract_helper_scripts_from_setup(setup_script_path: Path) -> Tuple[Optional[str], Optional[str]]:
    """
    Extract the run-mount-helper.ps1 and run-umount-helper.ps1 templates directly from setup-nfs.ps1
    so setup-nfs.ps1 remains the single source of truth.
    """
    content = setup_script_path.read_text(encoding="utf-8")

    def _extract(var_name: str) -> Optional[str]:
        match = re.search(rf"\${var_name}\s*=\s*@'\r?\n(.*?)\r?\n'@", content, re.DOTALL)
        if not match:
            return None
        return match.group(1).replace("\r\n", "\n") + "\n"

    return _extract("helperScript"), _extract("helperUmountScript")


def sync_windows_nfs_helper_scripts(config_dir: Path = PROGRAM_DATA_DIR) -> None:
    """
    Keep ProgramData run-mount-helper.ps1 and run-umount-helper.ps1 up-to-date with setup-nfs.ps1
    without requiring a UAC prompt (ProgramData/accli grants Modify to Authenticated Users).
    """
    setup_path = locate_setup_nfs_script()
    if setup_path is None:
        return
    try:
        mount_template, umount_template = extract_helper_scripts_from_setup(setup_path)
    except Exception:
        return

    for filename, template in (
        ("run-mount-helper.ps1", mount_template),
        ("run-umount-helper.ps1", umount_template),
    ):
        if not template:
            continue
        helper_path = config_dir / filename
        try:
            if helper_path.is_file():
                existing = helper_path.read_text(encoding="utf-8-sig", errors="ignore").replace("\r\n", "\n")
                if existing != template:
                    helper_path.write_text(template, encoding="utf-8")
        except Exception:
            pass


# ---------------------------------------------------------------- Registry & Explorer label


def configure_windows_nfs_drive_cache(drive_str: str) -> None:
    """
    Configure per-drive Windows Client for NFS registry settings in HKCU before mounting.
    Disables NfsRdr per-drive lookup/readdir/attribute caching so renamed or recreated
    directories do not serve stale NFS filehandles from the Windows kernel redirector cache.
    """
    letter = drive_str.strip().rstrip(":\\/").upper()
    if len(letter) != 1 or not letter.isalpha():
        return
    try:
        import winreg

        base_key_path = f"Software\\Microsoft\\ClientForNFS\\CurrentVersion\\Persistent\\{letter}"
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, base_key_path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "NFSLookup", 0, winreg.REG_DWORD, 0)
            winreg.SetValueEx(k, "NFSReaddir", 0, winreg.REG_DWORD, 0)
        cache_key_path = f"{base_key_path}\\Cache"
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, cache_key_path, 0, winreg.KEY_SET_VALUE) as ck:
            winreg.SetValueEx(ck, "FileAttributeCache", 0, winreg.REG_DWORD, 0)
            winreg.SetValueEx(ck, "AttributeTimeDelta", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(ck, "RemoteWriteCache", 0, winreg.REG_DWORD, 0)
    except Exception:
        pass


def _broadcast_windows_drive_change(drive_root: str, arrival: bool = True) -> None:
    """
    Notify already-open Windows Explorer windows ('This PC' and the navigation pane)
    immediately when a network drive is added or removed, instead of waiting for Explorer's
    background refresh.
    """
    letter = drive_root.strip().rstrip(":\\/").upper()
    if len(letter) != 1 or not letter.isalpha():
        return
    try:
        import ctypes
        from ctypes import wintypes

        class _DEV_BROADCAST_VOLUME(ctypes.Structure):
            _fields_ = [
                ("dbcv_size", wintypes.DWORD),
                ("dbcv_devicetype", wintypes.DWORD),
                ("dbcv_reserved", wintypes.DWORD),
                ("dbcv_unitmask", wintypes.DWORD),
                ("dbcv_flags", wintypes.WORD),
            ]

        vol = _DEV_BROADCAST_VOLUME(
            ctypes.sizeof(_DEV_BROADCAST_VOLUME),
            0x00000002,  # DBT_DEVTYP_VOLUME
            0,
            1 << (ord(letter) - ord("A")),
            0x0002,  # DBTF_NET
        )
        result = ctypes.c_size_t(0)
        user32 = ctypes.windll.user32
        user32.SendMessageTimeoutW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_uint,
            ctypes.c_void_p,
        ]
        user32.SendMessageTimeoutW.restype = ctypes.c_ssize_t
        user32.SendMessageTimeoutW(
            0xFFFF,  # HWND_BROADCAST
            0x0219,  # WM_DEVICECHANGE
            0x8000 if arrival else 0x8004,  # DBT_DEVICEARRIVAL / DBT_DEVICEREMOVECOMPLETE
            ctypes.byref(vol),
            0x0002,  # SMTO_ABORTIFHUNG
            500,
            ctypes.byref(result),
        )
    except Exception:
        pass
    try:
        import ctypes

        shell32 = ctypes.windll.shell32
        ole32 = ctypes.windll.ole32
        shell32.SHGetSpecialFolderLocation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
        shell32.SHGetSpecialFolderLocation.restype = ctypes.c_long
        shell32.SHChangeNotify.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
        shell32.SHChangeNotify.restype = None
        ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        ole32.CoTaskMemFree.restype = None

        pidl = ctypes.c_void_p()
        # CSIDL_DRIVES (0x0011) = 'This PC'
        if shell32.SHGetSpecialFolderLocation(None, 0x0011, ctypes.byref(pidl)) == 0 and pidl:
            try:
                # SHCNE_UPDATEDIR (0x00001000), SHCNF_IDLIST | SHCNF_FLUSHNOWAIT (0x2000)
                shell32.SHChangeNotify(0x00001000, 0x2000, pidl, None)
            finally:
                ole32.CoTaskMemFree(pidl)
    except Exception:
        pass


def configure_windows_explorer_drive_label(
    drive_root: str,
    label: str = "",
    host: str = "127.0.0.1",
    notify: bool = True,
) -> None:
    r"""
    Set the Windows Explorer MountPoints2 label for \\<host>\!, update the live Windows Shell
    display name, and broadcast shell/device notifications so Explorer immediately displays the
    project/share name instead of a generic 'Network Drive (W:)', including in already-open windows.
    """
    drive_root = str(drive_root).rstrip("\\/") + "\\"
    display_label = f"Accelerator ({label})" if label else "Accelerator"
    try:
        import winreg

        for subkey in (f"##{host}#!", f"##{host}#!#"):
            key_path = f"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\{subkey}"
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "_LabelFromReg", 0, winreg.REG_SZ, display_label)
    except Exception:
        pass

    if not notify:
        return

    if os.path.exists(drive_root):
        try:
            escaped_root = drive_root.replace("'", "''")
            escaped_label = display_label.replace("'", "''")
            ps_cmd = (
                "$sh = New-Object -ComObject Shell.Application; "
                f"$ns = $sh.NameSpace('{escaped_root}'); "
                f"if ($ns -and $ns.Self) {{ $ns.Self.Name = '{escaped_label}' }}"
            )
            subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
        except Exception:
            pass

    try:
        import ctypes

        shell32 = ctypes.windll.shell32
        shell32.SHChangeNotify.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
        shell32.SHChangeNotify.restype = None
        # SHCNE_UPDATEITEM (0x00002000), SHCNF_PATHW | SHCNF_FLUSHNOWAIT (0x2005)
        path_ptr = ctypes.c_wchar_p(drive_root)
        shell32.SHChangeNotify(0x00002000, 0x2005, path_ptr, None)
    except Exception:
        pass
    _broadcast_windows_drive_change(drive_root, arrival=True)


def _clear_windows_explorer_loopback_mountpoint_labels(hosts: Optional[Iterable[str]] = None) -> None:
    """
    Clear stale ``_LabelFromReg`` values (and empty subkeys) under
    ``HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2``
    for accli loopback NFS shares (``##<loopback-host>#!`` and ``##<loopback-host>#!#``).
    """
    base_path = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2"
    try:
        import winreg
    except Exception:
        return

    subkeys_to_clear: list[str] = []
    if hosts is not None:
        for host in hosts:
            if _is_loopback_nfs_host(host):
                subkeys_to_clear.extend((f"##{host}#!", f"##{host}#!#"))
    else:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base_path, 0, winreg.KEY_READ) as base_key:
                idx = 0
                while True:
                    try:
                        subkey = winreg.EnumKey(base_key, idx)
                    except OSError:
                        break
                    idx += 1
                    m = _MOUNTPOINTS2_SUBKEY_RE.match(subkey)
                    if m and _is_loopback_nfs_host(m.group(1)):
                        subkeys_to_clear.append(subkey)
        except Exception:
            return

    for subkey in dict.fromkeys(subkeys_to_clear):
        full_path = f"{base_path}\\{subkey}"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, full_path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, "_LabelFromReg")
        except Exception:
            pass
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, full_path)
        except Exception:
            pass


# ---------------------------------------------------------------- Drive mapping & readiness probe


_STALE_HANDLE_HINT = "stale Windows NFS handle"


def probe_mounted_windows_drive(
    drive_root: str,
    timeout_secs: float = NFS_DRIVE_PROBE_TIMEOUT_SECS,
    poll_interval: float = 0.5,
) -> Tuple[bool, str]:
    """
    Verify that a newly mapped Windows NFS drive is accessible in the user session.

    Non-empty roots succeed immediately. A consistently accessible empty root (e.g. an empty
    project) is accepted after NFS_EMPTY_DRIVE_CONFIRM_PROBES clean probes while the daemon is
    alive. hf-mount >= v0.14.0 (`src/nfs.rs:fh_to_id`) always resolves the root inode regardless
    of server generation and embeds paths in 64-byte handles, so root READDIR does not hit
    NFS3ERR_STALE across daemon restarts. If WinError 6 / errno 9 still occurs unexpectedly,
    fail fast with an actionable message instead of polling for the full timeout.
    Returns (is_ready, last_error_detail).
    """
    empty_ok_count = 0
    last_probe_err = "drive path not visible in user session"
    deadline = time.monotonic() + timeout_secs

    for _ in range(max(1, int(timeout_secs / poll_interval))):
        try:
            if os.path.exists(drive_root):
                entries = os.listdir(drive_root)
                if len(entries) > 0:
                    return True, ""
                os.stat(drive_root)
                if is_nfs_daemon_running():
                    empty_ok_count += 1
                    last_probe_err = "drive directory was empty"
                    if empty_ok_count >= NFS_EMPTY_DRIVE_CONFIRM_PROBES:
                        return True, ""
                else:
                    empty_ok_count = 0
                    last_probe_err = "NFS daemon stopped while probing drive"
            else:
                empty_ok_count = 0
                last_probe_err = "drive path not visible in user session"
        except OSError as exc:
            if getattr(exc, "winerror", None) == 6 or exc.errno == 9:
                return False, (
                    f"{exc} ({_STALE_HANDLE_HINT}; close Explorer windows using {drive_root} or restart Windows)"
                )
            empty_ok_count = 0
            last_probe_err = str(exc)

        if time.monotonic() >= deadline:
            break
        time.sleep(poll_interval)

    return False, last_probe_err


def map_windows_network_drive(
    mount_point_abs,
    max_attempts: int,
    label: str = "",
    use_scheduled_task: bool = True,
) -> Tuple[bool, str]:
    """
    Attempt to map the NFS share to the requested drive letter using mount.exe.
    Uses hf-mount's deterministic per-mount loopback IP (FNV-1a) and soft mount options.
    """
    cleanup_stale_rdp_namespace_entries()
    target_str = str(mount_point_abs).rstrip("\\/")
    if re.match(r"^[a-zA-Z]$", target_str):
        target_str += ":"
    configure_windows_nfs_drive_cache(target_str)

    nfs_host = windows_nfs_loopback_host(target_str)
    unc_share = f"\\\\{nfs_host}\\!"
    drive_root = target_str + "\\"
    mount_cmd = [
        "C:\\Windows\\System32\\mount.exe",
        "-o", "mtype=soft",
        "-o", f"timeout={NFS_MOUNT_SOFT_TIMEOUT_SECS}",
        "-o", f"retry={NFS_MOUNT_RETRIES}",
        "-o", "rsize=32",
        "-o", "wsize=32",
        "-o", "anon",
        "-o", "nolock",
        unc_share,
        target_str,
    ]
    last_err = ""

    for attempt in range(max_attempts):
        print(f"[cyan]Mapping network drive [white]{target_str}[/white] ({unc_share})...[/cyan]")
        configure_windows_explorer_drive_label(drive_root, label, host=nfs_host, notify=False)
        cleanup_stuck_windows_mount_processes()
        if use_scheduled_task:
            wait_for_nfs_umount_idle(max_polls=10)

        # Ensure daemon is running and portmapper is accepting connections before invoking mount.exe
        if not is_nfs_daemon_running():
            if not use_scheduled_task:
                return False, "NFS daemon exited unexpectedly before drive mapping completed"
            subprocess.run(["schtasks", "/run", "/tn", "accli-mount-nfs"], capture_output=True)
            wait_for_nfs_portmapper(nfs_host, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS)
        elif not is_tcp_port_open(nfs_host, NFS_PORTMAPPER_PORT):
            wait_for_nfs_portmapper(nfs_host, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS)

        try:
            res = subprocess.run(
                mount_cmd,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=NFS_MOUNT_CMD_TIMEOUT_SECS,
            )
            if res.returncode == 0:
                drive_ready, probe_err = probe_mounted_windows_drive(drive_root)
                if drive_ready:
                    configure_windows_explorer_drive_label(drive_root, label, host=nfs_host)
                    return True, (res.stdout or "").strip()

                last_err = f"mount.exe reported success but drive {drive_root} was not accessible ({probe_err})"
                if _STALE_HANDLE_HINT in probe_err:
                    subprocess.run(["net", "use", target_str, "/delete", "/y"], capture_output=True)
                    return False, last_err
                # Clean up the stale mount connection and reset NfsClnt (only when using Task Scheduler)
                subprocess.run(["net", "use", target_str, "/delete", "/y"], capture_output=True)
                if use_scheduled_task:
                    umount_run = subprocess.run(["schtasks", "/run", "/tn", "accli-umount-nfs"], capture_output=True)
                    if umount_run.returncode == 0:
                        wait_for_nfs_umount_idle(max_polls=16)
            else:
                last_err = (res.stderr or res.stdout or "").strip()
                if "85" in last_err or "already in use" in last_err.lower():
                    # Release stale network drive letter without unmounting the daemon UNC path.
                    # `net use /delete` can report success while leaving an Unavailable NFS entry
                    # behind in HKCU\Network\<letter>, so fall back to `umount.exe -f` and
                    # WNetCancelConnection2 / registry cleanup if needed.
                    try:
                        subprocess.run(["net", "use", target_str, "/delete", "/y"], capture_output=True, timeout=5)
                    except subprocess.TimeoutExpired:
                        cleanup_stuck_windows_mount_processes()
                    if is_windows_drive_mapped(target_str):
                        try:
                            subprocess.run(
                                ["C:\\Windows\\System32\\umount.exe", "-f", target_str],
                                capture_output=True,
                                timeout=10,
                            )
                        except subprocess.TimeoutExpired:
                            cleanup_stuck_windows_mount_processes()
                    _cleanup_loopback_nfs_drive_mapping(target_str)
                    time.sleep(1.0)
        except subprocess.TimeoutExpired:
            last_err = "mount.exe command timed out"
            cleanup_stuck_windows_mount_processes()
        except Exception as e:
            last_err = str(e)

        if attempt + 1 < max_attempts:
            if not is_nfs_daemon_running():
                if not use_scheduled_task:
                    return False, f"{last_err} (NFS daemon is no longer running)"
                subprocess.run(["schtasks", "/run", "/tn", "accli-mount-nfs"], capture_output=True)
            wait_for_nfs_portmapper(nfs_host, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS)
            time.sleep(1.0 + ((attempt + 1) * 0.5))

    return False, last_err


# ---------------------------------------------------------------- Windows privilege, config & staging


def is_windows_admin() -> bool:
    """Return True if the current process is running with Windows Administrator privileges."""
    try:
        import ctypes

        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def has_scheduled_task(task_name: str) -> bool:
    """Return True if a Windows Scheduled Task with the given name is registered."""
    try:
        res = subprocess.run(
            ["schtasks", "/query", "/tn", task_name],
            capture_output=True,
            text=True,
            errors="replace",
        )
        return res.returncode == 0
    except Exception:
        return False


def load_windows_mount_config(config_dir: Path = PROGRAM_DATA_DIR) -> Optional[Dict[str, Any]]:
    """Read and parse ProgramData mount_config.json, returning None if missing or invalid."""
    config_file = config_dir / "mount_config.json"
    if not config_file.is_file():
        return None
    try:
        data = json.loads(config_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def stage_windows_mount_binaries(hf_mount_bin: Path, config_dir: Path = PROGRAM_DATA_DIR) -> Path:
    """
    Stage hf-mount-nfs.exe and MSVC runtime DLLs into ProgramData so the SYSTEM scheduled task
    can execute them without being blocked by user-profile execution policies.
    """
    target_bin = config_dir / "hf-mount-nfs.exe"
    try:
        src_stat = hf_mount_bin.stat()
        needs_copy = (
            not target_bin.is_file()
            or target_bin.stat().st_size != src_stat.st_size
            or int(target_bin.stat().st_mtime) != int(src_stat.st_mtime)
        )
        if needs_copy:
            shutil.copy2(hf_mount_bin, target_bin)

        base_prefix = Path(sys.base_exec_prefix)
        for dll_name in ("vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll"):
            dll_path = base_prefix / dll_name
            if not dll_path.is_file():
                found = shutil.which(dll_name)
                if found:
                    dll_path = Path(found)
            target_dll = config_dir / dll_name
            if dll_path.is_file():
                if not target_dll.is_file() or target_dll.stat().st_size != dll_path.stat().st_size:
                    try:
                        shutil.copy2(dll_path, target_dll)
                    except Exception:
                        pass
    except Exception:
        pass
    return target_bin


# ---------------------------------------------------------------- System configuration & setup


def enable_windows_nfs_features(
    server_url: Optional[str],
    refresh_cert_cb: Callable[[Optional[str]], Any],
    require_cert_cb: Callable[..., Any],
) -> None:
    """Automatically check and enable Windows Client for NFS features, registry key, and Task Scheduler gateway if needed."""
    refresh_cert_cb(server_url)
    try:
        storage_cert = internal_certs.current_cert()
    except Exception as e:
        print(f"[bold red]ERROR: {e}[/bold red]")
        raise typer.Exit(1)

    print("[cyan]Auditing Windows Client for NFS system configuration...[/cyan]")

    # 1. Non-elevated audit queries for Features, Registry, and Task Scheduler Gateway
    check_script = (
        "$nfsEnabled = Test-Path 'C:\\Windows\\System32\\mount.exe'\n"
        "\n"
        "$regEnabled = $false\n"
        "$regPath = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'\n"
        "if (Test-Path $regPath) {\n"
        "    $val = Get-ItemProperty -Path $regPath -Name 'EnableLinkedConnections' -ErrorAction SilentlyContinue\n"
        "    if ($val -and $val.EnableLinkedConnections -eq 1) { $regEnabled = $true }\n"
        "}\n"
        "\n"
        "$anonEnabled = $false\n"
        "$anonPath = 'HKLM:\\SOFTWARE\\Microsoft\\ClientForNFS\\CurrentVersion\\Default'\n"
        "if (Test-Path $anonPath) {\n"
        "    $valUid = Get-ItemProperty -Path $anonPath -Name 'AnonymousUid' -ErrorAction SilentlyContinue\n"
        "    $valGid = Get-ItemProperty -Path $anonPath -Name 'AnonymousGid' -ErrorAction SilentlyContinue\n"
        "    if ($null -ne $valUid -and $valUid.AnonymousUid -eq 0 -and $null -ne $valGid -and $valGid.AnonymousGid -eq 0) { $anonEnabled = $true }\n"
        "}\n"
        "\n"
        "$cacheEnabled = $false\n"
        "$cachePath = 'HKLM:\\SOFTWARE\\Microsoft\\ClientForNFS\\CurrentVersion\\Users\\Default\\Cache'\n"
        "if (Test-Path $cachePath) {\n"
        "    $valDelta = Get-ItemProperty -Path $cachePath -Name 'AttributeTimeDelta' -ErrorAction SilentlyContinue\n"
        "    if ($null -ne $valDelta -and $valDelta.AttributeTimeDelta -ge 1) { $cacheEnabled = $true }\n"
        "}\n"
        "\n"
        "$taskEnabled = $false\n"
        "if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {\n"
        "    $t = Get-ScheduledTask -TaskName 'accli-mount-nfs' -ErrorAction SilentlyContinue\n"
        "    if ($t) {\n"
        "        $taskEnabled = $true\n"
        "        if ($t.Settings.ExecutionTimeLimit -ne 'PT0S' -and $t.Settings.ExecutionTimeLimit -ne 'P0D' -and -not [string]::IsNullOrEmpty($t.Settings.ExecutionTimeLimit)) {\n"
        "            try {\n"
        "                $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)\n"
        "                Set-ScheduledTask -TaskName 'accli-mount-nfs' -Settings $s -ErrorAction Stop | Out-Null\n"
        "            } catch {\n"
        "                $taskEnabled = $false\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "} else {\n"
        "    $query = schtasks /query /tn 'accli-mount-nfs' 2> $null\n"
        "    if ($LASTEXITCODE -eq 0) { $taskEnabled = $true }\n"
        "}\n"
        "\n"
        "$certStore = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine')\n"
        "$certStore.Open('ReadOnly')\n"
        f"try {{ $certEnabled = $certStore.Certificates.Find('FindByThumbprint','{storage_cert.sha1}',$false).Count -gt 0 }} finally {{ $certStore.Close() }}\n"
        "\n"
        "Write-Output \"NFS:$nfsEnabled;REG:$regEnabled;ANON:$anonEnabled;CACHE:$cacheEnabled;TASK:$taskEnabled;CERT:$certEnabled\""
    )

    check_cmd = [
        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
        check_script,
    ]

    audit: Dict[str, bool] = {"NFS": False, "REG": False, "ANON": False, "CACHE": False, "TASK": False, "CERT": False}
    try:
        res = subprocess.run(check_cmd, capture_output=True, text=True, errors="replace", check=True)
        for part in (res.stdout or "").strip().split(";"):
            if ":" in part:
                key, val = part.split(":", 1)
                if key in audit:
                    audit[key] = val.lower() == "true"
    except Exception as e:
        print(f"[yellow]Warning: Could not audit current Windows NFS settings: {e}[/yellow]")

    nfs_ok = audit["NFS"]
    reg_ok = audit["REG"] and audit["ANON"] and audit["CACHE"]
    task_ok = audit["TASK"]
    cert_ok = audit["CERT"]

    if nfs_ok and reg_ok and task_ok and cert_ok:
        sync_windows_nfs_helper_scripts()
        print("[bold green][OK] Windows NFS client features, registry policies, Task Scheduler gateway, and IIASA storage certificate are already configured.[/bold green]")
        return

    if nfs_ok and reg_ok and task_ok:
        sync_windows_nfs_helper_scripts()
        require_cert_cb(always=True)
        return

    if not internal_certs.can_prompt():
        typer.echo(
            "ACTION REQUIRED: a person must run the one-time Windows mount setup.\n"
            "It needs administrator approval, which cannot be given here (no interactive terminal).\n"
            "Ask the user to run this once in their own terminal, then retry:\n"
            "    accli mount start <project-slug>",
            err=True,
        )
        raise typer.Exit(internal_certs.EXIT_NEEDS_PERSON)

    if not cert_ok:
        print(f"[yellow]The IIASA storage certificate ({storage_cert.host}) must be installed for direct data transfer.[/yellow]")
    print("[yellow]Administrative setup is required to configure the Windows NFS mount gateway.[/yellow]")
    print("[italic]A UAC administrator elevation prompt will appear shortly. Please approve it...[/italic]")

    # 2. Locate and load the static setup-nfs.ps1 script (Single Source of Truth)
    setup_script_path = locate_setup_nfs_script()
    if setup_script_path is None:
        print("[bold red]ERROR: Windows NFS Setup script 'setup-nfs.ps1' not found inside package.[/bold red]")
        raise typer.Exit(1)

    try:
        setup_script_content = setup_script_path.read_text(encoding="utf-8")
    except Exception as e:
        print(f"[bold red]ERROR: Failed to read setup-nfs.ps1: {e}[/bold red]")
        raise typer.Exit(1)

    temp_dir = tempfile.gettempdir()
    temp_file_path = os.path.join(temp_dir, "accli_nfs_setup.ps1")
    temp_cert_path = os.path.join(temp_dir, f"accli-storage-{storage_cert.sha1}.crt")

    try:
        with open(temp_file_path, "w", encoding="utf-8") as f:
            f.write(setup_script_content)

        try:
            shutil.copyfile(storage_cert.path, temp_cert_path)
        except Exception as e:
            print(f"[bold red]ERROR: {e}[/bold red]")
            raise typer.Exit(1)

        escaped_temp_file = temp_file_path.replace("'", "''")
        escaped_temp_cert = temp_cert_path.replace("'", "''")
        ps_params = [f'-CertPath "{escaped_temp_cert}"', f"-ExpectedThumbprint {storage_cert.sha1}"]
        if nfs_ok:
            ps_params.append("-NfsAlreadyEnabled")
        if reg_ok:
            ps_params.append("-RegAlreadyEnabled")

        params_str = " ".join(ps_params)
        elevate_cmd = [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            f"Start-Process powershell.exe -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"{escaped_temp_file}\" {params_str}' -Verb RunAs -Wait",
        ]

        result = subprocess.run(elevate_cmd, capture_output=True, text=True, errors="replace")
        if result.returncode != 0:
            print("[bold red][ERROR] Administrative configuration failed or UAC prompt was denied.[/bold red]")
            if result.stderr:
                print(f"[red]{result.stderr.strip()}[/red]")
            raise typer.Exit(1)

        # The elevated script's exit code is not passed back through Start-Process, so check the result directly.
        if not internal_certs.windows_cert_installed(storage_cert):
            print(f"[bold red][ERROR] The IIASA storage certificate ({storage_cert.host}) was not installed.[/bold red]")
            print("[yellow]It is required for direct data transfer. Run 'accli mount start' again and approve the administrator prompt.[/yellow]")
            raise typer.Exit(1)

        print("[bold green][OK] Elevated administrative setup completed successfully![/bold green]")

        if is_nfs_kernel_driver_active():
            print("[bold green][OK] Windows NFS kernel redirector is active. Continuing with mount...[/bold green]")
            return

        print("")
        print("[bold yellow][WARNING] IMPORTANT: A Windows system restart is required for the new NFS Client features and registry policies to take effect.[/bold yellow]")
        print("[bold yellow]Please restart your computer, then run 'accli mount start' again to mount your drive passwordlessly![/bold yellow]")
        print("")
        raise typer.Exit(0)

    except Exception as e:
        if isinstance(e, typer.Exit):
            raise e
        print(f"[bold red]ERROR: Administrative configuration could not be executed: {e}[/bold red]")
        print("[yellow]Please run the following commands manually in an elevated/Administrator PowerShell window:[/yellow]")
        print("  Enable-WindowsOptionalFeature -Online -FeatureName ServicesForNFS-ClientOnly -All")
        print("  Enable-WindowsOptionalFeature -Online -FeatureName ClientForNFS-Infrastructure -All")
        print("  reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLinkedConnections /t REG_DWORD /d 1 /f")
        raise typer.Exit(1)
    finally:
        for path in (temp_file_path, temp_cert_path):
            if os.path.exists(path):
                try:
                    os.remove(path)
                except Exception:
                    pass


# ---------------------------------------------------------------- Windows mount start / stop / status


def resolve_windows_start_mount_point(
    mount_point: Optional[Path],
    config_dir: Path = PROGRAM_DATA_DIR,
) -> Path:
    """Ensure no Windows NFS daemon is already running and select/validate the target drive letter."""
    if is_nfs_daemon_running():
        cfg = load_windows_mount_config(config_dir)
        active_msg = ""
        if cfg:
            active_msg = f" for project '{cfg.get('project_slug')}' at '{cfg.get('mount_point')}'"
        print(f"[bold red]ERROR: A mount daemon is already running{active_msg}.[/bold red]")
        print("[yellow]Please run 'accli mount stop' to unmount before starting a new mount.[/yellow]")
        raise typer.Exit(1)

    # No accli NFS daemon is running; reclaim any orphaned loopback MRxNfs DOS symlinks left behind
    # after an unclean shutdown/sleep so drive letters do not drift (W: -> X: -> Y:).
    _cleanup_all_orphaned_loopback_nfs_dos_devices()

    if mount_point is None:
        try:
            drive = find_available_windows_drive("W")
            _cleanup_loopback_nfs_drive_mapping(drive)
            print(f"[cyan]No mount point specified. Selected available drive letter: [bold white]{drive}[/bold white][/cyan]")
            return Path(drive)
        except Exception as e:
            print(f"[bold red]ERROR: {e}[/bold red]")
            raise typer.Exit(1)

    mount_point_str = str(mount_point).strip()
    if re.match(r"^[a-zA-Z]:?[\\/]*$", mount_point_str):
        drive_letter = mount_point_str[0].upper()
        if _is_drive_in_use_for_start(drive_letter):
            print(f"[yellow]Warning: Drive '{drive_letter}:' is already in use.[/yellow]")
            try:
                fallback_drive = find_available_windows_drive("W")
                _cleanup_loopback_nfs_drive_mapping(fallback_drive)
                print(f"[cyan]Falling back to first available drive: [bold white]{fallback_drive}[/bold white][/cyan]")
                return Path(fallback_drive)
            except Exception as e:
                print(f"[bold red]ERROR: Drive is in use and no alternative could be found: {e}[/bold red]")
                raise typer.Exit(1)
        _cleanup_loopback_nfs_drive_mapping(drive_letter)
        return Path(f"{drive_letter}:")

    return mount_point.resolve()


def _start_windows_mount_via_task(
    *,
    project_slug: str,
    mount_point_abs: Path,
    mode: str,
    overlay: bool,
    read_only: bool,
    server_url: str,
    token: str,
    db_path: str,
    server_xet_cache_dir: Path,
    hf_mount_bin: Path,
    config_dir: Path = PROGRAM_DATA_DIR,
) -> bool:
    """Start the elevated Windows NFS daemon via Task Scheduler. Returns False to fall back to UAC."""
    nfs_host = windows_nfs_loopback_host(mount_point_abs)
    print("[cyan]Triggering elevated NFS mount via Task Scheduler (no UAC prompt)...[/cyan]")
    try:
        config_dir.mkdir(parents=True, exist_ok=True)
        target_bin = stage_windows_mount_binaries(hf_mount_bin, config_dir=config_dir)

        config_data = {
            "token": token,
            "server_url": server_url,
            "mode": mode,
            "project_slug": project_slug,
            "mount_point": str(mount_point_abs),
            "hf_mount_bin": str(target_bin),
            "db_path": db_path,
            "xet_cache_dir": str(server_xet_cache_dir),
            "overlay": overlay,
            "read_only": read_only,
            "skip_auto_mount": True,  # Force daemon only; map drive letter in user session
        }
        (config_dir / "mount_config.json").write_text(json.dumps(config_data, indent=2), encoding="utf-8")

        run_res = subprocess.run(
            ["schtasks", "/run", "/tn", "accli-mount-nfs"],
            capture_output=True,
            text=True,
            errors="replace",
        )
        if run_res.returncode != 0:
            print("[bold red][ERROR] Failed to execute Scheduled Task 'accli-mount-nfs'.[/bold red]")
            if run_res.stderr:
                print(f"[red]{run_res.stderr.strip()}[/red]")
            print("[yellow]Falling back to UAC elevation...[/yellow]")
            return False

        print("[cyan]Waiting for elevated NFS daemon to initialize...[/cyan]")
        if not ensure_nfs_daemon_stable(30.0, host=nfs_host):
            print(f"[bold red][ERROR] Timed out waiting for NFS daemon to bind to {nfs_host}:{NFS_PORTMAPPER_PORT}.[/bold red]")
            print_windows_mount_logs()
            # Clean up the scheduled task so a slow-starting daemon does not linger as a zombie
            subprocess.run(["schtasks", "/run", "/tn", "accli-umount-nfs"], capture_output=True)
            raise typer.Exit(1)

        success, err_msg = map_windows_network_drive(mount_point_abs, 5, label=project_slug)
        if success:
            start_nfs_watcher(str(mount_point_abs), interval=30)
            print(f"[bold green][OK] NFS mount successfully mapped at [white]{mount_point_abs}[/white]![/bold green]")
            print("[cyan]Use 'umount' or 'accli mount stop' to unmount the drive.[/cyan]")
            return True

        print(f"[bold red][ERROR] NFS daemon started, but failed to map drive {mount_point_abs} in user session.[/bold red]")
        if err_msg:
            print(f"[red]{err_msg}[/red]")
        print_windows_mount_logs()
        # Clean up the spawned daemon so a failed mount does not leave a zombie daemon running
        subprocess.run(["schtasks", "/run", "/tn", "accli-umount-nfs"], capture_output=True)
        print("[yellow]Tip: Make sure Windows NFS client feature was fully enabled and the PC was restarted.[/yellow]")
        raise typer.Exit(1)
    except Exception as e:
        if isinstance(e, typer.Exit) or type(e).__name__ == "Exit":
            raise e
        print(f"[bold red]ERROR: Task Scheduler trigger failed: {e}[/bold red]")
        print("[yellow]Falling back to UAC elevation...[/yellow]")
        return False


def _print_tail_of_log_file(log_file_path: Path, max_lines: int = 15) -> None:
    """Print the last few non-empty lines of a Windows mount log file if present."""
    try:
        if log_file_path.is_file():
            last_lines = "\n".join(read_windows_log_text(log_file_path).splitlines()[-max_lines:])
            if last_lines.strip():
                print("[red]Recent log output:[/red]")
                print(f"[dim]{last_lines.strip()}[/dim]")
    except Exception:
        pass


def _start_windows_mount_as_admin(
    *,
    project_slug: str,
    mount_point_abs: Path,
    args: list,
    env: Dict[str, str],
) -> None:
    """
    Spawn hf-mount-nfs.exe directly when already running in an elevated Administrator session,
    and map the drive via map_windows_network_drive() so Windows uses mtype=soft instead of
    hf-mount's default mtype=hard (which can permanently freeze Explorer on stalled RPCs).
    """
    nfs_host = windows_nfs_loopback_host(mount_point_abs)
    drive_root = str(mount_point_abs).rstrip("\\/") + "\\"
    configure_windows_nfs_drive_cache(str(mount_point_abs))
    configure_windows_explorer_drive_label(drive_root, label=project_slug, host=nfs_host, notify=False)

    log_file_path = Path.home() / ".accli" / "mount.log"
    log_file_path.parent.mkdir(parents=True, exist_ok=True)
    log_handle = None
    try:
        log_handle = open(log_file_path, "a", encoding="utf-8")
        log_target = log_handle
    except Exception:
        log_target = subprocess.DEVNULL

    spawn_env = env.copy()
    spawn_env["HF_MOUNT_SKIP_AUTO_MOUNT"] = "1"

    try:
        process = subprocess.Popen(
            args,
            env=spawn_env,
            stdout=log_target,
            stderr=log_target,
            creationflags=CREATE_NO_WINDOW,
        )
    finally:
        if log_handle is not None:
            try:
                log_handle.close()
            except Exception:
                pass

    print("[cyan]Waiting for NFS daemon to initialize...[/cyan]")
    portmapper_ready = wait_for_nfs_portmapper(
        nfs_host, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS
    )

    if process.poll() is not None:
        print(f"[bold red][ERROR] NFS daemon failed to start (exit code {process.returncode}).[/bold red]")
        _print_tail_of_log_file(log_file_path)
        print(f"[yellow]Please check the log file at {log_file_path} for more details.[/yellow]")
        raise typer.Exit(1)

    if not portmapper_ready:
        try:
            process.terminate()
        except Exception:
            pass
        print(
            f"[bold red][ERROR] Timed out waiting for NFS daemon to bind to "
            f"{nfs_host}:{NFS_PORTMAPPER_PORT}.[/bold red]"
        )
        _print_tail_of_log_file(log_file_path)
        print(f"[yellow]Please check the log file at {log_file_path} for more details.[/yellow]")
        raise typer.Exit(1)

    success, err_msg = map_windows_network_drive(
        mount_point_abs, 5, label=project_slug, use_scheduled_task=False
    )
    if success:
        start_nfs_watcher(str(mount_point_abs), interval=30)
        print(
            f"[bold green][OK] NFS mount successfully mapped at [white]{mount_point_abs}[/white] "
            f"(PID: {process.pid})![/bold green]"
        )
        print("[cyan]Use 'umount' or 'accli mount stop' to unmount the drive.[/cyan]")
        return

    try:
        process.terminate()
    except Exception:
        pass
    print(f"[bold red][ERROR] NFS daemon started, but failed to map drive {mount_point_abs}.[/bold red]")
    if err_msg:
        print(f"[red]{err_msg}[/red]")
    _print_tail_of_log_file(log_file_path)
    raise typer.Exit(1)


def _start_windows_mount_via_uac(
    *,
    project_slug: str,
    mount_point_abs: Path,
    hf_mount_bin: Path,
    args: list,
    env: Dict[str, str],
) -> None:
    """Spawn hf-mount-nfs.exe via UAC elevation when Task Scheduler is unavailable."""
    nfs_host = windows_nfs_loopback_host(mount_point_abs)
    print("[yellow]Notice: Task Scheduler gateway is not active. Falling back to dynamic UAC elevation...[/yellow]")
    print("[italic]A UAC administrator elevation prompt will appear shortly...[/italic]")

    env_setup = ""
    for k in (
        "ACCELERATOR_MOUNT",
        "ACC_ENDPOINT",
        "ACC_CAS_ENDPOINT",
        "ACC_TOKEN",
        "HF_XET_CACHE",
        "HF_HOME",
        "XDG_CACHE_HOME",
    ):
        if k in env:
            val = env[k].replace("'", "''")
            env_setup += f"$env:{k}='{val}'; "

    env_setup += "$env:HF_MOUNT_SKIP_AUTO_MOUNT='1'; "

    escaped_bin = str(hf_mount_bin).replace("'", "''")
    ps_args_list = ", ".join("'" + x.replace("'", "''") + "'" for x in args[1:])
    ps_command = f"{env_setup}Start-Process -FilePath '{escaped_bin}' -ArgumentList @({ps_args_list}) -Verb RunAs"

    ps_args = [
        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
        ps_command,
    ]

    elevate_res = subprocess.run(ps_args, capture_output=True, text=True, errors="replace")
    if elevate_res.returncode != 0:
        print("[bold red][ERROR] Administrative elevation failed or was denied.[/bold red]")
        print("[yellow]Tip: Please request your IT Administrator to run 'setup-nfs.ps1' to configure the passwordless Task Scheduler gateway.[/yellow]")
        if elevate_res.stderr:
            print(f"[red]{elevate_res.stderr.strip()}[/red]")
        raise typer.Exit(1)

    print("[cyan]Waiting for elevated NFS daemon to initialize...[/cyan]")
    if not wait_for_nfs_portmapper(nfs_host, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS):
        print(f"[bold red][ERROR] Timed out waiting for NFS daemon to bind to {nfs_host}:{NFS_PORTMAPPER_PORT}.[/bold red]")
        print_windows_mount_logs()
        raise typer.Exit(1)

    success, err_msg = map_windows_network_drive(
        mount_point_abs, 5, label=project_slug, use_scheduled_task=False
    )
    if success:
        start_nfs_watcher(str(mount_point_abs), interval=30)
        print(f"[bold green][OK] NFS mount successfully mapped at [white]{mount_point_abs}[/white]![/bold green]")
        print("[cyan]Use 'umount' or 'accli mount stop' to unmount the drive.[/cyan]")
        return

    print(f"[bold red][ERROR] NFS daemon spawned elevated, but failed to map drive {mount_point_abs} in user session.[/bold red]")
    if err_msg:
        print(f"[red]{err_msg}[/red]")
    print_windows_mount_logs()
    raise typer.Exit(1)


def start_windows_mount(
    *,
    project_slug: str,
    mount_point_abs: Path,
    mode: str,
    overlay: bool,
    read_only: bool,
    server_url: str,
    token: str,
    db_path: str,
    cache_base: Path,
    server_xet_cache_dir: Path,
    hf_mount_bin: Path,
    env: Dict[str, str],
) -> None:
    """Start a Windows NFS mount via Task Scheduler, direct admin spawn, or UAC fallback."""
    args = [
        str(hf_mount_bin),
        "--token-file", db_path,
        "--hub-endpoint", server_url,
        "--cache-dir", str(cache_base / "hf-mount"),
        "--uid", "0",
        "--gid", "0",
        mode,
        project_slug,
        str(mount_point_abs),
    ]
    if overlay:
        args.append("--overlay")
    if read_only:
        args.append("--read-only")

    print(f"[bold cyan]Starting Windows NFS mount for project '[white]{project_slug}[/white]' at '[white]{mount_point_abs}[/white]' in background...[/bold cyan]")

    admin = is_windows_admin()
    if not admin and has_scheduled_task("accli-mount-nfs"):
        if _start_windows_mount_via_task(
            project_slug=project_slug,
            mount_point_abs=mount_point_abs,
            mode=mode,
            overlay=overlay,
            read_only=read_only,
            server_url=server_url,
            token=token,
            db_path=db_path,
            server_xet_cache_dir=server_xet_cache_dir,
            hf_mount_bin=hf_mount_bin,
        ):
            return

    try:
        if admin:
            _start_windows_mount_as_admin(
                project_slug=project_slug,
                mount_point_abs=mount_point_abs,
                args=args,
                env=env,
            )
        else:
            _start_windows_mount_via_uac(
                project_slug=project_slug,
                mount_point_abs=mount_point_abs,
                hf_mount_bin=hf_mount_bin,
                args=args,
                env=env,
            )
    except Exception as e:
        if isinstance(e, typer.Exit):
            raise e
        print(f"[bold red]ERROR: Failed to spawn Windows mount process: {e}[/bold red]")
        raise typer.Exit(1)


def resolve_windows_stop_mount_point(
    mount_point: Optional[Path],
    config_dir: Path = PROGRAM_DATA_DIR,
) -> Path:
    """Resolve and validate the Windows drive letter to unmount."""
    cfg = load_windows_mount_config(config_dir)
    if mount_point is None:
        mount_point_abs = Path(cfg["mount_point"]) if (cfg and "mount_point" in cfg) else Path("W:")
        print(f"[cyan]No mount point specified. Selected active mount point from config: [bold white]{mount_point_abs}[/bold white][/cyan]")
        return mount_point_abs

    mount_point_str = str(mount_point).strip()
    if not re.match(r"^[a-zA-Z]:?[\\/]*$", mount_point_str):
        print(f"[bold red]ERROR: Invalid Windows drive letter provided: '{mount_point_str}'.[/bold red]")
        print("[yellow]On Windows, the mount point must be a valid drive letter (e.g., 'W:').[/yellow]")
        raise typer.Exit(1)

    mount_point_abs = Path(mount_point_str[0].upper() + ":")

    # Validate against active config to prevent stopping the wrong mount when a daemon is active.
    # Only bypass the guard when the requested letter is an active logical drive; disconnected
    # persistent entries (SMB or stale loopback NFS on another letter) must not kill the active daemon.
    if cfg and "mount_point" in cfg and is_nfs_daemon_running() and not _is_windows_logical_drive_present(str(mount_point_abs)):
        active_mount = Path(cfg["mount_point"])
        if str(mount_point_abs).upper() != str(active_mount).upper():
            print(f"[bold red]ERROR: You requested to stop '{mount_point_abs}', but the active daemon is mounted at '{active_mount}'.[/bold red]")
            print(f"[yellow]To stop the server, please run: accli mount stop {active_mount}[/yellow]")
            raise typer.Exit(1)

    return mount_point_abs


def stop_windows_mount(mount_point_abs: Path) -> None:
    """Unmount a Windows NFS drive, stop the background watcher, and terminate the NFS daemon."""
    target_str = str(mount_point_abs).rstrip("\\/")
    if re.match(r"^[a-zA-Z]$", target_str):
        target_str += ":"
    print(f"[bold cyan]Stopping mount at '[white]{target_str}[/white]' on Windows...[/bold cyan]")

    admin = is_windows_admin()

    # 0. Stop background NFS watcher
    stop_nfs_watcher(target_str)

    derived_host = windows_nfs_loopback_host(target_str)
    # 1. Unmap the network drive in the user session using net use / umount.exe.
    # If the drive is actively mapped in Windows (GetLogicalDrives) but the local NFS daemon has
    # died, first check if it is only an orphaned DOS device symlink (no NfsClnt mount); otherwise
    # briefly revive the daemon so Windows NfsRdr can complete the unmount instead of hanging.
    # (Disconnected/Unavailable persistent entries in HKCU\Network\<letter> do not need a daemon.)
    if _is_windows_logical_drive_present(target_str) and not is_nfs_daemon_running():
        if not _cleanup_orphaned_loopback_nfs_dos_device(target_str):
            revive_host = derived_host
            persistent_info = _get_persistent_windows_network_drive(target_str)
            if persistent_info is not None:
                remote_path, _ = persistent_info
                m = re.match(r"^\\\\([^\\]+)\\!\\?$", remote_path.strip(), re.IGNORECASE)
                if m:
                    revive_host = m.group(1)
            try:
                subprocess.run(["schtasks", "/run", "/tn", "accli-mount-nfs"], capture_output=True, timeout=5)
                wait_for_nfs_portmapper(revive_host, NFS_PORTMAPPER_PORT, 5.0)
            except Exception:
                pass

    unmount_timed_out = False
    res = _run_cmd_with_hard_timeout(["net", "use", target_str, "/delete", "/y"], timeout=10, capture_output=True)
    if res is None:
        unmount_timed_out = True
        cleanup_stuck_windows_mount_processes()
    # If `net use` timed out while the NFS daemon is still running, NfsRdr is likely wedged
    # behind an unanswered RPC in hf-mount-nfs.exe; skip further user-session unmount calls
    # (which would also hang on NfsRdr) and jump straight to killing the daemon / accli-umount-nfs.
    if not (unmount_timed_out and is_nfs_daemon_running()):
        # Windows `net use <drive> /delete /y` can exit 0 ("deleted successfully") while leaving an
        # Unavailable persistent NFS Network mapping in HKCU\Network\<letter>, or time out (res=None).
        # Always fall back to `umount.exe -f` whenever net use failed, timed out, or the drive is still mapped.
        if res is None or res.returncode != 0 or is_windows_drive_mapped(target_str):
            res = _run_cmd_with_hard_timeout(["C:\\Windows\\System32\\umount.exe", "-f", target_str], timeout=10, capture_output=True)
            if res is None:
                unmount_timed_out = True
                cleanup_stuck_windows_mount_processes()
        if not (unmount_timed_out and is_nfs_daemon_running()):
            for nfs_host in dict.fromkeys((derived_host, *_LEGACY_WINDOWS_NFS_LOOPBACK_HOSTS)):
                host_res = _run_cmd_with_hard_timeout(["net", "use", f"\\\\{nfs_host}\\!", "/delete", "/y"], timeout=5)
                if host_res is None:
                    unmount_timed_out = True
                    cleanup_stuck_windows_mount_processes()
                    if is_nfs_daemon_running():
                        break

    cleanup_stuck_windows_mount_processes()

    # 2. Terminate the background daemon
    if not admin and has_scheduled_task("accli-umount-nfs"):
        print("[cyan]Triggering elevated NFS daemon termination via Task Scheduler...[/cyan]")
        subprocess.run(["schtasks", "/run", "/tn", "accli-umount-nfs"], capture_output=True)
        for _ in range(10):
            time.sleep(0.5)
            if not is_nfs_daemon_running():
                break
        cleanup_stuck_windows_mount_processes()
        for _ in range(10):
            sched_check = subprocess.run(["schtasks", "/query", "/tn", "accli-mount-nfs"], capture_output=True, text=True, errors="replace")
            if not sched_check.stdout or "Running" not in sched_check.stdout:
                break
            time.sleep(0.5)

        wait_for_nfs_umount_idle(max_polls=16)

        for _ in range(10):
            if not is_windows_drive_mapped(target_str):
                break
            time.sleep(0.3)
    elif admin:
        try:
            subprocess.run(["schtasks", "/end", "/tn", "accli-mount-nfs"], capture_output=True)
        except Exception:
            pass
        try:
            escaped_mount_point = str(mount_point_abs).replace("'", "''")
            kill_cmd = [
                "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                f"Get-CimInstance Win32_Process -Filter \"name='hf-mount-nfs.exe'\" | "
                f"Where-Object {{ $_.CommandLine -like '*{escaped_mount_point}*' }} | "
                f"ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}",
            ]
            subprocess.run(kill_cmd, capture_output=True)
        except Exception:
            subprocess.run(["taskkill", "/f", "/im", "hf-mount-nfs.exe"], capture_output=True)
    else:
        print("[yellow]Notice: Task Scheduler gateway is not active. Requesting UAC elevation to terminate daemon...[/yellow]")
        ps_command = (
            "Start-Process powershell.exe -ArgumentList '-NoProfile -ExecutionPolicy Bypass -Command "
            "\"Stop-ScheduledTask -TaskName accli-mount-nfs -ErrorAction SilentlyContinue; "
            "Get-CimInstance Win32_Process -Filter \\\"name=''hf-mount-nfs.exe''\\\" | "
            "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }\"' "
            "-Verb RunAs -Wait"
        )
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_command],
            capture_output=True,
        )

    if unmount_timed_out:
        if is_windows_drive_mapped(target_str):
            retry_res = _run_cmd_with_hard_timeout(
                ["C:\\Windows\\System32\\umount.exe", "-f", target_str],
                timeout=5,
                capture_output=True,
            )
            if retry_res is not None:
                res = retry_res
        for nfs_host in dict.fromkeys((derived_host, *_LEGACY_WINDOWS_NFS_LOOPBACK_HOSTS)):
            _run_cmd_with_hard_timeout(["net", "use", f"\\\\{nfs_host}\\!", "/delete", "/y"], timeout=5)
    _cleanup_loopback_nfs_drive_mapping(target_str)
    if _is_windows_logical_drive_present(target_str):
        _cleanup_orphaned_loopback_nfs_dos_device(target_str)
    _clear_windows_explorer_loopback_mountpoint_labels()

    unmounted_ok = not _is_windows_logical_drive_present(target_str) and not _is_persistent_loopback_nfs_drive(target_str)
    if unmounted_ok:
        leftover_other = _get_persistent_windows_network_drive(target_str)
        if leftover_other is not None:
            remote_path, provider_name = leftover_other
            print(
                f"[yellow]Note: Non-accli persistent network mapping remains for {target_str} "
                f"({provider_name or 'unknown'}: {remote_path}); left untouched.[/yellow]"
            )
        _broadcast_windows_drive_change(target_str + "\\", arrival=False)
        print("[bold green][OK] Mount stopped successfully.[/bold green]")
        print("[cyan]Note: If mounting again, please allow a few seconds for the Windows NFS network cache to clear.[/cyan]")
    else:
        print("[yellow]Attempted to unmount. Please verify drive status manually using 'umount'.[/yellow]")
        if res is not None and res.stderr:
            print(f"[red]{res.stderr.strip()}[/red]")


def print_windows_mount_status() -> None:
    """Display active Windows NFS mounts and daemon status."""
    print("[bold cyan]Active NFS mounts on Windows:[/bold cyan]")
    try:
        result = None
        if is_nfs_daemon_running():
            try:
                result = subprocess.run(
                    ["C:\\Windows\\System32\\mount.exe"],
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=5,
                )
            except subprocess.TimeoutExpired:
                cleanup_stuck_windows_mount_processes()
        if result is not None and result.returncode == 0 and result.stdout and result.stdout.strip():
            print(result.stdout)
        elif is_nfs_daemon_running():
            print("[cyan]hf-mount-nfs.exe process is running in the background.[/cyan]")
        else:
            print("[cyan]No running mounts found.[/cyan]")
    except Exception as e:
        print(f"[red]Could not retrieve mount status: {e}[/red]")
