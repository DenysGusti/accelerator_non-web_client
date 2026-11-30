"""Windows Client for NFS mount, daemon lifecycle, helper scripts, and Explorer integration."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional, Set, Tuple

from rich import print

PROGRAM_DATA_DIR = Path("C:/ProgramData/accli")
WINDOWS_NFS_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "localhost.")
NFS_MOUNT_SOFT_TIMEOUT_SECS = 10
NFS_MOUNT_RETRIES = 2
NFS_MOUNT_CMD_TIMEOUT_SECS = 20
NFS_PORTMAPPER_HOST = "127.0.0.1"
NFS_PORTMAPPER_PORT = 111
NFS_PORTMAPPER_WAIT_SECS = 15.0
NFS_DRIVE_PROBE_TIMEOUT_SECS = 15.0
NFS_EMPTY_DRIVE_CONFIRM_PROBES = 2
CREATE_NO_WINDOW = 0x08000000


# ---------------------------------------------------------------- Drive discovery


def is_windows_drive_mapped(drive: str) -> bool:
    """Non-blocking check if a Windows drive letter is currently mapped using Win32 GetLogicalDrives()."""
    import ctypes

    letter = drive.strip().rstrip(":\\/").upper()
    if len(letter) != 1 or not letter.isalpha():
        return os.path.exists(drive)
    try:
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        return bool(bitmask & (1 << (ord(letter) - ord("A"))))
    except Exception:
        return os.path.exists(f"{letter}:\\")


def find_available_windows_drive(preferred: str) -> str:
    """Finds an available Windows drive letter, starting with preferred, then checking others."""
    preferred = preferred.upper()
    if not is_windows_drive_mapped(preferred):
        return f"{preferred}:"

    # Search order: subsequent letters first, then previous descending to D
    search_order = ["X", "Y", "Z"] + [chr(x) for x in range(ord("V"), ord("D") - 1, -1)]
    for letter in search_order:
        if not is_windows_drive_mapped(letter):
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


def ensure_nfs_daemon_stable(timeout: float) -> bool:
    """
    Ensure the NFS daemon starts and survives any delayed UMNT packet flushed by Windows NFS client.
    If the daemon exits due to UMNT, re-triggers the Task Scheduler task to start a fresh daemon.
    """
    for _attempt in range(3):
        if not wait_for_nfs_portmapper(NFS_PORTMAPPER_HOST, NFS_PORTMAPPER_PORT, timeout):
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

    return wait_for_nfs_portmapper(NFS_PORTMAPPER_HOST, NFS_PORTMAPPER_PORT, timeout)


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


def _get_windows_boot_epoch() -> Optional[int]:
    """Return approximate Unix epoch (seconds) of the current Windows boot, or None."""
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.GetTickCount64.restype = ctypes.c_uint64
        uptime_secs = kernel32.GetTickCount64() / 1000.0
        return int(time.time() - uptime_secs)
    except Exception:
        return None


def _stale_windows_nfs_hosts_path() -> Path:
    return Path.home() / ".accli" / "nfs_stale_hosts.json"


def _load_stale_windows_nfs_hosts() -> Set[str]:
    """Load loopback hosts known to have a pinned stale NfsRdr V_NET_ROOT during the current Windows boot."""
    boot_epoch = _get_windows_boot_epoch()
    if boot_epoch is None:
        return set()
    state_path = _stale_windows_nfs_hosts_path()
    try:
        if not state_path.is_file():
            return set()
        data = json.loads(state_path.read_text(encoding="utf-8"))
        saved_boot = int(data.get("boot_epoch", 0))
        if abs(saved_boot - boot_epoch) > 60:
            return set()
        hosts = data.get("stale_hosts", [])
        return {h for h in hosts if h in WINDOWS_NFS_LOOPBACK_HOSTS}
    except Exception:
        return set()


def _save_stale_windows_nfs_hosts(stale_hosts: Set[str]) -> None:
    """Persist loopback hosts known to be pinned stale for the current Windows boot."""
    boot_epoch = _get_windows_boot_epoch()
    if boot_epoch is None:
        return
    state_path = _stale_windows_nfs_hosts_path()
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "boot_epoch": boot_epoch,
            "stale_hosts": [h for h in WINDOWS_NFS_LOOPBACK_HOSTS if h in stale_hosts],
        }
        state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    except Exception:
        pass


def _is_windows_stale_nfs_handle_error(exc: OSError) -> bool:
    """
    Return True when an OSError indicates Windows NfsRdr received NFS3ERR_STALE
    (mapped to WinError 6 / errno 9 'The handle is invalid') from a pinned kernel
    V_NET_ROOT still carrying an older hf-mount-nfs.exe filehandle generation.
    """
    return getattr(exc, "winerror", None) == 6 or exc.errno == 9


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
        # SHCNE_DRIVEADD (0x00000100), SHCNE_UPDATEITEM (0x00002000)
        # SHCNF_PATHW | SHCNF_FLUSHNOWAIT (0x2005)
        path_ptr = ctypes.c_wchar_p(drive_root)
        shell32.SHChangeNotify(0x00000100, 0x2005, path_ptr, None)
        shell32.SHChangeNotify(0x00002000, 0x2005, path_ptr, None)
    except Exception:
        pass
    _broadcast_windows_drive_change(drive_root, arrival=True)


# ---------------------------------------------------------------- Drive mapping & readiness probe


def probe_mounted_windows_drive(
    drive_root: str,
    timeout_secs: float = NFS_DRIVE_PROBE_TIMEOUT_SECS,
    poll_interval: float = 0.5,
) -> Tuple[bool, bool, str]:
    """
    Verify that a newly mapped Windows NFS drive is accessible in the user session.

    Non-empty roots succeed immediately. A consistently accessible empty root (e.g. an empty
    project) is accepted after NFS_EMPTY_DRIVE_CONFIRM_PROBES clean probes while the daemon is alive.
    A stale NFS filehandle (WinError 6 / errno 9) fails fast so the caller can switch loopback hosts.
    Returns (is_ready, is_stale_handle, last_error_detail).
    """
    empty_ok_count = 0
    last_probe_err = "drive path not visible in user session"
    deadline = time.monotonic() + timeout_secs

    for _ in range(max(1, int(timeout_secs / poll_interval))):
        try:
            if os.path.exists(drive_root):
                entries = os.listdir(drive_root)
                if len(entries) > 0:
                    return True, False, ""
                os.stat(drive_root)
                if is_nfs_daemon_running():
                    empty_ok_count += 1
                    last_probe_err = "drive directory was empty"
                    if empty_ok_count >= NFS_EMPTY_DRIVE_CONFIRM_PROBES:
                        return True, False, ""
                else:
                    empty_ok_count = 0
                    last_probe_err = "NFS daemon stopped while probing drive"
            else:
                empty_ok_count = 0
                last_probe_err = "drive path not visible in user session"
        except OSError as exc:
            if _is_windows_stale_nfs_handle_error(exc):
                return False, True, str(exc)
            empty_ok_count = 0
            last_probe_err = str(exc)

        if time.monotonic() >= deadline:
            break
        time.sleep(poll_interval)

    return False, False, last_probe_err


def map_windows_network_drive(mount_point_abs, max_attempts: int, label: str = "") -> Tuple[bool, str]:
    """
    Attempt to map the NFS share to the requested drive letter using mount.exe.
    Retries with cleanup if Windows NFS client returns a transient error, and falls back
    across loopback UNC host aliases if Windows NfsRdr has pinned a stale kernel V_NET_ROOT.
    """
    cleanup_stale_rdp_namespace_entries()
    target_str = str(mount_point_abs).rstrip("\\/")
    if re.match(r"^[a-zA-Z]$", target_str):
        target_str += ":"
    configure_windows_nfs_drive_cache(target_str)

    last_err = ""
    drive_root = target_str + "\\"
    stale_hosts: Set[str] = _load_stale_windows_nfs_hosts()
    # If all aliases were previously marked stale, retry from the start in case the user released handles
    if len(stale_hosts) >= len(WINDOWS_NFS_LOOPBACK_HOSTS):
        stale_hosts.clear()
    host_index = next(
        (i for i, h in enumerate(WINDOWS_NFS_LOOPBACK_HOSTS) if h not in stale_hosts),
        0,
    )
    attempt = 0
    stale_switches = 0
    max_stale_switches = len(WINDOWS_NFS_LOOPBACK_HOSTS)

    while attempt < max_attempts:
        nfs_host = WINDOWS_NFS_LOOPBACK_HOSTS[host_index]
        unc_share = f"\\\\{nfs_host}\\!"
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
        print(f"[cyan]Mapping network drive [white]{target_str}[/white] ({unc_share})...[/cyan]")
        configure_windows_explorer_drive_label(drive_root, label, host=nfs_host, notify=False)
        cleanup_stuck_windows_mount_processes()
        wait_for_nfs_umount_idle(max_polls=10)

        # Ensure daemon is running and portmapper is accepting connections before invoking mount.exe
        if not is_nfs_daemon_running():
            subprocess.run(["schtasks", "/run", "/tn", "accli-mount-nfs"], capture_output=True)
            wait_for_nfs_portmapper(NFS_PORTMAPPER_HOST, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS)
        elif not is_tcp_port_open(NFS_PORTMAPPER_HOST, NFS_PORTMAPPER_PORT):
            wait_for_nfs_portmapper(NFS_PORTMAPPER_HOST, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS)

        try:
            res = subprocess.run(
                mount_cmd,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=NFS_MOUNT_CMD_TIMEOUT_SECS,
            )
            if res.returncode == 0:
                drive_ready, stale_handle, probe_err = probe_mounted_windows_drive(drive_root)
                if drive_ready:
                    configure_windows_explorer_drive_label(drive_root, label, host=nfs_host)
                    return True, (res.stdout or "").strip()

                if stale_handle:
                    # Windows NfsRdr is NOT_STOPPABLE and has pinned a stale V_NET_ROOT for unc_share
                    # (from an earlier hf-mount-nfs.exe generation). Unmap the drive letter and switch
                    # to another loopback UNC hostname so NfsRdr creates a fresh V_NET_ROOT without
                    # restarting the healthy NFS daemon.
                    stale_hosts.add(nfs_host)
                    _save_stale_windows_nfs_hosts(stale_hosts)
                    try:
                        subprocess.run(["net", "use", target_str, "/delete", "/y"], capture_output=True, timeout=5)
                    except subprocess.TimeoutExpired:
                        cleanup_stuck_windows_mount_processes()
                    next_index = next(
                        (i for i, h in enumerate(WINDOWS_NFS_LOOPBACK_HOSTS) if h not in stale_hosts),
                        None,
                    )
                    if next_index is not None and stale_switches < max_stale_switches:
                        stale_switches += 1
                        host_index = next_index
                        next_host = WINDOWS_NFS_LOOPBACK_HOSTS[host_index]
                        print(
                            f"[yellow]Stale Windows NFS kernel cache detected for {unc_share}; "
                            f"switching to \\\\{next_host}\\!...[/yellow]"
                        )
                        continue
                    aliases = ", ".join(WINDOWS_NFS_LOOPBACK_HOSTS)
                    return False, (
                        f"Windows NFS kernel driver (NfsRdr) has pinned stale mount handles for all "
                        f"loopback aliases ({aliases}). Close any Explorer windows or processes still "
                        f"using {target_str} or restart Windows to clear the kernel NFS cache."
                    )

                last_err = f"mount.exe reported success but drive {drive_root} was not accessible ({probe_err})"
                # Clean up the stale mount connection and reset NfsClnt so next attempt can remount fresh
                subprocess.run(["net", "use", target_str, "/delete", "/y"], capture_output=True)
                umount_run = subprocess.run(["schtasks", "/run", "/tn", "accli-umount-nfs"], capture_output=True)
                if umount_run.returncode == 0:
                    wait_for_nfs_umount_idle(max_polls=16)
            else:
                last_err = (res.stderr or res.stdout or "").strip()
                if "85" in last_err or "already in use" in last_err.lower():
                    # Release stale network drive letter without unmounting the daemon UNC path
                    subprocess.run(["net", "use", target_str, "/delete", "/y"], capture_output=True)
                    time.sleep(1.0)
        except subprocess.TimeoutExpired:
            last_err = "mount.exe command timed out"
            cleanup_stuck_windows_mount_processes()
        except Exception as e:
            last_err = str(e)

        attempt += 1
        if attempt < max_attempts:
            if not is_nfs_daemon_running():
                subprocess.run(["schtasks", "/run", "/tn", "accli-mount-nfs"], capture_output=True)
            wait_for_nfs_portmapper(NFS_PORTMAPPER_HOST, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS)
            time.sleep(1.0 + (attempt * 0.5))

    return False, last_err
