"""Windows Client for NFS mount, daemon lifecycle, helper scripts, and Explorer integration."""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional, Tuple

from rich import print

PROGRAM_DATA_DIR = Path("C:/ProgramData/accli")
NFS_MOUNT_SOFT_TIMEOUT_SECS = 10
NFS_MOUNT_RETRIES = 2
NFS_MOUNT_CMD_TIMEOUT_SECS = 20
NFS_PORTMAPPER_HOST = "127.0.0.1"
NFS_PORTMAPPER_PORT = 111
NFS_PORTMAPPER_WAIT_SECS = 15.0
NFS_DRIVE_PROBE_TIMEOUT_SECS = 15.0
NFS_EMPTY_DRIVE_CONFIRM_PROBES = 3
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


def configure_windows_explorer_drive_label(drive_root: str, label: str = "") -> None:
    r"""
    Set the Windows Explorer MountPoints2 label for \\127.0.0.1\! and update the live
    Windows Shell display name so Explorer displays the project/share name instead of a
    generic 'Network Drive (W:)', including in already-open Explorer windows.
    """
    drive_root = str(drive_root).rstrip("\\/") + "\\"
    display_label = f"Accelerator ({label})" if label else "Accelerator"
    try:
        import winreg

        for subkey in ("##127.0.0.1#!", "##127.0.0.1#!#"):
            key_path = f"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\{subkey}"
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "_LabelFromReg", 0, winreg.REG_SZ, display_label)
    except Exception:
        pass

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
        shell32.SHChangeNotify.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_wchar_p]
        shell32.SHChangeNotify.restype = None
        # SHCNE_DRIVEADD (0x00000100), SHCNE_UPDATEITEM (0x00002000)
        # SHCNF_PATHW | SHCNF_FLUSH (0x1005)
        shell32.SHChangeNotify(0x00000100, 0x1005, drive_root, None)
        shell32.SHChangeNotify(0x00002000, 0x1005, drive_root, None)
    except Exception:
        pass


# ---------------------------------------------------------------- Drive mapping & readiness probe


def probe_mounted_windows_drive(
    drive_root: str,
    timeout_secs: float = NFS_DRIVE_PROBE_TIMEOUT_SECS,
    poll_interval: float = 0.5,
) -> Tuple[bool, str]:
    """
    Verify that a newly mapped Windows NFS drive is accessible in the user session.

    Non-empty roots succeed immediately. A consistently accessible empty root (e.g. an empty
    project) is accepted after NFS_EMPTY_DRIVE_CONFIRM_PROBES clean probes while the daemon is alive.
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
            empty_ok_count = 0
            last_probe_err = str(exc)

        if time.monotonic() >= deadline:
            break
        time.sleep(poll_interval)

    return False, last_probe_err


def map_windows_network_drive(mount_point_abs, max_attempts: int, label: str = "") -> Tuple[bool, str]:
    """
    Attempt to map the NFS share to the requested drive letter using mount.exe.
    Retries with cleanup if Windows NFS client returns a transient error.
    """
    cleanup_stale_rdp_namespace_entries()
    target_str = str(mount_point_abs).rstrip("\\/")
    if re.match(r"^[a-zA-Z]$", target_str):
        target_str += ":"
    configure_windows_nfs_drive_cache(target_str)

    mount_cmd = [
        "C:\\Windows\\System32\\mount.exe",
        "-o", "mtype=soft",
        "-o", f"timeout={NFS_MOUNT_SOFT_TIMEOUT_SECS}",
        "-o", f"retry={NFS_MOUNT_RETRIES}",
        "-o", "rsize=32",
        "-o", "wsize=32",
        "-o", "anon",
        "-o", "nolock",
        "\\\\127.0.0.1\\!",
        target_str,
    ]

    last_err = ""
    drive_root = target_str + "\\"
    configure_windows_explorer_drive_label(drive_root, label)

    for attempt in range(1, max_attempts + 1):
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
                drive_ready, probe_err = probe_mounted_windows_drive(drive_root)
                if drive_ready:
                    configure_windows_explorer_drive_label(drive_root, label)
                    return True, (res.stdout or "").strip()

                last_err = f"mount.exe reported success but drive {drive_root} was not accessible ({probe_err})"
                # Clean up the stale mount connection and reset NfsRdr kernel cache so next attempt can remount fresh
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

        if attempt < max_attempts:
            if not is_nfs_daemon_running():
                subprocess.run(["schtasks", "/run", "/tn", "accli-mount-nfs"], capture_output=True)
            wait_for_nfs_portmapper(NFS_PORTMAPPER_HOST, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS)
            time.sleep(1.0 + (attempt * 0.5))

    return False, last_err
