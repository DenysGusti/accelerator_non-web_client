from __future__ import annotations

import os
import sys
import time
import ctypes
import subprocess
from pathlib import Path
from datetime import datetime

# Windows Shell Notification constants
SHCNE_MKDIR = 0x00000008
SHCNE_RMDIR = 0x00000010
SHCNE_UPDATEDIR = 0x00001000
SHCNF_PATHW = 0x0005

# Win32 Synchronization constants
SYNCHRONIZE = 0x00100000
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
WAIT_FAILED = 0xFFFFFFFF
ERROR_ALREADY_EXISTS = 183
EVENT_MODIFY_STATE = 0x0002

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
kernel32.CreateMutexW.restype = ctypes.c_void_p
kernel32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_bool, ctypes.c_wchar_p]
kernel32.CreateEventW.restype = ctypes.c_void_p
kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
kernel32.WaitForSingleObject.restype = ctypes.c_uint32
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
kernel32.CloseHandle.restype = ctypes.c_bool


def log(msg: str):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] [Watcher] {msg}"
    print(line, flush=True)
    try:
        log_file = Path.home() / ".accli" / "nfs_watcher.log"
        log_file.parent.mkdir(parents=True, exist_ok=True)
        with log_file.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def get_sync_names(mount_point: str) -> tuple[str, str, Path]:
    """
    This drive's mutex, stop event and PID file. An elevated watcher has its own: a normal session
    can neither open nor stop its objects (keep in step with windows_mount/watcher.py).
    """
    drive = Path(mount_point).drive.upper().rstrip(":")
    suffix = "_admin" if ctypes.WinDLL("shell32").IsUserAnAdmin() else ""
    tag = (drive or "DEFAULT") + suffix
    return f"Local\\accli_watcher_{tag}_mutex", f"Local\\accli_watcher_{tag}_stop", Path.home() / ".accli" / f"nfs_watcher{suffix}.pid"


def get_open_explorer_paths(script_path: Path, mount_point: str) -> list[str]:
    """Queries open Windows Explorer windows to get paths currently viewed under mount_point."""
    if not script_path.is_file():
        return []
    try:
        res = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(script_path), mount_point, "ListOpenPaths"
            ],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
            creationflags=0x08000000  # CREATE_NO_WINDOW
        )
        if res.returncode == 0 and res.stdout:
            return [p.strip() for p in res.stdout.splitlines() if p.strip()]
    except Exception as e:
        log(f"Error querying open explorer paths: {e}")
    return []


def notify_explorer(script_path: Path, mount_point: str, path_str: str, removed_dirs: list[str] | None = None, added_dirs: list[str] | None = None):
    """Notifies Windows Shell and refreshes Explorer windows for path_str."""
    log(f"Broadcasting SHChangeNotify on '{path_str}'...")
    try:
        shell32 = ctypes.WinDLL("shell32")
        shell32.SHChangeNotify.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_wchar_p]
        shell32.SHChangeNotify.restype = None
        if removed_dirs:
            for dname in removed_dirs:
                child_dir = str(Path(path_str) / dname)
                shell32.SHChangeNotify(SHCNE_RMDIR, SHCNF_PATHW, child_dir, None)
        if added_dirs:
            for dname in added_dirs:
                child_dir = str(Path(path_str) / dname)
                shell32.SHChangeNotify(SHCNE_MKDIR, SHCNF_PATHW, child_dir, None)
        shell32.SHChangeNotify(
            SHCNE_UPDATEDIR,
            SHCNF_PATHW,
            path_str,
            None
        )
    except Exception as e:
        log(f"SHChangeNotify error: {e}")

    if script_path.is_file():
        try:
            subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", str(script_path), mount_point, "Refresh", path_str
                ],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
                creationflags=0x08000000  # CREATE_NO_WINDOW
            )
        except Exception as e:
            log(f"COM refresh error: {e}")


def scan_directory_state(dir_path: Path):
    """
    Fast snapshot of a single directory using os.scandir().
    Avoids recursive network traversal. Returns dict of entry_name -> (is_dir, size, mtime_ns).
    """
    state = {}
    try:
        if not dir_path.exists():
            return None
        with os.scandir(dir_path) as it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                    is_dir = entry.is_dir(follow_symlinks=False)
                    state[entry.name] = (is_dir, st.st_size if not is_dir else -1, st.st_mtime_ns)
                except (OSError, PermissionError):
                    continue
        return state
    except Exception:
        return None


def describe_changes(old_state, new_state):
    old_keys = set(old_state.keys())
    new_keys = set(new_state.keys())
    added = new_keys - old_keys
    removed = old_keys - new_keys
    modified = {k for k in (old_keys & new_keys) if old_state[k] != new_state[k]}
    
    parts = []
    if added:
        parts.append(f"Added: {list(added)[:5]}")
    if removed:
        parts.append(f"Removed: {list(removed)[:5]}")
    if modified:
        parts.append(f"Modified: {list(modified)[:5]}")
    return "; ".join(parts)


def run_watcher(mount_point: str, interval: float):
    """
    Optimized NFS watcher:
    - Waits on a Named Event for instant, 0-CPU sleeping and clean shutdown.
    - Inspects only directories currently viewed in Windows Explorer (View-Scoped).
    - Uses shallow os.scandir() to avoid recursive network tree walking.
    """
    drive_root = mount_point.rstrip("\\/") + "\\"
    script_path = Path(__file__).parent / "refresh_explorer.ps1"
    interval_ms = max(500, int(interval * 1000))

    mutex_name, stop_event_name, pid_file = get_sync_names(mount_point)

    # 1. Single-instance protection via Named Mutex
    ctypes.set_last_error(0)
    mutex = kernel32.CreateMutexW(None, True, mutex_name)
    # No handle: it exists but cannot be opened, so single-instance cannot be guaranteed.
    if not mutex or ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        log(f"Another watcher is already active for {drive_root} ({mutex_name}). Exiting.")
        sys.exit(0)

    # 2. Named Event for clean cooperative shutdown
    stop_event = kernel32.CreateEventW(None, True, False, stop_event_name)

    # 3. Write user-scoped fallback PID file
    try:
        pid_file.parent.mkdir(parents=True, exist_ok=True)
        pid_file.write_text(str(os.getpid()), encoding="utf-8")
    except Exception:
        pass

    log(f"Starting view-scoped NFS watcher on '{drive_root}' (poll interval: {interval}s)...")

    cached_states = {}

    try:
        while True:
            # Sleep via WaitForSingleObject: 0% CPU, immediate wakeup on stop signal
            if stop_event:
                wait_res = kernel32.WaitForSingleObject(stop_event, interval_ms)
                if wait_res == WAIT_OBJECT_0:
                    log("Stop event signaled. Gracefully exiting watcher.")
                    break
                if wait_res == WAIT_FAILED:
                    time.sleep(interval_ms / 1000.0)
            else:
                time.sleep(interval_ms / 1000.0)

            # If drive is unmounted or inaccessible, idle until available
            if not Path(drive_root).exists():
                continue

            # Query which folders under mount_point are currently open in Explorer
            open_dirs = get_open_explorer_paths(script_path, mount_point)

            # If no Explorer window is viewing the mount, zero network I/O needed
            if not open_dirs:
                if cached_states:
                    cached_states.clear()
                continue

            # Check each active directory
            for dir_str in open_dirs:
                dpath = Path(dir_str)
                current_state = scan_directory_state(dpath)
                if current_state is None:
                    if dir_str in cached_states:
                        del cached_states[dir_str]
                        parent_str = str(dpath.parent)
                        log(f"Directory '{dir_str}' disappeared -> notifying shell and refreshing '{parent_str}'")
                        notify_explorer(script_path, mount_point, parent_str, removed_dirs=[dpath.name])
                    continue

                last_state = cached_states.get(dir_str)
                if last_state is not None:
                    if current_state != last_state:
                        old_keys = set(last_state.keys())
                        new_keys = set(current_state.keys())
                        removed_dirs = [k for k in (old_keys - new_keys) if last_state[k][0]]
                        added_dirs = [k for k in (new_keys - old_keys) if current_state[k][0]]
                        diff_summary = describe_changes(last_state, current_state)
                        log(f"Change detected in '{dir_str}' -> {diff_summary}")
                        notify_explorer(script_path, mount_point, dir_str, removed_dirs=removed_dirs, added_dirs=added_dirs)
                        cached_states[dir_str] = current_state
                else:
                    cached_states[dir_str] = current_state

    finally:
        # Cleanup
        try:
            if pid_file.is_file():
                pid_file.unlink()
        except Exception:
            pass
        if stop_event:
            kernel32.CloseHandle(stop_event)
        if mutex:
            kernel32.CloseHandle(mutex)
        log("Watcher terminated.")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python nfs_watcher.py <mount_point> <interval_seconds>")
        sys.exit(1)
    mp = sys.argv[1]
    poll_int = float(sys.argv[2])
    run_watcher(mp, poll_int)

