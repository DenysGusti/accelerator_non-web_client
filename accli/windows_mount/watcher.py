"""The background watcher that refreshes Explorer when files change on the server."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from .system import WindowsSystem, get_system

_PID_FILENAME = "nfs_watcher.pid"
_WATCHER_IMAGES = ("python.exe", "pythonw.exe", "accli.exe", "accli-gui-windows.exe")


def _watcher_script() -> Path:
    return Path(__file__).resolve().parent.parent / "nfs_watcher.py"


def start_nfs_watcher(mount_point: str, interval: int) -> None:
    """Start the watcher in the user session, detached from this console."""
    system = get_system()
    if system.event_exists(_stop_event_name(mount_point)):
        return  # one already runs for this drive; a second would exit on its mutex and leave a stale PID file
    python = Path(sys.executable)
    pythonw = python.parent / "pythonw.exe"
    executable = str(pythonw) if pythonw.is_file() else str(python)
    pid = system.spawn_detached([executable, str(_watcher_script()), str(mount_point), str(interval)])
    if pid is None:
        return
    pid_file = system.user_state_dir() / _PID_FILENAME
    try:
        pid_file.parent.mkdir(parents=True, exist_ok=True)
        pid_file.write_text(str(pid), encoding="utf-8")
    except OSError:
        pass  # without the file, stop still signals the watcher's named event


def stop_nfs_watcher(mount_point: str) -> None:
    """Ask the watcher to exit (named event), then end it by PID if it is still the watcher."""
    system = get_system()
    _signal_stop_event(system, mount_point)
    pid_file = system.user_state_dir() / _PID_FILENAME
    if not pid_file.is_file():
        return
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        pid = None
    # The PID may have been reused since the watcher started: only end a Python/accli process.
    if pid and pid != os.getpid() and system.process_image(pid) in _WATCHER_IMAGES:
        system.terminate_process(pid)
    pid_file.unlink(missing_ok=True)


def _stop_event_name(mount_point: str) -> str:
    drive = Path(mount_point).drive.upper().rstrip(":")
    return f"Local\\accli_watcher_{drive or 'DEFAULT'}_stop"


def _signal_stop_event(system: WindowsSystem, mount_point: str) -> None:
    if system.signal_event(_stop_event_name(mount_point)):
        system.sleep(0.1)
