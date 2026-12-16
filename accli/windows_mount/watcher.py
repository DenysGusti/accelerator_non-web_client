"""The background watcher that refreshes Explorer when files change on the server."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from rich import print

from .system import WindowsSystem, get_system

_WATCHER_IMAGES = ("python.exe", "pythonw.exe", "accli.exe", "accli-gui-windows.exe")


def _watcher_script() -> Path:
    return Path(__file__).resolve().parent.parent / "nfs_watcher.py"


def start_nfs_watcher(mount_point: str, interval: int) -> None:
    """Start the watcher in the user session, detached from this console."""
    system = get_system()
    admin = system.is_admin()
    # One watcher per drive. An elevated session also sees the user's normal watcher (the one that
    # can refresh the user's Explorer); a normal session cannot use an elevated one, so it starts its own.
    if any(system.event_exists(_names(system, mount_point, level)[0]) for level in _reachable(admin)):
        return
    _, pid_file = _names(system, mount_point, admin)
    python = Path(sys.executable)
    pythonw = python.parent / "pythonw.exe"
    executable = str(pythonw) if pythonw.is_file() else str(python)
    pid = system.spawn_detached([executable, str(_watcher_script()), str(mount_point), str(interval)])
    if pid is None:
        return
    try:
        pid_file.parent.mkdir(parents=True, exist_ok=True)
        pid_file.write_text(str(pid), encoding="utf-8")
    except OSError:
        pass  # without the file, stop still signals the watcher's named event


def stop_nfs_watcher(mount_point: str) -> None:
    """Ask the watchers this session can reach to exit (named event), then end them by PID if still running."""
    system = get_system()
    admin = system.is_admin()
    unreachable = False
    for level in _reachable(admin):
        stop_event, pid_file = _names(system, mount_point, level)
        if system.signal_event(stop_event):
            system.sleep(0.1)
        elif not admin and system.event_exists(stop_event):
            unreachable = True  # e.g. an older version's elevated watcher, which used the normal names
        _end_recorded_watcher(system, pid_file)
    if not admin and system.event_exists(_names(system, mount_point, admin=True)[0]):
        unreachable = True
    if unreachable:
        print("[yellow]A drive watcher started from an administrator console still runs; "
              "'accli mount stop' from an administrator console ends it.[/yellow]")


def _reachable(admin: bool) -> tuple[bool, ...]:
    """Watcher levels this session can open and stop: an elevated one reaches both, a normal one its own."""
    return (False, True) if admin else (False,)


def _end_recorded_watcher(system: WindowsSystem, pid_file: Path) -> None:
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


def _names(system: WindowsSystem, mount_point: str, admin: bool) -> tuple[str, Path]:
    """
    The watcher's stop event and PID file, per drive (one drive's stop must not end another's
    watcher). An elevated watcher has its own: a normal session can
    neither open nor stop its objects (keep in step with nfs_watcher.get_sync_names).
    """
    drive = Path(mount_point).drive.upper().rstrip(":")
    tag = (drive or "DEFAULT") + ("_admin" if admin else "")
    return f"Local\\accli_watcher_{tag}_stop", system.user_state_dir() / f"nfs_watcher_{tag}.pid"
