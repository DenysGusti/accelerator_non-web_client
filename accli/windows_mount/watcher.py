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
    """
    Start the watcher in the user session, detached from this console. Never from an elevated
    session: an elevated watcher cannot refresh the user's Explorer, and a normal session can
    neither see nor stop it.
    """
    system = get_system()
    stop_event, pid_file = _names(system, mount_point)
    if system.event_exists(stop_event):
        return  # one already runs for this drive; a second would exit on its mutex and leave a stale PID file
    if system.is_admin():
        print("[yellow]Explorer does not refresh by itself for a mount started from an administrator console. "
              "To have it refresh, mount from a normal console: 'accli mount stop', then 'accli mount start' there.[/yellow]")
        return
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
    """Ask the drive's watcher to exit (named event), then end it by PID if it still runs."""
    system = get_system()
    stop_event, pid_file = _names(system, mount_point)
    if system.signal_event(stop_event):
        _wait_until_gone(system, stop_event)
    elif not system.is_admin() and system.event_exists(stop_event):
        # Older versions also started watchers from elevated sessions; only an elevated session reaches those.
        print("[yellow]A drive watcher started from an administrator console still runs; "
              "'accli mount stop' from an administrator console ends it.[/yellow]")
    pid = _recorded_pid(pid_file)
    # The PID may have been reused since the watcher started: only end a Python/accli process.
    if pid and pid != os.getpid() and system.process_image(pid) in _WATCHER_IMAGES and system.terminate_process(pid):
        _wait_until_gone(system, stop_event)
    pid_file.unlink(missing_ok=True)


def _wait_until_gone(system: WindowsSystem, stop_event: str, timeout: float = 2.0) -> None:
    """The event lives until the watcher exits; a start right after a stop must not find it and skip."""
    for _ in range(int(timeout / 0.1)):
        if not system.event_exists(stop_event):
            return
        system.sleep(0.1)


def _recorded_pid(pid_file: Path) -> int | None:
    try:
        return int(pid_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def _names(system: WindowsSystem, mount_point: str) -> tuple[str, Path]:
    """The drive's watcher stop event and PID file (keep in step with nfs_watcher.get_sync_names)."""
    drive = Path(mount_point).drive.upper().rstrip(":") or "DEFAULT"
    return f"Local\\accli_watcher_{drive}_stop", system.user_state_dir() / f"nfs_watcher_{drive}.pid"
