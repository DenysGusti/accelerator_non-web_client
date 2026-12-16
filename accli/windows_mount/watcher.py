"""The background watcher that refreshes Explorer when files change on the server."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Callable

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
    """
    Ask the drive's watcher to exit (named event) and wait for it. Only a watcher still running
    after the wait is ended by PID: its event still exists, so the process and its PID are still
    its own (a PID read after the watcher exited could belong to another program by now).
    """
    system = get_system()
    stop_event, pid_file = _names(system, mount_point)
    pid = _recorded_pid(pid_file)
    pid_file.unlink(missing_ok=True)
    is_watcher = bool(pid) and pid != os.getpid() and system.process_image(pid) in _WATCHER_IMAGES
    if is_watcher and not system.event_exists(stop_event):
        # Just started (e.g. a stop right after a start): it creates its event within moments.
        _wait(system, lambda: system.event_exists(stop_event))
    if system.signal_event(stop_event):
        if _wait(system, lambda: not system.event_exists(stop_event)):
            return
        # Still busy, e.g. inside a refresh of several seconds.
        if is_watcher and system.terminate_process(pid):
            if _wait(system, lambda: not system.event_exists(stop_event)):
                return
        print(f"[yellow]The Explorer watcher for {mount_point} is still finishing; if Explorer does not refresh "
              "after the next mount, run 'accli mount start' again.[/yellow]")
    elif not system.is_admin() and system.event_exists(stop_event):
        # Older versions also started watchers from elevated sessions; only an elevated session reaches those.
        print("[yellow]A drive watcher started from an administrator console still runs; "
              "'accli mount stop' from an administrator console ends it.[/yellow]")


def _recorded_pid(pid_file: Path) -> int | None:
    try:
        return int(pid_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def _wait(system: WindowsSystem, condition: Callable[[], bool], timeout: float = 2.0) -> bool:
    """Whether ``condition`` holds within ``timeout`` (e.g. the watcher's event appeared, or is gone)."""
    for _ in range(int(timeout / 0.1)):
        if condition():
            return True
        system.sleep(0.1)
    return condition()


def _names(system: WindowsSystem, mount_point: str) -> tuple[str, Path]:
    """The drive's watcher stop event and PID file (keep in step with nfs_watcher.get_sync_names)."""
    drive = Path(mount_point).drive.upper().rstrip(":") or "DEFAULT"
    return f"Local\\accli_watcher_{drive}_stop", system.user_state_dir() / f"nfs_watcher_{drive}.pid"
