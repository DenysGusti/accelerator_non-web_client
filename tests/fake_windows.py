"""
A stateful stand-in for :class:`accli.windows_mount.system.WindowsSystem`.

It models the parts of Windows that accli's mount logic reasons about (drive letters, DOS device
symlinks, ``HKCU\\Network``, the NFS client's mount table, the elevated daemon and its scheduled
tasks, Explorer labels) closely enough to run whole start/stop scenarios, including the failure
modes behind past bugs: a wedged NFS redirector, orphaned symlinks after sleep, ``net use`` that
reports success but leaves an 'Unavailable' entry, mappings mirrored from another logon session.

Use it with ``windows_mount.use_system(FakeWindows(...))``.
"""

from __future__ import annotations

import errno
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Sequence

from accli.windows_mount.constants import DAEMON_IMAGE, MOUNT_EXE, MOUNT_TASK, UMOUNT_EXE, UMOUNT_TASK
from accli.windows_mount.parsing import PersistentMapping, parse_unc_share_host

SESSION = "000000000009f07d"
OTHER_SESSION = "00000000000a1b2c"
NFS_PROVIDER = "NFS Network"


def nfs_target(letter: str, host: str, session: str = SESSION) -> str:
    return f"\\Device\\MRxNfs\\;{letter}:{session}\\{host}\\!"


def result(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


@dataclass
class Drive:
    targets: list[str]
    files: list[str] = field(default_factory=lambda: ["data.csv"])


@dataclass
class Daemon:
    pid: int
    elevated: bool = True
    host: str | None = None
    """The loopback address it serves; None: any (tests that do not care)."""


class FakeProcess:
    """What :meth:`FakeWindows.spawn_daemon` returns (the subset of ``Popen`` accli uses)."""

    def __init__(self, fake: "FakeWindows", pid: int, exit_code: int | None = None):
        self._fake = fake
        self.pid = pid
        self.returncode = exit_code
        self.terminated = False

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        self._fake.stop_daemon()


class FakeWindows:
    def __init__(self, tmp_dir: Path | None = None):
        self.state_dir = Path(tmp_dir or tempfile.mkdtemp(prefix="fake-windows-")) / ".accli"
        self.session = SESSION
        self.admin = False
        self.drives: dict[str, Drive] = {"C": Drive(targets=["\\Device\\HarddiskVolume4"])}
        self.persistent: dict[str, PersistentMapping] = {}
        self.nfs_mounts: set[str] = set()
        self.nfs_table_unknown = False
        self.tasks: set[str] = {MOUNT_TASK, UMOUNT_TASK}
        self.daemon: Daemon | None = None
        self.project_files: list[str] = ["data.csv"]
        self.labels: dict[str, str] = {}
        self.services: dict[str, bool] = {"NfsRdr": True, "NfsClnt": True}
        self.processes: dict[int, str] = {}
        """Other running processes: PID -> image name."""

        # Failure modes
        self.wedged = False
        """NfsRdr waits on an RPC the live daemon never answers: NFS commands time out."""
        self.net_use_leaves_persistent = False
        """``net use X: /delete`` exits 0 but keeps the 'Unavailable' HKCU\\Network entry."""
        self.umount_fails = False
        """``umount -f`` cannot remove the drive."""
        self.mount_error: str | None = None
        """mount.exe fails with this stderr."""
        self.mount_hangs = False
        """mount.exe never returns (hits its hard timeout)."""
        self.daemon_crashes_on_start = False
        self.portmapper_down = False
        self.uac_approved = True
        self.probe_error: OSError | None = None

        # Recordings
        self.clock = 0.0
        self.commands: list[list[str]] = []
        self.powershell: list[str] = []
        self.waited_for_person: list[list[str]] = []
        self.killed_images: list[str] = []
        self.removed_dos_devices: list[str] = []
        self.events: list[tuple] = []
        self.terminated_pids: list[int] = []
        self.live_events: set[str] = set()
        """Named events that exist in the session, e.g. a running watcher's stop event."""
        self.elevated_events: set[str] = set()
        """Of those, the ones an elevated process created: a normal session cannot open them."""
        self.busy_events: set[str] = set()
        """Of those, ones whose watcher is busy (e.g. a long refresh): signalled, they stay until it is ended."""
        self.event_owners: dict[int, str] = {}
        """PID -> the named event that process holds; ending the process removes the event."""
        self.timeline: list[tuple] = []
        """Commands (``("cmd", argv)``) and events in the order they happened."""
        self._next_pid = 4000

    # ------------------------------------------------------------------ scenario helpers

    def start_daemon(self, elevated: bool = True, host: str | None = None) -> Daemon:
        self._next_pid += 1
        self.daemon = Daemon(pid=self._next_pid, elevated=elevated, host=host)
        return self.daemon

    def stop_daemon(self) -> None:
        self.daemon = None

    def add_nfs_drive(self, letter: str, host: str, *, tracked: bool = True, session: str = SESSION, persistent: bool = False) -> None:
        self.drives[letter] = Drive(targets=[nfs_target(letter, host, session)], files=list(self.project_files))
        if tracked:
            self.nfs_mounts.add(letter)
        if persistent:
            self.persistent[letter] = PersistentMapping(f"\\\\{host}\\!", NFS_PROVIDER)

    def add_stale_persistent(self, letter: str, host: str, provider: str = NFS_PROVIDER) -> None:
        self.persistent[letter] = PersistentMapping(f"\\\\{host}\\!", provider)

    def ran(self, *prefix: str) -> list[list[str]]:
        return [c for c in self.commands if c[: len(prefix)] == list(prefix)]

    def _event(self, event: tuple) -> None:
        self.events.append(event)
        self.timeline.append(event)

    def position(self, entry: tuple) -> int:
        """Index of the first timeline entry equal to ``entry`` (``("cmd", [...])`` or an event)."""
        return self.timeline.index(entry)

    # ------------------------------------------------------------------ clock

    def monotonic(self) -> float:
        return self.clock

    def sleep(self, seconds: float) -> None:
        self.clock += seconds

    # ------------------------------------------------------------------ commands

    def run(self, cmd: Sequence[str], timeout: float, capture: bool = False) -> subprocess.CompletedProcess | None:
        cmd = list(cmd)
        self.commands.append(cmd)
        self.timeline.append(("cmd", cmd))
        if cmd and cmd[0] == "powershell.exe":
            self.powershell.append(cmd[-1])
            return self._powershell(cmd[-1])
        if cmd[:2] == ["net", "use"]:
            return self._net_use_delete(cmd[2])
        if cmd[:1] == [UMOUNT_EXE]:
            return self._umount(cmd[-1])
        if cmd == [MOUNT_EXE]:
            return result(stdout=self.nfs_client_table_text() or "")
        if cmd[:1] == [MOUNT_EXE]:
            return self._mount(cmd[-2], cmd[-1])
        return result()

    def _blocked(self) -> bool:
        return self.wedged and self.daemon is not None

    def _net_use_delete(self, target: str) -> subprocess.CompletedProcess | None:
        if self._blocked():
            return None
        if target.startswith("\\\\"):
            return result(returncode=2, stderr="The network connection could not be found.")
        letter = target.rstrip(":").upper()
        if letter in self.drives and self.drives[letter].targets[-1].startswith(("\\Device\\MRxNfs", "\\Device\\LanmanRedirector")):
            del self.drives[letter]
            self.nfs_mounts.discard(letter)
            if not self.net_use_leaves_persistent:
                self.persistent.pop(letter, None)
            return result(stdout=f"{letter}: was deleted successfully.")
        if letter in self.persistent and not self.net_use_leaves_persistent:
            del self.persistent[letter]
            return result(stdout=f"{letter}: was deleted successfully.")
        return result(returncode=2, stderr="The network connection could not be found.")

    def _umount(self, drive: str) -> subprocess.CompletedProcess | None:
        if self._blocked():
            return None
        letter = drive.rstrip(":").upper()
        if self.umount_fails:
            return result(returncode=1, stderr="Error: the drive could not be unmounted.")
        existed = self.drives.pop(letter, None) is not None or self.persistent.pop(letter, None) is not None
        self.nfs_mounts.discard(letter)
        return result() if existed else result(returncode=1, stderr="No mount for that drive.")

    def _mount(self, share: str, drive: str) -> subprocess.CompletedProcess | None:
        letter = drive.rstrip(":").upper()
        if self.mount_hangs:
            return None
        if self.mount_error:
            return result(returncode=1, stderr=self.mount_error)
        if letter in self.drives:
            return result(returncode=1, stderr="System error 85 has occurred.\nThe local device name is already in use.")
        if self.daemon is None or self.portmapper_down:
            return result(returncode=1, stderr="Network Error - 53")
        self.add_nfs_drive(letter, parse_unc_share_host(share) or "?")
        return result(stdout=f"{letter}: is now successfully connected to {share}")

    def _powershell(self, script: str) -> subprocess.CompletedProcess:
        if "Stop-Process" in script and DAEMON_IMAGE in script and self.admin:
            self.stop_daemon()
        return result()

    def run_powershell(self, script: str, timeout: float = 15, capture: bool = True) -> subprocess.CompletedProcess | None:
        return self.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], timeout, capture)

    def run_waiting_for_person(self, cmd: Sequence[str]) -> subprocess.CompletedProcess:
        cmd = list(cmd)
        self.waited_for_person.append(cmd)
        if not self.uac_approved:
            return result(returncode=1, stderr="The operation was canceled by the user.")
        script = cmd[-1]
        if "Start-Process -FilePath" in script and not self.daemon_crashes_on_start:
            self.start_daemon()
        elif "Stop-Process" in script:
            self.stop_daemon()
        return result()

    def spawn_daemon(self, args: Sequence[str], env: Mapping[str, str], log_path: Path) -> FakeProcess:
        self._event(("spawn_daemon", list(args), dict(env)))
        if self.daemon_crashes_on_start:
            self._next_pid += 1
            return FakeProcess(self, self._next_pid, exit_code=1)
        return FakeProcess(self, self.start_daemon().pid)

    def spawn_detached(self, args: Sequence[str]) -> int | None:
        self._event(("spawn_detached", list(args)))
        self._next_pid += 1
        return self._next_pid

    # ------------------------------------------------------------------ processes

    def process_ids(self, image: str) -> list[int]:
        if image.lower() == DAEMON_IMAGE and self.daemon is not None:
            return [self.daemon.pid]
        return []

    def is_process_running(self, image: str) -> bool:
        return bool(self.process_ids(image))

    def process_image(self, pid: int) -> str | None:
        if self.daemon is not None and self.daemon.pid == pid:
            return DAEMON_IMAGE
        return self.processes.get(pid)

    def terminate_process(self, pid: int) -> bool:
        self.terminated_pids.append(pid)
        if self.daemon is not None and self.daemon.pid == pid and (self.admin or not self.daemon.elevated):
            self.stop_daemon()
            return True
        if self.processes.pop(pid, None) is None:
            return False
        self.live_events.discard(self.event_owners.pop(pid, ""))
        return True

    def kill_processes(self, image: str) -> None:
        self.killed_images.append(image)

    # ------------------------------------------------------------------ drives

    def logical_drives(self) -> set[str]:
        return set(self.drives)

    def dos_device_targets(self, letter: str) -> list[str]:
        drive = self.drives.get(letter)
        return list(drive.targets) if drive else []

    def remove_dos_device(self, letter: str, target: str) -> bool:
        drive = self.drives.get(letter)
        if drive is None or target not in drive.targets:
            return False
        drive.targets.remove(target)
        if not drive.targets:
            del self.drives[letter]
        self.removed_dos_devices.append(letter)
        return True

    def persistent_mapping(self, letter: str) -> PersistentMapping | None:
        return self.persistent.get(letter)

    def delete_persistent_mapping(self, letter: str) -> bool:
        return self.persistent.pop(letter, None) is not None

    def cancel_network_connection(self, letter: str) -> bool:
        if self._blocked() and letter in self.nfs_mounts:
            return False
        removed = self.persistent.pop(letter, None) is not None
        drive = self.drives.get(letter)
        if drive is not None and drive.targets[0].startswith("\\Device\\MRxNfs"):
            del self.drives[letter]
            self.nfs_mounts.discard(letter)
            removed = True
        return removed

    def nfs_client_installed(self) -> bool:
        return True

    def nfs_client_mounts(self) -> set[str] | None:
        return None if self.nfs_table_unknown else set(self.nfs_mounts)

    def nfs_client_table_text(self) -> str | None:
        rows = "".join(f"{letter}:       \\\\host\\!\n" for letter in sorted(self.nfs_mounts))
        return "Local    Remote                                 Properties\n" + "-" * 79 + "\n" + rows

    def logon_session_id(self) -> str | None:
        return self.session

    def _drive_of(self, path: Path) -> Drive | None:
        return self.drives.get(path.drive[:1].upper()) if path.drive.endswith(":") else None

    def path_exists(self, path: Path) -> bool:
        return self._drive_of(path) is not None

    def list_dir(self, path: Path) -> list[str]:
        if self.probe_error is not None:
            raise self.probe_error
        drive = self._drive_of(path)
        if drive is None:
            raise FileNotFoundError(errno.ENOENT, "not found", path)
        return list(drive.files)

    def stat(self, path: Path):
        if self._drive_of(path) is None:
            raise FileNotFoundError(errno.ENOENT, "not found", path)
        return object()

    # ------------------------------------------------------------------ services & tasks

    def service_running(self, name: str) -> bool | None:
        return self.services.get(name)

    def start_service(self, name: str) -> bool:
        if self.admin:
            self.services[name] = True
        return self.admin

    def task_exists(self, name: str) -> bool:
        return name in self.tasks

    def run_task(self, name: str) -> bool:
        self._event(("run_task", name))
        if name not in self.tasks:
            return False
        if name == MOUNT_TASK and not self.daemon_crashes_on_start:
            self.start_daemon()
        elif name == UMOUNT_TASK:
            self.stop_daemon()
        return True

    def end_task(self, name: str) -> None:
        self._event(("end_task", name))

    def wait_task_idle(self, name: str, timeout: float, require_running_service: str | None = None) -> bool:
        self._event(("wait_task_idle", name, timeout))
        return True

    # ------------------------------------------------------------------ network & privilege

    def tcp_port_open(self, host: str, port: int, timeout: float = 0.5) -> bool:
        return self.daemon is not None and not self.portmapper_down and self.daemon.host in (None, host)

    def is_admin(self) -> bool:
        return self.admin

    # ------------------------------------------------------------------ registry & shell

    def configure_nfs_drive_cache(self, letter: str) -> None:
        self._event(("nfs_cache", letter))

    def mountpoints2_subkeys(self) -> list[str]:
        return list(self.labels)

    def set_mountpoints2_label(self, subkey: str, label: str) -> None:
        self.labels[subkey] = label

    def remove_mountpoints2_label(self, subkey: str) -> None:
        self.labels.pop(subkey, None)

    def notify_drive_removed(self, letter: str) -> None:
        self._event(("drive_removed", letter))

    def notify_item_updated(self, path: str) -> None:
        self._event(("item_updated", path))

    def broadcast_drive_change(self, letter: str, arrival: bool) -> None:
        self._event(("broadcast", letter, arrival))

    def event_exists(self, name: str) -> bool:
        return name in self.live_events

    def signal_event(self, name: str) -> bool:
        self._event(("signal_event", name))
        if name not in self.live_events or (name in self.elevated_events and not self.admin):
            return False
        if name not in self.busy_events:
            self.live_events.discard(name)  # the watcher exits
        return True

    def user_state_dir(self) -> Path:
        return self.state_dir
