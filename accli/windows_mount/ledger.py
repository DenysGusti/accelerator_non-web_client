"""
What this user's accli last mounted, kept in ``~/.accli/windows_mount.json``.

Drive mappings live in the user's logon session, so this record is per user (unlike
``C:\\ProgramData\\accli\\mount_config.json``, which only the Task Scheduler path writes). It lets
``accli mount stop`` find the right drive and daemon after any start path, and lets ``status`` say
what is mounted. Losing it is harmless: every cleanup also works from what Windows reports.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

from .system import WindowsSystem

LEDGER_FILENAME = "windows_mount.json"


@dataclass(frozen=True)
class MountOptions:
    """What the user asked to mount; starting with equal options again is the same mount."""
    project_slug: str
    server_url: str = ""
    mode: str = "bucket"
    read_only: bool = False
    overlay: bool = False


@dataclass(frozen=True)
class MountRecord:
    drive: str
    """``"W:"``"""
    host: str
    """Loopback address the daemon serves on."""
    project_slug: str
    launch: str
    """How the daemon was started: ``"task"``, ``"admin"`` or ``"uac"``."""
    daemon_pid: Optional[int] = None
    """The daemon this mount started; None if it could not be told apart from other daemons."""
    started_at: float = field(default_factory=time.time)
    server_url: str = ""
    """Empty in records of v2.3.5 pre-releases: never equal to a real request."""
    mode: str = "bucket"
    read_only: bool = False
    overlay: bool = False

    @property
    def options(self) -> MountOptions:
        return MountOptions(self.project_slug, self.server_url, self.mode, self.read_only, self.overlay)


def _path(system: WindowsSystem) -> Path:
    return system.user_state_dir() / LEDGER_FILENAME


def load(system: WindowsSystem) -> Optional[MountRecord]:
    try:
        data = json.loads(_path(system).read_text(encoding="utf-8"))
        return MountRecord(**{k: data[k] for k in MountRecord.__dataclass_fields__ if k in data})
    except (OSError, ValueError, TypeError):  # missing, not JSON, or not a complete record
        return None


def save(system: WindowsSystem, record: MountRecord) -> None:
    path = _path(system)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(asdict(record), indent=2), encoding="utf-8")
    except OSError:
        pass


def clear(system: WindowsSystem, drive: Optional[str] = None) -> None:
    """Forget the record (only if it is for ``drive``, when given)."""
    record = load(system)
    if record is not None and drive is not None and record.drive.upper() != drive.upper():
        return
    _path(system).unlink(missing_ok=True)
