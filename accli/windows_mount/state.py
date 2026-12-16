"""
What a drive letter currently *is*, decided in one place.

``DriveInspector`` observes a letter through the system boundary and ``classify`` maps the
observation to a :class:`DriveState`. Start, stop and status all act on these states instead of
re-deriving them from ``GetLogicalDrives`` / ``HKCU\\Network`` / ``QueryDosDevice`` / ``mount.exe``
in every code path.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from functools import cached_property

from .parsing import MrxNfsTarget, PersistentMapping, normalize_drive_letter, parse_mrxnfs_target
from .system import WindowsSystem


class DriveState(enum.Enum):
    FREE = "free"
    """Nothing uses the letter."""

    LIVE = "live"
    """An accli loopback NFS drive the Windows NFS client still tracks (or might: unknown), including
    one mirrored from the other logon session of this user (``EnableLinkedConnections``)."""

    ORPHANED = "orphaned"
    """A loopback NFS symlink in this session that the NFS client no longer tracks (left by sleep,
    a crash or a killed daemon). Removable without admin rights."""

    STALE = "stale"
    """Only a disconnected ("Unavailable") accli entry in ``HKCU\\Network``."""

    FOREIGN = "foreign"
    """Something that is not accli's (a disk, an SMB share, another NFS server)."""

    @property
    def is_available(self) -> bool:
        """A new mount may use the letter (a STALE entry is forgotten first). ORPHANED letters
        become FREE once their symlink is removed."""
        return self in (DriveState.FREE, DriveState.STALE)


@dataclass(frozen=True)
class DriveObservation:
    letter: str
    present: bool
    """In ``GetLogicalDrives()``."""
    loopback_target: MrxNfsTarget | None
    """This session's accli loopback MRxNfs DOS target for the letter, if any."""
    persistent: PersistentMapping | None
    mirrored: bool = False
    """An accli loopback target of the other logon session: accli's, but not this session's to remove."""

    @property
    def persistent_is_accli(self) -> bool:
        return self.persistent is not None and self.persistent.is_accli_loopback_nfs

    @property
    def host(self) -> str | None:
        """The loopback host the letter points at, from the DOS target or the persistent entry."""
        if self.loopback_target is not None:
            return self.loopback_target.host
        if self.persistent_is_accli:
            return self.persistent.host
        return None


def classify(obs: DriveObservation, nfs_client_mounts: set[str] | None) -> DriveState:
    """
    ``nfs_client_mounts`` is the set of letters the NFS client tracks, or None if unknown; unknown
    never makes a drive ORPHANED, so a live mount is never torn down on a guess.
    """
    if not obs.present:
        if obs.persistent is None:
            return DriveState.FREE
        return DriveState.STALE if obs.persistent_is_accli else DriveState.FOREIGN
    if obs.loopback_target is not None:
        if nfs_client_mounts is not None and obs.letter not in nfs_client_mounts:
            return DriveState.ORPHANED
        return DriveState.LIVE
    if obs.persistent_is_accli or obs.mirrored:
        return DriveState.LIVE
    return DriveState.FOREIGN


def drive_state(system: WindowsSystem, drive: str) -> DriveState:
    """One drive's state. To check several, share one DriveInspector: it queries each source once."""
    return DriveInspector(system).state(drive)


def observe_drive(system: WindowsSystem, drive: str) -> DriveObservation:
    """What Windows reports about one drive, read now."""
    return DriveInspector(system).observe(drive)


class DriveInspector:
    """
    Observes and classifies drive letters. Queries the NFS client table (``mount.exe``, which can
    take seconds behind a wedged redirector) at most once, and only when a state depends on it.
    """

    def __init__(self, system: WindowsSystem):
        self._system = system

    @cached_property
    def session_id(self) -> str | None:
        return self._system.logon_session_id()

    @cached_property
    def nfs_client_mounts(self) -> set[str] | None:
        return self._system.nfs_client_mounts()

    @cached_property
    def _logical_drives(self) -> set[str]:
        return self._system.logical_drives()

    def present(self, letter: str) -> bool:
        return letter in self._logical_drives

    def observe(self, drive: str) -> DriveObservation:
        letter = normalize_drive_letter(drive)
        if letter is None:
            raise ValueError(f"not a drive letter: {drive!r}")
        loopback = []
        if self.present(letter):
            parsed = (parse_mrxnfs_target(raw) for raw in self._system.dos_device_targets(letter))
            loopback = [t for t in parsed if t is not None and t.is_accli_loopback]
        own = next((t for t in loopback if t.belongs_to(letter, self.session_id)), None)
        return DriveObservation(
            letter=letter,
            present=self.present(letter),
            loopback_target=own,
            persistent=self._system.persistent_mapping(letter),
            mirrored=own is None and bool(loopback),
        )

    def state(self, drive: str) -> DriveState:
        return self.classify(self.observe(drive))

    def classify(self, obs: DriveObservation) -> DriveState:
        needs_table = obs.present and obs.loopback_target is not None
        return classify(obs, self.nfs_client_mounts if needs_table else None)

    def observe_all(self) -> tuple[DriveObservation, ...]:
        return tuple(self.observe(chr(code)) for code in range(ord("A"), ord("Z") + 1))
