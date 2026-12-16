"""Idempotent repairs of leftovers that Windows does not clean up by itself."""

from __future__ import annotations


from . import explorer
from .state import DriveInspector, DriveObservation, DriveState, observe_drive
from .system import WindowsSystem


def kill_stuck_nfs_tools(system: WindowsSystem) -> None:
    """
    End leftover ``mount.exe`` / ``umount.exe`` processes that hold the NFS client busy.
    ``net.exe`` is deliberately not killed by name: a person may be using it, and accli's own
    ``net use`` calls are already killed when their hard timeout expires.
    """
    system.kill_processes("mount.exe")
    system.kill_processes("umount.exe")


def remove_orphaned_symlink(system: WindowsSystem, obs: DriveObservation) -> bool:
    """Remove an ORPHANED letter's DOS symlink, tell Explorer, and drop its stale label."""
    target = obs.loopback_target
    if target is None or not system.remove_dos_device(obs.letter, target.raw):
        return False
    system.notify_drive_removed(obs.letter)
    explorer.clear_loopback_labels(system, hosts=(target.host,))
    return True


def reclaim_if_orphaned(system: WindowsSystem, drive: str) -> bool:
    inspector = DriveInspector(system)
    obs = inspector.observe(drive)
    return inspector.classify(obs) is DriveState.ORPHANED and remove_orphaned_symlink(system, obs)


def reclaim_all_orphaned(system: WindowsSystem) -> list[str]:
    """
    Remove every ORPHANED accli symlink (e.g. ``W:`` and ``X:`` left by sleep or a crash) so the
    next mount does not drift to another letter. Returns the reclaimed drives (``["W:"]``).
    """
    inspector = DriveInspector(system)
    reclaimed = []
    for obs in inspector.observe_all():
        if obs.loopback_target is not None and inspector.classify(obs) is DriveState.ORPHANED:
            if remove_orphaned_symlink(system, obs):
                reclaimed.append(f"{obs.letter}:")
    return reclaimed


def forget_persistent_mapping(system: WindowsSystem, drive: str) -> None:
    """
    Drop accli's ``HKCU\\Network\\<letter>`` entry (shown as 'Unavailable' and reconnected at
    logon): cancel the connection with profile update, and delete the key if Windows kept it.
    Entries that are not accli's are left alone.
    """
    obs = observe_drive(system, drive)
    if not obs.persistent_is_accli:
        return
    system.cancel_network_connection(obs.letter)
    after = observe_drive(system, drive)  # read again: the cancel may have removed it
    if not after.present and after.persistent_is_accli:
        system.delete_persistent_mapping(obs.letter)
