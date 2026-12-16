"""
Windows Client for NFS mounts for ``accli mount``.

Layers, each depending only on the ones above it:

``system``     The only code that touches Windows: commands with hard timeouts, Win32 calls,
               registry, shell notifications. Tests swap it for a stateful fake (``use_system``).
``parsing``    Pure rules for what Windows strings mean (DOS targets, mount.exe, HKCU\\Network).
``state``      Classifies a drive letter as FREE / LIVE / ORPHANED / STALE / FOREIGN.
``ledger``     What this user's accli last mounted (``~/.accli/windows_mount.json``).
``cleanup``, ``explorer``, ``watcher``, ``setup``
               Idempotent repairs, Explorer integration, the refresh watcher, one-time setup.
``lifecycle``  ``accli mount start`` / ``stop`` / ``status``.
"""

from .constants import (
    NFS_DRIVE_PROBE_TIMEOUT_SECS,
    NFS_EMPTY_DRIVE_CONFIRM_PROBES,
    NFS_MOUNT_CMD_TIMEOUT_SECS,
    NFS_MOUNT_RETRIES,
    NFS_MOUNT_SOFT_TIMEOUT_SECS,
    NFS_PORTMAPPER_PORT,
    NFS_PORTMAPPER_WAIT_SECS,
    PROGRAM_DATA_DIR,
)
from .ledger import MountOptions
from .lifecycle import (
    ensure_nfs_daemon_stable,
    exit_if_already_mounted,
    find_available_windows_drive,
    is_nfs_daemon_running,
    is_windows_drive_mapped,
    map_windows_network_drive,
    print_windows_mount_status,
    probe_mounted_windows_drive,
    resolve_windows_start_mount_point,
    resolve_windows_stop_mount_point,
    start_windows_mount,
    stop_windows_mount,
    wait_for_nfs_portmapper,
)
from .parsing import loopback_host_for as windows_nfs_loopback_host
from .setup import (
    enable_windows_nfs_features,
    extract_helper_scripts_from_setup,
    is_nfs_kernel_driver_active,
    load_windows_mount_config,
    print_windows_mount_logs,
    read_windows_log_text,
    sync_windows_nfs_helper_scripts,
)
from .system import WindowsSystem, get_system, use_system
from .watcher import start_nfs_watcher, stop_nfs_watcher

__all__ = [
    "NFS_DRIVE_PROBE_TIMEOUT_SECS",
    "NFS_EMPTY_DRIVE_CONFIRM_PROBES",
    "NFS_MOUNT_CMD_TIMEOUT_SECS",
    "NFS_MOUNT_RETRIES",
    "NFS_MOUNT_SOFT_TIMEOUT_SECS",
    "NFS_PORTMAPPER_PORT",
    "NFS_PORTMAPPER_WAIT_SECS",
    "PROGRAM_DATA_DIR",
    "WindowsSystem",
    "enable_windows_nfs_features",
    "MountOptions",
    "ensure_nfs_daemon_stable",
    "exit_if_already_mounted",
    "extract_helper_scripts_from_setup",
    "find_available_windows_drive",
    "get_system",
    "is_nfs_daemon_running",
    "is_nfs_kernel_driver_active",
    "is_windows_drive_mapped",
    "load_windows_mount_config",
    "map_windows_network_drive",
    "print_windows_mount_logs",
    "print_windows_mount_status",
    "probe_mounted_windows_drive",
    "read_windows_log_text",
    "resolve_windows_start_mount_point",
    "resolve_windows_stop_mount_point",
    "start_nfs_watcher",
    "start_windows_mount",
    "stop_nfs_watcher",
    "stop_windows_mount",
    "sync_windows_nfs_helper_scripts",
    "use_system",
    "wait_for_nfs_portmapper",
    "windows_nfs_loopback_host",
]
