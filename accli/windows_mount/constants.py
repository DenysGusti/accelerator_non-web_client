"""Tunables, paths and names shared by the Windows mount layers."""

from __future__ import annotations

from pathlib import Path

PROGRAM_DATA_DIR = Path("C:/ProgramData/accli")

MOUNT_EXE = "C:\\Windows\\System32\\mount.exe"
UMOUNT_EXE = "C:\\Windows\\System32\\umount.exe"
DAEMON_IMAGE = "hf-mount-nfs.exe"
MOUNT_TASK = "accli-mount-nfs"
UMOUNT_TASK = "accli-umount-nfs"

# Align the soft-mount RPC timeout above hf-mount's 30 s read_fetch_timeout so Windows NfsRdr does
# not abandon and retry requests while a CAS fetch is still in flight (issue #52).
NFS_MOUNT_SOFT_TIMEOUT_SECS = 35
NFS_MOUNT_RETRIES = 1
# Keep the mount.exe command timeout above the worst-case soft-mount RPC budget.
NFS_MOUNT_CMD_TIMEOUT_SECS = NFS_MOUNT_SOFT_TIMEOUT_SECS * (NFS_MOUNT_RETRIES + 1) + 5
NFS_PORTMAPPER_PORT = 111
NFS_PORTMAPPER_WAIT_SECS = 15.0
NFS_DRIVE_PROBE_TIMEOUT_SECS = 15.0
NFS_EMPTY_DRIVE_CONFIRM_PROBES = 2

# Hard wall-clock limits for user-session commands that can block behind a wedged NfsRdr.
NET_USE_TIMEOUT_SECS = 10
UMOUNT_TIMEOUT_SECS = 10
UNC_DELETE_TIMEOUT_SECS = 5
QUICK_COMMAND_TIMEOUT_SECS = 5
POWERSHELL_TIMEOUT_SECS = 15
