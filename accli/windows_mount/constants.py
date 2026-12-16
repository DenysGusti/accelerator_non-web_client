"""Tunables, paths and names shared by the Windows mount layers."""

from __future__ import annotations

from pathlib import Path

PROGRAM_DATA_DIR = Path("C:/ProgramData/accli")

MOUNT_EXE = "C:\\Windows\\System32\\mount.exe"
UMOUNT_EXE = "C:\\Windows\\System32\\umount.exe"
DAEMON_IMAGE = "hf-mount-nfs.exe"
MOUNT_TASK = "accli-mount-nfs"
UMOUNT_TASK = "accli-umount-nfs"

# A soft mount gives up on a request after timeout x (retry + 1) and then returns an empty result.
# That budget must outlast hf-mount's 30 s read_fetch_timeout, so a slow CAS fetch is not cut off
# (issue #52). Windows caps the per-try timeout of a new mount at 10 s whatever is requested
# (`timeout=35` is shown as 10.0 and a stalled request fails after 20 s), so the budget comes from
# retries: measured 40 s for 10 s x 4 tries. Soft mounts allow at most 10 retries.
NFS_MOUNT_SOFT_TIMEOUT_SECS = 10
NFS_MOUNT_RETRIES = 3
NFS_MOUNT_RPC_BUDGET_SECS = NFS_MOUNT_SOFT_TIMEOUT_SECS * (NFS_MOUNT_RETRIES + 1)
# Keep the mount.exe command timeout above the worst-case soft-mount RPC budget.
NFS_MOUNT_CMD_TIMEOUT_SECS = NFS_MOUNT_RPC_BUDGET_SECS + 5
NFS_PORTMAPPER_PORT = 111
NFS_PORTMAPPER_WAIT_SECS = 15.0
NFS_DRIVE_PROBE_TIMEOUT_SECS = 15.0
NFS_EMPTY_DRIVE_CONFIRM_PROBES = 2

# Hard wall-clock limits for user-session commands that can block behind a wedged NfsRdr.
NET_USE_TIMEOUT_SECS = 10
UMOUNT_TIMEOUT_SECS = 10
UNC_DELETE_TIMEOUT_SECS = 5
QUICK_COMMAND_TIMEOUT_SECS = 5
# schtasks took up to 8 s under full CPU load (12 cores busy); a timeout there means "no task" and a UAC prompt.
SCHTASKS_TIMEOUT_SECS = 30
POWERSHELL_TIMEOUT_SECS = 15
