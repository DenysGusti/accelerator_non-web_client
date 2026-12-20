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
# Mitigation for infinite READDIR loop / Explorer hang on large directories:
# nfsserve's `nfsproc3_readdir` ignores `args.cookie` (calling `readdir_simple` -> `start_after=0`),
# so any directory whose READDIR entries exceed `rsize` loops forever returning page 1 with eof=false.
# Setting 1024 KB (1 MiB, Windows Client for NFS max and nfsserve's `dtpref`/`rtmax`/`wtmax`) keeps
# multi-hundred-file directories in a single READDIR reply until upstream merges the cookie fix into
# the `feat/portmap-listener` branch pinned by hf-mount.
#   - https://github.com/iiasa/accelerator_non-web_client/issues/52
#   - https://github.com/huggingface/nfsserve/pull/50
#   - https://github.com/huggingface/nfsserve/pull/44
NFS_MOUNT_RSIZE_KB = 1024
NFS_MOUNT_WSIZE_KB = 1024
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
