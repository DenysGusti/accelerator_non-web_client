"""
``accli mount start`` / ``stop`` / ``status`` on Windows.

The daemon (hf-mount-nfs.exe) needs admin rights, so it is started by the ``accli-mount-nfs``
scheduled task, directly when accli itself is elevated, or through a UAC prompt. The drive letter
is always mapped in the *user's* session with ``mount.exe`` (soft mount), because mappings are
per logon session.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from dataclasses import asdict, dataclass
from typing import Sequence

import typer
from rich import print

from . import cleanup, explorer, ledger
from .constants import (
    DAEMON_IMAGE,
    MOUNT_EXE,
    MOUNT_TASK,
    NET_USE_TIMEOUT_SECS,
    NFS_DRIVE_PROBE_TIMEOUT_SECS,
    NFS_EMPTY_DRIVE_CONFIRM_PROBES,
    NFS_MOUNT_CMD_TIMEOUT_SECS,
    NFS_MOUNT_RETRIES,
    NFS_MOUNT_SOFT_TIMEOUT_SECS,
    NFS_PORTMAPPER_PORT,
    NFS_PORTMAPPER_WAIT_SECS,
    PROGRAM_DATA_DIR,
    UMOUNT_EXE,
    UMOUNT_TASK,
    UNC_DELETE_TIMEOUT_SECS,
    UMOUNT_TIMEOUT_SECS,
)
from .ledger import MountOptions, MountRecord
from .parsing import LEGACY_LOOPBACK_HOSTS, drive_spec, loopback_host_for, normalize_drive_letter, unc_share
from .setup import load_windows_mount_config, print_log_tail, print_windows_mount_logs, stage_windows_mount_binaries
from .state import DriveInspector, DriveState, drive_state, observe_drive
from .system import CommandResult, WindowsSystem, get_system, powershell_command, ps_quote, start_process_arguments
from .watcher import start_nfs_watcher, stop_nfs_watcher

_DRIVE_ARG_RE = re.compile(r"^[a-zA-Z]:?[\\/]*$")
_STALE_HANDLE_HINT = "stale Windows NFS handle"
_UAC_ENV_KEYS = ("ACCELERATOR_MOUNT", "ACC_ENDPOINT", "ACC_CAS_ENDPOINT", "ACC_TOKEN", "HF_XET_CACHE", "HF_HOME", "XDG_CACHE_HOME")


# ---------------------------------------------------------------- daemon


def is_nfs_daemon_running() -> bool:
    return get_system().is_process_running(DAEMON_IMAGE)


def is_windows_drive_mapped(drive: str) -> bool:
    """True if the letter is active or still has a (possibly 'Unavailable') ``HKCU\\Network`` entry."""
    system = get_system()
    letter = normalize_drive_letter(drive)
    return letter in system.logical_drives() or system.persistent_mapping(letter) is not None


def wait_for_nfs_portmapper(host: str, port: int, timeout: float) -> bool:
    """Wait until the daemon's portmapper accepts two connections in a row, then let it settle."""
    system = get_system()
    deadline = system.monotonic() + timeout
    consecutive = 0
    while system.monotonic() < deadline:
        if system.tcp_port_open(host, port):
            consecutive += 1
            if consecutive >= 2:
                system.sleep(1.0)
                return True
        else:
            consecutive = 0
            system.sleep(0.3)
    return False


def ensure_nfs_daemon_stable(timeout: float, host: str) -> bool:
    """
    Make sure the task-started daemon survives the UMNT that Windows' NFS client may flush 7-8 s
    after the portmapper binds; if the daemon exits on it, start the task again.
    """
    system = get_system()
    for _ in range(3):
        if not wait_for_nfs_portmapper(host, NFS_PORTMAPPER_PORT, timeout):
            return False
        for _ in range(16):
            system.sleep(0.5)
            if not is_nfs_daemon_running():
                break
        else:
            return True
        system.sleep(1.0)
        system.run_task(MOUNT_TASK)
    return wait_for_nfs_portmapper(host, NFS_PORTMAPPER_PORT, timeout)


def wait_for_nfs_umount_idle(system: WindowsSystem, max_polls: int = 10, poll_interval: float = 0.5) -> None:
    """Wait until the ``accli-umount-nfs`` task is idle and the NfsClnt service runs again."""
    system.wait_task_idle(UMOUNT_TASK, max_polls * poll_interval, require_running_service="NfsClnt")


# ---------------------------------------------------------------- drive mapping


def probe_mounted_windows_drive(
    drive_root: str,
    timeout_secs: float = NFS_DRIVE_PROBE_TIMEOUT_SECS,
    poll_interval: float = 0.5,
) -> tuple[bool, str]:
    """
    Check that a freshly mapped drive answers in the user session. A non-empty root passes at once;
    an empty root (empty project) passes after NFS_EMPTY_DRIVE_CONFIRM_PROBES clean probes while the
    daemon lives. A stale handle (WinError 6 / EBADF) fails fast with advice instead of polling.
    Returns ``(ready, last_error)``.
    """
    system = get_system()
    empty_ok = 0
    last_err = "drive path not visible in user session"
    deadline = system.monotonic() + timeout_secs
    root = Path(drive_root)
    for _ in range(max(1, int(timeout_secs / poll_interval))):
        try:
            if not system.path_exists(root):
                empty_ok, last_err = 0, "drive path not visible in user session"
            elif system.list_dir(root):
                return True, ""
            else:
                system.stat(root)
                if is_nfs_daemon_running():
                    empty_ok += 1
                    last_err = "drive directory was empty"
                    if empty_ok >= NFS_EMPTY_DRIVE_CONFIRM_PROBES:
                        return True, ""
                else:
                    empty_ok, last_err = 0, "NFS daemon stopped while probing drive"
        except OSError as exc:
            if getattr(exc, "winerror", None) == 6 or exc.errno == 9:
                return False, f"{exc} ({_STALE_HANDLE_HINT}; close Explorer windows using {drive_root} or restart Windows)"
            empty_ok, last_err = 0, str(exc)
        if system.monotonic() >= deadline:
            break
        system.sleep(poll_interval)
    return False, last_err


def _mount_command(host: str, drive: str) -> list[str]:
    return [
        MOUNT_EXE,
        "-o", "mtype=soft",
        "-o", f"timeout={NFS_MOUNT_SOFT_TIMEOUT_SECS}",
        "-o", f"retry={NFS_MOUNT_RETRIES}",
        "-o", "rsize=32",
        "-o", "wsize=32",
        "-o", "anon",
        "-o", "nolock",
        unc_share(host),
        drive,
    ]


def _release_letter(system: WindowsSystem, drive: str) -> None:
    """Free a letter mount.exe reported as taken (error 85) without touching the daemon's share."""
    if system.run(["net", "use", drive, "/delete", "/y"], timeout=UNC_DELETE_TIMEOUT_SECS) is None:
        cleanup.kill_stuck_nfs_tools(system)
    if is_windows_drive_mapped(drive):
        if system.run([UMOUNT_EXE, "-f", drive], timeout=UMOUNT_TIMEOUT_SECS) is None:
            cleanup.kill_stuck_nfs_tools(system)
    cleanup.forget_persistent_mapping(system, drive)


def map_windows_network_drive(
    mount_point_abs,
    max_attempts: int,
    label: str = "",
    use_scheduled_task: bool = True,
) -> tuple[bool, str]:
    """
    Map ``\\\\<loopback host>\\!`` to the drive letter with a soft mount, retrying up to
    ``max_attempts`` times. Without the scheduled task (elevated or UAC start) the daemon cannot be
    restarted from here, so a dead daemon fails the mapping at once.
    """
    system = get_system()
    explorer.cleanup_stale_rdp_namespace_entries(system)
    drive = drive_spec(mount_point_abs)
    system.configure_nfs_drive_cache(normalize_drive_letter(drive))
    host = loopback_host_for(drive)
    drive_root = drive + "\\"
    last_err = ""

    for attempt in range(max_attempts):
        print(f"[cyan]Mapping network drive [white]{drive}[/white] ({unc_share(host)})...[/cyan]")
        explorer.label_drive(system, drive_root, label, host=host, notify=False)
        cleanup.kill_stuck_nfs_tools(system)
        if use_scheduled_task:
            wait_for_nfs_umount_idle(system, max_polls=10)

        if not is_nfs_daemon_running():
            if not use_scheduled_task:
                return False, "NFS daemon exited unexpectedly before drive mapping completed"
            system.run_task(MOUNT_TASK)
            wait_for_nfs_portmapper(host, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS)
        elif not system.tcp_port_open(host, NFS_PORTMAPPER_PORT):
            wait_for_nfs_portmapper(host, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS)

        res = system.run(_mount_command(host, drive), timeout=NFS_MOUNT_CMD_TIMEOUT_SECS, capture=True)
        if res is None:
            last_err = "mount.exe command timed out"
            cleanup.kill_stuck_nfs_tools(system)
        elif res.returncode == 0:
            ready, probe_err = probe_mounted_windows_drive(drive_root)
            if ready:
                explorer.label_drive(system, drive_root, label, host=host)
                return True, (res.stdout or "").strip()
            last_err = f"mount.exe reported success but drive {drive_root} was not accessible ({probe_err})"
            system.run(["net", "use", drive, "/delete", "/y"], timeout=NET_USE_TIMEOUT_SECS)
            if _STALE_HANDLE_HINT in probe_err:
                return False, last_err
            # Reset NfsClnt before the next attempt (needs the elevated umount task).
            if use_scheduled_task and system.run_task(UMOUNT_TASK):
                wait_for_nfs_umount_idle(system, max_polls=16)
        else:
            last_err = (res.stderr or res.stdout or "").strip()
            if "85" in last_err or "already in use" in last_err.lower():
                _release_letter(system, drive)
                system.sleep(1.0)

        if attempt + 1 < max_attempts:
            if not is_nfs_daemon_running():
                if not use_scheduled_task:
                    return False, f"{last_err} (NFS daemon is no longer running)"
                system.run_task(MOUNT_TASK)
            wait_for_nfs_portmapper(host, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS)
            system.sleep(1.0 + (attempt + 1) * 0.5)

    return False, last_err


# ---------------------------------------------------------------- start


def find_available_windows_drive(preferred: str) -> str | None:
    """``preferred`` if a new mount may use it, else X, Y, Z, then V down to D; None if all are taken."""
    inspector = DriveInspector(get_system())
    order = [preferred.upper(), "X", "Y", "Z"] + [chr(c) for c in range(ord("V"), ord("D") - 1, -1)]
    return next((f"{letter}:" for letter in dict.fromkeys(order) if inspector.state(letter).is_available), None)


@dataclass(frozen=True)
class ActiveMount:
    letter: str | None
    """None when an older version mounted at a folder."""
    project: str | None


def active_mount(system: WindowsSystem, config_dir: Path = PROGRAM_DATA_DIR) -> ActiveMount | None:
    """This user's mount (ledger), else the task's config, which is all older versions wrote."""
    record = ledger.load(system)
    if record is not None:
        return ActiveMount(normalize_drive_letter(record.drive), record.project_slug)
    cfg = load_windows_mount_config(config_dir)
    if cfg:
        return ActiveMount(normalize_drive_letter(cfg.get("mount_point") or ""), cfg.get("project_slug"))
    return None


def exit_if_already_mounted(options: MountOptions, mount_point: Path | None) -> None:
    """
    ``accli mount start`` for the mount that is running is a no-op: exit 0, before any network or
    download step could fail it. Only this user's record counts, with equal options, and only while
    the NFS client tracks the drive and the daemon answers on that drive's own address. Anything
    less returns, and the start goes on to refuse a second daemon.
    """
    system = get_system()
    record = ledger.load(system)
    requested = _parse_drive_arg(mount_point) if mount_point is not None else None
    # The running daemon must be the one this record was written for: a daemon started by anything
    # that did not update the record (e.g. another accli version) has another PID.
    if (
        record is None
        or record.options != options
        or requested not in (None, normalize_drive_letter(record.drive))
        or system.process_ids(DAEMON_IMAGE) != [record.daemon_pid]
        or not _drive_answers(system, record)
    ):
        return
    # The watcher may have died with an earlier logon session; this starts one only if none runs.
    start_nfs_watcher(record.drive, interval=30)
    print(f"[bold green][OK] Project '{options.project_slug}' is already mounted at [white]{record.drive}[/white].[/bold green]")
    raise typer.Exit(0)


def _letter_taken_from_our_daemon(system: WindowsSystem, letter: str, inspector: DriveInspector) -> bool:
    """
    This user's mount lost its letter to another drive (e.g. a login script's SMB share) while its
    daemon still runs. Needs proof on both sides: the daemon is the one this user's record started,
    and the NFS client no longer tracks the letter (an unreadable drive target is not proof).
    """
    record = ledger.load(system)
    if record is None or normalize_drive_letter(record.drive) != letter:
        return False
    if record.daemon_pid is None or system.process_ids(DAEMON_IMAGE) != [record.daemon_pid]:
        return False
    table = inspector.nfs_client_mounts
    return table is not None and letter not in table and inspector.state(letter) is DriveState.FOREIGN


def _drive_answers(system: WindowsSystem, record: MountRecord) -> bool:
    inspector = DriveInspector(system)
    letter = normalize_drive_letter(record.drive)
    tracked = inspector.nfs_client_mounts  # None (unknown) is not proof
    return (
        tracked is not None
        and letter in tracked
        and inspector.state(letter) is DriveState.LIVE
        and system.tcp_port_open(record.host, NFS_PORTMAPPER_PORT)
    )


def resolve_windows_start_mount_point(mount_point: Path | None, config_dir: Path = PROGRAM_DATA_DIR) -> Path:
    """Refuse a second daemon, reclaim letters left by earlier mounts, and pick the drive letter."""
    system = get_system()
    requested = _parse_drive_arg(mount_point) if mount_point is not None else None
    if is_nfs_daemon_running():
        active = active_mount(system, config_dir)
        where = f" for project '{active.project}' at '{active.letter}:'" if active is not None and active.letter else ""
        print(f"[bold red]ERROR: A mount daemon is already running{where}.[/bold red]")
        print("[yellow]Please run 'accli mount stop' to unmount before starting a new mount.[/yellow]")
        raise typer.Exit(1)

    # No daemon runs, so any accli loopback symlink the NFS client does not track is a leftover of
    # sleep or a crash; removing it keeps the letter from drifting (W: -> X: -> Y:).
    reclaimed = cleanup.reclaim_all_orphaned(system)
    if reclaimed:
        print(f"[cyan]Reclaimed drive letter(s) left by an earlier mount: [white]{', '.join(reclaimed)}[/white][/cyan]")

    if requested is not None and drive_state(system, requested).is_available:
        drive = f"{requested}:"
    else:
        if requested is not None:
            print(f"[yellow]Warning: Drive '{requested}:' is already in use.[/yellow]")
        drive = find_available_windows_drive("W")
        if drive is None:
            print("[bold red]ERROR: No available Windows drive letters found.[/bold red]")
            raise typer.Exit(1)
        print(f"[cyan]Selected available drive letter: [bold white]{drive}[/bold white][/cyan]")
    cleanup.forget_persistent_mapping(system, drive)
    return Path(drive)


def _parse_drive_arg(mount_point: Path) -> str:
    """``w`` / ``W:`` / ``W:\\`` -> ``"W"``; anything else is an error (Windows mounts need a letter)."""
    text = str(mount_point).strip()
    if not _DRIVE_ARG_RE.match(text):
        print(f"[bold red]ERROR: Invalid Windows drive letter provided: '{text}'.[/bold red]")
        print("[yellow]On Windows, the mount point must be a valid drive letter (e.g., 'W:').[/yellow]")
        raise typer.Exit(1)
    return text[0].upper()


def _finish_start(system: WindowsSystem, mount_point_abs: Path, options: MountOptions, launch: str, daemon_pid: int | None = None) -> None:
    drive = drive_spec(mount_point_abs)
    if daemon_pid is None:  # started by the task or through UAC: find it (its PID is visible, not openable)
        running = system.process_ids(DAEMON_IMAGE)
        daemon_pid = running[0] if len(running) == 1 else None
    record = MountRecord(drive=drive, host=loopback_host_for(drive), launch=launch, daemon_pid=daemon_pid, **asdict(options))
    ledger.save(system, record)
    start_nfs_watcher(drive, interval=30)
    print(f"[bold green][OK] NFS mount successfully mapped at [white]{drive}[/white]![/bold green]")
    print("[cyan]Use 'umount' or 'accli mount stop' to unmount the drive.[/cyan]")


def _start_windows_mount_via_task(
    system: WindowsSystem,
    *,
    options: MountOptions,
    mount_point_abs: Path,
    token: str,
    db_path: str,
    server_xet_cache_dir: Path,
    hf_mount_bin: Path,
    config_dir: Path = PROGRAM_DATA_DIR,
) -> bool:
    """Start the daemon via the ``accli-mount-nfs`` task (no UAC). False means: fall back to UAC."""
    host = loopback_host_for(mount_point_abs)
    print("[cyan]Triggering elevated NFS mount via Task Scheduler (no UAC prompt)...[/cyan]")
    try:
        config_dir.mkdir(parents=True, exist_ok=True)
        target_bin = stage_windows_mount_binaries(hf_mount_bin, config_dir=config_dir)
        config = {
            "token": token,
            "server_url": options.server_url,
            "mode": options.mode,
            "project_slug": options.project_slug,
            "mount_point": str(mount_point_abs),
            "hf_mount_bin": str(target_bin),
            "db_path": db_path,
            "xet_cache_dir": str(server_xet_cache_dir),
            "overlay": options.overlay,
            "read_only": options.read_only,
            "skip_auto_mount": True,  # the daemon only serves; the letter is mapped in the user session
        }
        (config_dir / "mount_config.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    except OSError as e:
        print(f"[bold red]ERROR: Task Scheduler trigger failed: {e}[/bold red]")
        print("[yellow]Falling back to UAC elevation...[/yellow]")
        return False

    if not system.run_task(MOUNT_TASK):
        print(f"[bold red][ERROR] Failed to execute Scheduled Task '{MOUNT_TASK}'.[/bold red]")
        print("[yellow]Falling back to UAC elevation...[/yellow]")
        return False

    print("[cyan]Waiting for elevated NFS daemon to initialize...[/cyan]")
    if not ensure_nfs_daemon_stable(30.0, host=host):
        print(f"[bold red][ERROR] Timed out waiting for NFS daemon to bind to {host}:{NFS_PORTMAPPER_PORT}.[/bold red]")
        print_windows_mount_logs(config_dir=config_dir)
        system.run_task(UMOUNT_TASK)  # do not leave a slow-starting daemon behind
        raise typer.Exit(1)

    success, err_msg = map_windows_network_drive(mount_point_abs, 5, label=options.project_slug)
    if success:
        _finish_start(system, mount_point_abs, options, launch="task")
        return True

    print(f"[bold red][ERROR] NFS daemon started, but failed to map drive {mount_point_abs} in user session.[/bold red]")
    if err_msg:
        print(f"[red]{err_msg}[/red]")
    print_windows_mount_logs(config_dir=config_dir)
    system.run_task(UMOUNT_TASK)  # do not leave the daemon running for a failed mount
    print("[yellow]Tip: Make sure Windows NFS client feature was fully enabled and the PC was restarted.[/yellow]")
    raise typer.Exit(1)


def _start_windows_mount_as_admin(system: WindowsSystem, *, options: MountOptions, mount_point_abs: Path, args: Sequence[str], env: dict[str, str]) -> None:
    """
    Already elevated: spawn hf-mount-nfs.exe directly and map the drive with mtype=soft ourselves
    (hf-mount's own mapping is mtype=hard, which can freeze Explorer on a stalled RPC).
    """
    host = loopback_host_for(mount_point_abs)
    drive_root = drive_spec(mount_point_abs) + "\\"
    system.configure_nfs_drive_cache(normalize_drive_letter(mount_point_abs))
    explorer.label_drive(system, drive_root, label=options.project_slug, host=host, notify=False)

    log_path = system.user_state_dir() / "mount.log"
    process = system.spawn_daemon(args, {**env, "HF_MOUNT_SKIP_AUTO_MOUNT": "1"}, log_path)

    print("[cyan]Waiting for NFS daemon to initialize...[/cyan]")
    portmapper_ready = wait_for_nfs_portmapper(host, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS)

    def _fail(message: str) -> None:
        print(f"[bold red][ERROR] {message}[/bold red]")
        print_log_tail(log_path, heading="[red]Recent log output:[/red]")
        print(f"[yellow]Please check the log file at {log_path} for more details.[/yellow]")
        raise typer.Exit(1)

    if process.poll() is not None:
        _fail(f"NFS daemon failed to start (exit code {process.returncode}).")
    if not portmapper_ready:
        process.terminate()
        _fail(f"Timed out waiting for NFS daemon to bind to {host}:{NFS_PORTMAPPER_PORT}.")

    success, err_msg = map_windows_network_drive(mount_point_abs, 5, label=options.project_slug, use_scheduled_task=False)
    if success:
        _finish_start(system, mount_point_abs, options, launch="admin", daemon_pid=process.pid)
        return

    process.terminate()
    print(f"[bold red][ERROR] NFS daemon started, but failed to map drive {mount_point_abs}.[/bold red]")
    if err_msg:
        print(f"[red]{err_msg}[/red]")
    print_log_tail(log_path, heading="[red]Recent log output:[/red]")
    raise typer.Exit(1)


def _uac_daemon_command(hf_mount_bin: Path, args: Sequence[str], env: dict[str, str]) -> list[str]:
    env_setup = "".join(f"$env:{key}={ps_quote(env[key])}; " for key in _UAC_ENV_KEYS if key in env)
    env_setup += "$env:HF_MOUNT_SKIP_AUTO_MOUNT='1'; "
    return powershell_command(
        f"{env_setup}Start-Process -FilePath {ps_quote(str(hf_mount_bin))} -ArgumentList {start_process_arguments(args[1:])} -Verb RunAs"
    )


def _start_windows_mount_via_uac(
    system: WindowsSystem,
    *,
    options: MountOptions,
    mount_point_abs: Path,
    hf_mount_bin: Path,
    args: Sequence[str],
    env: dict[str, str],
    config_dir: Path = PROGRAM_DATA_DIR,
) -> None:
    """No task and not elevated: start the daemon through a UAC prompt."""
    host = loopback_host_for(mount_point_abs)
    print("[yellow]Notice: Task Scheduler gateway is not active. Falling back to dynamic UAC elevation...[/yellow]")
    print("[italic]A UAC administrator elevation prompt will appear shortly...[/italic]")

    elevate = system.run_waiting_for_person(_uac_daemon_command(hf_mount_bin, args, env))
    if elevate.returncode != 0:
        print("[bold red][ERROR] Administrative elevation failed or was denied.[/bold red]")
        print("[yellow]Tip: Please request your IT Administrator to run 'setup-nfs.ps1' to configure the passwordless Task Scheduler gateway.[/yellow]")
        if elevate.stderr:
            print(f"[red]{elevate.stderr.strip()}[/red]")
        raise typer.Exit(1)

    print("[cyan]Waiting for elevated NFS daemon to initialize...[/cyan]")
    if not wait_for_nfs_portmapper(host, NFS_PORTMAPPER_PORT, NFS_PORTMAPPER_WAIT_SECS):
        print(f"[bold red][ERROR] Timed out waiting for NFS daemon to bind to {host}:{NFS_PORTMAPPER_PORT}.[/bold red]")
        print_windows_mount_logs(config_dir=config_dir)
        raise typer.Exit(1)

    success, err_msg = map_windows_network_drive(mount_point_abs, 5, label=options.project_slug, use_scheduled_task=False)
    if success:
        _finish_start(system, mount_point_abs, options, launch="uac")
        return

    print(f"[bold red][ERROR] NFS daemon spawned elevated, but failed to map drive {mount_point_abs} in user session.[/bold red]")
    if err_msg:
        print(f"[red]{err_msg}[/red]")
    print_windows_mount_logs(config_dir=config_dir)
    raise typer.Exit(1)


def start_windows_mount(
    *,
    options: MountOptions,
    mount_point_abs: Path,
    token: str,
    db_path: str,
    cache_base: Path,
    server_xet_cache_dir: Path,
    hf_mount_bin: Path,
    env: dict[str, str],
    config_dir: Path = PROGRAM_DATA_DIR,
) -> None:
    """Start the daemon (task, elevated spawn, or UAC) and map the drive in the user session."""
    args = [
        str(hf_mount_bin),
        "--token-file", db_path,
        "--hub-endpoint", options.server_url,
        "--cache-dir", str(cache_base / "hf-mount"),
        "--uid", "0",
        "--gid", "0",
        options.mode,
        options.project_slug,
        str(mount_point_abs),
    ]
    if options.overlay:
        args.append("--overlay")
    if options.read_only:
        args.append("--read-only")

    print(f"[bold cyan]Starting Windows NFS mount for project '[white]{options.project_slug}[/white]' at '[white]{mount_point_abs}[/white]' in background...[/bold cyan]")
    system = get_system()
    admin = system.is_admin()
    if not admin and system.task_exists(MOUNT_TASK):
        if _start_windows_mount_via_task(
            system,
            options=options,
            mount_point_abs=mount_point_abs,
            token=token,
            db_path=db_path,
            server_xet_cache_dir=server_xet_cache_dir,
            hf_mount_bin=hf_mount_bin,
            config_dir=config_dir,
        ):
            return
    try:
        if admin:
            _start_windows_mount_as_admin(system, options=options, mount_point_abs=mount_point_abs, args=args, env=env)
        else:
            _start_windows_mount_via_uac(
                system,
                options=options,
                mount_point_abs=mount_point_abs,
                hf_mount_bin=hf_mount_bin,
                args=args,
                env=env,
                config_dir=config_dir,
            )
    except OSError as e:
        print(f"[bold red]ERROR: Failed to spawn Windows mount process: {e}[/bold red]")
        raise typer.Exit(1)


# ---------------------------------------------------------------- stop


def resolve_windows_stop_mount_point(mount_point: Path | None, config_dir: Path = PROGRAM_DATA_DIR) -> Path:
    """The drive to unmount: the argument, else this user's last mount, else the task config, else W:."""
    system = get_system()
    active = (active_mount(system, config_dir) or ActiveMount(None, None)).letter
    if mount_point is None:
        requested = active or "W"
        print(f"[cyan]No mount point specified. Selected active mount point: [bold white]{requested}:[/bold white][/cyan]")
    else:
        requested = _parse_drive_arg(mount_point)

    # `net use <letter> /delete` would disconnect whatever the letter is, e.g. the user's SMB home drive.
    # Only this user's own mount may be stopped then, and only its daemon is ended.
    inspector = DriveInspector(system)
    if inspector.state(requested) is DriveState.FOREIGN and not _letter_taken_from_our_daemon(system, requested, inspector):
        print(f"[bold red]ERROR: Drive '{requested}:' is not an Accelerator mount; leaving it untouched.[/bold red]")
        if active and active != requested:
            print(f"[yellow]The active mount is at '{active}:': accli mount stop {active}:[/yellow]")
        elif active == requested and is_nfs_daemon_running():
            print(
                f"[yellow]If your mount lost '{requested}:' to this drive, end its daemon without touching the drive: "
                f"schtasks /run /tn {UMOUNT_TASK} (this ends every Accelerator mount on this PC).[/yellow]"
            )
        raise typer.Exit(1)
    # Stopping kills the single daemon: refuse another letter unless it is itself an active drive.
    if active and requested != active and requested not in system.logical_drives() and is_nfs_daemon_running():
        print(f"[bold red]ERROR: You requested to stop '{requested}:', but the active daemon is mounted at '{active}:'.[/bold red]")
        print(f"[yellow]To stop the server, please run: accli mount stop {active}:[/yellow]")
        raise typer.Exit(1)
    return Path(f"{requested}:")


def _unmap_in_user_session(
    system: WindowsSystem, drive: str, hosts: Sequence[str]
) -> tuple[CommandResult | None, bool]:
    """
    Remove the drive and the loopback UNC connections in the user's session. Every call has a hard
    timeout; if one expires while the daemon still runs, NfsRdr is wedged behind an unanswered RPC
    and further calls would hang too, so give up early and let the daemon be killed first.
    Returns ``(last unmount result, whether a call timed out)``.
    """
    timed_out = False

    def _timed_out_now() -> bool:
        nonlocal timed_out
        timed_out = True
        cleanup.kill_stuck_nfs_tools(system)
        return is_nfs_daemon_running()

    res = system.run(["net", "use", drive, "/delete", "/y"], timeout=NET_USE_TIMEOUT_SECS, capture=True)
    if res is None and _timed_out_now():
        return res, True
    # `net use /delete` can exit 0 yet leave an 'Unavailable' HKCU\Network entry, so fall back to
    # `umount -f` whenever it failed or anything of the drive is left.
    if res is None or res.returncode != 0 or is_windows_drive_mapped(drive):
        res = system.run([UMOUNT_EXE, "-f", drive], timeout=UMOUNT_TIMEOUT_SECS, capture=True)
        if res is None and _timed_out_now():
            return res, True
    for host in hosts:
        if system.run(["net", "use", unc_share(host), "/delete", "/y"], timeout=UNC_DELETE_TIMEOUT_SECS) is None and _timed_out_now():
            break
    return res, timed_out


def _revive_daemon_for_unmount(system: WindowsSystem, drive: str, default_host: str) -> None:
    """
    A drive the NFS client still tracks cannot be unmapped while its daemon is dead (NfsRdr waits
    for answers), so start the daemon briefly. Not needed for orphaned symlinks: remove those.
    """
    if cleanup.reclaim_if_orphaned(system, drive):
        return
    obs = observe_drive(system, drive)
    host = obs.host or default_host
    if system.run_task(MOUNT_TASK):
        wait_for_nfs_portmapper(host, NFS_PORTMAPPER_PORT, 5.0)


def _terminate_daemon(system: WindowsSystem, mount_point_abs: Path, drive: str, admin: bool, record: MountRecord | None) -> None:
    if not admin and system.task_exists(UMOUNT_TASK):
        print("[cyan]Triggering elevated NFS daemon termination via Task Scheduler...[/cyan]")
        system.run_task(UMOUNT_TASK)
        for _ in range(10):
            system.sleep(0.5)
            if not is_nfs_daemon_running():
                break
        cleanup.kill_stuck_nfs_tools(system)
        system.wait_task_idle(MOUNT_TASK, 5.0)
        wait_for_nfs_umount_idle(system, max_polls=16)
        for _ in range(10):
            if not is_windows_drive_mapped(drive):
                break
            system.sleep(0.3)
    elif admin:
        system.end_task(MOUNT_TASK)
        if record is not None and record.daemon_pid and system.process_image(record.daemon_pid) == DAEMON_IMAGE:
            system.terminate_process(record.daemon_pid)
        system.run_powershell(
            f"Get-CimInstance Win32_Process -Filter \"name='{DAEMON_IMAGE}'\" | "
            f"Where-Object {{ $_.CommandLine -like {ps_quote('*' + str(mount_point_abs) + '*')} }} | "
            "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
        )
    elif is_nfs_daemon_running():  # no prompt when there is nothing to end
        print("[yellow]Notice: Task Scheduler gateway is not active. Requesting UAC elevation to terminate daemon...[/yellow]")
        system.run_waiting_for_person(powershell_command(
            "Start-Process powershell.exe -ArgumentList '-NoProfile -ExecutionPolicy Bypass -Command "
            f"\"Stop-ScheduledTask -TaskName {MOUNT_TASK} -ErrorAction SilentlyContinue; "
            f"Get-CimInstance Win32_Process -Filter \\\"name=''{DAEMON_IMAGE}''\\\" | "
            "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }\"' "
            "-Verb RunAs -Wait"
        ))


def stop_windows_mount(mount_point_abs: Path) -> None:
    """Unmap the drive, stop the watcher and the daemon, and clean up everything accli left behind."""
    system = get_system()
    drive = drive_spec(mount_point_abs)
    print(f"[bold cyan]Stopping mount at '[white]{drive}[/white]' on Windows...[/bold cyan]")
    admin = system.is_admin()
    record = ledger.load(system)
    host = loopback_host_for(drive)
    hosts = (host, *LEGACY_LOOPBACK_HOSTS)

    # The letter may since have been taken by another drive (e.g. a login script's SMB share);
    # resolve_windows_stop_mount_point let it through only with proof that the daemon is ours.
    # Never unmap it: checking the proof again here could fail (e.g. mount.exe timing out).
    taken_over = drive_state(system, drive) is DriveState.FOREIGN

    stop_nfs_watcher(drive)
    if taken_over:
        print(f"[yellow]{drive} is now another drive; leaving it connected and ending only the mount daemon.[/yellow]")
        res, timed_out = None, False
    else:
        if normalize_drive_letter(drive) in system.logical_drives() and not is_nfs_daemon_running():
            _revive_daemon_for_unmount(system, drive, host)
        res, timed_out = _unmap_in_user_session(system, drive, hosts)
    cleanup.kill_stuck_nfs_tools(system)
    _terminate_daemon(system, mount_point_abs, drive, admin, record)

    if timed_out and is_windows_drive_mapped(drive):
        # The daemon is gone, so NfsRdr fails pending requests fast: finish what was skipped.
        retry = system.run([UMOUNT_EXE, "-f", drive], timeout=5, capture=True)
        res = retry if retry is not None else res
    if timed_out or taken_over:
        for h in hosts:
            system.run(["net", "use", unc_share(h), "/delete", "/y"], timeout=UNC_DELETE_TIMEOUT_SECS)

    cleanup.forget_persistent_mapping(system, drive)
    cleanup.reclaim_if_orphaned(system, drive)
    explorer.clear_loopback_labels(system)
    _report_stop(system, drive, res, keep_letter=taken_over)


def _report_stop(system: WindowsSystem, drive: str, res: CommandResult | None, keep_letter: bool = False) -> None:
    """Success means: the letter is gone (or, when it belongs to another drive now, the daemon is)
    and no accli entry is left in ``HKCU\\Network``."""
    letter = normalize_drive_letter(drive)
    leftover = system.persistent_mapping(letter)
    still_mounted = is_nfs_daemon_running() if keep_letter else letter in system.logical_drives()
    if still_mounted or (leftover is not None and leftover.is_accli_loopback_nfs):
        print("[yellow]Attempted to unmount. Please verify drive status manually using 'umount'.[/yellow]")
        if res is not None and res.stderr:
            print(f"[red]{res.stderr.strip()}[/red]")
        return
    ledger.clear(system, drive)
    if not keep_letter:
        system.broadcast_drive_change(letter, arrival=False)
    print("[bold green][OK] Mount stopped successfully.[/bold green]")
    print("[cyan]Note: If mounting again, please allow a few seconds for the Windows NFS network cache to clear.[/cyan]")


# ---------------------------------------------------------------- status


def print_windows_mount_status() -> None:
    """Show what is mounted and whether the daemon runs."""
    system = get_system()
    print("[bold cyan]Active NFS mounts on Windows:[/bold cyan]")
    running = is_nfs_daemon_running()
    record = ledger.load(system)
    if running and record is not None:
        print(f"[cyan]Project '[white]{record.project_slug}[/white]' at [white]{record.drive}[/white] (daemon on {record.host}).[/cyan]")
    table = system.nfs_client_table_text() if running else None
    if table and table.strip():
        print(table)
    elif running:
        print(f"[cyan]{DAEMON_IMAGE} process is running in the background.[/cyan]")
    else:
        print("[cyan]No running mounts found.[/cyan]")
