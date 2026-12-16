"""Windows WinFsp mount lifecycle, one-time MSI setup, and status helpers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Dict, Optional

import requests
import typer
from rich import print

from . import internal_certs, windows_mount

WINFSP_MSI_URL = "https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi"
WINFSP_MSI_SHA256 = "36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19"
WINFSP_STATE_FILE = Path.home() / ".accli" / "winfsp_mount.json"
WINFSP_LOG_FILE = Path.home() / ".accli" / "winfsp_mount.log"
WINFSP_READY_TIMEOUT_SECS = 20.0
WINFSP_STOP_TIMEOUT_SECS = 5.0
CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200


def _winfsp_dll_name() -> str:
    return "winfsp-x64.dll"


def is_winfsp_installed() -> bool:
    """Return True if the WinFsp runtime DLL is installed on this Windows machine."""
    dll_name = _winfsp_dll_name()
    try:
        import winreg

        for subkey in ("SOFTWARE\\WOW6432Node\\WinFsp", "SOFTWARE\\WinFsp"):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
                    install_dir, _ = winreg.QueryValueEx(key, "InstallDir")
                    if isinstance(install_dir, str) and (Path(install_dir) / "bin" / dll_name).is_file():
                        return True
            except OSError:
                continue
    except Exception:
        pass

    for fallback in (
        Path("C:/Program Files (x86)/WinFsp/bin") / dll_name,
        Path("C:/Program Files/WinFsp/bin") / dll_name,
    ):
        if fallback.is_file():
            return True
    return False


def ensure_winfsp_installed(no_prompt: Optional[bool] = None) -> None:
    """
    Ensure WinFsp is installed for Windows FUSE mounts.
    If missing, downloads the signed WinFsp MSI and installs it silently with a single UAC prompt
    (unless ACCLI_NO_PROMPT=1, in which case it exits with code 3 and an ACTION REQUIRED message).
    """
    if is_winfsp_installed():
        return

    if no_prompt is None:
        no_prompt = not internal_certs.can_prompt()

    if no_prompt:
        print(
            "[bold yellow]ACTION REQUIRED: WinFsp must be installed once (administrator prompt) "
            "for Windows FUSE mounts.[/bold yellow]"
        )
        print(
            "[cyan]Run in an Administrator PowerShell: "
            f'$msi = "$env:TEMP\\winfsp.msi"; curl.exe -fsSL -o $msi "{WINFSP_MSI_URL}"; '
            f'if ((Get-FileHash $msi -Algorithm SHA256).Hash -ne "{WINFSP_MSI_SHA256}") {{ throw "SHA256 mismatch" }}; '
            'Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /qn ADDLOCAL=Core /norestart"[/cyan]'
        )
        raise typer.Exit(3)

    print("[cyan]WinFsp is not installed. Downloading signed WinFsp installer (one-time setup)...[/cyan]")
    tmp_dir = Path(tempfile.mkdtemp(prefix="accli-winfsp-"))
    msi_path = tmp_dir / f"winfsp-{secrets.token_hex(8)}.msi"
    try:
        try:
            resp = requests.get(WINFSP_MSI_URL, stream=True, timeout=60)
            resp.raise_for_status()
            digest = hashlib.sha256()
            with open(msi_path, "wb") as f:
                for chunk in resp.iter_content(chunk_size=65536):
                    if chunk:
                        digest.update(chunk)
                        f.write(chunk)
            actual_sha256 = digest.hexdigest().upper()
            if actual_sha256 != WINFSP_MSI_SHA256:
                print(
                    f"[bold red]ERROR: WinFsp installer SHA256 mismatch "
                    f"(expected {WINFSP_MSI_SHA256}, got {actual_sha256}).[/bold red]"
                )
                raise typer.Exit(1)
        except typer.Exit:
            raise
        except Exception as e:
            print(f"[bold red]ERROR: Failed to download WinFsp installer: {e}[/bold red]")
            raise typer.Exit(1)

        # Re-verify the on-disk file right before elevation to narrow TOCTOU.
        verify_digest = hashlib.sha256()
        with open(msi_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                verify_digest.update(chunk)
        if verify_digest.hexdigest().upper() != WINFSP_MSI_SHA256:
            print("[bold red]ERROR: WinFsp installer failed pre-elevation integrity check.[/bold red]")
            raise typer.Exit(1)

        print("[yellow]Approve the Windows administrator prompt to install WinFsp (one-time)...[/yellow]")
        escaped_msi = str(msi_path).replace("'", "''")
        ps_cmd = (
            f"$p = Start-Process msiexec.exe -Verb RunAs -Wait -PassThru "
            f"-ArgumentList '/i \"{escaped_msi}\" /qn ADDLOCAL=Core /norestart'; "
            f"exit $p.ExitCode"
        )
        try:
            # No hard timeout: user may take time to read/approve the UAC prompt.
            res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                errors="replace",
            )
        except Exception as e:
            print(f"[bold red]ERROR: WinFsp installation failed: {e}[/bold red]")
            raise typer.Exit(1)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    if res.returncode == 1641:
        print(
            "[bold yellow]ACTION REQUIRED: WinFsp was installed and Windows has initiated a reboot. "
            "Please run 'accli mount start' after the restart.[/bold yellow]"
        )
        raise typer.Exit(3)

    if res.returncode not in (0, 3010):
        print(f"[bold red]ERROR: WinFsp installation did not complete (exit code {res.returncode}).[/bold red]")
        if res.stderr and res.stderr.strip():
            print(f"[red]{res.stderr.strip()}[/red]")
        raise typer.Exit(1)

    if res.returncode == 3010:
        if not is_winfsp_installed():
            print(
                "[bold yellow]ACTION REQUIRED: WinFsp was installed, but Windows requires a reboot "
                "before mounting. Please restart your computer and run 'accli mount start' again.[/bold yellow]"
            )
            raise typer.Exit(3)
        print("[yellow]WinFsp installed (Windows recommends a reboot to complete setup).[/yellow]")
    elif not is_winfsp_installed():
        print("[bold red]ERROR: WinFsp installer exited 0, but winfsp-x64.dll was not found.[/bold red]")
        raise typer.Exit(1)

    print("[bold green][OK] WinFsp installed successfully.[/bold green]")


def _current_user_filter_args() -> list[str]:
    """Return tasklist `/FI USERNAME eq ...` args scoped to the current user on shared PCs."""
    username = os.environ.get("USERNAME", "").strip()
    if not username:
        return []
    return ["/FI", f"USERNAME eq {username}"]


def is_winfsp_pid_running(pid: int) -> bool:
    """
    Return True ONLY if a process with the given PID is alive, owned by the current user,
    AND its image name is ``hf-mount-winfsp.exe`` (prevents killing unrelated or other users' processes).
    """
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        cmd = [
            "tasklist",
            "/FI", f"PID eq {pid}",
            "/FI", "IMAGENAME eq hf-mount-winfsp.exe",
            *_current_user_filter_args(),
            "/NH",
        ]
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        out = res.stdout or ""
        return "hf-mount-winfsp.exe" in out and re.search(rf"\b{pid}\b", out) is not None
    except Exception:
        return False


def is_winfsp_process_running() -> bool:
    """Return True if any hf-mount-winfsp.exe process owned by the current user is running."""
    try:
        cmd = [
            "tasklist",
            "/FI", "IMAGENAME eq hf-mount-winfsp.exe",
            *_current_user_filter_args(),
            "/NH",
        ]
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        return "hf-mount-winfsp.exe" in (res.stdout or "")
    except Exception:
        return False


def load_winfsp_state(state_file: Path = WINFSP_STATE_FILE) -> Optional[dict]:
    """Load the persisted WinFsp mount state JSON, or return None if missing/corrupt."""
    if not state_file.is_file():
        return None
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def save_winfsp_state(state: dict, state_file: Path = WINFSP_STATE_FILE) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")


def clear_winfsp_state(state_file: Path = WINFSP_STATE_FILE) -> None:
    try:
        state_file.unlink(missing_ok=True)
    except Exception:
        pass


def is_winfsp_mount_running(state_file: Path = WINFSP_STATE_FILE) -> bool:
    """Return True if an accli WinFsp mount daemon is currently running."""
    state = load_winfsp_state(state_file)
    if state and is_winfsp_pid_running(state.get("pid", -1)):
        return True
    return is_winfsp_process_running()


def _normalize_drive_str(mount_point: Path) -> str:
    s = str(mount_point).strip().rstrip("\\/")
    if re.match(r"^[a-zA-Z]$", s):
        return f"{s.upper()}:"
    if re.match(r"^[a-zA-Z]:$", s):
        return s.upper()
    return str(mount_point.resolve()).rstrip("\\/")


def resolve_winfsp_start_mount_point(
    mount_point: Optional[Path],
    state_file: Path = WINFSP_STATE_FILE,
) -> Path:
    """Ensure no WinFsp mount is already running and choose/validate the target drive letter."""
    if is_winfsp_mount_running(state_file):
        state = load_winfsp_state(state_file)
        active_msg = ""
        if state:
            active_msg = f" for project '{state.get('project_slug')}' at '{state.get('mount_point')}'"
        print(f"[bold red]ERROR: A WinFsp mount is already running{active_msg}.[/bold red]")
        print("[yellow]Please run 'accli mount stop' to unmount before starting a new mount.[/yellow]")
        raise typer.Exit(1)

    if mount_point is None:
        try:
            drive = windows_mount.find_available_windows_drive("W")
            windows_mount._cleanup_loopback_nfs_drive_mapping(drive)
            print(f"[cyan]No mount point specified. Selected available drive letter: [bold white]{drive}[/bold white][/cyan]")
            return Path(drive)
        except Exception as e:
            print(f"[bold red]ERROR: {e}[/bold red]")
            raise typer.Exit(1)

    mount_point_str = str(mount_point).strip()
    if re.match(r"^[a-zA-Z]:?[\\/]*$", mount_point_str):
        drive_letter = mount_point_str[0].upper()
        if windows_mount._is_drive_in_use_for_start(drive_letter):
            print(f"[yellow]Warning: Drive '{drive_letter}:' is already in use.[/yellow]")
            try:
                fallback = windows_mount.find_available_windows_drive("W")
                windows_mount._cleanup_loopback_nfs_drive_mapping(fallback)
                print(f"[cyan]Falling back to first available drive: [bold white]{fallback}[/bold white][/cyan]")
                return Path(fallback)
            except Exception as e:
                print(f"[bold red]ERROR: Drive is in use and no alternative could be found: {e}[/bold red]")
                raise typer.Exit(1)
        windows_mount._cleanup_loopback_nfs_drive_mapping(drive_letter)
        return Path(f"{drive_letter}:")

    resolved = mount_point.resolve()
    if resolved.exists():
        print(
            f"[bold red]ERROR: WinFsp mount point '{resolved}' already exists.[/bold red]\n"
            "[yellow]On Windows, provide a drive letter (e.g. 'W:') or a folder path that does not exist yet.[/yellow]"
        )
        raise typer.Exit(1)
    return resolved


def _print_log_tail(log_file: Path, lines: int = 20) -> None:
    if not log_file.is_file():
        return
    try:
        content = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
        if content:
            print(f"[yellow]--- Last {min(len(content), lines)} lines of {log_file} ---[/yellow]")
            for line in content[-lines:]:
                print(f"[red]{line}[/red]")
    except Exception:
        pass


def start_windows_winfsp_mount(
    *,
    project_slug: str,
    mount_point_abs: Path,
    mode: str,
    overlay: bool,
    read_only: bool,
    server_url: str,
    db_path: str,
    cache_base: Path,
    hf_mount_bin: Path,
    env: Dict[str, str],
    state_file: Path = WINFSP_STATE_FILE,
    log_file: Path = WINFSP_LOG_FILE,
    ready_timeout_secs: float = WINFSP_READY_TIMEOUT_SECS,
) -> None:
    """Spawn hf-mount-winfsp.exe detached in the user session (no admin rights required)."""
    target_str = _normalize_drive_str(mount_point_abs)
    drive_root = f"{target_str}\\" if re.match(r"^[a-zA-Z]:$", target_str) else target_str

    args = [
        str(hf_mount_bin),
        "--token-file", db_path,
        "--hub-endpoint", server_url,
        "--cache-dir", str(cache_base / "hf-mount"),
        "--advanced-writes",
        mode,
        project_slug,
        target_str,
    ]
    if overlay:
        args.append("--overlay")
    if read_only:
        args.append("--read-only")

    spawn_env = env.copy()
    spawn_env["HF_MOUNT_VOLUME_LABEL"] = f"Accelerator ({project_slug})"

    log_file.parent.mkdir(parents=True, exist_ok=True)
    print(
        f"[bold cyan]Starting Windows WinFsp mount for project '[white]{project_slug}[/white]' "
        f"at '[white]{target_str}[/white]'...[/bold cyan]"
    )

    try:
        log_handle = open(log_file, "wb")
    except Exception as e:
        print(f"[bold red]ERROR: Could not open mount log file {log_file}: {e}[/bold red]")
        raise typer.Exit(1)

    try:
        creationflags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        proc = subprocess.Popen(
            args,
            env=spawn_env,
            stdin=subprocess.DEVNULL,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            creationflags=creationflags,
            close_fds=True,
        )
    except Exception as e:
        log_handle.close()
        print(f"[bold red]ERROR: Failed to start hf-mount-winfsp.exe: {e}[/bold red]")
        raise typer.Exit(1)
    finally:
        try:
            log_handle.close()
        except Exception:
            pass

    def _teardown_unready_proc() -> None:
        _signal_winfsp_stop_event(target_str)
        try:
            proc.wait(timeout=2.0)
        except Exception:
            try:
                proc.terminate()
                proc.wait(timeout=3.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except Exception:
                    pass

    deadline = time.monotonic() + ready_timeout_secs
    ready = False
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                print(f"[bold red][ERROR] WinFsp mount exited early (exit code {proc.returncode}).[/bold red]")
                _print_log_tail(log_file)
                raise typer.Exit(1)
            if _is_winfsp_stop_event_present(target_str) and os.path.exists(drive_root):
                ready = True
                break
            time.sleep(0.2)
    except KeyboardInterrupt:
        _teardown_unready_proc()
        raise

    if not ready:
        _teardown_unready_proc()
        print(f"[bold red][ERROR] Timed out waiting for WinFsp drive {target_str} to appear.[/bold red]")
        _print_log_tail(log_file)
        raise typer.Exit(1)

    save_winfsp_state(
        {
            "pid": proc.pid,
            "mount_point": target_str,
            "project_slug": project_slug,
            "server_url": server_url,
            "log_file": str(log_file),
            "backend": "winfsp",
        },
        state_file=state_file,
    )
    print(f"[bold green][OK] WinFsp mount ready at {target_str} (PID: {proc.pid})![/bold green]")
    print("[cyan]Use 'accli mount stop' to unmount the drive.[/cyan]")


def _winfsp_stop_event_name(mount_point: str) -> str:
    """Compute the Named Event name matching `hf-mount`'s `stop_event_name_for_mount`."""
    trimmed = mount_point.strip().replace("/", "\\").rstrip("\\")
    if re.match(r"^[a-zA-Z]:$", trimmed):
        tag = trimmed[0].upper()
    else:
        h = 0x811C9DC5
        for b in trimmed.lower().encode("utf-8"):
            h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
        tag = f"{h:08x}"
    return f"Local\\hf_mount_winfsp_{tag}_stop"


def _is_winfsp_stop_event_present(mount_point: str) -> bool:
    """
    Return True if `hf-mount-winfsp.exe` has created its Named Stop Event (which only happens
    after `host.mount()` and `host.start()` have succeeded).
    """
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.OpenEventW.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_wchar_p]
        kernel32.OpenEventW.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool

        synchronize = 0x00100000
        h = kernel32.OpenEventW(synchronize, False, _winfsp_stop_event_name(mount_point))
        if not h:
            return False
        kernel32.CloseHandle(h)
        return True
    except Exception:
        return False


def _signal_winfsp_stop_event(mount_point: str) -> bool:
    """Signal the WinFsp daemon's Named Stop Event so it flushes pending writes and unmounts cleanly."""
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.OpenEventW.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_wchar_p]
        kernel32.OpenEventW.restype = ctypes.c_void_p
        kernel32.SetEvent.argtypes = [ctypes.c_void_p]
        kernel32.SetEvent.restype = ctypes.c_bool
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool

        event_modify_state = 0x0002
        h = kernel32.OpenEventW(event_modify_state, False, _winfsp_stop_event_name(mount_point))
        if not h:
            return False
        try:
            return bool(kernel32.SetEvent(h))
        finally:
            kernel32.CloseHandle(h)
    except Exception:
        return False


def stop_windows_winfsp_mount(
    mount_point: Optional[Path] = None,
    state_file: Path = WINFSP_STATE_FILE,
    stop_timeout_secs: float = WINFSP_STOP_TIMEOUT_SECS,
) -> bool:
    """
    Stop a running WinFsp mount daemon gracefully (via its Named Stop Event so pending writes
    are flushed before unmount), falling back to ``taskkill /F`` only if it does not exit in time.
    Returns True if a WinFsp mount was found and stopped; False if no WinFsp mount was active.
    """
    state = load_winfsp_state(state_file)
    pid = state.get("pid") if state else None
    pid_alive = is_winfsp_pid_running(pid) if isinstance(pid, int) else False
    proc_alive = pid_alive or is_winfsp_process_running()

    if not proc_alive:
        if state is not None:
            clear_winfsp_state(state_file)
        return False

    active_mp = state.get("mount_point") if state else None
    if not active_mp:
        # Without a state file: if a specific mount point was passed and its WinFsp stop event
        # exists, handle it here; otherwise yield when an NFS daemon is running.
        req_str = _normalize_drive_str(mount_point) if mount_point is not None else None
        if req_str and _is_winfsp_stop_event_present(req_str):
            pass
        elif windows_mount.is_nfs_daemon_running():
            return False
    elif mount_point is not None:
        req = _normalize_drive_str(mount_point)
        if req.upper() != str(active_mp).upper():
            # Let the caller fall through to the NFS stop path for a different drive letter.
            return False

    target_str = str(active_mp) if active_mp else (_normalize_drive_str(mount_point) if mount_point else "W:")
    drive_root = f"{target_str}\\" if re.match(r"^[a-zA-Z]:$", target_str) else target_str
    print(f"[bold cyan]Stopping WinFsp mount at '[white]{target_str}[/white]'...[/bold cyan]")

    # 1. Request graceful flush + unmount via Named Event first.
    graceful_exited = False
    if _signal_winfsp_stop_event(target_str):
        graceful_deadline = time.monotonic() + stop_timeout_secs
        while time.monotonic() < graceful_deadline:
            still_running = is_winfsp_pid_running(pid) if (pid_alive and isinstance(pid, int)) else is_winfsp_process_running()
            if not still_running and not os.path.exists(drive_root):
                graceful_exited = True
                break
            time.sleep(0.15)

    # 2. Fall back to graceful taskkill, then force taskkill /F only as a last resort.
    if not graceful_exited:
        target_args = (
            ["/PID", str(pid)]
            if (pid_alive and isinstance(pid, int))
            else ["/IM", "hf-mount-winfsp.exe", *_current_user_filter_args()]
        )
        subprocess.run(
            ["taskkill", *target_args],
            capture_output=True,
            text=True,
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        soft_deadline = time.monotonic() + min(2.0, stop_timeout_secs)
        while time.monotonic() < soft_deadline:
            still_running = is_winfsp_pid_running(pid) if (pid_alive and isinstance(pid, int)) else is_winfsp_process_running()
            if not still_running and not os.path.exists(drive_root):
                break
            time.sleep(0.15)

        still_running = is_winfsp_pid_running(pid) if (pid_alive and isinstance(pid, int)) else is_winfsp_process_running()
        if still_running:
            subprocess.run(
                ["taskkill", "/F", *target_args],
                capture_output=True,
                text=True,
                errors="replace",
                creationflags=CREATE_NO_WINDOW,
            )

        deadline = time.monotonic() + stop_timeout_secs
        while time.monotonic() < deadline:
            if not os.path.exists(drive_root):
                break
            time.sleep(0.15)

    clear_winfsp_state(state_file)
    if not os.path.exists(drive_root):
        print("[bold green][OK] Mount stopped successfully.[/bold green]")
    else:
        print(f"[yellow]WinFsp process terminated, but {target_str} is still detaching.[/yellow]")
    return True


def print_windows_winfsp_status(state_file: Path = WINFSP_STATE_FILE) -> bool:
    """Print active WinFsp mount status. Returns True if a WinFsp mount is running."""
    state = load_winfsp_state(state_file)
    pid = state.get("pid") if state else None
    if state and isinstance(pid, int) and is_winfsp_pid_running(pid):
        mp = state.get("mount_point", "W:")
        slug = state.get("project_slug", "unknown")
        print("[bold cyan]Active WinFsp mount on Windows:[/bold cyan]")
        print(f"  {mp}  project={slug}  pid={pid}  backend=winfsp")
        return True
    if is_winfsp_process_running():
        print("[bold cyan]Active WinFsp mount on Windows:[/bold cyan]")
        print("  hf-mount-winfsp.exe is running in the background.")
        return True
    return False
