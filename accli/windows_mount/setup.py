"""One-time Windows setup (NFS client, policies, Task Scheduler gateway), staging and diagnostics."""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

import typer
from rich import print

from .. import internal_certs
from .constants import MOUNT_TASK, PROGRAM_DATA_DIR
from .system import get_system, powershell_command

_ACCLI_DIR = Path(__file__).resolve().parent.parent
_AUDIT_TIMEOUT_SECS = 60


# ---------------------------------------------------------------- logs & config


def read_windows_log_text(log_path: Path) -> str:
    """Read a log that may be UTF-16 (PowerShell 5.1 redirection) or UTF-8."""
    raw = log_path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if b"\x00" in raw[:64]:
        return raw.decode("utf-16-le", errors="replace").lstrip("\ufeff")
    return raw.decode("utf-8-sig", errors="replace")


def print_log_tail(log_path: Path, max_lines: int = 15, heading: Optional[str] = None) -> None:
    """Print the last non-empty lines of a log, if it exists."""
    try:
        if not log_path.is_file():
            return
        tail = [line for line in read_windows_log_text(log_path).splitlines()[-max_lines:] if line.strip()]
        if tail:
            print(heading or f"[yellow]Recent {log_path}:[/yellow]")
            print(f"[dim]{chr(10).join(tail)}[/dim]")
    except OSError:
        pass


def print_windows_mount_logs(max_lines: int = 15, config_dir: Path = PROGRAM_DATA_DIR) -> None:
    """Print recent lines from the ProgramData mount logs written by the elevated daemon."""
    for log_name in ("mount_err.log", "mount.log"):
        print_log_tail(config_dir / log_name, max_lines)


def load_windows_mount_config(config_dir: Path = PROGRAM_DATA_DIR) -> Optional[Dict[str, Any]]:
    """ProgramData ``mount_config.json`` (written by the Task Scheduler path), or None."""
    config_file = config_dir / "mount_config.json"
    if not config_file.is_file():
        return None
    try:
        data = json.loads(config_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------- helper scripts & binaries


def locate_setup_nfs_script() -> Optional[Path]:
    """Find ``setup-nfs.ps1`` shipped with accli (also inside a PyInstaller bundle)."""
    candidates = []
    if hasattr(sys, "_MEIPASS"):
        candidates.append(Path(sys._MEIPASS) / "setup-nfs.ps1")
    candidates.append(_ACCLI_DIR / "setup-nfs.ps1")
    return next((path for path in candidates if path.is_file()), None)


def extract_helper_scripts_from_setup(setup_script_path: Path) -> Tuple[Optional[str], Optional[str]]:
    """
    Extract the run-mount-helper.ps1 and run-umount-helper.ps1 templates from setup-nfs.ps1, so
    setup-nfs.ps1 stays the single source of truth.
    """
    content = setup_script_path.read_text(encoding="utf-8")

    def _extract(var_name: str) -> Optional[str]:
        match = re.search(rf"\${var_name}\s*=\s*@'\r?\n(.*?)\r?\n'@", content, re.DOTALL)
        return match.group(1).replace("\r\n", "\n") + "\n" if match else None

    return _extract("helperScript"), _extract("helperUmountScript")


def sync_windows_nfs_helper_scripts(config_dir: Path = PROGRAM_DATA_DIR) -> None:
    """
    Keep the ProgramData helper scripts in step with setup-nfs.ps1 without a UAC prompt
    (ProgramData/accli grants Modify to Authenticated Users). Only existing helpers are updated.
    """
    setup_path = locate_setup_nfs_script()
    if setup_path is None:
        return
    try:
        mount_template, umount_template = extract_helper_scripts_from_setup(setup_path)
    except OSError:
        return
    for filename, template in (("run-mount-helper.ps1", mount_template), ("run-umount-helper.ps1", umount_template)):
        helper_path = config_dir / filename
        if not template:
            continue
        try:
            if helper_path.is_file():
                existing = helper_path.read_text(encoding="utf-8-sig", errors="ignore").replace("\r\n", "\n")
                if existing != template:
                    helper_path.write_text(template, encoding="utf-8")
        except OSError:
            pass


def stage_windows_mount_binaries(hf_mount_bin: Path, config_dir: Path = PROGRAM_DATA_DIR) -> Path:
    """
    Copy hf-mount-nfs.exe and the MSVC runtime DLLs into ProgramData, so the SYSTEM scheduled task
    can run them without being blocked by user-profile execution policies.
    """
    target_bin = config_dir / "hf-mount-nfs.exe"
    try:
        src = hf_mount_bin.stat()
        if (
            not target_bin.is_file()
            or target_bin.stat().st_size != src.st_size
            or int(target_bin.stat().st_mtime) != int(src.st_mtime)
        ):
            shutil.copy2(hf_mount_bin, target_bin)

        base_prefix = Path(sys.base_exec_prefix)
        for dll_name in ("vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll"):
            dll_path = base_prefix / dll_name
            if not dll_path.is_file():
                found = shutil.which(dll_name)
                if found:
                    dll_path = Path(found)
            target_dll = config_dir / dll_name
            if dll_path.is_file() and (not target_dll.is_file() or target_dll.stat().st_size != dll_path.stat().st_size):
                try:
                    shutil.copy2(dll_path, target_dll)
                except OSError:
                    pass
    except OSError:
        pass
    return target_bin


# ---------------------------------------------------------------- feature audit & elevated setup


def is_nfs_kernel_driver_active() -> bool:
    """True if the NFS redirector driver (NfsRdr) runs; tries to start it once if it does not."""
    system = get_system()
    if not system.nfs_client_installed():
        return False
    if system.service_running("NfsRdr"):
        return True
    system.start_service("NfsRdr")
    return bool(system.service_running("NfsRdr"))


def _audit_script(cert_sha1: str) -> str:
    return (
        "$nfsEnabled = Test-Path 'C:\\Windows\\System32\\mount.exe'\n"
        "\n"
        "$regEnabled = $false\n"
        "$regPath = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'\n"
        "if (Test-Path $regPath) {\n"
        "    $val = Get-ItemProperty -Path $regPath -Name 'EnableLinkedConnections' -ErrorAction SilentlyContinue\n"
        "    if ($val -and $val.EnableLinkedConnections -eq 1) { $regEnabled = $true }\n"
        "}\n"
        "\n"
        "$anonEnabled = $false\n"
        "$anonPath = 'HKLM:\\SOFTWARE\\Microsoft\\ClientForNFS\\CurrentVersion\\Default'\n"
        "if (Test-Path $anonPath) {\n"
        "    $valUid = Get-ItemProperty -Path $anonPath -Name 'AnonymousUid' -ErrorAction SilentlyContinue\n"
        "    $valGid = Get-ItemProperty -Path $anonPath -Name 'AnonymousGid' -ErrorAction SilentlyContinue\n"
        "    if ($null -ne $valUid -and $valUid.AnonymousUid -eq 0 -and $null -ne $valGid -and $valGid.AnonymousGid -eq 0) { $anonEnabled = $true }\n"
        "}\n"
        "\n"
        "$cacheEnabled = $false\n"
        "$cachePath = 'HKLM:\\SOFTWARE\\Microsoft\\ClientForNFS\\CurrentVersion\\Users\\Default\\Cache'\n"
        "if (Test-Path $cachePath) {\n"
        "    $valDelta = Get-ItemProperty -Path $cachePath -Name 'AttributeTimeDelta' -ErrorAction SilentlyContinue\n"
        "    if ($null -ne $valDelta -and $valDelta.AttributeTimeDelta -ge 1) { $cacheEnabled = $true }\n"
        "}\n"
        "\n"
        "$taskEnabled = $false\n"
        "if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {\n"
        f"    $t = Get-ScheduledTask -TaskName '{MOUNT_TASK}' -ErrorAction SilentlyContinue\n"
        "    if ($t) {\n"
        "        $taskEnabled = $true\n"
        "        if ($t.Settings.ExecutionTimeLimit -ne 'PT0S' -and $t.Settings.ExecutionTimeLimit -ne 'P0D' -and -not [string]::IsNullOrEmpty($t.Settings.ExecutionTimeLimit)) {\n"
        "            try {\n"
        "                $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)\n"
        f"                Set-ScheduledTask -TaskName '{MOUNT_TASK}' -Settings $s -ErrorAction Stop | Out-Null\n"
        "            } catch {\n"
        "                $taskEnabled = $false\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "} else {\n"
        f"    $query = schtasks /query /tn '{MOUNT_TASK}' 2> $null\n"
        "    if ($LASTEXITCODE -eq 0) { $taskEnabled = $true }\n"
        "}\n"
        "\n"
        "$certStore = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine')\n"
        "$certStore.Open('ReadOnly')\n"
        f"try {{ $certEnabled = $certStore.Certificates.Find('FindByThumbprint','{cert_sha1}',$false).Count -gt 0 }} finally {{ $certStore.Close() }}\n"
        "\n"
        "Write-Output \"NFS:$nfsEnabled;REG:$regEnabled;ANON:$anonEnabled;CACHE:$cacheEnabled;TASK:$taskEnabled;CERT:$certEnabled\""
    )


def _audit(cert_sha1: str) -> Dict[str, bool]:
    audit = dict.fromkeys(("NFS", "REG", "ANON", "CACHE", "TASK", "CERT"), False)
    result = get_system().run_powershell(_audit_script(cert_sha1), timeout=_AUDIT_TIMEOUT_SECS)
    if result is None or result.returncode != 0:
        print("[yellow]Warning: Could not audit current Windows NFS settings.[/yellow]")
        return audit
    for part in (result.stdout or "").strip().split(";"):
        key, _, value = part.partition(":")
        if key in audit:
            audit[key] = value.strip().lower() == "true"
    return audit


def enable_windows_nfs_features(
    server_url: Optional[str],
    refresh_cert_cb: Callable[[Optional[str]], Any],
    require_cert_cb: Callable[..., Any],
) -> None:
    """Check, and if needed enable, the NFS client, registry policies, Task Scheduler gateway and certificate."""
    refresh_cert_cb(server_url)
    try:
        storage_cert = internal_certs.current_cert()
    except Exception as e:
        print(f"[bold red]ERROR: {e}[/bold red]")
        raise typer.Exit(1)

    print("[cyan]Auditing Windows Client for NFS system configuration...[/cyan]")
    audit = _audit(storage_cert.sha1)
    nfs_ok = audit["NFS"]
    reg_ok = audit["REG"] and audit["ANON"] and audit["CACHE"]
    task_ok = audit["TASK"]
    cert_ok = audit["CERT"]

    if nfs_ok and reg_ok and task_ok:
        sync_windows_nfs_helper_scripts()
        if cert_ok:
            print("[bold green][OK] Windows NFS client features, registry policies, Task Scheduler gateway, and IIASA storage certificate are already configured.[/bold green]")
        else:
            require_cert_cb(always=True)
        return

    if not internal_certs.can_prompt():
        typer.echo(
            "ACTION REQUIRED: a person must run the one-time Windows mount setup.\n"
            "It needs administrator approval, which cannot be given here (no interactive terminal).\n"
            "Ask the user to run this once in their own terminal, then retry:\n"
            "    accli mount start <project-slug>",
            err=True,
        )
        raise typer.Exit(internal_certs.EXIT_NEEDS_PERSON)

    if not cert_ok:
        print(f"[yellow]The IIASA storage certificate ({storage_cert.host}) must be installed for direct data transfer.[/yellow]")
    print("[yellow]Administrative setup is required to configure the Windows NFS mount gateway.[/yellow]")
    print("[italic]A UAC administrator elevation prompt will appear shortly. Please approve it...[/italic]")

    setup_script_path = locate_setup_nfs_script()
    if setup_script_path is None:
        print("[bold red]ERROR: Windows NFS Setup script 'setup-nfs.ps1' not found inside package.[/bold red]")
        raise typer.Exit(1)
    try:
        setup_script_content = setup_script_path.read_text(encoding="utf-8")
    except OSError as e:
        print(f"[bold red]ERROR: Failed to read setup-nfs.ps1: {e}[/bold red]")
        raise typer.Exit(1)

    temp_dir = tempfile.gettempdir()
    temp_file_path = os.path.join(temp_dir, "accli_nfs_setup.ps1")
    temp_cert_path = os.path.join(temp_dir, f"accli-storage-{storage_cert.sha1}.crt")
    try:
        with open(temp_file_path, "w", encoding="utf-8") as f:
            f.write(setup_script_content)
        try:
            shutil.copyfile(storage_cert.path, temp_cert_path)
        except OSError as e:
            print(f"[bold red]ERROR: {e}[/bold red]")
            raise typer.Exit(1)

        escaped_temp_file = temp_file_path.replace("'", "''")
        escaped_temp_cert = temp_cert_path.replace("'", "''")
        ps_params = [f'-CertPath "{escaped_temp_cert}"', f"-ExpectedThumbprint {storage_cert.sha1}"]
        if nfs_ok:
            ps_params.append("-NfsAlreadyEnabled")
        if reg_ok:
            ps_params.append("-RegAlreadyEnabled")
        elevate_cmd = powershell_command(
            f"Start-Process powershell.exe -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"{escaped_temp_file}\" "
            f"{' '.join(ps_params)}' -Verb RunAs -Wait"
        )
        result = get_system().run_waiting_for_person(elevate_cmd)
        if result.returncode != 0:
            print("[bold red][ERROR] Administrative configuration failed or UAC prompt was denied.[/bold red]")
            if result.stderr:
                print(f"[red]{result.stderr.strip()}[/red]")
            raise typer.Exit(1)

        # Start-Process does not pass the elevated script's exit code back, so check the result itself.
        if not internal_certs.windows_cert_installed(storage_cert):
            print(f"[bold red][ERROR] The IIASA storage certificate ({storage_cert.host}) was not installed.[/bold red]")
            print("[yellow]It is required for direct data transfer. Run 'accli mount start' again and approve the administrator prompt.[/yellow]")
            raise typer.Exit(1)

        print("[bold green][OK] Elevated administrative setup completed successfully![/bold green]")
        if is_nfs_kernel_driver_active():
            print("[bold green][OK] Windows NFS kernel redirector is active. Continuing with mount...[/bold green]")
            return

        print("")
        print("[bold yellow][WARNING] IMPORTANT: A Windows system restart is required for the new NFS Client features and registry policies to take effect.[/bold yellow]")
        print("[bold yellow]Please restart your computer, then run 'accli mount start' again to mount your drive passwordlessly![/bold yellow]")
        print("")
        raise typer.Exit(0)
    except OSError as e:
        print(f"[bold red]ERROR: Administrative configuration could not be executed: {e}[/bold red]")
        print("[yellow]Please run the following commands manually in an elevated/Administrator PowerShell window:[/yellow]")
        print("  Enable-WindowsOptionalFeature -Online -FeatureName ServicesForNFS-ClientOnly -All")
        print("  Enable-WindowsOptionalFeature -Online -FeatureName ClientForNFS-Infrastructure -All")
        print("  reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLinkedConnections /t REG_DWORD /d 1 /f")
        raise typer.Exit(1)
    finally:
        for path in (temp_file_path, temp_cert_path):
            try:
                os.remove(path)
            except OSError:
                pass
