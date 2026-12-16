"""Explorer integration: drive labels, change notifications and dead RDP shortcuts."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from .parsing import is_loopback_nfs_host, mountpoints2_host, mountpoints2_subkeys, normalize_drive_letter
from .system import WindowsSystem, ps_quote

_RDP_NAMESPACE_CLEANUP_PS = (
    "$activeShares = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)\n"
    "net use 2>$null | ForEach-Object {\n"
    "    if ($_ -match '(\\\\\\\\tsclient\\\\[a-zA-Z0-9_$]+)') {\n"
    "        [void]$activeShares.Add($matches[1])\n"
    "    }\n"
    "}\n"
    "Get-ChildItem 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SessionInfo\\*\\MyComputer\\Namespace\\*' -ErrorAction SilentlyContinue | ForEach-Object {\n"
    "    $clsid = $_.PSChildName\n"
    "    $bag = Get-ItemProperty \"HKCU:\\Software\\Classes\\CLSID\\$clsid\\Instance\\InitPropertyBag\" -ErrorAction SilentlyContinue\n"
    "    if ($bag -and $bag.Target -and $bag.Target -match '^\\\\\\\\tsclient\\\\') {\n"
    "        if (-not $activeShares.Contains($bag.Target)) {\n"
    "            Remove-Item -LiteralPath $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue\n"
    "        }\n"
    "    }\n"
    "}\n"
)


def display_label(label: str) -> str:
    return f"Accelerator ({label})" if label else "Accelerator"


def label_drive(system: WindowsSystem, drive_root: str, label: str = "", host: str = "127.0.0.1", notify: bool = True) -> None:
    r"""
    Show the project name instead of 'Network Drive (W:)': write the MountPoints2 label for
    ``\\<host>\!`` and, when ``notify``, rename the live shell item and tell open Explorer windows.
    """
    drive_root = str(drive_root).rstrip("\\/") + "\\"
    text = display_label(label)
    for subkey in mountpoints2_subkeys(host):
        system.set_mountpoints2_label(subkey, text)
    if not notify:
        return
    if system.path_exists(Path(drive_root)):
        system.run_powershell(
            "$sh = New-Object -ComObject Shell.Application; "
            f"$ns = $sh.NameSpace({ps_quote(drive_root)}); "
            f"if ($ns -and $ns.Self) {{ $ns.Self.Name = {ps_quote(text)} }}",
            timeout=5,
        )
    system.notify_item_updated(drive_root)
    letter = normalize_drive_letter(drive_root)
    if letter is not None:
        system.broadcast_drive_change(letter, arrival=True)


def clear_loopback_labels(system: WindowsSystem, hosts: Iterable[str] | None = None) -> None:
    """
    Remove accli's MountPoints2 labels for ``hosts`` (default: every loopback host Explorer has a
    key for). Non-loopback shares are never touched.
    """
    if hosts is None:
        subkeys = [k for k in system.mountpoints2_subkeys() if is_loopback_nfs_host(mountpoints2_host(k) or "")]
    else:
        subkeys = [k for host in hosts if is_loopback_nfs_host(host) for k in mountpoints2_subkeys(host)]
    for subkey in dict.fromkeys(subkeys):
        system.remove_mountpoints2_label(subkey)


def announce_drive_removed(system: WindowsSystem, letter: str) -> None:
    system.notify_drive_removed(letter)
    system.broadcast_drive_change(letter, arrival=False)


def cleanup_stale_rdp_namespace_entries(system: WindowsSystem) -> None:
    r"""
    Remove dead ``\\tsclient\<drive>`` shortcuts from 'This PC'. With the NFS client installed, a
    dead RDP shortcut falls through MUP to NfsClnt, which tries to resolve 'tsclient' and freezes
    new 'This PC' views for 21+ seconds.
    """
    system.run_powershell(_RDP_NAMESPACE_CLEANUP_PS, timeout=5)
