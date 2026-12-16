"""
Pure naming and parsing rules for accli's Windows loopback NFS mounts.

Nothing here touches the operating system, so every Windows quirk about *what a string means*
(DOS device targets, ``mount.exe`` tables, ``HKCU\\Network`` entries, Explorer ``MountPoints2``
keys) is decided in one place and tested without Windows.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional, Set, Tuple

# Hosts used by hf-mount < v0.14.0 before it switched to per-mount 127.0.0.0/8 addresses.
LEGACY_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "localhost.")

_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_LOOPBACK_IPV4_RE = re.compile(rf"^127\.{_OCTET}\.{_OCTET}\.{_OCTET}$")
_UNC_SHARE_RE = re.compile(r"^\\\\([^\\]+)\\!\\?$")
_MRXNFS_TARGET_RE = re.compile(r"^\\Device\\MRxNfs\\;([^\\]+)\\([^\\]+)\\!\\?$", re.IGNORECASE)
# Redirector DOS targets embed "<letter>:<16 hex digits of the logon session LUID>".
_SESSION_PREFIX_RE = re.compile(r"^([a-zA-Z]):([0-9a-fA-F]{16})$")
_MOUNTPOINTS2_SUBKEY_RE = re.compile(r"^##([^#]+)#!#?$", re.IGNORECASE)
_MOUNT_EXE_SEPARATOR_RE = re.compile(r"^\s*-{10,}\s*$")
_MOUNT_EXE_DRIVE_ROW_RE = re.compile(r"^\s*([a-zA-Z]):(?:\s|$)")


def loopback_host_for(mount_point: Any) -> str:
    """
    The loopback address hf-mount-nfs (>= v0.14.0) binds for ``mount_point``: FNV-1a 32-bit of
    ``mount_point.lower()`` -> ``127.{b}.{c}.{max(d, 2)}``. Must match ``src/nfs.rs`` in hf-mount.
    """
    h = 0x811C9DC5
    for byte in str(mount_point).lower().encode("utf-8"):
        h = ((h ^ byte) * 0x01000193) & 0xFFFFFFFF
    b = h & 0xFF
    c = (h >> 8) & 0xFF
    d = max((h >> 16) & 0xFF, 2)
    return f"127.{b}.{c}.{d}"


def normalize_drive_letter(drive: Any) -> Optional[str]:
    """``"w"``, ``"W:"``, ``"W:\\"`` -> ``"W"``; anything that is not one ASCII letter -> None."""
    letter = str(drive).strip().rstrip(":\\/").upper()
    if len(letter) == 1 and letter.isascii() and letter.isalpha():
        return letter
    return None


def drive_spec(mount_point: Any) -> str:
    """``Path("W:")`` / ``"w"`` / ``"W:\\"`` -> ``"W:"``; other paths are returned without trailing separators."""
    letter = normalize_drive_letter(mount_point)
    if letter is not None:
        return f"{letter}:"
    return str(mount_point).rstrip("\\/")


def is_loopback_nfs_host(host: str) -> bool:
    """True for hosts accli's daemon can listen on: legacy names or any 127.0.0.0/8 address."""
    normalized = host.strip().lower()
    return normalized in LEGACY_LOOPBACK_HOSTS or bool(_LOOPBACK_IPV4_RE.match(normalized))


def unc_share(host: str) -> str:
    """The NFS export accli mounts on ``host``: ``\\\\<host>\\!``."""
    return f"\\\\{host}\\!"


def parse_unc_share_host(remote_path: str) -> Optional[str]:
    """``\\\\127.0.0.1\\!`` (optionally with a trailing backslash) -> ``127.0.0.1``."""
    m = _UNC_SHARE_RE.match(remote_path.strip())
    return m.group(1) if m else None


@dataclass(frozen=True)
class PersistentMapping:
    """A ``HKCU\\Network\\<letter>`` entry: what Windows reconnects at logon."""

    remote_path: str
    provider_name: str

    @property
    def is_accli_loopback_nfs(self) -> bool:
        if self.provider_name.strip().lower() != "nfs network":
            return False
        host = parse_unc_share_host(self.remote_path.strip().rstrip("\\") + "\\")
        return host is not None and is_loopback_nfs_host(host)

    @property
    def host(self) -> Optional[str]:
        return parse_unc_share_host(self.remote_path)


@dataclass(frozen=True)
class MrxNfsTarget:
    """
    A parsed ``QueryDosDeviceW`` target of the Windows NFS redirector, e.g.
    ``\\Device\\MRxNfs\\;W:000000000009f07d\\127.0.0.1\\!``.
    ``letter``/``session_id`` are None when the ``;...`` prefix has an unknown format.
    """

    raw: str
    host: str
    letter: Optional[str]
    session_id: Optional[str]

    @property
    def is_accli_loopback(self) -> bool:
        return is_loopback_nfs_host(self.host)

    def belongs_to(self, letter: str, session_id: Optional[str]) -> bool:
        """
        False if the target was made for another drive letter or another logon session (e.g.
        mirrored into the elevated token by EnableLinkedConnections, where this session's NFS
        client does not list it). Unknown prefixes or an unknown session count as ours, so the
        NFS client table still decides.
        """
        if self.letter is not None and self.letter != letter.upper():
            return False
        if self.session_id is None or session_id is None:
            return True
        return self.session_id == session_id.lower()


def parse_mrxnfs_target(target: str) -> Optional[MrxNfsTarget]:
    m = _MRXNFS_TARGET_RE.match(target.strip())
    if not m:
        return None
    prefix = _SESSION_PREFIX_RE.match(m.group(1).strip())
    return MrxNfsTarget(
        raw=target,
        host=m.group(2).strip().lower(),
        letter=prefix.group(1).upper() if prefix else None,
        session_id=prefix.group(2).lower() if prefix else None,
    )


def parse_nfs_client_mounts(mount_exe_output: str) -> Optional[Set[str]]:
    """
    Drive letters listed by ``mount.exe`` (no arguments). Returns None unless the table's dashed
    separator is found, so unexpected or localized output never reads as "no mounts".
    """
    saw_separator = False
    drives: Set[str] = set()
    for line in mount_exe_output.splitlines():
        if not saw_separator:
            saw_separator = bool(_MOUNT_EXE_SEPARATOR_RE.match(line))
            continue
        m = _MOUNT_EXE_DRIVE_ROW_RE.match(line)
        if m:
            drives.add(m.group(1).upper())
    return drives if saw_separator else None


def mountpoints2_subkeys(host: str) -> Tuple[str, str]:
    """Explorer keeps a share's label under both ``##<host>#!`` and ``##<host>#!#``."""
    return f"##{host}#!", f"##{host}#!#"


def mountpoints2_host(subkey: str) -> Optional[str]:
    m = _MOUNTPOINTS2_SUBKEY_RE.match(subkey)
    return m.group(1) if m else None
