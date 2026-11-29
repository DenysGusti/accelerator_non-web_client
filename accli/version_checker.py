import os
import re
import sys
import urllib.request
import json
from ._version import VERSION

RELEASES_URL = "https://github.com/iiasa/accelerator_non-web_client/releases"

def is_standalone_binary() -> bool:
    """Returns True if running as a standalone binary (PyApp or PyInstaller executable)."""
    return getattr(sys, "frozen", False) or bool(os.environ.get("PYAPP"))

def get_upgrade_instruction() -> str:
    """Returns the appropriate upgrade instruction based on whether running from an executable or pip."""
    if is_standalone_binary():
        return f"Download the latest release from: {RELEASES_URL}"
    return "To update, run: pip install -U accli"

def parse_version(ver_str: str):
    """
    Parse a version string (e.g. 'v2.0.15', '2.0.14', or '2.3.1rc1') into a type-safe
    comparable tuple ignoring a leading 'v'. Final releases sort after prereleases.
    """
    clean_str = ver_str.lstrip("vV").strip()
    release_parts = []
    pre_parts = []
    in_pre = False
    for token in re.split(r'[-.+_]', clean_str):
        if not token:
            continue
        if not in_pre and token.isdigit():
            release_parts.append(int(token))
        else:
            if not in_pre:
                leading_match = re.match(r'^(\d+)(.+)$', token)
                if leading_match:
                    release_parts.append(int(leading_match.group(1)))
                    token = leading_match.group(2)
            in_pre = True
            for sub in re.findall(r'\d+|[^\d]+', token):
                if sub.isdigit():
                    pre_parts.append((0, int(sub), ""))
                else:
                    pre_parts.append((1, 0, sub.lower()))
    is_final = 1 if not pre_parts else 0
    return (tuple(release_parts), is_final, tuple(pre_parts))

def check_for_updates(package_name: str = "accli", current_version: str = VERSION, timeout: float = 2.0):
    """
    Check PyPI for a newer version of the package directly (no caching).
    Returns:
        (is_update_available, latest_version)
    Never raises an exception, silently fails if offline or timed out.
    """
    try:
        url = f"https://pypi.org/pypi/{package_name}/json"
        req = urllib.request.Request(url, headers={"User-Agent": f"{package_name}-client/{current_version}"})
        with urllib.request.urlopen(req, timeout=timeout) as response:
            if response.status == 200:
                data = json.loads(response.read().decode("utf-8"))
                latest_ver_str = data.get("info", {}).get("version")
                if latest_ver_str:
                    curr_parsed = parse_version(current_version)
                    latest_parsed = parse_version(latest_ver_str)
                    if latest_parsed > curr_parsed:
                        return True, latest_ver_str
    except Exception:
        pass
    return False, None
