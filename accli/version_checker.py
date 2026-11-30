import json
import os
import sys
import urllib.request

from packaging.version import Version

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
                if latest_ver_str and Version(latest_ver_str) > Version(current_version):
                    return True, latest_ver_str
    except Exception:
        pass
    return False, None
