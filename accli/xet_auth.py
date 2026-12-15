"""Tokens for the hf_xet transfers of one `accli copy`.

hf_xet refreshes its 1-hour Xet token by calling the server with headers fixed when a transfer
group starts. With an access token in them, a transfer longer than about an hour fails. So the
copy gets a Xet refresh key from the server, puts it in those headers, and revokes it at the end.
An older server without keys gets the old behaviour.
"""
import os

import requests

from .token import TokenServerUnavailable, exchange_refresh_token

ACCLI_DEBUG = os.environ.get('ACCLI_DEBUG', False)
TIMEOUT_SECONDS = 30


class XetTransferAuth:
    """Use as a context manager: the key is revoked when the copy ends."""

    def __init__(self, server_url: str, project_slug: str):
        self.project_slug = project_slug
        self.refresh_url = f"{server_url.rstrip('/')}/api/v1/oauth/device/cas-token/"
        self.key_url = f"{server_url.rstrip('/')}/api/v1/oauth/device/xet-refresh-key/"
        self.key = None

    def __enter__(self):
        cas_token, _, _ = exchange_refresh_token(self.project_slug)
        try:
            response = requests.post(self.key_url, headers={"Authorization": f"Bearer {cas_token}"},
                                     timeout=TIMEOUT_SECONDS, verify=(not ACCLI_DEBUG))
            if response.status_code == 201:
                self.key = response.json()["refreshKey"]
        except requests.RequestException:
            pass  # no key: the old behaviour
        return self

    def __exit__(self, *exc):
        if self.key:
            try:
                requests.delete(self.key_url, headers={"Authorization": f"Bearer {self.key}"},
                                timeout=10, verify=(not ACCLI_DEBUG))
            except requests.RequestException:
                pass  # an unrevoked key still expires within 24 hours
        return False

    def token(self) -> tuple[str, int]:
        """A fresh Xet token and its expiry (unix seconds)."""
        if self.key:
            try:
                response = requests.get(self.refresh_url, headers={"Authorization": f"Bearer {self.key}"},
                                        timeout=TIMEOUT_SECONDS, verify=(not ACCLI_DEBUG))
            except requests.RequestException as error:
                print(f"Could not get a Xet token: {error}")
                raise TokenServerUnavailable(1)
            if response.status_code == 200:
                body = response.json()
                return body["accessToken"], int(body["exp"])
            if response.status_code not in (401, 403):
                print(f"Could not get a Xet token: the server answered {response.status_code}")
                raise TokenServerUnavailable(1)
            self.key = None  # expired (24 hours) or revoked: carry on without it
        cas_token, _, expires_at = exchange_refresh_token(self.project_slug)
        return cas_token, expires_at

    def hf_xet_auth(self) -> dict:
        """Keyword arguments for XetSession.new_upload_commit / new_file_download_group."""
        token, expires_at = self.token()
        return {
            "token": token,
            "token_expiry_unix_secs": expires_at,
            "token_refresh_url": self.refresh_url,
            "token_refresh_headers": {"Authorization": f"Bearer {self.key or token}"},
        }
