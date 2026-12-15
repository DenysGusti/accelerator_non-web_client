"""Retrying an upload batch while the server is briefly unavailable.

If the server restarts during an upload (after a crash, or a deploy), a single failed request
used to end the whole `accli copy`. A batch is now retried for up to RETRY_WINDOW_SECONDS.
Retries are cheap: data the server already stored is not sent again, and registering the same
files again updates them in place.
"""
import re
import time

import requests

from . import xet_cache

# Waits between attempts, in seconds; the last one repeats.
RETRY_WAITS = (15, 30, 60, 120, 300)
# How long a batch keeps being retried after its first attempt starts.
RETRY_WINDOW_SECONDS = 60 * 60


def is_permanent(error: BaseException) -> bool:
    """True for failures a retry would only repeat: the server rejected the upload's shard,
    the session is not valid (not logged in, expired), or an upload or file registration was
    refused with a 4xx (other than 408 and 429)."""
    if xet_cache.is_shard_rejection(error):
        return True
    # exchange_refresh_token has already said why it exits; only "server unreachable" is retried.
    import typer

    from .token import TokenServerUnavailable

    if isinstance(error, TokenServerUnavailable):
        return False  # the server was unreachable while refreshing the token: may pass later
    if isinstance(error, typer.Exit):
        return True
    try:
        import hf_xet

        auth_error = getattr(hf_xet, "XetAuthenticationError", None)
    except ImportError:
        auth_error = None
    if auth_error is not None and isinstance(error, auth_error):
        return True
    if isinstance(error, requests.exceptions.HTTPError) and error.response is not None:
        code = error.response.status_code
        return 400 <= code < 500 and code not in (408, 429)
    # hf_xet reports HTTP errors as text, e.g. "HTTP status client error (413 Request Entity
    # Too Large)": a 4xx other than 408/429 is the server refusing this upload.
    refused = re.search(r"HTTP status client error \((\d{3})", str(error))
    if refused and refused.group(1) not in ("408", "429"):
        return True
    return False


# Looked up at call time, so tests can replace them.
_now = time.monotonic
_sleep = time.sleep


def retry_batch(attempt, on_retry):
    """Runs attempt() until it succeeds, fails permanently, or the next wait would pass
    RETRY_WINDOW_SECONDS. on_retry(attempt_number, error, wait_seconds) is called before each
    wait. Raises the last error. Ctrl-C (KeyboardInterrupt) is not retried."""
    start = _now()
    attempt_number = 0
    while True:
        attempt_number += 1
        try:
            return attempt()
        except Exception as error:
            if is_permanent(error):
                raise
            wait = RETRY_WAITS[min(attempt_number - 1, len(RETRY_WAITS) - 1)]
            if _now() - start + wait > RETRY_WINDOW_SECONDS:
                raise
            on_retry(attempt_number, error, wait)
            _sleep(wait)
