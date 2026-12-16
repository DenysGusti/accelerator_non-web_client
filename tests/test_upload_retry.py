"""accli copy retries a batch while the server is briefly unavailable (restart, deploy)."""
import os
from types import SimpleNamespace
from unittest import mock

import pytest
import requests
import typer
from typer.testing import CliRunner

from accli import upload_retry


@pytest.fixture
def clock(monkeypatch):
    """A clock that only moves by the waits retry_batch asks for; records them."""
    state = {"now": 0.0, "waits": []}

    def sleep(seconds):
        state["waits"].append(seconds)
        state["now"] += seconds

    monkeypatch.setattr(upload_retry, "_now", lambda: state["now"])
    monkeypatch.setattr(upload_retry, "_sleep", sleep)
    return state


def http_error(code):
    response = requests.Response()
    response.status_code = code
    return requests.exceptions.HTTPError(f"{code} error", response=response)


def failing(errors, result="done"):
    """An attempt that raises each error in turn, then returns result."""
    calls = {"n": 0}

    def attempt():
        calls["n"] += 1
        if calls["n"] <= len(errors):
            raise errors[calls["n"] - 1]
        return result

    return attempt, calls


def test_temporary_failures_are_retried_until_success(clock):
    attempt, calls = failing([ConnectionError("refused"), http_error(503), http_error(502)])
    retries = []
    assert upload_retry.retry_batch(attempt, lambda n, e, w: retries.append((n, w))) == "done"
    assert calls["n"] == 4
    assert clock["waits"] == [15, 30, 60]
    assert retries == [(1, 15), (2, 30), (3, 60)]


@pytest.mark.parametrize(
    "error",
    [
        ConnectionError("Network error: Request error: HTTP status server error (503 Service Unavailable), domain: x"),
        ConnectionError("Network error: Request error: HTTP status client error (429 Too Many Requests), domain: x"),
    ],
)
def test_retried_hf_xet_errors(clock, error):
    attempt, calls = failing([error])
    upload_retry.retry_batch(attempt, lambda *a: None)
    assert calls["n"] == 2


def test_token_refresh_while_the_server_is_down_is_retried(clock):
    from accli.token import TokenServerUnavailable

    attempt, calls = failing([TokenServerUnavailable(1)])
    upload_retry.retry_batch(attempt, lambda *a: None)
    assert calls["n"] == 2


@pytest.mark.parametrize("code", [408, 429, 500, 503])
def test_retried_status_codes(clock, code):
    attempt, calls = failing([http_error(code)])
    upload_retry.retry_batch(attempt, lambda *a: None)
    assert calls["n"] == 2


@pytest.mark.parametrize(
    "error",
    [
        http_error(400),
        http_error(403),
        http_error(404),
        RuntimeError("HTTP status client error (400 Bad Request) for url (https://x/v1/shards)"),
        typer.Exit(1),  # the session is invalid; the token exchange has already said so
        ConnectionError("Network error: Request error: HTTP status client error (413 Request Entity Too Large), domain: x"),
        ConnectionError("Network error: Request error: HTTP status client error (403 Forbidden), domain: x"),
    ],
)
def test_permanent_failures_are_not_retried(clock, error):
    attempt, calls = failing([error])
    with pytest.raises(type(error)):
        upload_retry.retry_batch(attempt, lambda *a: None)
    assert calls["n"] == 1 and clock["waits"] == []


def test_authentication_error_is_not_retried(clock):
    import hf_xet

    if not hasattr(hf_xet, "XetAuthenticationError"):
        pytest.skip("hf_xet without XetAuthenticationError")
    attempt, calls = failing([hf_xet.XetAuthenticationError("rejected")])
    with pytest.raises(hf_xet.XetAuthenticationError):
        upload_retry.retry_batch(attempt, lambda *a: None)
    assert calls["n"] == 1


def test_gives_up_within_the_window(clock):
    def attempt():
        raise ConnectionError("refused")

    with pytest.raises(ConnectionError):
        upload_retry.retry_batch(attempt, lambda *a: None)
    total = sum(clock["waits"])
    assert total <= upload_retry.RETRY_WINDOW_SECONDS
    assert total >= upload_retry.RETRY_WINDOW_SECONDS - 300  # kept trying for most of the hour


def test_ctrl_c_is_not_retried(clock):
    attempt, calls = failing([KeyboardInterrupt()])
    with pytest.raises(KeyboardInterrupt):
        upload_retry.retry_batch(attempt, lambda *a: None)
    assert calls["n"] == 1


# --- accli copy, end to end with a fake server ----------------------------------------------------


def _copy(folder, tmp_path, upload_failures, register_responses):
    """Runs accli copy; the first upload_failures upload attempts raise, then registration
    answers register_responses in turn (status codes)."""
    from accli import cli, xet_cache

    uploads = {"attempts": 0, "files": []}
    registrations = []

    class FakeCommit:
        def __enter__(self):
            uploads["attempts"] += 1
            if uploads["attempts"] <= upload_failures:
                raise RuntimeError("Connection refused (os error 111)")
            return self

        def __exit__(self, *exc):
            return False

        def start_upload_file(self, path, sha256):
            uploads["files"].append(os.path.basename(path))
            info = SimpleNamespace(xet_info=SimpleNamespace(hash="h", file_size=1))
            return SimpleNamespace(result=lambda: info)

    def post(url, json, headers, verify):
        code = register_responses[min(len(registrations), len(register_responses) - 1)]
        registrations.append(json["items"])
        response = requests.Response()
        response.status_code = code
        response._content = b'{"detail": "nope"}'
        return response

    session = SimpleNamespace(new_upload_commit=lambda **kw: FakeCommit())
    with mock.patch.object(cli, "check_for_updates", return_value=(False, None)), \
            mock.patch.object(cli, "get_server_url", return_value="https://acc.example"), \
            mock.patch.object(cli, "exchange_refresh_token", return_value=("cas", "access", 9999999999)), \
            mock.patch.object(cli.XetTransferAuth, "__enter__", lambda self: self), \
            mock.patch("accli.xet_auth.exchange_refresh_token", return_value=("cas", "access", 9999999999)), \
            mock.patch.object(xet_cache, "check_gc_id"), \
            mock.patch.object(xet_cache, "xet_cache_dir", return_value=tmp_path / "cache"), \
            mock.patch.object(cli.hf_xet, "XetSession", return_value=session), \
            mock.patch.object(cli.requests, "post", side_effect=post):
        result = CliRunner().invoke(cli.app, ["copy", str(folder), "acc://proj/data"])
    return result, uploads, registrations


@pytest.fixture
def folder(tmp_path):
    for name in ["a.csv", "b.csv"]:
        (tmp_path / "src").mkdir(exist_ok=True)
        (tmp_path / "src" / name).write_text("x,y\n")
    return tmp_path / "src"


def test_copy_survives_a_server_restart(folder, tmp_path, clock):
    result, uploads, registrations = _copy(folder, tmp_path, upload_failures=2, register_responses=[502, 200])
    assert result.exit_code == 0, result.output
    assert "Upload completed successfully" in result.output
    assert "attempt 1 failed" in result.output
    assert clock["waits"][0] == 15
    # Two failed uploads, then upload + registration answered 502, then both succeeded.
    assert uploads["attempts"] == 4
    assert len(registrations) == 2 and registrations[0] == registrations[1]
    assert clock["waits"] == [15, 30, 60]


def test_copy_stops_at_once_when_registration_is_refused(folder, tmp_path, clock):
    result, uploads, registrations = _copy(folder, tmp_path, upload_failures=0, register_responses=[403])
    assert result.exit_code == 1
    assert "registration failed" in result.output and "nope" in result.output
    assert len(registrations) == 1 and clock["waits"] == []
