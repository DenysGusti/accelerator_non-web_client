"""accli copy gives hf_xet a Xet refresh key, so transfers can refresh for as long as they run."""
import json
import time

import pytest
import requests

from accli import xet_auth
from accli.token import TokenServerUnavailable

SERVER = "https://acc.example.org"
KEY = "acc_xrk_abcdefghijkl_" + "s" * 43


class FakeServer:
    """Answers the key routes; records the calls."""

    def __init__(self):
        self.issue_status = 201
        self.refresh_status = 200
        self.calls = []

    def _response(self, status, body=None):
        response = requests.Response()
        response.status_code = status
        response._content = json.dumps(body or {}).encode()
        return response

    def post(self, url, headers=None, **kwargs):
        self.calls.append(("POST", headers["Authorization"]))
        if isinstance(self.issue_status, Exception):
            raise self.issue_status
        return self._response(self.issue_status, {"refreshKey": KEY, "refreshUrl": ""})

    def get(self, url, headers=None, **kwargs):
        self.calls.append(("GET", headers["Authorization"]))
        if isinstance(self.refresh_status, Exception):
            raise self.refresh_status
        return self._response(self.refresh_status, {"accessToken": "minted", "exp": int(time.time()) + 3600})

    def delete(self, url, headers=None, **kwargs):
        self.calls.append(("DELETE", headers["Authorization"]))
        return self._response(204)


@pytest.fixture
def server(monkeypatch):
    fake = FakeServer()
    monkeypatch.setattr(xet_auth.requests, "post", fake.post)
    monkeypatch.setattr(xet_auth.requests, "get", fake.get)
    monkeypatch.setattr(xet_auth.requests, "delete", fake.delete)
    monkeypatch.setattr(xet_auth, "exchange_refresh_token", lambda slug: ("access", "a", int(time.time()) + 3000))
    return fake


def test_hf_xet_gets_the_key_and_the_key_is_revoked_at_the_end(server):
    with xet_auth.XetTransferAuth(SERVER, "p") as auth:
        kwargs = auth.hf_xet_auth()
        assert kwargs["token"] == "minted"
        assert kwargs["token_refresh_url"] == f"{SERVER}/api/v1/oauth/device/cas-token/"
        assert kwargs["token_refresh_headers"] == {"Authorization": f"Bearer {KEY}"}
    assert server.calls == [("POST", "Bearer access"), ("GET", f"Bearer {KEY}"), ("DELETE", f"Bearer {KEY}")]


def test_the_key_is_revoked_when_the_copy_fails(server):
    with pytest.raises(RuntimeError):
        with xet_auth.XetTransferAuth(SERVER, "p"):
            raise RuntimeError("upload failed")
    assert server.calls[-1][0] == "DELETE"


@pytest.mark.parametrize("problem", [404, 503, requests.ConnectionError("down")])
def test_without_a_key_it_works_as_before(server, problem):
    server.issue_status = problem
    with xet_auth.XetTransferAuth(SERVER, "p") as auth:
        assert auth.hf_xet_auth()["token_refresh_headers"] == {"Authorization": "Bearer access"}
    assert [call[0] for call in server.calls] == ["POST"]


def test_an_expired_or_revoked_key_is_dropped(server):
    server.refresh_status = 401
    with xet_auth.XetTransferAuth(SERVER, "p") as auth:
        assert auth.token()[0] == "access"
        assert auth.key is None


@pytest.mark.parametrize("problem", [502, requests.ConnectionError("down")])
def test_server_trouble_while_getting_a_token_is_temporary(server, problem):
    server.refresh_status = problem
    with xet_auth.XetTransferAuth(SERVER, "p") as auth:
        with pytest.raises(TokenServerUnavailable):
            auth.token()
