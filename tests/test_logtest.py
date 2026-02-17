from __future__ import annotations

from typing import Any

import pytest

from wazuh_decoder_linter.constants import ApiTestStatus
from wazuh_decoder_linter.logtest import DecoderTestResult, HttpResponse, HttpSession, WazuhLogtest


class _FakeResponse:
    """Fake HTTP response for testing."""

    def __init__(self, json_data: dict[str, Any], status_code: int = 200) -> None:
        self.status_code = status_code
        self._json_data = json_data

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self) -> Any:
        return self._json_data


class _FakeSession:
    """Fake HTTP session for dependency injection."""

    def __init__(self) -> None:
        self.post_responses: list[_FakeResponse] = []
        self.put_responses: list[_FakeResponse] = []
        self._post_idx = 0
        self._put_idx = 0
        self.closed = False

    def post(self, url: str, **kwargs: Any) -> _FakeResponse:
        resp = self.post_responses[self._post_idx]
        self._post_idx += 1
        return resp

    def put(self, url: str, **kwargs: Any) -> _FakeResponse:
        resp = self.put_responses[self._put_idx]
        self._put_idx += 1
        return resp

    def close(self) -> None:
        self.closed = True


class TestProtocolCompliance:
    def test_fake_session_is_http_session(self) -> None:
        session = _FakeSession()
        assert isinstance(session, HttpSession)

    def test_fake_response_is_http_response(self) -> None:
        resp = _FakeResponse({"data": {}})
        assert isinstance(resp, HttpResponse)


class TestContextManager:
    def test_context_manager_closes_owned_session(self) -> None:
        session = _FakeSession()
        with WazuhLogtest(session=session) as tester:
            assert tester is not None
        # Session was injected, not owned -- should not be closed
        assert not session.closed

    def test_context_manager_owned_session(self) -> None:
        session = _FakeSession()
        tester = WazuhLogtest(session=session)
        # Simulate owning the session
        tester._owns_session = True
        tester.close()
        assert session.closed

    def test_close_idempotent(self) -> None:
        session = _FakeSession()
        tester = WazuhLogtest(session=session)
        tester._owns_session = True
        tester.close()
        tester.close()  # should not raise


class TestAuthentication:
    def test_authenticate_success(self) -> None:
        session = _FakeSession()
        session.post_responses.append(_FakeResponse({"data": {"token": "test-jwt-token"}}))
        tester = WazuhLogtest(
            api_url="https://localhost:55000",
            user="admin",
            password="secret",
            session=session,
        )
        token = tester.token
        assert token == "test-jwt-token"

    def test_authenticate_failure(self) -> None:
        session = _FakeSession()
        session.post_responses.append(_FakeResponse({"data": {}}))
        tester = WazuhLogtest(
            api_url="https://localhost:55000",
            user="admin",
            password="secret",
            session=session,
        )
        with pytest.raises(RuntimeError, match="Authentication failed"):
            _ = tester.token

    def test_token_cached(self) -> None:
        session = _FakeSession()
        session.post_responses.append(_FakeResponse({"data": {"token": "cached-token"}}))
        tester = WazuhLogtest(session=session, password="secret")
        _ = tester.token
        # Second access should not call post again (only 1 response queued)
        assert tester.token == "cached-token"


class TestSendLog:
    def _make_tester(self) -> tuple[WazuhLogtest, _FakeSession]:
        session = _FakeSession()
        session.post_responses.append(_FakeResponse({"data": {"token": "jwt"}}))
        tester = WazuhLogtest(session=session, password="secret")
        return tester, session

    def test_send_log_success(self) -> None:
        tester, session = self._make_tester()
        session.put_responses.append(
            _FakeResponse(
                {
                    "data": {
                        "output": {
                            "decoder": {"name": "sshd", "parent": "sshd"},
                        },
                        "token": "logtest-session",
                    },
                }
            )
        )
        result = tester.send_log("Oct 15 sshd[1234]: Failed password")
        assert "output" in result

    def test_send_log_token_refresh(self) -> None:
        tester, session = self._make_tester()
        # First PUT returns 401, triggering re-auth
        session.put_responses.append(_FakeResponse({}, status_code=401))
        # Re-auth POST
        session.post_responses.append(_FakeResponse({"data": {"token": "new-jwt"}}))
        # Retry PUT succeeds
        session.put_responses.append(
            _FakeResponse({"data": {"output": {"decoder": {"name": "sshd"}}}})
        )
        result = tester.send_log("test log")
        assert "output" in result


class TestTestDecoder:
    def _make_tester_with_response(self, decoder_name: str = "sshd") -> WazuhLogtest:
        session = _FakeSession()
        session.post_responses.append(_FakeResponse({"data": {"token": "jwt"}}))
        session.put_responses.append(
            _FakeResponse(
                {
                    "data": {
                        "output": {
                            "decoder": {
                                "name": decoder_name,
                                "parent": "sshd",
                            },
                        },
                    },
                }
            )
        )
        return WazuhLogtest(session=session, password="secret")

    def test_matched_decoder(self) -> None:
        tester = self._make_tester_with_response("sshd")
        result = tester.test_decoder("test log", expected_decoder="sshd")
        assert result["matched"] is True
        assert result["name_match"] is True
        assert result["decoder_name"] == "sshd"

    def test_mismatched_decoder(self) -> None:
        tester = self._make_tester_with_response("pam")
        result = tester.test_decoder("test log", expected_decoder="sshd")
        assert result["matched"] is True
        assert result["name_match"] is False

    def test_no_expected_decoder(self) -> None:
        tester = self._make_tester_with_response("sshd")
        result = tester.test_decoder("test log")
        assert result["matched"] is True
        assert "name_match" not in result


class TestTestBatch:
    def test_batch_pass(self) -> None:
        session = _FakeSession()
        session.post_responses.append(_FakeResponse({"data": {"token": "jwt"}}))
        session.put_responses.append(
            _FakeResponse(
                {
                    "data": {
                        "output": {"decoder": {"name": "sshd"}},
                    },
                }
            )
        )
        tester = WazuhLogtest(session=session, password="secret")
        results = tester.test_batch(
            [
                {"event": "test log", "decoder": "sshd", "description": "SSH test"},
            ]
        )
        assert len(results) == 1
        assert results[0]["status"] == str(ApiTestStatus.PASS)
        assert results[0]["description"] == "SSH test"

    def test_batch_fail(self) -> None:
        session = _FakeSession()
        session.post_responses.append(_FakeResponse({"data": {"token": "jwt"}}))
        session.put_responses.append(
            _FakeResponse(
                {
                    "data": {
                        "output": {"decoder": {"name": "pam"}},
                    },
                }
            )
        )
        tester = WazuhLogtest(session=session, password="secret")
        results = tester.test_batch(
            [
                {"event": "test log", "decoder": "sshd"},
            ]
        )
        assert len(results) == 1
        assert results[0]["status"] == str(ApiTestStatus.FAIL)

    def test_batch_error(self) -> None:
        session = _FakeSession()
        session.post_responses.append(_FakeResponse({"data": {"token": "jwt"}}))
        session.put_responses.append(_FakeResponse({}, status_code=500))
        tester = WazuhLogtest(session=session, password="secret")
        results = tester.test_batch(
            [
                {"event": "test log"},
            ]
        )
        assert len(results) == 1
        assert results[0]["status"] == str(ApiTestStatus.ERROR)
        assert "error" in results[0]


class TestDecoderTestResultType:
    def test_typed_dict_fields(self) -> None:
        result = DecoderTestResult(
            matched=True,
            decoder_name="sshd",
            status=str(ApiTestStatus.PASS),
            description="test",
        )
        assert result["matched"] is True
        assert result["decoder_name"] == "sshd"

    def test_partial_fields(self) -> None:
        result = DecoderTestResult(status=str(ApiTestStatus.ERROR), error="timeout")
        assert result["status"] == str(ApiTestStatus.ERROR)
        assert result["error"] == "timeout"


class TestApiUrl:
    def test_trailing_slash_stripped(self) -> None:
        session = _FakeSession()
        tester = WazuhLogtest(
            api_url="https://localhost:55000/",
            session=session,
        )
        assert tester.api_url == "https://localhost:55000"

    def test_defaults(self) -> None:
        session = _FakeSession()
        tester = WazuhLogtest(session=session)
        assert tester.api_url == "https://localhost:55000"
        assert tester.user == "wazuh-wui"
        assert tester.verify_ssl is True
        assert tester.timeout == 30


class TestRequireRequests:
    def test_raises_when_requests_absent(self) -> None:
        tester = WazuhLogtest(password="secret")
        tester._session = None
        original = __import__("wazuh_decoder_linter.logtest", fromlist=["requests"])
        saved = original.requests
        try:
            original.requests = None
            with pytest.raises(RuntimeError, match="requests library required"):
                tester._get_session()
        finally:
            original.requests = saved
