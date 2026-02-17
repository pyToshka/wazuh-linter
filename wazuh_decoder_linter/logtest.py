from __future__ import annotations

import logging
from base64 import b64encode
from typing import Any, Protocol, TypedDict, runtime_checkable

try:
    import requests
except ImportError:
    requests = None  # type: ignore[assignment]

from .constants import ApiTestStatus

logger = logging.getLogger(__name__)


@runtime_checkable
class HttpResponse(Protocol):
    """
    Minimal protocol for HTTP responses.
    """

    status_code: int

    def raise_for_status(self) -> None: ...

    def json(self) -> Any: ...


@runtime_checkable
class HttpSession(Protocol):
    """
    Minimal protocol for HTTP sessions (satisfied by requests.Session).
    """

    def post(self, url: str, **kwargs: Any) -> HttpResponse: ...

    def put(self, url: str, **kwargs: Any) -> HttpResponse: ...

    def close(self) -> None: ...


class DecoderTestResult(TypedDict, total=False):
    """
    Result of a single decoder test.
    """

    matched: bool
    decoder_name: str
    expected: str
    name_match: bool
    fields: dict[str, Any]
    full_output: dict[str, Any]
    description: str
    status: str
    error: str


class WazuhLogtest:
    """
    Integration with the Wazuh server API /logtest endpoint.

    Allows runtime validation of decoders by sending test log lines through
    the actual Wazuh analysis engine.

    Requires:
      - Wazuh manager with API enabled
      - Valid API credentials
      - requests library (pip install requests)

    Usage:
        with WazuhLogtest(
            api_url="https://wazuh-manager:55000",
            user="wazuh-wui", password="...",
        ) as tester:
            results = tester.test_batch([...])
    """

    def __init__(
        self,
        api_url: str = "https://localhost:55000",
        user: str = "wazuh-wui",
        password: str = "",
        verify_ssl: bool = True,
        timeout: int = 30,
        session: HttpSession | None = None,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.user = user
        self.password = password
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self._token: str | None = None
        self._owns_session = session is None
        self._session: HttpSession | None = session

    def _get_session(self) -> HttpSession:
        """
        Return or create the HTTP session with connection pooling.
        """
        if self._session is not None:
            return self._session
        if requests is None:
            raise RuntimeError(
                "requests library required for API testing: "
                "pip install 'wazuh-decoder-linter[api]'"
            )
        session = requests.Session()
        self._session = session  # type: ignore[assignment]
        self._owns_session = True
        return session  # type: ignore[return-value]

    def close(self) -> None:
        if self._owns_session and self._session is not None:
            self._session.close()
            self._session = None

    def __enter__(self) -> WazuhLogtest:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _authenticate(self) -> str:
        """
        Get JWT token from Wazuh API.
        """
        session = self._get_session()
        logger.debug("Authenticating against %s", self.api_url)

        credentials = b64encode(f"{self.user}:{self.password}".encode()).decode()
        resp = session.post(
            f"{self.api_url}/security/user/authenticate",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Basic {credentials}",
            },
            verify=self.verify_ssl,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        token = data.get("data", {}).get("token", "")
        if not token:
            raise RuntimeError(f"Authentication failed: {data}")
        self._token = str(token)
        return self._token

    @property
    def token(self) -> str:
        if not self._token:
            return self._authenticate()
        return self._token

    def _headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.token}",
        }

    def send_log(
        self,
        event: str,
        log_format: str = "syslog",
        location: str = "master->/var/log/test",
        session_token: str | None = None,
    ) -> dict[str, Any]:
        """Send a log line to logtest and return the full response.

        Args:
            event: The log line to test.
            log_format: Log format (syslog, json, etc.)
            location: Simulated log source location.
            session_token: Optional logtest session token for state reuse.

        Returns:
            Dict with keys: output (decoder match info), codemsg, token, etc.
        """
        session = self._get_session()

        payload: dict[str, str] = {
            "event": event,
            "log_format": log_format,
            "location": location,
        }
        if session_token:
            payload["token"] = session_token

        resp = session.put(
            f"{self.api_url}/logtest",
            headers=self._headers(),
            json=payload,
            verify=self.verify_ssl,
            timeout=self.timeout,
        )

        if resp.status_code == 401:
            logger.debug("Token expired, re-authenticating")
            self._token = None
            resp = session.put(
                f"{self.api_url}/logtest",
                headers=self._headers(),
                json=payload,
                verify=self.verify_ssl,
                timeout=self.timeout,
            )

        resp.raise_for_status()
        result: dict[str, Any] = resp.json().get("data", {})
        return result

    def test_decoder(
        self,
        event: str,
        expected_decoder: str | None = None,
        log_format: str = "syslog",
    ) -> DecoderTestResult:
        """Test a log line and check if decoder matches."""
        data = self.send_log(event, log_format=log_format)
        output = data.get("output", {})

        decoder_info = output.get("decoder", {})
        matched_name = decoder_info.get("name", "")
        decoded_fields = {
            key: val for key, val in decoder_info.items() if key not in ("name", "parent")
        }

        result = DecoderTestResult(
            matched=bool(matched_name),
            decoder_name=matched_name,
            fields=decoded_fields,
            full_output=output,
        )

        if expected_decoder:
            result["expected"] = expected_decoder
            result["name_match"] = matched_name == expected_decoder

        return result

    def test_batch(
        self,
        test_cases: list[dict[str, str]],
        log_format: str = "syslog",
    ) -> list[DecoderTestResult]:
        """Test multiple log lines.

        Args:
            test_cases: List of dicts with keys:
                - event: log line (required)
                - decoder: expected decoder name (optional)
                - description: test case label (optional)

        Returns:
            List of test results.
        """
        results: list[DecoderTestResult] = []
        for test_case in test_cases:
            event = test_case.get("event", "")
            expected = test_case.get("decoder")
            desc = test_case.get("description", event[:60])

            try:
                result = self.test_decoder(event, expected_decoder=expected, log_format=log_format)
                result["description"] = desc
                result["status"] = (
                    str(ApiTestStatus.PASS)
                    if result.get("name_match", result.get("matched", False))
                    else str(ApiTestStatus.FAIL)
                )
            except (OSError, RuntimeError, ValueError, KeyError) as exc:
                logger.error("API test error for '%s': %s", desc, exc)
                result = DecoderTestResult(
                    description=desc,
                    status=str(ApiTestStatus.ERROR),
                    error=str(exc),
                )
            results.append(result)
        return results
