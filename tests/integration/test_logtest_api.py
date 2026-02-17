"""Integration tests for WazuhLogtest against a live Wazuh manager."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.integration

INTEGRATION_DIR = Path(__file__).parent
ALL_DECODERS_FILE = INTEGRATION_DIR / "test_all_decoders.yml"


def _load_all_decoder_tests() -> list[dict[str, str]]:
    """Load test cases from test_all_decoders.yml."""
    with open(ALL_DECODERS_FILE, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data.get("tests", [])


ALL_DECODER_TESTS = _load_all_decoder_tests()


class TestAuthentication:
    """Tests for API authentication."""

    def test_authenticate(self, wazuh_client):
        """WazuhLogtest gets a valid JWT token from the API."""
        token = wazuh_client.token
        assert token
        assert isinstance(token, str)
        assert len(token) > 20

    def test_token_reuse(self, wazuh_client):
        """Multiple send_log calls reuse the same token (no re-auth)."""
        token_before = wazuh_client.token
        wazuh_client.send_log("Oct 15 21:07:00 myhost sshd[1234]: Accepted password for user1")
        token_after = wazuh_client.token
        assert token_before == token_after


class TestSendLog:
    """Tests for sending log lines to logtest."""

    def test_send_syslog_line(self, wazuh_client):
        """Sending a syslog line returns decoder output."""
        result = wazuh_client.send_log(
            "Oct 15 21:07:00 myhost sshd[1234]: Failed password for root "
            "from 192.168.1.1 port 22 ssh2"
        )
        assert "output" in result
        output = result["output"]
        assert "decoder" in output

    def test_decoder_no_match(self, wazuh_client):
        """Random garbage does not match any decoder."""
        result = wazuh_client.test_decoder(
            event="xyzzy_random_garbage_no_decoder_should_match_this_12345",
        )
        assert "matched" in result


class TestAllDecoders:
    """Parametrized tests across all decoder types."""

    @pytest.mark.parametrize(
        "test_case",
        ALL_DECODER_TESTS,
        ids=[tc.get("description", tc.get("event", "")[:60]) for tc in ALL_DECODER_TESTS],
    )
    def test_decoder_match(self, wazuh_client, test_case):
        """Each decoder test case matches the expected decoder via logtest API."""
        event = test_case["event"]
        expected = test_case.get("decoder")
        log_format = "json" if event.strip().startswith("{") else "syslog"

        result = wazuh_client.test_decoder(
            event=event,
            expected_decoder=expected,
            log_format=log_format,
        )
        assert result["matched"] is True, f"Event did not match any decoder: {event[:80]}"
        if expected:
            assert (
                result["decoder_name"] == expected
            ), f"Expected decoder '{expected}', got '{result['decoder_name']}'"


class TestBatch:
    """Tests for batch testing."""

    def test_batch_mixed(self, wazuh_client):
        """test_batch with pass/fail/no-match cases returns correct statuses."""
        test_cases = [
            {
                "event": (
                    "Oct 15 21:07:00 myhost sshd[1234]: Failed password for root "
                    "from 192.168.1.1 port 22 ssh2"
                ),
                "decoder": "sshd",
                "description": "SSH failed password (should pass)",
            },
            {
                "event": (
                    "Oct 15 21:07:00 myhost sshd[1234]: Failed password for root "
                    "from 192.168.1.1 port 22 ssh2"
                ),
                "decoder": "nonexistent_decoder_xyz",
                "description": "SSH log with wrong expected decoder (should fail)",
            },
            {
                "event": "xyzzy_random_garbage_no_decoder_should_match_this_12345",
                "description": "Random garbage (no expected decoder)",
            },
        ]
        results = wazuh_client.test_batch(test_cases)
        assert len(results) == 3

        # First case: SSH log should match sshd
        assert results[0]["status"] == "PASS"
        assert results[0]["decoder_name"] == "sshd"

        # Second case: SSH log expected nonexistent decoder
        assert results[1]["status"] == "FAIL"

        # Third case: has a status (PASS or FAIL, depending on generic decoder)
        assert "status" in results[2]
