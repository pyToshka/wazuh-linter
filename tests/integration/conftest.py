"""Integration test fixtures for Wazuh API testing."""

from __future__ import annotations

import time
from base64 import b64encode

import pytest
import requests

WAZUH_API_URL = "https://localhost:55000"
WAZUH_API_USER = "wazuh-wui"
WAZUH_API_PASSWORD = "MyS3cr37P450r.*-"  # noqa: S105
MAX_RETRIES = 30
RETRY_INTERVAL = 10


@pytest.fixture(scope="session", autouse=True)
def wait_for_api():
    """Wait for Wazuh API to be ready before running tests."""
    credentials = b64encode(f"{WAZUH_API_USER}:{WAZUH_API_PASSWORD}".encode()).decode()
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Basic {credentials}",
    }
    for _ in range(MAX_RETRIES):
        try:
            resp = requests.post(
                f"{WAZUH_API_URL}/security/user/authenticate",
                headers=headers,
                verify=False,  # noqa: S501
                timeout=10,
            )
            if resp.status_code == 200:
                return
        except requests.ConnectionError:
            pass
        time.sleep(RETRY_INTERVAL)
    pytest.fail(f"Wazuh API did not become ready after {MAX_RETRIES * RETRY_INTERVAL}s")


@pytest.fixture(scope="session")
def wazuh_client():
    """Create a WazuhLogtest client for integration testing."""
    from wazuh_decoder_linter.logtest import WazuhLogtest

    with WazuhLogtest(
        api_url=WAZUH_API_URL,
        user=WAZUH_API_USER,
        password=WAZUH_API_PASSWORD,
        verify_ssl=False,
    ) as client:
        yield client
