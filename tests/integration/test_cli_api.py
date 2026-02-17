"""Integration tests for CLI against a live Wazuh manager and decoder fixtures."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

INTEGRATION_DIR = Path(__file__).parent
PROJECT_ROOT = INTEGRATION_DIR.parent.parent
FIXTURES_DIR = PROJECT_ROOT / "tests" / "fixtures"
FIXTURE_DECODER = FIXTURES_DIR / "decoders" / "0310-ssh_decoders.xml"
TEST_DATA_FILE = INTEGRATION_DIR / "test_data.yml"

VALID_DECODER_FILES = sorted(FIXTURES_DIR.glob("decoders/*.xml"))
BROKEN_DECODER_FILES = sorted(FIXTURES_DIR.glob("decoders_broken/*.xml"))

API_URL = "https://localhost:55000"
API_USER = "wazuh-wui"
API_PASSWORD = "MyS3cr37P450r.*-"  # noqa: S105


def _run_cli_api(*extra_args: str) -> subprocess.CompletedProcess[str]:
    """Run wazuh-decoder-lint CLI with API flags as a subprocess."""
    cmd = [
        sys.executable,
        "-m",
        "wazuh_decoder_linter",
        str(FIXTURE_DECODER),
        "--test-api",
        "--api-url",
        API_URL,
        "--api-user",
        API_USER,
        "--no-verify-ssl",
        *extra_args,
    ]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=120,
        env={
            **dict(__import__("os").environ),
            "WAZUH_API_PASSWORD": API_PASSWORD,
        },
    )


def _run_cli_lint(decoder_path: Path) -> subprocess.CompletedProcess[str]:
    """Run wazuh-decoder-lint CLI for static linting only."""
    cmd = [sys.executable, "-m", "wazuh_decoder_linter", str(decoder_path)]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=60,
    )


class TestCliApiIntegration:
    """CLI integration tests requiring a running Wazuh stack."""

    def test_cli_test_api_pass(self):
        """CLI --test-api with --test-log for sshd exits 0."""
        result = _run_cli_api(
            "--test-log",
            "sshd:Oct 15 21:07:00 myhost sshd[1234]: Failed password for root "
            "from 192.168.1.1 port 22 ssh2",
        )
        assert result.returncode == 0, f"stdout: {result.stdout}\nstderr: {result.stderr}"
        assert "PASS" in result.stdout

    def test_cli_test_file(self):
        """CLI --test-file with YAML test cases exits 0."""
        result = _run_cli_api("--test-file", str(TEST_DATA_FILE))
        assert result.returncode == 0, f"stdout: {result.stdout}\nstderr: {result.stderr}"
        assert "PASS" in result.stdout

    def test_cli_json_output(self):
        """CLI --format json --test-api produces valid JSON with api_tests key."""
        result = _run_cli_api(
            "--format",
            "json",
            "--test-log",
            "sshd:Oct 15 21:07:00 myhost sshd[1234]: Failed password for root "
            "from 192.168.1.1 port 22 ssh2",
        )
        assert result.returncode == 0, f"stdout: {result.stdout}\nstderr: {result.stderr}"
        data = json.loads(result.stdout)
        assert "api_tests" in data
        assert "lint" in data
        assert len(data["api_tests"]) > 0


class TestCliValidDecoders:
    """CLI linting of all valid decoder fixtures produces no errors."""

    @pytest.mark.parametrize(
        "decoder_file",
        VALID_DECODER_FILES,
        ids=[f.name for f in VALID_DECODER_FILES],
    )
    def test_valid_decoder_no_errors(self, decoder_file: Path) -> None:
        """CLI lint of a valid decoder file exits 0 with no ERROR lines."""
        result = _run_cli_lint(decoder_file)
        assert result.returncode == 0, (
            f"{decoder_file.name}: exit {result.returncode}\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )
        assert (
            "ERROR" not in result.stdout
        ), f"{decoder_file.name}: unexpected ERROR in output:\n{result.stdout}"


class TestCliBrokenDecoders:
    """CLI linting of all broken decoder fixtures produces errors."""

    @pytest.mark.parametrize(
        "decoder_file",
        BROKEN_DECODER_FILES,
        ids=[f.name for f in BROKEN_DECODER_FILES],
    )
    def test_broken_decoder_has_errors(self, decoder_file: Path) -> None:
        """CLI lint of a broken decoder file reports at least one ERROR."""
        result = _run_cli_lint(decoder_file)
        assert (
            "ERROR" in result.stdout
        ), f"{decoder_file.name}: expected ERROR in output but got:\n{result.stdout}"
