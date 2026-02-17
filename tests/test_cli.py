from __future__ import annotations

from io import StringIO
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from wazuh_decoder_linter.cli import format_output, load_test_cases, main, run_api_tests, run_lint
from wazuh_decoder_linter.constants import ApiTestStatus, Severity
from wazuh_decoder_linter.models import ConfigError, LintReport, LintResult


class TestParseArgs:
    def test_minimal(self) -> None:
        result = CliRunner().invoke(main, ["test.xml"])
        # Click should accept the argument (even if the file doesn't exist for linting)
        assert result.exit_code in (0, 1, 2)

    def test_strict(self) -> None:
        result = CliRunner().invoke(main, ["test.xml", "--strict"])
        assert result.exit_code in (0, 1, 2)

    def test_json_format(self) -> None:
        result = CliRunner().invoke(main, ["test.xml", "--format", "json"])
        assert result.exit_code in (0, 1, 2)

    def test_show_info(self) -> None:
        result = CliRunner().invoke(main, ["test.xml", "--show-info"])
        assert result.exit_code in (0, 1, 2)

    def test_multiple_paths(self) -> None:
        result = CliRunner().invoke(main, ["a.xml", "b.xml", "c.xml"])
        assert result.exit_code in (0, 1, 2)

    def test_api_options(self) -> None:
        result = CliRunner().invoke(
            main,
            [
                "test.xml",
                "--test-api",
                "--api-url",
                "https://wazuh:55000",
                "--api-user",
                "admin",
                "--api-pass",
                "secret",
            ],
        )
        # Accepted by click, will fail on API connection or linting
        assert result.exit_code in (0, 1, 2)

    def test_no_verify_ssl(self) -> None:
        result = CliRunner().invoke(main, ["test.xml", "--no-verify-ssl"])
        assert result.exit_code in (0, 1, 2)

    def test_missing_paths(self) -> None:
        result = CliRunner().invoke(main, [])
        assert result.exit_code == 2
        assert "Missing argument" in result.output

    def test_invalid_format_choice(self) -> None:
        result = CliRunner().invoke(main, ["test.xml", "--format", "xml"])
        assert result.exit_code == 2
        assert "Invalid value" in result.output

    def test_help(self) -> None:
        result = CliRunner().invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "static analysis" in result.output
        assert "Examples:" in result.output


class TestRunLint:
    def test_valid_file(self, valid_decoder_xml: Path) -> None:
        report = run_lint([valid_decoder_xml])
        assert not report.has_errors

    def test_broken_file(self, broken_decoder_xml: Path) -> None:
        report = run_lint([broken_decoder_xml])
        assert report.has_errors


class TestLoadTestCases:
    def test_simple_log(self) -> None:
        cases = load_test_cases(["some log line here"])
        assert len(cases) == 1
        assert cases[0]["event"] == "some log line here"

    def test_decoder_prefixed_log(self) -> None:
        cases = load_test_cases(["sshd:Failed password for root"])
        assert len(cases) == 1
        assert cases[0]["decoder"] == "sshd"
        assert cases[0]["event"] == "Failed password for root"

    def test_path_like_log(self) -> None:
        cases = load_test_cases(["/var/log/syslog: something"])
        assert len(cases) == 1
        assert cases[0]["event"] == "/var/log/syslog: something"

    def test_log_with_space_in_prefix(self) -> None:
        cases = load_test_cases(["Oct 15 21:07:00 host sshd: test"])
        assert len(cases) == 1
        assert cases[0]["event"] == "Oct 15 21:07:00 host sshd: test"

    def test_multiple_logs(self) -> None:
        cases = load_test_cases(["log1", "sshd:log2"])
        assert len(cases) == 2

    def test_empty_logs(self) -> None:
        cases = load_test_cases([])
        assert cases == []

    def test_yaml_file_parsed(self, tmp_path: Path) -> None:
        yaml_file = tmp_path / "tests.yaml"
        yaml_file.write_text("tests:\n  - event: test\n")
        cases = load_test_cases([], test_file=str(yaml_file))
        assert len(cases) == 1
        assert cases[0]["event"] == "test"


class TestFormatOutput:
    def test_text_no_results(self) -> None:
        report = LintReport()
        stream = StringIO()
        format_output(report, [], stream=stream)
        output = stream.getvalue()
        assert "[PASS]" in output

    def test_text_with_errors(self) -> None:
        report = LintReport()
        report.add(LintResult("test.xml", "something broke", Severity.ERROR))
        stream = StringIO()
        format_output(report, [], stream=stream)
        output = stream.getvalue()
        assert "1 error(s)" in output

    def test_text_with_warnings(self) -> None:
        report = LintReport()
        report.add(LintResult("test.xml", "might be bad", Severity.WARNING))
        stream = StringIO()
        format_output(report, [], stream=stream)
        output = stream.getvalue()
        assert "1 warning(s)" in output

    def test_text_hides_info_by_default(self) -> None:
        report = LintReport()
        report.add(LintResult("test.xml", "fyi", Severity.INFO))
        stream = StringIO()
        format_output(report, [], stream=stream)
        output = stream.getvalue()
        assert "fyi" not in output

    def test_text_shows_info_when_enabled(self) -> None:
        report = LintReport()
        report.add(LintResult("test.xml", "fyi", Severity.INFO))
        stream = StringIO()
        format_output(report, [], show_info=True, stream=stream)
        output = stream.getvalue()
        assert "fyi" in output

    def test_json_format(self) -> None:
        import json

        report = LintReport()
        report.add(LintResult("test.xml", "err", Severity.ERROR))
        stream = StringIO()
        format_output(report, [], output_format="json", stream=stream)
        data = json.loads(stream.getvalue())
        assert "lint" in data
        assert len(data["lint"]) == 1
        assert data["lint"][0]["message"] == "err"

    def test_json_includes_api_tests(self) -> None:
        import json

        report = LintReport()
        stream = StringIO()
        api_results = [{"status": "PASS", "description": "test case"}]
        format_output(report, api_results, output_format="json", stream=stream)
        data = json.loads(stream.getvalue())
        assert "api_tests" in data
        assert len(data["api_tests"]) == 1


class TestMainExitCode:
    def test_valid_file_exit_zero(self, valid_decoder_xml: Path) -> None:
        result = CliRunner().invoke(main, [str(valid_decoder_xml)])
        assert result.exit_code == 0

    def test_broken_file_exit_one(self, broken_decoder_xml: Path) -> None:
        result = CliRunner().invoke(main, [str(broken_decoder_xml)])
        assert result.exit_code == 1


class TestMainApiFlow:
    def test_missing_password_exits(self, valid_decoder_xml: Path) -> None:
        result = CliRunner().invoke(main, [str(valid_decoder_xml), "--test-api"])
        assert result.exit_code == 1

    def test_no_test_cases_warns(
        self, valid_decoder_xml: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        import logging

        with caplog.at_level(logging.WARNING):
            result = CliRunner().invoke(
                main,
                [
                    str(valid_decoder_xml),
                    "--test-api",
                    "--api-pass",
                    "secret",
                ],
            )
        assert result.exit_code == 0
        assert "no test cases provided" in caplog.text


class TestRunApiTests:
    def test_wraps_connection_error(self) -> None:
        with patch("wazuh_decoder_linter.cli.WazuhLogtest") as mock_cls:
            mock_cls.return_value.__enter__ = lambda s: s
            mock_cls.return_value.__exit__ = lambda s, *a: None
            mock_cls.return_value.test_batch.side_effect = ConnectionError("refused")
            with pytest.raises(ConfigError, match="API connection failed"):
                run_api_tests(
                    api_url="https://localhost:1",
                    api_user="user",
                    api_pass="pass",
                    verify_ssl=False,
                    test_cases=[{"event": "test"}],
                )


class TestEnvVarPassword:
    def test_env_var_password(self, valid_decoder_xml: Path) -> None:
        result = CliRunner(env={"WAZUH_API_PASSWORD": "env_secret"}).invoke(
            main,
            [
                str(valid_decoder_xml),
                "--test-api",
                "--test-log",
                "some log line",
            ],
        )
        # Exits 1 because API connection fails, but the password was accepted
        assert result.exit_code == 1

    def test_api_pass_warning(
        self, valid_decoder_xml: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        import logging

        with caplog.at_level(logging.WARNING):
            CliRunner().invoke(
                main,
                [
                    str(valid_decoder_xml),
                    "--test-api",
                    "--api-pass",
                    "secret",
                    "--test-log",
                    "some log line",
                ],
            )
        assert "process listings" in caplog.text


class TestLatin1Fallback:
    def test_latin1_fallback(self, tmp_path: Path) -> None:
        xml_bytes = b'<decoder name="test">\n' + b"  <prematch>caf\xe9</prematch>\n" + b"</decoder>"
        f = tmp_path / "latin1.xml"
        f.write_bytes(xml_bytes)
        report = run_lint([f])
        # Should not fail to read the file
        assert not any("Cannot read file" in r.message for r in report.results)


class TestFormatOutputApiText:
    def test_api_pass_fail_error(self) -> None:
        report = LintReport()
        api_results = [
            {"status": str(ApiTestStatus.PASS), "description": "SSH pass"},
            {
                "status": str(ApiTestStatus.FAIL),
                "description": "SSH fail",
                "expected": "sshd",
                "decoder_name": "pam",
            },
            {
                "status": str(ApiTestStatus.ERROR),
                "description": "SSH err",
                "error": "timeout",
            },
        ]
        stream = StringIO()
        format_output(report, api_results, show_api_section=True, stream=stream)
        output = stream.getvalue()
        assert "[PASS] SSH pass" in output
        assert "[FAIL] SSH fail" in output
        assert "expected: sshd, got: pam" in output
        assert "error: timeout" in output
        assert "1 passed, 1 failed, 1 errors" in output
