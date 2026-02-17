from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import IO, Any

import click

from .constants import ApiTestStatus, Severity
from .linter import WazuhDecoderLinter
from .logtest import DecoderTestResult, WazuhLogtest
from .models import ConfigError, LintReport, LintResult

logger = logging.getLogger(__name__)

EPILOG = """\b
Examples:
  wazuh-decoder-lint decoders/local_decoder.xml
  wazuh-decoder-lint /var/ossec/etc/decoders/ --strict
  wazuh-decoder-lint *.xml --format json
  wazuh-decoder-lint *.xml --show-info

\b
API testing (requires Wazuh manager + requests library):
  WAZUH_API_PASSWORD=secret wazuh-decoder-lint decoder.xml --test-api \\
      --api-url https://wazuh:55000 \\
      --api-user wazuh-wui \\
      --test-log 'Oct 15 21:07:00 myhost sshd[1234]: Failed password'

\b
Test file format (YAML, for --test-file):
  tests:
    - event: 'Oct 15 21:07:00 myhost sshd[1234]: Failed password'
      decoder: sshd
      description: 'SSH failed password'
"""


@click.command(
    help="Wazuh Decoder Linter -- static analysis for decoder XML files",
    epilog=EPILOG,
    context_settings={"max_content_width": 120},
)
@click.argument("paths", nargs=-1, required=True, type=click.Path())
@click.option("--strict", is_flag=True, help="Treat warnings as errors (affects exit code)")
@click.option("--show-info", is_flag=True, help="Show INFO-level messages (unknown plugins, etc.)")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format (default: text)",
)
@click.option("--test-api", is_flag=True, help="Also test decoders via Wazuh logtest API")
@click.option(
    "--api-url",
    default="https://localhost:55000",
    help="Wazuh API base URL (default: https://localhost:55000)",
)
@click.option("--api-user", default="wazuh-wui", help="API username (default: wazuh-wui)")
@click.option(
    "--api-pass",
    default="",
    envvar="WAZUH_API_PASSWORD",
    help="API password (or set WAZUH_API_PASSWORD env var)",
)
@click.option(
    "--no-verify-ssl",
    is_flag=True,
    help="Disable SSL certificate verification (default: SSL verified)",
)
@click.option(
    "--test-log",
    multiple=True,
    help="Test log line (repeatable). Format: 'log line' or 'decoder_name:log line'",
)
@click.option(
    "--test-file",
    type=click.Path(exists=True),
    default=None,
    help="YAML file with test cases (event, decoder, description)",
)
def main(
    paths: tuple[str, ...],
    strict: bool,
    show_info: bool,
    output_format: str,
    test_api: bool,
    api_url: str,
    api_user: str,
    api_pass: str,
    no_verify_ssl: bool,
    test_log: tuple[str, ...],
    test_file: str | None,
) -> None:
    """Main entry point."""
    logging.basicConfig(
        format="%(levelname)s: %(message)s",
        level=logging.INFO,
    )

    report = run_lint(list(paths))
    api_results: list[DecoderTestResult] = []

    if test_api:
        ctx = click.get_current_context()
        if ctx.get_parameter_source("api_pass") == click.core.ParameterSource.COMMANDLINE:
            logger.warning(
                "--api-pass exposes the password in process listings; "
                "prefer WAZUH_API_PASSWORD environment variable"
            )
        if not api_pass:
            logger.error("--api-pass or WAZUH_API_PASSWORD env var is required for API testing")
            sys.exit(1)

        try:
            test_cases = load_test_cases(list(test_log), test_file)
        except ConfigError as exc:
            logger.error("%s", exc)
            sys.exit(1)

        if not test_cases:
            logger.warning(
                "--test-api specified but no test cases provided (use --test-log or --test-file)"
            )
        else:
            try:
                api_results = run_api_tests(
                    api_url=api_url,
                    api_user=api_user,
                    api_pass=api_pass,
                    verify_ssl=not no_verify_ssl,
                    test_cases=test_cases,
                )
            except ConfigError as exc:
                logger.error("%s", exc)
                sys.exit(1)

    format_output(
        report,
        api_results,
        output_format=output_format,
        show_info=show_info,
        show_api_section=test_api,
    )

    has_failures = report.has_failures(strict=strict)
    if any(tr_item.get("status") != str(ApiTestStatus.PASS) for tr_item in api_results):
        has_failures = True

    sys.exit(1 if has_failures else 0)


def run_lint(paths: list[str | Path]) -> LintReport:
    """
    Run static analysis on the given paths.
    """
    linter = WazuhDecoderLinter()
    return linter.lint_paths(paths)


def _parse_test_log(log_entry: str) -> dict[str, str]:
    """
    Parse a single --test-log entry into a test case dict.
    """
    if ":" in log_entry and not log_entry.startswith("/"):
        parts = log_entry.split(":", 1)
        if " " not in parts[0]:
            return {"decoder": parts[0], "event": parts[1].strip()}
    return {"event": log_entry}


def _load_yaml_test_file(test_file: str) -> list[dict[str, str]]:
    """Load and validate test cases from a YAML file.

    Raises:
        ConfigError: On YAML import failure, invalid structure, or read error.
    """
    try:
        import yaml
    except ImportError:
        raise ConfigError(
            "PyYAML required for --test-file: pip install 'wazuh-decoder-linter[api]'"
        )
    try:
        with open(test_file, encoding="utf-8") as yaml_fh:
            test_data = yaml.safe_load(yaml_fh)
        if not isinstance(test_data, dict) or not isinstance(test_data.get("tests"), list):
            raise ConfigError("Test file must contain a 'tests' key with a list of test cases")
        for case in test_data["tests"]:
            if not isinstance(case, dict):
                raise ConfigError("Each test case must be a dictionary")
        result: list[dict[str, str]] = test_data["tests"]
        return result
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError(f"Cannot read test file: {exc}") from exc


def load_test_cases(
    test_logs: list[str],
    test_file: str | None = None,
) -> list[dict[str, str]]:
    """Parse test cases from --test-log flags and --test-file.

    Raises:
        ConfigError: On YAML import failure or file read error.
    """
    test_cases = [_parse_test_log(entry) for entry in test_logs]
    if test_file:
        test_cases.extend(_load_yaml_test_file(test_file))
    return test_cases


def run_api_tests(
    api_url: str,
    api_user: str,
    api_pass: str,
    verify_ssl: bool,
    test_cases: list[dict[str, str]],
) -> list[DecoderTestResult]:
    """Run API-based logtest tests.

    Raises:
        ConfigError: On API connection failure.
    """
    try:
        with WazuhLogtest(
            api_url=api_url,
            user=api_user,
            password=api_pass,
            verify_ssl=verify_ssl,
        ) as tester:
            return tester.test_batch(test_cases)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigError(f"API connection failed: {exc}") from exc


def _format_api_results_text(api_results: list[DecoderTestResult], out: IO[str]) -> None:
    """
    Format API test results in text mode.
    """
    print(f"\n{'=' * 60}", file=out)
    print("  Wazuh Logtest API Results", file=out)
    print(f"{'=' * 60}", file=out)

    status_icons = {
        str(ApiTestStatus.PASS): "[PASS]",
        str(ApiTestStatus.FAIL): "[FAIL]",
    }

    for tr in api_results:
        status = tr.get("status", "?")
        desc = tr.get("description", "")
        icon = status_icons.get(status, "[WARN]")
        print(f"  {icon} {desc}", file=out)
        if status == str(ApiTestStatus.FAIL):
            print(
                f"         expected: {tr.get('expected', 'any')}, "
                f"got: {tr.get('decoder_name', 'none')}",
                file=out,
            )
        elif status == str(ApiTestStatus.ERROR):
            print(f"         error: {tr.get('error', '')}", file=out)

    counts = {
        s: sum(1 for t in api_results if t.get("status") == str(s))
        for s in (ApiTestStatus.PASS, ApiTestStatus.FAIL, ApiTestStatus.ERROR)
    }
    print(
        f"\n  API tests: {counts[ApiTestStatus.PASS]} passed, "
        f"{counts[ApiTestStatus.FAIL]} failed, {counts[ApiTestStatus.ERROR]} errors",
        file=out,
    )


def format_output(
    report: LintReport,
    api_results: list[DecoderTestResult],
    output_format: str = "text",
    show_info: bool = False,
    show_api_section: bool = False,
    stream: IO[str] | None = None,
) -> None:
    """
    Format and print output.
    """
    out = stream or sys.stdout

    results: list[LintResult] = report.results
    if not show_info:
        results = [result for result in results if result.severity != Severity.INFO]

    if output_format == "json":
        output_data: dict[str, Any] = {
            "lint": [result.as_dict() for result in results],
            "api_tests": list(api_results),
        }
        print(json.dumps(output_data, indent=2), file=out)
        return

    for result in results:
        print(result, file=out)

    if api_results:
        _format_api_results_text(api_results, out)

    ec, wc = len(report.errors), len(report.warnings)
    ic = len(report.infos) if show_info else 0
    parts = []
    if ec:
        parts.append(f"{ec} error(s)")
    if wc:
        parts.append(f"{wc} warning(s)")
    if ic:
        parts.append(f"{ic} info(s)")
    if parts:
        print(f"\nSummary: {', '.join(parts)}", file=out)
    elif not show_api_section:
        print("\n[PASS] All checks passed", file=out)
