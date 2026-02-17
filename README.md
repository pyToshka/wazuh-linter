# Wazuh Decoder Linter

[![Unit Tests](https://github.com/pyToshka/wazuh-linter/actions/workflows/tests.yml/badge.svg)](https://github.com/pyToshka/wazuh-linter/actions/workflows/tests.yml)
[![Integration Tests](https://github.com/pyToshka/wazuh-linter/actions/workflows/integration.yml/badge.svg)](https://github.com/pyToshka/wazuh-linter/actions/workflows/integration.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-green.svg)](LICENSE)

<a href="https://www.buymeacoffee.com/pyToshka" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" style="height: 60px !important;width: 217px !important;" ></a>

Static analysis tool for [Wazuh](https://wazuh.com/) decoder XML files.
Validates decoder structure, regex/order consistency, element attributes,
and cross-file parent-child chains. Optionally tests decoders against the
Wazuh logtest API.

## Table of Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage](#usage)
  - [Static Analysis](#static-analysis)
  - [API Testing](#api-testing)
  - [Output Formats](#output-formats)
- [Checks Performed](#checks-performed)
- [CLI Reference](#cli-reference)
- [Exit Codes](#exit-codes)
- [Python API](#python-api)
- [Development](#development)
- [License](#license)

## Requirements

- Python 3.10+
- [lxml](https://lxml.de/) (installed automatically)
- [click](https://click.palletsprojects.com/) (installed automatically)

Optional (for API testing):

- [requests](https://docs.python-requests.org/)
- [PyYAML](https://pyyaml.org/)

## Installation

From GitHub:

```bash
pip install git+https://github.com/pyToshka/wazuh-linter.git
```

With API testing support:

```bash
pip install 'wazuh-decoder-linter[api] @ git+https://github.com/pyToshka/wazuh-linter.git'
```

For development:

```bash
git clone https://github.com/pyToshka/wazuh-linter.git
cd wazuh-linter
pip install -r requirements-dev.txt
```

## Quick Start

Lint a decoder file:

```bash
wazuh-decoder-lint /var/ossec/etc/decoders/local_decoder.xml

[PASS] All checks passed
```

Lint a directory (recursively finds all XML files):

```bash
wazuh-decoder-lint /var/ossec/etc/decoders/

[PASS] All checks passed
```

When errors are found:

```bash
wazuh-decoder-lint broken_decoder.xml

[ERROR] broken_decoder.xml:58 -- Decoder 'sshd-success': <regex> requires <order>

Summary: 1 error(s)
```

## Usage

### Static Analysis

**Strict mode** - treat warnings as errors (affects exit code):

```bash
wazuh-decoder-lint /var/ossec/etc/decoders/ --strict
```

**Show INFO-level messages** (extra capture groups, unknown plugins):

```bash
wazuh-decoder-lint decoders/0310-ssh_decoders.xml --show-info

[INFO] decoders/0310-ssh_decoders.xml:119 -- Decoder 'ssh-reverse-mapping': regex (osregex) has 2 capture group(s) but order has 1 field(s) -- extra groups will be ignored
[INFO] decoders/0310-ssh_decoders.xml:157 -- Decoder 'ssh-scan2': regex (osregex) has 3 capture group(s) but order has 2 field(s) -- extra groups will be ignored

Summary: 2 info(s)
```

**Multiple paths**:

```bash
wazuh-decoder-lint decoder_a.xml decoder_b.xml /var/ossec/etc/decoders/
```

### API Testing

Test decoders against a running Wazuh manager via the logtest API.

Requires the `requests` library (`pip install 'wazuh-decoder-linter[api]'`).

**Using an environment variable for the password** (recommended):

```bash
export WAZUH_API_PASSWORD=secret
wazuh-decoder-lint decoder.xml --test-api \
    --api-url https://wazuh:55000 \
    --api-user wazuh-wui \
    --test-log 'Oct 15 21:07:00 myhost sshd[1234]: Failed password'
```

**Using a YAML test file**:

```bash
wazuh-decoder-lint decoder.xml --test-api --test-file tests.yaml
```

Where `tests.yaml` has the following format:

```yaml
tests:
  - event: 'Oct 15 21:07:00 myhost sshd[1234]: Failed password'
    decoder: sshd
    description: 'SSH failed password'
  - event: 'Oct 16 12:00:00 myhost su: session opened for user root'
    decoder: su
    description: 'su session opened'
```

**Combining inline logs and a test file**:

```bash
wazuh-decoder-lint decoder.xml --test-api \
    --test-log 'sshd:Failed password for root from 10.0.0.1' \
    --test-log 'Oct 15 21:07:00 host sshd[1234]: Accepted publickey' \
    --test-file additional_tests.yaml
```

**Decoder-prefixed log format** – specify the expected decoder name:

```bash
wazuh-decoder-lint decoder.xml --test-api \
    --test-log 'sshd:Failed password for root from 10.0.0.1'
```

**Disable SSL verification**:

```bash
wazuh-decoder-lint decoder.xml --test-api --no-verify-ssl \
    --api-url https://wazuh:55000 \
    --test-log 'some log line'
```

### Output Formats

**Text** (default):

```bash
wazuh-decoder-lint broken_decoder.xml

[ERROR] broken_decoder.xml:14 -- Empty <plugin_decoder> in decoder 'json-msgraph'

Summary: 1 error(s)
```

**JSON** – for machine consumption and CI pipelines:

```bash
wazuh-decoder-lint broken_decoder.xml --format json

{
  "lint": [
    {
      "file": "broken_decoder.xml",
      "severity": "error",
      "message": "Decoder 'sshd-success': <regex> requires <order>",
      "line": 58,
      "decoder": "sshd-success"
    }
  ],
  "api_tests": []
}
```

## Checks Performed

The linter runs 14 checks on each decoder and a cross-file parent chain validation:

| Check                   | Severity   | Description                                                                                              |
|-------------------------|------------|----------------------------------------------------------------------------------------------------------|
| Name attribute          | ERROR      | Decoder must have a `name` attribute                                                                     |
| Unknown elements        | WARNING    | Child elements not recognized by Wazuh                                                                   |
| Empty parent            | ERROR      | `<parent>` element must not be empty                                                                     |
| Regex/order consistency | ERROR      | `<regex>` requires `<order>` and vice versa; regex without `<prematch>`, `<program_name>`, or `<parent>` |
| Order field format      | ERROR      | Field names must be valid static fields or match the dynamic field pattern                               |
| Capture group count     | ERROR/INFO | Mismatch between regex capture groups and order field count (OS_Regex and PCRE2)                         |
| Offset attributes       | ERROR      | Invalid `offset` values for `<prematch>`, `<regex>`, `<plugin_decoder>`                                  |
| Regex type attribute    | ERROR      | Invalid `type` attribute on regex elements                                                               |
| Decoder type value      | ERROR      | `<type>` must be a valid value (`firewall`, `ids`, `web-log`, etc.)                                      |
| Plugin decoder name     | ERROR/INFO | Empty or unknown `<plugin_decoder>` name                                                                 |
| JSON field values       | ERROR      | Invalid values for `<json_null_field>` and `<json_array_structure>`                                      |
| use_own_name            | ERROR      | `<use_own_name>` must contain valid values                                                               |
| accumulate              | WARNING    | `<accumulate>` requires `id` in `<order>`                                                                |
| FTS fields              | ERROR      | `<fts>` references must be valid field names                                                             |
| OS_Regex syntax         | WARNING    | Unsupported constructs: `(?...)`, `{n,m}`, alternation in groups                                         |
| Parent chain            | ERROR      | Cross-file validation that referenced parent decoders exist                                              |

## CLI Reference

```
Usage: wazuh-decoder-lint [OPTIONS] PATHS...

Options:
  --strict              Treat warnings as errors (affects exit code)
  --show-info           Show INFO-level messages (unknown plugins, etc.)
  --format [text|json]  Output format (default: text)
  --test-api            Also test decoders via Wazuh logtest API
  --api-url TEXT        Wazuh API base URL (default: https://localhost:55000)
  --api-user TEXT       API username (default: wazuh-wui)
  --api-pass TEXT       API password (or set WAZUH_API_PASSWORD env var)
  --no-verify-ssl       Disable SSL certificate verification (default: SSL verified)
  --test-log TEXT       Test log line (repeatable). Format: 'log line' or 'decoder_name:log line'
  --test-file PATH      YAML file with test cases (event, decoder, description)
  --help                Show this message and exit.
```

### Security Notes

- SSL verification is **enabled by default** for API connections. Use `--no-verify-ssl` to disable.
- Passing passwords via `--api-pass` emits a warning because command-line arguments are visible in process listings. Use the `WAZUH_API_PASSWORD` environment variable instead.

## Exit Codes

| Code | Meaning                                                             |
|------|---------------------------------------------------------------------|
| 0    | All checks passed                                                   |
| 1    | Errors found (or warnings in `--strict` mode, or API test failures) |
| 2    | CLI usage error (missing arguments, invalid options)                |

## Python API

The linter can be used programmatically:

```python
from wazuh_decoder_linter import WazuhDecoderLinter

linter = WazuhDecoderLinter()
report = linter.lint_paths(["path/to/decoder.xml"])

for result in report.results:
    print(f"[{result.severity}] {result.file}:{result.line} -- {result.message}")

if report.has_errors:
    print(f"Found {len(report.errors)} error(s)")
```

API testing:

```python
from wazuh_decoder_linter import WazuhLogtest

with WazuhLogtest(
    api_url="https://wazuh:55000",
    user="wazuh-wui",
    password="secret",
    verify_ssl=False,
) as tester:
    results = tester.test_batch([
        {"event": "Failed password for root from 10.0.0.1", "decoder": "sshd"},
    ])
    for result in results:
        print(f"[{result['status']}] {result['description']}")
```

## Development

### Running Tests

```bash
# All unit tests
python -m pytest

# Specific test file
python -m pytest tests/test_linter.py

# Specific test class or method
python -m pytest tests/test_cli.py::TestMainExitCode -v
```

## License

BSD 3-Clause License. See [LICENSE](LICENSE) for details.

## Disclaimer

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
