from __future__ import annotations

import pytest
from lxml import etree

from wazuh_decoder_linter.regex_utils import (
    count_os_regex_groups,
    count_pcre2_groups,
    get_regex_type,
    validate_os_regex_syntax,
)


class TestGetRegexType:
    @pytest.mark.parametrize(
        "tag, expected",
        [
            ("prematch", "osregex"),
            ("regex", "osregex"),
            ("program_name", "osmatch"),
        ],
    )
    def test_defaults(self, tag: str, expected: str) -> None:
        elem = etree.fromstring(f"<{tag}>test</{tag}>")
        assert get_regex_type(elem) == expected

    def test_explicit_pcre2(self) -> None:
        elem = etree.fromstring('<regex type="pcre2">test</regex>')
        assert get_regex_type(elem) == "pcre2"

    def test_explicit_with_whitespace(self) -> None:
        elem = etree.fromstring('<regex type=" PCRE2 ">test</regex>')
        assert get_regex_type(elem) == "pcre2"


class TestCountOsRegexGroups:
    @pytest.mark.parametrize(
        "pattern, expected",
        [
            (r"^wazuh: ", 0),
            (r"^ '(\S+)'.", 1),
            (r"on agent (\d\d\d)\s\((\S+)\):\s(\w+)", 3),
            (r"\(literal\)", 0),
            (r"(\S+)\(literal\)(\d+)", 2),
        ],
    )
    def test_group_counting(self, pattern: str, expected: int) -> None:
        assert count_os_regex_groups(pattern) == expected


class TestCountPcre2Groups:
    @pytest.mark.parametrize(
        "pattern, expected",
        [
            (r"(test)", 1),
            (r"(?:test)", 0),
            (r"(?P<name>test)", 1),
            (r"(?<name>test)", 1),
            (r"(?=test)", 0),
            (r"(?<=test)", 0),
            (r"(?!test)", 0),
            (r"(?<!test)", 0),
            (r"(?i)test", 0),
            (r"(a)(?:b)(c)(?=d)", 2),
        ],
    )
    def test_group_counting(self, pattern: str, expected: int) -> None:
        assert count_pcre2_groups(pattern) == expected


class TestValidateOsRegexSyntax:
    def test_clean_pattern(self) -> None:
        assert validate_os_regex_syntax(r"^wazuh: ") == []

    def test_question_mark_construct(self) -> None:
        issues = validate_os_regex_syntax(r"(?:test)")
        assert len(issues) == 1
        assert "(?...)" in issues[0]

    def test_quantifier_braces(self) -> None:
        issues = validate_os_regex_syntax(r"test{3,5}")
        assert len(issues) == 1
        assert "{n,m}" in issues[0]

    def test_alternation_in_group(self) -> None:
        issues = validate_os_regex_syntax(r"(foo|bar)")
        assert len(issues) == 1
        assert "Alternation" in issues[0]

    def test_escaped_paren_ok(self) -> None:
        assert validate_os_regex_syntax(r"\(\?test\)") == []

    def test_multiple_issues(self) -> None:
        issues = validate_os_regex_syntax(r"(?:test){3}")
        assert len(issues) == 2
