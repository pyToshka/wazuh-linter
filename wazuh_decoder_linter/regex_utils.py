from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from lxml.etree import _Element

# Pre-compiled patterns for OS_Regex syntax checks (implementation detail)
_RE_OSREGEX_CONSTRUCTS = re.compile(r"(?<!\\)\(\?")
_RE_OSREGEX_QUANTIFIERS = re.compile(r"(?<!\\)\{\d+(?:,\d*)?}")


def get_regex_type(elem: _Element) -> str:
    """Get the regex type from the 'type' attribute.

    Defaults per docs:
      - program_name: osmatch
      - prematch, regex: osregex
    """
    explicit = elem.get("type")
    if explicit:
        return explicit.strip().lower()
    if elem.tag == "program_name":
        return "osmatch"
    return "osregex"


def count_os_regex_groups(pattern: str) -> int:
    """Count capturing groups in Wazuh OS_Regex syntax.

    Unescaped '(' = capturing group.
    '\\(' = literal parenthesis, NOT a group.
    """
    count = 0
    pos = 0
    while pos < len(pattern):
        if pattern[pos] == "\\" and pos + 1 < len(pattern):
            pos += 2
            continue
        if pattern[pos] == "(":
            count += 1
        pos += 1
    return count


def _classify_pcre2_group(pattern: str, pos: int) -> tuple[bool, int]:
    """Classify a '(?' construct in PCRE2 and return (is_capturing, advance_by).

    Args:
        pattern: The full regex pattern.
        pos: Position of the '(' character.

    Returns:
        Tuple of (is_capturing_group, number_of_chars_to_advance).
    """
    rest = pattern[pos + 2 :]
    if rest.startswith(":"):
        return False, 3
    if rest and rest[0] in ("=", "!"):
        return False, 3
    if rest.startswith("<") and len(rest) > 1 and rest[1] in ("=", "!"):
        return False, 4
    if rest.startswith("P<") or (
        rest.startswith("<") and len(rest) > 1 and rest[1] not in ("=", "!")
    ):
        return True, 2
    return False, 2


def count_pcre2_groups(pattern: str) -> int:
    """Count capturing groups in PCRE2 syntax.

    Non-capturing: (?:...)  -- NOT counted
    Assertions: (?=...) (?!...) (?<=...) (?<!...) -- NOT counted
    Named: (?P<n>...) (?<n>...) -- counted
    Flags: (?i) (?s) etc. -- NOT counted
    """
    count = 0
    pos = 0
    while pos < len(pattern):
        if pattern[pos] == "\\" and pos + 1 < len(pattern):
            pos += 2
            continue
        if pattern[pos] == "(" and pos + 1 < len(pattern):
            if pattern[pos + 1] == "?":
                is_capture, advance = _classify_pcre2_group(pattern, pos)
                if is_capture:
                    count += 1
                pos += advance
                continue
            count += 1
        pos += 1
    return count


def _check_group_alternation(pattern: str) -> str | None:
    """Detect alternation (|) inside parenthesized groups in OS_Regex.

    Returns an issue message if found, None otherwise.
    """
    cleaned = re.sub(r"\\.", "", pattern)
    depth = 0
    group_has_pipe = False
    for ch in cleaned:
        if ch == "(":
            depth += 1
            if depth == 1:
                group_has_pipe = False
        elif ch == ")":
            if depth == 1 and group_has_pipe:
                return (
                    "Alternation (|) inside groups not supported in OS_Regex "
                    '(use | at top level or type="pcre2")'
                )
            depth = max(0, depth - 1)
        elif ch == "|" and depth > 0:
            group_has_pipe = True
    return None


def validate_os_regex_syntax(pattern: str) -> list[str]:
    """Check for issues specific to OS_Regex (osregex) syntax.

    OS_Regex specifics per docs:
    - '.' matches a literal dot (NOT any char!)
    - '\\.' matches any character (opposite of PCRE!)
    - \\w \\d \\s \\t \\p \\W \\D \\S are the valid expressions
    - * and + can ONLY follow backslash expressions (\\d+ ok, a+ NOT ok)
    - No alternation in groups: (foo|bar) NOT permitted
    - No {n,m} quantifiers
    - No (?...) constructs (look-ahead/behind)
    - No backreferences
    """
    issues: list[str] = []

    if _RE_OSREGEX_CONSTRUCTS.search(pattern):
        issues.append('(?...) constructs not supported in OS_Regex (use type="pcre2" for PCRE2)')

    if _RE_OSREGEX_QUANTIFIERS.search(pattern):
        issues.append('{n,m} quantifiers not supported in OS_Regex (use type="pcre2" for PCRE2)')

    alternation_issue = _check_group_alternation(pattern)
    if alternation_issue:
        issues.append(alternation_issue)

    return issues
