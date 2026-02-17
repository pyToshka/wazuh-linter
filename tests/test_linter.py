from __future__ import annotations

from pathlib import Path

import pytest

from wazuh_decoder_linter.constants import Severity
from wazuh_decoder_linter.linter import WazuhDecoderLinter
from wazuh_decoder_linter.models import DecoderMeta, LintReport

from .conftest import BROKEN_DECODER_FILES, VALID_DECODER_FILES


class TestLintFile:
    def test_valid_file(self, valid_decoder_xml: Path) -> None:
        linter = WazuhDecoderLinter()
        report = linter.lint_file(valid_decoder_xml)
        errors = [r for r in report.results if r.severity == Severity.ERROR]
        assert len(errors) == 0

    def test_broken_file(self, broken_decoder_xml: Path) -> None:
        linter = WazuhDecoderLinter()
        report = linter.lint_file(broken_decoder_xml)
        errors = [r for r in report.results if r.severity == Severity.ERROR]
        assert len(errors) > 0

    def test_file_not_found(self) -> None:
        linter = WazuhDecoderLinter()
        report = linter.lint_file("/nonexistent/path.xml")
        assert len(report.results) == 1
        assert "not found" in report.results[0].message

    def test_not_a_file(self, fixtures_dir: Path) -> None:
        linter = WazuhDecoderLinter()
        report = linter.lint_file(fixtures_dir)
        assert len(report.results) == 1
        assert "Not a file" in report.results[0].message


class TestLintPaths:
    def test_lint_directory(self, fixtures_dir: Path) -> None:
        linter = WazuhDecoderLinter()
        report = linter.lint_paths([fixtures_dir])
        assert len(report.results) > 0

    def test_lint_multiple_files(self, valid_decoder_xml: Path, broken_decoder_xml: Path) -> None:
        linter = WazuhDecoderLinter()
        report = linter.lint_paths([valid_decoder_xml, broken_decoder_xml])
        assert len(report.results) > 0


class TestDecoderChecks:
    def test_missing_name_attribute(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        path = tmp_decoder_file("<decoder>\n  <prematch>test</prematch>\n</decoder>")
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        assert any("missing required 'name'" in r.message for r in report.results)

    def test_regex_without_order(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            "  <regex>^(\\S+)</regex>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        assert any("requires <order>" in r.message for r in report.results)

    def test_order_without_regex(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            "  <order>srcip</order>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        assert any("without <regex>" in r.message for r in report.results)

    def test_valid_decoder_no_errors(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            "  <regex>^(\\S+)</regex>\n"
            "  <order>srcip</order>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        errors = [r for r in report.results if r.severity == Severity.ERROR]
        assert len(errors) == 0

    def test_unknown_element_warning(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <prematch>test</prematch>\n"
            "  <bogus>value</bogus>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        warnings = [r for r in report.results if r.severity == Severity.WARNING]
        assert any("Unknown element <bogus>" in r.message for r in warnings)

    def test_group_count_mismatch_warning(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            "  <regex>^(\\S+)</regex>\n"
            "  <order>srcip, dstip</order>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        warnings = [r for r in report.results if r.severity == Severity.WARNING]
        assert any("capture group" in r.message for r in warnings)

    def test_empty_parent(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = '<decoder name="test">\n  <parent></parent>\n</decoder>'
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        assert any("Empty <parent>" in r.message for r in report.results)

    def test_invalid_offset_prematch(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            '  <prematch offset="bad_offset">test</prematch>\n'
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        assert any("Invalid offset" in r.message for r in report.results)

    def test_invalid_regex_type(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            '  <regex type="invalid_type">^(\\S+)</regex>\n'
            "  <order>srcip</order>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        assert any("Invalid regex type" in r.message for r in report.results)

    def test_unknown_decoder_type(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = '<decoder name="test">\n' "  <type>nonexistent</type>\n" "</decoder>"
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        warnings = [r for r in report.results if r.severity == Severity.WARNING]
        assert any("Unknown type" in r.message for r in warnings)

    def test_empty_plugin_decoder(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            "  <plugin_decoder></plugin_decoder>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        assert any("Empty <plugin_decoder>" in r.message for r in report.results)

    def test_invalid_order_field_name(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            "  <regex>^(\\S+)</regex>\n"
            "  <order>@invalid!</order>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        assert any("Invalid order field name" in r.message for r in report.results)

    def test_use_own_name_without_parent(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = '<decoder name="test">\n' "  <use_own_name>true</use_own_name>\n" "</decoder>"
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        warnings = [r for r in report.results if r.severity == Severity.WARNING]
        assert any("requires <parent>" in r.message for r in warnings)


class TestExtractDecoderBlocks:
    def test_single_block(self) -> None:
        content = '<decoder name="test">\n  <prematch>x</prematch>\n</decoder>'
        blocks = WazuhDecoderLinter._extract_decoder_blocks(content)
        assert len(blocks) == 1
        assert blocks[0][1] == 1  # start line

    def test_multiple_blocks(self) -> None:
        content = (
            '<decoder name="a">\n  <prematch>x</prematch>\n</decoder>\n'
            '<decoder name="b">\n  <prematch>y</prematch>\n</decoder>\n'
        )
        blocks = WazuhDecoderLinter._extract_decoder_blocks(content)
        assert len(blocks) == 2
        assert blocks[0][1] == 1
        assert blocks[1][1] == 4

    def test_self_closing(self) -> None:
        content = '<decoder name="test"/>'
        blocks = WazuhDecoderLinter._extract_decoder_blocks(content)
        assert len(blocks) == 1

    def test_no_decoders(self) -> None:
        content = "<root>\n  <something>test</something>\n</root>"
        blocks = WazuhDecoderLinter._extract_decoder_blocks(content)
        assert len(blocks) == 0

    def test_unclosed_block(self) -> None:
        content = '<decoder name="test">\n  <prematch>x</prematch>'
        blocks = WazuhDecoderLinter._extract_decoder_blocks(content)
        assert len(blocks) == 1  # unclosed block still captured


class TestFormatLineContext:
    def test_basic_context(self) -> None:
        lines = ["line1", "line2", "line3", "line4", "line5"]
        result = WazuhDecoderLinter._format_line_context(lines, 3)
        assert ">" in result
        assert "line3" in result

    def test_empty_lines(self) -> None:
        result = WazuhDecoderLinter._format_line_context([], 1)
        assert result == ""

    def test_none_error_line(self) -> None:
        result = WazuhDecoderLinter._format_line_context(["line1"], None)
        assert result == ""

    def test_column_pointer(self) -> None:
        lines = ["some error here"]
        result = WazuhDecoderLinter._format_line_context(lines, 1, error_col=5)
        assert "^" in result


class TestWrapXmlContent:
    def test_plain_content(self) -> None:
        result = WazuhDecoderLinter._wrap_xml_content('<decoder name="x"/>')
        assert result.startswith("<root>")
        assert result.endswith("</root>")

    def test_xml_declaration(self) -> None:
        result = WazuhDecoderLinter._wrap_xml_content('<?xml version="1.0"?>\n<decoder name="x"/>')
        assert "<?xml" not in result
        assert "<root>" in result

    def test_already_rooted(self) -> None:
        result = WazuhDecoderLinter._wrap_xml_content('<root><decoder name="x"/></root>')
        assert result == '<root><decoder name="x"/></root>'


class TestDecoderChain:
    def test_unknown_parent(self) -> None:
        report = LintReport()
        registry: dict[str, list[DecoderMeta]] = {
            "child": [
                DecoderMeta(
                    name="child",
                    parent="nonexistent",
                    source_file="test.xml",
                    source_line=1,
                )
            ],
        }
        WazuhDecoderLinter._check_decoder_chain(report, registry)
        assert len(report.results) == 1
        assert "unknown parent" in report.results[0].message

    def test_valid_chain(self) -> None:
        report = LintReport()
        registry: dict[str, list[DecoderMeta]] = {
            "parent_dec": [DecoderMeta(name="parent_dec", source_file="test.xml")],
            "child_dec": [
                DecoderMeta(
                    name="child_dec",
                    parent="parent_dec",
                    source_file="test.xml",
                )
            ],
        }
        WazuhDecoderLinter._check_decoder_chain(report, registry)
        # No unknown parent warning
        assert not any("unknown parent" in r.message for r in report.results)


class TestSanitizeXmlContent:
    def test_ampersand_escaped(self) -> None:
        result = WazuhDecoderLinter._sanitize_xml_content("foo & bar")
        assert result == "foo &amp; bar"

    def test_valid_entity_preserved(self) -> None:
        result = WazuhDecoderLinter._sanitize_xml_content("foo &amp; bar &lt; baz")
        assert result == "foo &amp; bar &lt; baz"

    def test_numeric_entity_preserved(self) -> None:
        result = WazuhDecoderLinter._sanitize_xml_content("&#10; &#x0A;")
        assert result == "&#10; &#x0A;"

    def test_bare_less_than_escaped(self) -> None:
        result = WazuhDecoderLinter._sanitize_xml_content(r"test \< end")
        assert "&lt;" in result

    def test_valid_tag_preserved(self) -> None:
        result = WazuhDecoderLinter._sanitize_xml_content("<decoder>text</decoder>")
        assert result == "<decoder>text</decoder>"

    def test_backslash_lt_tag_escaped(self) -> None:
        result = WazuhDecoderLinter._sanitize_xml_content(r"\<category>(\.+)\</category>")
        assert r"\&lt;" in result
        # After lxml entity resolution, text would contain \<category>
        assert "<category>" not in result


class TestAccumulateWithoutId:
    def test_accumulate_without_id_warns(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            "  <regex>^(\\S+)</regex>\n"
            "  <order>srcip</order>\n"
            "  <accumulate/>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        warnings = [r for r in report.results if r.severity == Severity.WARNING]
        assert any("accumulate" in r.message.lower() and "id" in r.message for r in warnings)


class TestInvalidFtsField:
    def test_invalid_fts_field_warns(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            "  <fts>@invalid!</fts>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        warnings = [r for r in report.results if r.severity == Severity.WARNING]
        assert any("Invalid fts field" in r.message for r in warnings)


class TestRecoveryMixedBlocks:
    def test_valid_and_broken_interleaved(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="good">\n'
            "  <prematch>test</prematch>\n"
            "</decoder>\n"
            '<decoder name="bad">\n'
            "  <prematch><<<broken</prematch>\n"
            "</decoder>\n"
            '<decoder name="also_good">\n'
            "  <prematch>ok</prematch>\n"
            "</decoder>\n"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        # The valid decoders should produce metadata, the broken one produces an error
        errors = [r for r in report.results if r.severity == Severity.ERROR]
        # At least one XML syntax error from the broken block
        assert any("XML syntax error" in r.message for r in errors)


class TestCheckJsonFields:
    def test_invalid_json_null_field(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>json</parent>\n"
            "  <json_null_field>invalid</json_null_field>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        errors = [r for r in report.results if r.severity == Severity.ERROR]
        assert any("Invalid json_null_field" in r.message for r in errors)

    def test_invalid_json_array_structure(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>json</parent>\n"
            "  <json_array_structure>invalid</json_array_structure>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        errors = [r for r in report.results if r.severity == Severity.ERROR]
        assert any("Invalid json_array_structure" in r.message for r in errors)

    def test_valid_json_fields(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>json</parent>\n"
            "  <json_null_field>string</json_null_field>\n"
            "  <json_array_structure>csv</json_array_structure>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        errors = [r for r in report.results if r.severity == Severity.ERROR]
        assert not any("json_null_field" in r.message for r in errors)
        assert not any("json_array_structure" in r.message for r in errors)


class TestCheckOsRegexSyntax:
    def test_os_regex_syntax_warning(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            "  <prematch>(?=lookahead)</prematch>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        warnings = [r for r in report.results if r.severity == Severity.WARNING]
        assert any("(?...) constructs" in r.message for r in warnings)


class TestCheckOffsetsExtended:
    def test_invalid_offset_regex(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            '  <regex offset="bad_value">^(\\S+)</regex>\n'
            "  <order>srcip</order>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        errors = [r for r in report.results if r.severity == Severity.ERROR]
        assert any("Invalid offset" in r.message and "<regex>" in r.message for r in errors)

    def test_invalid_offset_plugin_decoder(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            '  <plugin_decoder offset="bad_value">JSON_Decoder</plugin_decoder>\n'
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        errors = [r for r in report.results if r.severity == Severity.ERROR]
        assert any(
            "Invalid offset" in r.message and "<plugin_decoder>" in r.message for r in errors
        )


class TestCheckPluginDecoderExtended:
    def test_unknown_plugin_decoder(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            "  <plugin_decoder>NonExistent_Decoder</plugin_decoder>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        infos = [r for r in report.results if r.severity == Severity.INFO]
        assert any("Unknown plugin_decoder" in r.message for r in infos)


class TestCheckUseOwnNameExtended:
    def test_use_own_name_invalid_value(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            "  <use_own_name>false</use_own_name>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        errors = [r for r in report.results if r.severity == Severity.ERROR]
        assert any("Invalid use_own_name" in r.message for r in errors)


class TestCheckGroupCountPcre2:
    def test_group_count_pcre2_mismatch(self, tmp_decoder_file) -> None:  # type: ignore[no-untyped-def]
        xml = (
            '<decoder name="test">\n'
            "  <parent>syslog</parent>\n"
            '  <regex type="pcre2">^(\\S+)</regex>\n'
            "  <order>srcip, dstip</order>\n"
            "</decoder>"
        )
        path = tmp_decoder_file(xml)
        linter = WazuhDecoderLinter()
        report = linter.lint_file(path)
        warnings = [r for r in report.results if r.severity == Severity.WARNING]
        assert any("capture group" in r.message and "pcre2" in r.message for r in warnings)


class TestAllDecoders:
    @pytest.mark.parametrize(
        "decoder_file",
        VALID_DECODER_FILES,
        ids=[f.name for f in VALID_DECODER_FILES],
    )
    def test_valid_decoder_no_errors(self, decoder_file: Path) -> None:
        linter = WazuhDecoderLinter()
        report = linter.lint_file(decoder_file)
        errors = [r for r in report.results if r.severity == Severity.ERROR]
        assert len(errors) == 0, f"{decoder_file.name}: unexpected errors: {errors}"

    @pytest.mark.parametrize(
        "decoder_file",
        BROKEN_DECODER_FILES,
        ids=[f.name for f in BROKEN_DECODER_FILES],
    )
    def test_broken_decoder_has_errors(self, decoder_file: Path) -> None:
        linter = WazuhDecoderLinter()
        report = linter.lint_file(decoder_file)
        errors = [r for r in report.results if r.severity == Severity.ERROR]
        assert len(errors) > 0, f"{decoder_file.name}: expected at least 1 error"
