from __future__ import annotations

from wazuh_decoder_linter.constants import Severity
from wazuh_decoder_linter.models import ConfigError, DecoderMeta, LintReport, LintResult


class TestLintResult:
    def test_as_dict_minimal(self) -> None:
        r = LintResult(file="test.xml", message="something wrong")
        d = r.as_dict()
        assert d["file"] == "test.xml"
        assert d["severity"] == "error"
        assert d["message"] == "something wrong"
        assert "line" not in d
        assert "decoder" not in d

    def test_as_dict_full(self) -> None:
        r = LintResult(
            file="test.xml",
            message="bad",
            severity=Severity.WARNING,
            line=42,
            decoder_name="my-decoder",
        )
        d = r.as_dict()
        assert d["line"] == 42
        assert d["decoder"] == "my-decoder"
        assert d["severity"] == "warning"

    def test_str_format(self) -> None:
        r = LintResult(file="a.xml", message="msg", line=10)
        s = str(r)
        assert "[ERROR]" in s
        assert "a.xml:10" in s
        assert "-- msg" in s

    def test_str_no_line(self) -> None:
        r = LintResult(file="a.xml", message="msg")
        s = str(r)
        assert "a.xml" in s
        assert "-- msg" in s


class TestLintReport:
    def test_empty_report(self) -> None:
        report = LintReport()
        assert report.errors == []
        assert report.warnings == []
        assert report.infos == []
        assert not report.has_errors

    def test_add_and_filter(self) -> None:
        report = LintReport()
        report.add(LintResult("a.xml", "err1", Severity.ERROR))
        report.add(LintResult("a.xml", "warn1", Severity.WARNING))
        report.add(LintResult("a.xml", "info1", Severity.INFO))
        assert len(report.errors) == 1
        assert len(report.warnings) == 1
        assert len(report.infos) == 1
        assert report.has_errors

    def test_merge(self) -> None:
        r1 = LintReport()
        r1.add(LintResult("a.xml", "err1"))
        r2 = LintReport()
        r2.add(LintResult("b.xml", "err2"))
        r1.merge(r2)
        assert len(r1.results) == 2

    def test_has_failures_no_strict(self) -> None:
        report = LintReport()
        report.add(LintResult("a.xml", "warn", Severity.WARNING))
        assert not report.has_failures(strict=False)

    def test_has_failures_strict(self) -> None:
        report = LintReport()
        report.add(LintResult("a.xml", "warn", Severity.WARNING))
        assert report.has_failures(strict=True)

    def test_has_failures_with_errors(self) -> None:
        report = LintReport()
        report.add(LintResult("a.xml", "err", Severity.ERROR))
        assert report.has_failures(strict=False)


class TestDecoderMeta:
    def test_defaults(self) -> None:
        meta = DecoderMeta(name="test")
        assert meta.name == "test"
        assert meta.parent is None
        assert not meta.has_prematch
        assert not meta.has_program_name
        assert meta.source_file == ""
        assert meta.source_line is None


class TestConfigError:
    def test_is_exception(self) -> None:
        err = ConfigError("test error")
        assert isinstance(err, Exception)
        assert str(err) == "test error"
