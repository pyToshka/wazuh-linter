from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from lxml import etree

from .constants import (
    DYNAMIC_FIELD_PATTERN,
    KNOWN_PLUGIN_DECODERS,
    VALID_DECODER_ELEMENTS,
    VALID_DECODER_TYPES,
    VALID_FTS_FIELDS,
    VALID_JSON_ARRAY_STRUCTURE,
    VALID_JSON_NULL_FIELD,
    VALID_OFFSETS_PLUGIN,
    VALID_OFFSETS_PREMATCH,
    VALID_OFFSETS_REGEX,
    VALID_REGEX_TYPES,
    Severity,
)
from .models import DecoderMeta, LintReport, LintResult
from .regex_utils import (
    count_os_regex_groups,
    count_pcre2_groups,
    get_regex_type,
    validate_os_regex_syntax,
)

if TYPE_CHECKING:
    from lxml.etree import _Element

logger = logging.getLogger(__name__)

# Pre-compiled patterns for decoder block extraction
_RE_DECODER_OPEN = re.compile(r"<\s*decoder[\s>]")
_RE_DECODER_SELF_CLOSE = re.compile(r"/\s*>")
_RE_DECODER_CLOSE = re.compile(r"</\s*decoder\s*>")


@dataclass
class _DecoderContext:
    """
    Collected context for per-decoder checks.
    """

    elem: _Element
    name: str
    meta: DecoderMeta
    filepath: str
    parent_elem: _Element | None = None
    parent_text: str | None = None
    regex_elems: list[_Element] = field(default_factory=list)
    order_elems: list[_Element] = field(default_factory=list)
    prematch_elems: list[_Element] = field(default_factory=list)
    pname_elems: list[_Element] = field(default_factory=list)
    plugin_elem: _Element | None = None
    has_regex: bool = False
    has_order: bool = False
    has_prematch: bool = False
    has_pname: bool = False
    has_plugin: bool = False
    has_parent: bool = False


class WazuhDecoderLinter:
    """
    Static analyzer for Wazuh decoder XML files.
    """

    def lint_file(self, filepath: str | Path) -> LintReport:
        """
        Lint is a single file.
        """
        report = LintReport()
        self._process_file(Path(filepath), report, registry=None)
        return report

    def lint_paths(self, paths: list[str | Path]) -> LintReport:
        """
        Lint multiple files/directories with cross-file chain validation.
        """
        report = LintReport()
        registry: dict[str, list[DecoderMeta]] = {}

        for decoder_path in paths:
            decoder_path = Path(decoder_path)
            if decoder_path.is_dir():
                for xml_file in sorted(decoder_path.rglob("*.xml")):
                    self._process_file(xml_file, report, registry)
            else:
                self._process_file(decoder_path, report, registry)

        self._check_decoder_chain(report, registry)
        return report

    @staticmethod
    def _read_file(filepath: Path, report: LintReport) -> str | None:
        """
        Read file content with UTF-8/latin-1 fallback. Returns None on error.
        """
        try:
            return filepath.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            try:
                content = filepath.read_text(encoding="latin-1")
                logger.warning(
                    "File %s is not valid UTF-8, falling back to latin-1 encoding",
                    filepath,
                )
                return content
            except (OSError, ValueError) as error:
                report.add(LintResult(str(filepath), f"Cannot read file: {error}"))
                return None

    def _lint_decoders(
        self,
        filepath: str,
        tree: _Element,
        report: LintReport,
        registry: dict[str, list[DecoderMeta]] | None,
    ) -> None:
        """
        Lint all <decoder> elements in a parsed tree.
        """
        for decoder in tree.iter("decoder"):
            meta = self._check_decoder(filepath, decoder, report)
            if meta and registry is not None:
                registry.setdefault(meta.name, []).append(meta)

    def _process_recovery_block(
        self,
        filepath: str,
        block_text: str,
        start_line: int,
        lines: list[str],
        report: LintReport,
        registry: dict[str, list[DecoderMeta]] | None,
    ) -> None:
        """
        Parse and lint a single recovered decoder block.
        """
        try:
            sanitized = self._sanitize_xml_content(block_text)
            block_tree = etree.fromstring(sanitized.encode("utf-8"))
        except etree.XMLSyntaxError as exc:
            err_line_in_block = getattr(exc, "lineno", 1) or 1
            err_col = getattr(exc, "offset", None)
            orig_line = start_line + err_line_in_block - 1
            ctx_str = self._format_line_context(lines, orig_line, err_col)
            report.add(
                LintResult(
                    file=filepath,
                    message=f"XML syntax error: {exc.msg}\n{ctx_str}",
                    severity=Severity.ERROR,
                    line=orig_line,
                )
            )
            return
        self._lint_decoders(filepath, block_tree, report, registry)

    def _process_file(
        self,
        filepath: Path,
        report: LintReport,
        registry: dict[str, list[DecoderMeta]] | None,
    ) -> None:
        """
        Read, parse, and lint a single file.
        """
        if not filepath.exists():
            report.add(LintResult(str(filepath), "File not found"))
            return
        if not filepath.is_file():
            report.add(LintResult(str(filepath), "Not a file"))
            return

        content = self._read_file(filepath, report)
        if content is None:
            return

        tree = self._parse_xml_quiet(content)
        if tree is not None:
            self._lint_decoders(str(filepath), tree, report, registry)
            return

        blocks = self._extract_decoder_blocks(content)
        if not blocks:
            self._report_xml_error(str(filepath), content, content.splitlines(), report)
            return

        lines = content.splitlines()
        for block_text, start_line in blocks:
            self._process_recovery_block(
                str(filepath), block_text, start_line, lines, report, registry
            )

    @staticmethod
    def _sanitize_xml_content(content: str) -> str:
        """Escape XML-invalid characters in element text content.

        Wazuh decoder files may contain unescaped ``&`` and ``<`` inside
        regex / prematch patterns.  These are valid in Wazuh OS_Regex but
        break standard XML parsing.  This method escapes them so that
        ``lxml`` can parse the content while preserving the original text
        values (``lxml`` will un-escape ``&amp;`` / ``&lt;`` back when
        reading element text).
        """
        # Escape '&'
        content = re.sub(r"&(?![a-zA-Z]+;|#\d+;|#x[0-9a-fA-F]+;)", "&amp;", content)
        # Escape '<' preceded by '\' (OS_Regex word boundary \<).
        content = content.replace("\\<", "\\&lt;")
        # Escape '<' that does NOT begin a valid XML tag / comment / PI.
        content = re.sub(r"<(?![a-zA-Z_/!?])", "&lt;", content)
        return content

    @staticmethod
    def _wrap_xml_content(content: str) -> str:
        """
        Wrap XML content in a <root> element for parsing.
        """
        raw = content.strip()
        if raw.startswith("<?xml"):
            idx = raw.find("?>")
            body = raw[idx + 2 :] if idx != -1 else raw
            return f"<root>{body}</root>"
        if not raw.startswith("<root"):
            return f"<root>{raw}</root>"
        return raw

    def _parse_xml_quiet(self, content: str) -> _Element | None:
        """
        Try to parse the full file. Returns tree or None on error.
        """
        wrapped = self._wrap_xml_content(self._sanitize_xml_content(content))
        try:
            return etree.fromstring(wrapped.encode("utf-8"))
        except etree.XMLSyntaxError:
            return None

    @staticmethod
    def _is_complete_block(stripped: str) -> bool:
        """
        Check if a decoder open tag is also closed on the same line.
        """
        return bool(_RE_DECODER_SELF_CLOSE.search(stripped) or _RE_DECODER_CLOSE.search(stripped))

    @staticmethod
    def _update_block_depth(stripped: str, depth: int) -> int:
        """
        Update nesting depth based on decoder open/close tags in a line.
        """
        if _RE_DECODER_CLOSE.search(stripped):
            return depth - 1
        if _RE_DECODER_OPEN.search(stripped):
            return depth + 1
        return depth

    @staticmethod
    def _extract_decoder_blocks(content: str) -> list[tuple[str, int]]:
        """
        Extract individual <decoder>...</decoder> blocks with start line numbers.
        """
        blocks: list[tuple[str, int]] = []
        lines = content.splitlines(keepends=True)

        in_block = False
        block_lines: list[str] = []
        block_start = 0
        depth = 0

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()

            if not in_block:
                if not _RE_DECODER_OPEN.search(stripped):
                    continue
                in_block = True
                block_lines = [line]
                block_start = lineno
                depth = 1
                if WazuhDecoderLinter._is_complete_block(stripped):
                    blocks.append(("".join(block_lines), block_start))
                    in_block = False
                    block_lines = []
                continue

            block_lines.append(line)
            depth = WazuhDecoderLinter._update_block_depth(stripped, depth)
            if depth <= 0:
                blocks.append(("".join(block_lines), block_start))
                in_block = False
                block_lines = []

        if in_block and block_lines:
            blocks.append(("".join(block_lines), block_start))

        return blocks

    def _report_xml_error(
        self, filepath: str, content: str, lines: list[str], report: LintReport
    ) -> None:
        """
        Parse a full file to get the XML error, then report with line context.
        """
        wrapped = self._wrap_xml_content(self._sanitize_xml_content(content))

        try:
            etree.fromstring(wrapped.encode("utf-8"))
        except etree.XMLSyntaxError as exc:
            err_line = getattr(exc, "lineno", None)
            err_col = getattr(exc, "offset", None)
            if err_line and not content.strip().startswith("<root"):
                err_line = max(1, err_line - 1)  # adjust for <root> wrapper

            ctx_str = self._format_line_context(lines, err_line, err_col) if err_line else ""
            msg = f"XML syntax error: {exc.msg}"
            if ctx_str:
                msg = f"{msg}\n{ctx_str}"
            report.add(
                LintResult(
                    file=filepath,
                    message=msg,
                    severity=Severity.ERROR,
                    line=err_line,
                )
            )

    @staticmethod
    def _format_line_context(
        lines: list[str],
        error_line: int | None,
        error_col: int | None = None,
        context: int = 2,
    ) -> str:
        """
        Format source lines around the error with a pointer.
        """
        if error_line is None or not lines:
            return ""

        total = len(lines)
        start = max(0, error_line - 1 - context)
        end = min(total, error_line + context)
        gutter_w = len(str(end + 1))

        out: list[str] = []
        for idx in range(start, end):
            lineno = idx + 1
            marker = "  > " if lineno == error_line else "    "
            gutter = str(lineno).rjust(gutter_w)
            text = lines[idx].rstrip()
            out.append(f"{marker}{gutter} | {text}")

            if lineno == error_line and error_col and error_col > 0:
                pad = len(marker) + gutter_w + 3 + error_col - 1
                out.append(" " * pad + "^")

        return "\n".join(out)

    @staticmethod
    def _build_context(filepath: str, elem: _Element, name: str) -> _DecoderContext:
        """
        Build a _DecoderContext by collecting all child elements and flags.
        """
        meta = DecoderMeta(
            name=name,
            source_file=filepath,
            source_line=getattr(elem, "sourceline", None),
        )

        parent_elem = elem.find("parent")
        parent_text: str | None = None
        if parent_elem is not None:
            ptxt = (parent_elem.text or "").strip()
            if ptxt:
                parent_text = ptxt
                meta.parent = ptxt

        regex_elems = elem.findall("regex")
        order_elems = elem.findall("order")
        prematch_elems = elem.findall("prematch")
        pname_elems = elem.findall("program_name")
        plugin_elem = elem.find("plugin_decoder")

        has_prematch = any((el.text or "").strip() for el in prematch_elems)
        has_pname = any((el.text or "").strip() for el in pname_elems)
        meta.has_prematch = has_prematch
        meta.has_program_name = has_pname

        return _DecoderContext(
            elem=elem,
            name=name,
            meta=meta,
            filepath=filepath,
            parent_elem=parent_elem,
            parent_text=parent_text,
            regex_elems=regex_elems,
            order_elems=order_elems,
            prematch_elems=prematch_elems,
            pname_elems=pname_elems,
            plugin_elem=plugin_elem,
            has_regex=any((el.text or "").strip() for el in regex_elems),
            has_order=any((el.text or "").strip() for el in order_elems),
            has_prematch=has_prematch,
            has_pname=has_pname,
            has_plugin=plugin_elem is not None,
            has_parent=parent_text is not None,
        )

    def _check_decoder(
        self, filepath: str, elem: _Element, report: LintReport
    ) -> DecoderMeta | None:
        """
        Validate a single <decoder> element. Returns metadata or None.
        """
        name = elem.get("name")
        if not name:
            self._emit(report, filepath, elem, "Decoder missing required 'name' attribute")
            return None

        ctx = self._build_context(filepath, elem, name)

        self._check_unknown_elements(ctx, report)
        self._check_parent(ctx, report)
        self._check_regex_order_consistency(ctx, report)
        self._check_order_field_format(ctx, report)
        self._check_group_count(ctx, report)
        self._check_offsets(ctx, report)
        self._check_regex_types(ctx, report)
        self._check_decoder_type(ctx, report)
        self._check_plugin_decoder(ctx, report)
        self._check_json_fields(ctx, report)
        self._check_use_own_name(ctx, report)
        self._check_accumulate(ctx, report)
        self._check_fts_fields(ctx, report)
        self._check_os_regex_syntax(ctx, report)

        return ctx.meta

    def _check_unknown_elements(self, ctx: _DecoderContext, report: LintReport) -> None:
        for child in ctx.elem:
            tag = child.tag if isinstance(child.tag, str) else None
            if tag and tag not in VALID_DECODER_ELEMENTS:
                self._emit(
                    report,
                    ctx.filepath,
                    child,
                    f"Unknown element <{tag}> in decoder '{ctx.name}'",
                    Severity.WARNING,
                    ctx.name,
                )

    def _check_parent(self, ctx: _DecoderContext, report: LintReport) -> None:
        if ctx.parent_elem is not None and ctx.parent_text is None:
            self._emit(
                report,
                ctx.filepath,
                ctx.parent_elem,
                f"Empty <parent> in decoder '{ctx.name}'",
                decoder_name=ctx.name,
            )

    def _check_regex_order_consistency(self, ctx: _DecoderContext, report: LintReport) -> None:
        if ctx.has_regex and not ctx.has_order and not ctx.has_plugin:
            self._emit(
                report,
                ctx.filepath,
                ctx.elem,
                f"Decoder '{ctx.name}': <regex> requires <order>",
                decoder_name=ctx.name,
            )
        if ctx.has_order and not ctx.has_regex and not ctx.has_plugin:
            self._emit(
                report,
                ctx.filepath,
                ctx.elem,
                f"Decoder '{ctx.name}': <order> without <regex> or <plugin_decoder>",
                decoder_name=ctx.name,
            )
        if ctx.has_regex and not ctx.has_prematch and not ctx.has_pname and not ctx.has_parent:
            self._emit(
                report,
                ctx.filepath,
                ctx.elem,
                f"Decoder '{ctx.name}': <regex> requires <prematch>, "
                f"<program_name>, or <parent>",
                Severity.WARNING,
                ctx.name,
            )

    def _check_order_field_format(self, ctx: _DecoderContext, report: LintReport) -> None:
        for oe in ctx.order_elems:
            if not oe.text:
                continue
            for fld in (part.strip() for part in oe.text.split(",") if part.strip()):
                if not DYNAMIC_FIELD_PATTERN.match(fld):
                    self._emit(
                        report,
                        ctx.filepath,
                        oe,
                        f"Invalid order field name '{fld}' in decoder '{ctx.name}'",
                        Severity.ERROR,
                        ctx.name,
                    )

    def _check_group_count(self, ctx: _DecoderContext, report: LintReport) -> None:
        if not (ctx.has_regex and ctx.has_order):
            return

        all_regex = "".join((el.text or "") for el in ctx.regex_elems)
        all_order = ",".join((el.text or "") for el in ctx.order_elems)
        rtype = get_regex_type(ctx.regex_elems[-1])

        if rtype == "pcre2":
            groups = count_pcre2_groups(all_regex)
        else:
            groups = count_os_regex_groups(all_regex)

        fields = sum(1 for part in (part.strip() for part in all_order.split(",")) if part)

        if groups < fields:
            self._emit(
                report,
                ctx.filepath,
                ctx.regex_elems[0],
                f"Decoder '{ctx.name}': regex ({rtype}) has {groups} "
                f"capture group(s) but order has {fields} field(s) "
                f"-- some fields may not be populated",
                Severity.WARNING,
                ctx.name,
            )
        elif groups > fields:
            self._emit(
                report,
                ctx.filepath,
                ctx.regex_elems[0],
                f"Decoder '{ctx.name}': regex ({rtype}) has {groups} "
                f"capture group(s) but order has {fields} field(s) "
                f"-- extra groups will be ignored",
                Severity.INFO,
                ctx.name,
            )

    def _check_offsets(self, ctx: _DecoderContext, report: LintReport) -> None:
        for pe in ctx.prematch_elems:
            off = pe.get("offset")
            if off and off not in VALID_OFFSETS_PREMATCH:
                self._emit(
                    report,
                    ctx.filepath,
                    pe,
                    f"Invalid offset '{off}' in <prematch> of decoder '{ctx.name}' "
                    f"(allowed: {', '.join(sorted(VALID_OFFSETS_PREMATCH))})",
                    Severity.ERROR,
                    ctx.name,
                )

        for re_elem in ctx.regex_elems:
            off = re_elem.get("offset")
            if off and off not in VALID_OFFSETS_REGEX:
                self._emit(
                    report,
                    ctx.filepath,
                    re_elem,
                    f"Invalid offset '{off}' in <regex> of decoder '{ctx.name}' "
                    f"(allowed: {', '.join(sorted(VALID_OFFSETS_REGEX))})",
                    Severity.ERROR,
                    ctx.name,
                )

        if ctx.plugin_elem is not None:
            off = ctx.plugin_elem.get("offset")
            if off and off not in VALID_OFFSETS_PLUGIN:
                self._emit(
                    report,
                    ctx.filepath,
                    ctx.plugin_elem,
                    f"Invalid offset '{off}' in <plugin_decoder> of decoder '{ctx.name}' "
                    f"(allowed: {', '.join(sorted(VALID_OFFSETS_PLUGIN))})",
                    Severity.ERROR,
                    ctx.name,
                )

    def _check_regex_types(self, ctx: _DecoderContext, report: LintReport) -> None:
        for tag in ("prematch", "regex", "program_name"):
            for child in ctx.elem.findall(tag):
                rt = child.get("type")
                if rt and rt.strip().lower() not in VALID_REGEX_TYPES:
                    self._emit(
                        report,
                        ctx.filepath,
                        child,
                        f"Invalid regex type '{rt}' in <{tag}> of decoder '{ctx.name}' "
                        f"(allowed: {', '.join(sorted(VALID_REGEX_TYPES))})",
                        Severity.ERROR,
                        ctx.name,
                    )

    def _check_decoder_type(self, ctx: _DecoderContext, report: LintReport) -> None:
        type_elem = ctx.elem.find("type")
        if type_elem is not None and type_elem.text:
            dt = type_elem.text.strip()
            if dt not in VALID_DECODER_TYPES:
                self._emit(
                    report,
                    ctx.filepath,
                    type_elem,
                    f"Unknown type '{dt}' in decoder '{ctx.name}' "
                    f"(allowed: {', '.join(sorted(VALID_DECODER_TYPES))})",
                    Severity.WARNING,
                    ctx.name,
                )

    def _check_plugin_decoder(self, ctx: _DecoderContext, report: LintReport) -> None:
        if ctx.plugin_elem is None:
            return
        pn = (ctx.plugin_elem.text or "").strip()
        if not pn:
            self._emit(
                report,
                ctx.filepath,
                ctx.plugin_elem,
                f"Empty <plugin_decoder> in decoder '{ctx.name}'",
                Severity.ERROR,
                ctx.name,
            )
        elif pn not in KNOWN_PLUGIN_DECODERS:
            self._emit(
                report,
                ctx.filepath,
                ctx.plugin_elem,
                f"Unknown plugin_decoder '{pn}' in decoder '{ctx.name}' "
                f"(known: {', '.join(sorted(KNOWN_PLUGIN_DECODERS))})",
                Severity.INFO,
                ctx.name,
            )

    def _check_json_fields(self, ctx: _DecoderContext, report: LintReport) -> None:
        jnf = ctx.elem.find("json_null_field")
        if jnf is not None and jnf.text:
            value = jnf.text.strip()
            if value not in VALID_JSON_NULL_FIELD:
                self._emit(
                    report,
                    ctx.filepath,
                    jnf,
                    f"Invalid json_null_field '{value}' in decoder '{ctx.name}' "
                    f"(allowed: {', '.join(sorted(VALID_JSON_NULL_FIELD))})",
                    Severity.ERROR,
                    ctx.name,
                )

        jas = ctx.elem.find("json_array_structure")
        if jas is not None and jas.text:
            value = jas.text.strip()
            if value not in VALID_JSON_ARRAY_STRUCTURE:
                self._emit(
                    report,
                    ctx.filepath,
                    jas,
                    f"Invalid json_array_structure '{value}' in decoder '{ctx.name}' "
                    f"(allowed: {', '.join(sorted(VALID_JSON_ARRAY_STRUCTURE))})",
                    Severity.ERROR,
                    ctx.name,
                )

    def _check_use_own_name(self, ctx: _DecoderContext, report: LintReport) -> None:
        uon = ctx.elem.find("use_own_name")
        if uon is None:
            return
        value = (uon.text or "").strip().lower()
        if value != "true":
            self._emit(
                report,
                ctx.filepath,
                uon,
                f"Invalid use_own_name '{uon.text}' in decoder '{ctx.name}' (must be 'true')",
                Severity.ERROR,
                ctx.name,
            )
        if not ctx.has_parent:
            self._emit(
                report,
                ctx.filepath,
                uon,
                f"<use_own_name> in decoder '{ctx.name}' requires <parent>",
                Severity.WARNING,
                ctx.name,
            )

    def _check_accumulate(self, ctx: _DecoderContext, report: LintReport) -> None:
        accumulate_elem = ctx.elem.find("accumulate")
        if accumulate_elem is None:
            return
        all_fields: set[str] = set()
        for oe in ctx.order_elems:
            if oe.text:
                all_fields.update(part.strip() for part in oe.text.split(",") if part.strip())
        if "id" not in all_fields:
            self._emit(
                report,
                ctx.filepath,
                accumulate_elem,
                f"<accumulate> in decoder '{ctx.name}' requires 'id' in <order>",
                Severity.WARNING,
                ctx.name,
            )

    def _check_fts_fields(self, ctx: _DecoderContext, report: LintReport) -> None:
        fts_elem = ctx.elem.find("fts")
        if fts_elem is None or not fts_elem.text:
            return
        for fld in (part.strip() for part in fts_elem.text.split(",") if part.strip()):
            if fld not in VALID_FTS_FIELDS and not DYNAMIC_FIELD_PATTERN.match(fld):
                self._emit(
                    report,
                    ctx.filepath,
                    fts_elem,
                    f"Invalid fts field '{fld}' in decoder '{ctx.name}'",
                    Severity.WARNING,
                    ctx.name,
                )

    def _check_os_regex_syntax(self, ctx: _DecoderContext, report: LintReport) -> None:
        for tag in ("prematch", "regex"):
            for child in ctx.elem.findall(tag):
                if not child.text:
                    continue
                rt = get_regex_type(child)
                if rt == "osregex":
                    for msg in validate_os_regex_syntax(child.text.strip()):
                        self._emit(
                            report,
                            ctx.filepath,
                            child,
                            f"Decoder '{ctx.name}' <{tag}>: {msg}",
                            Severity.WARNING,
                            ctx.name,
                        )

    @staticmethod
    def _check_decoder_chain(report: LintReport, registry: dict[str, list[DecoderMeta]]) -> None:
        all_names = set(registry.keys())

        # Unknown parent references
        for name, metas in registry.items():
            for meta in metas:
                if meta.parent and meta.parent not in all_names:
                    report.add(
                        LintResult(
                            file=meta.source_file,
                            message=f"Decoder '{name}' references unknown parent "
                            f"'{meta.parent}' (not found in scanned files)",
                            severity=Severity.WARNING,
                            line=meta.source_line,
                            decoder_name=name,
                        )
                    )

    @staticmethod
    def _emit(
        report: LintReport,
        filepath: str,
        elem: _Element,
        message: str,
        severity: Severity = Severity.ERROR,
        decoder_name: str | None = None,
    ) -> None:
        report.add(
            LintResult(
                file=filepath,
                message=message,
                severity=severity,
                line=getattr(elem, "sourceline", None),
                decoder_name=decoder_name,
            )
        )
