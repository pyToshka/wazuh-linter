from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"

VALID_DECODER_FILES = sorted(FIXTURES_DIR.glob("decoders/*.xml"))
BROKEN_DECODER_FILES = sorted(FIXTURES_DIR.glob("decoders_broken/*.xml"))


@pytest.fixture()
def valid_decoder_xml() -> Path:
    return FIXTURES_DIR / "decoders" / "0005-wazuh_decoders.xml"


@pytest.fixture()
def broken_decoder_xml() -> Path:
    return FIXTURES_DIR / "decoders_broken" / "0005-wazuh_decoders.xml"


@pytest.fixture()
def fixtures_dir() -> Path:
    return FIXTURES_DIR


@pytest.fixture()
def tmp_decoder_file(tmp_path: Path):  # type: ignore[no-untyped-def]
    """Factory fixture for creating temporary decoder XML files.

    Usage:
        def test_something(tmp_decoder_file):
            path = tmp_decoder_file('<decoder name="x"/>')
            report = linter.lint_file(path)
    """

    def _create(content: str) -> Path:
        p = tmp_path / "decoder.xml"
        p.write_text(content, encoding="utf-8")
        return p

    return _create
