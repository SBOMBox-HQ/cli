"""Hostile documents must parse in linear time: the API parses uploads with this library."""
from __future__ import annotations

import json
import re
import time

import pytest
from sbombox_core import load
from sbombox_core.parse import sniff
from sbombox_core.parse.spdx import _parse_tool_string

#: The pattern the tool-string parser replaced; kept here to prove the results did not change.
_OLD_TOOL_VERSION = re.compile(r"^(?P<name>.+?)[\s:@\-]+v?(?P<version>\d[\w.+\-]*)$")


def _spdx(creator: str) -> bytes:
    return json.dumps({
        "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "x", "dataLicense": "CC0-1.0",
        "documentNamespace": "https://example.com/x",
        "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": [creator]}, "packages": [],
    }).encode()


def _elapsed(fn, *args) -> float:
    started = time.perf_counter()
    fn(*args)
    return time.perf_counter() - started


def test_long_spdx_creator_is_cheap() -> None:
    # 40 KB of "-1" took ~7.6 s with the backtracking regex, and grew quadratically.
    hostile = "Tool: x" + "-1" * 20_000 + "!"
    assert _elapsed(load, _spdx(hostile)) < 1.0


def test_long_creator_name_is_bounded() -> None:
    sbom = load(_spdx("Tool: " + "a" * 50_000 + "-1.0"))
    assert all(len(tool.name or "") <= 256 for tool in sbom.metadata.tools)


def test_tag_value_blank_lines_are_cheap() -> None:
    hostile = " " + "\n " * 40_000
    assert _elapsed(sniff._detect_from_tag_value, hostile) < 1.0
    assert _elapsed(sniff.detect_container, "SPDXID" + " \n" * 40_000) < 1.0


def test_long_version_text_is_cheap() -> None:
    assert _elapsed(sniff.normalize_spec_version, "1" * 100_000) < 0.5
    assert sniff.normalize_spec_version("CycloneDX 1.6") == "1.6"
    assert sniff.normalize_spec_version("https://cyclonedx.org/schema/bom/1.5") == "1.5"
    assert sniff.normalize_spec_version("release 22.10.3 build") == "22.10.3"


def test_tag_value_version_still_detected() -> None:
    assert sniff._detect_from_tag_value("# c\r\n  SPDXVersion:  SPDX-2.3\r\nSPDXID: x\r\n")[1] == "2.3"


@pytest.mark.parametrize("raw", [
    "syft-1.5.0", "syft 1.5.0", "syft:1.5.0", "cdxgen@10.2.1", "my-tool-2-1.0", "tool v2.0", "tool-v2.0",
    "Scancode Toolkit 32.1.0", "trivy", "x--1", "-1", "--1", "a1", "tool 1 2", "ünï-3.1", "tool-1.0 beta",
    "tool:1.0+build.5", "a-b-c-1-2-3", "tool 2", "v1",
])
def test_tool_strings_parse_as_before(raw: str) -> None:
    match = _OLD_TOOL_VERSION.match(raw)
    expected = {"name": match.group("name").strip(), "version": match.group("version")} if match else {"name": raw}
    assert _parse_tool_string(raw) == expected
