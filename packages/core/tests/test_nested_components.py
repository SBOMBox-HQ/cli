"""CycloneDX puts what a part contains inside that part; those are components like any other."""

from __future__ import annotations

import json
from typing import Any

from sbombox_core import check_compliance, load, normalize, score, validate_sbom
from sbombox_core.diff import diff
from sbombox_core.model.sbom import Sbom


def _sbom(nested: bool, version: str = "1") -> Sbom:
    def part(name: str, **more: Any) -> dict[str, Any]:
        return {"type": "library", "name": name, "version": version, "purl": f"pkg:npm/{name}@{version}",
                "bom-ref": name, "licenses": [{"license": {"id": "MIT"}}], **more}  # fmt: skip

    components = [part("a", components=[part("b", components=[part("c")])])] if nested else [part(n) for n in "abc"]
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components,
                "dependencies": [{"ref": "a", "dependsOn": ["c"]}]}  # fmt: skip
    return load(json.dumps(document).encode())


def test_nested_components_are_walked_in_order() -> None:
    sbom = _sbom(nested=True)
    assert [c.name for c in sbom.walk_components()] == ["a", "b", "c"]
    assert [c.name for c in sbom.flat().components] == ["a", "b", "c"]
    assert [c.name for c in sbom.components] == ["a"], "the document itself is as it was"
    assert sbom.summary()["components"] == 3
    assert sbom.component_by_ref("c") is not None
    flat = _sbom(nested=False)
    assert flat.flat() is flat


def test_nesting_does_not_change_the_score_or_compliance() -> None:
    nested, flat = _sbom(nested=True), _sbom(nested=False)
    assert score(normalize(nested)).total == score(normalize(flat)).total
    for profile in ("ntia-2021", "bsi-tr-03183-2@2.1.0"):
        ours, theirs = check_compliance(nested, profile), check_compliance(flat, profile)
        assert [r.status for r in ours.requirements] == [r.status for r in theirs.requirements]


def test_a_dependency_on_a_nested_component_is_not_dangling() -> None:
    assert not [i for i in validate_sbom(_sbom(nested=True)).issues if "c" == getattr(i, "component_ref", "")]
    assert _sbom(nested=True).refs == {"a", "b", "c"}


def test_a_changed_nested_component_is_in_the_comparison() -> None:
    result = diff(_sbom(nested=True), _sbom(nested=True, version="2"))
    assert sorted(c.name for c in result.added) == sorted(c.name for c in result.removed) == ["a", "b", "c"]
