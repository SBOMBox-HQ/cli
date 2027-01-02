"""Which licences CycloneDX files name by SPDX identifier, and which by name.

The CycloneDX schema lists the identifiers ``license.id`` may hold, letter for
letter. Debian packages say ``GPL`` or ``BSD-2``, which are not among them.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from sbombox_core import load
from sbombox_core.model.common import License, LicenseChoice
from sbombox_core.model.component import Component
from sbombox_core.model.metadata import Metadata
from sbombox_core.model.sbom import Sbom, SbomFormat
from sbombox_core.serialize import to_cyclonedx_json, to_spdx_json
from sbombox_core.util.spdx_ids import ADDED_IN

VERSIONS = ("1.4", "1.5", "1.6", "1.7")


def _named(*names: str) -> list[LicenseChoice]:
    return [LicenseChoice(license=License(name=n)) for n in names]


def _sbom(choices: list[LicenseChoice]) -> Sbom:
    return Sbom(
        format=SbomFormat.CYCLONEDX,
        spec_version="1.6",
        metadata=Metadata(licenses=choices),
        components=[Component(name="libc6", version="2.41", bom_ref="libc6", licenses=choices)],
    )


def _document(choices: list[LicenseChoice], version: str = "1.6") -> dict[str, Any]:
    return to_cyclonedx_json(_sbom(choices), version)


def _written(choices: list[LicenseChoice], version: str = "1.6") -> list[dict[str, Any]]:
    return _document(choices, version)["components"][0]["licenses"]


def _schema_errors(document: dict[str, Any]) -> list[str]:
    """What the published CycloneDX schema says is wrong."""
    validation = pytest.importorskip("cyclonedx.validation.json")
    schema = pytest.importorskip("cyclonedx.schema")
    validator = validation.JsonStrictValidator(schema.SchemaVersion.from_version(document["specVersion"]))
    return [str(e.data) for e in validator.validate_str(json.dumps(document), all_errors=True) or ()]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("MIT", {"id": "MIT"}),
        ("GPL-2.0-or-later", {"id": "GPL-2.0-or-later"}),
        ("GPL-2.0+", {"id": "GPL-2.0+"}),  # deprecated by SPDX, still in the list
        ("mit", {"id": "MIT"}),
        ("APACHE-2.0", {"id": "Apache-2.0"}),
        ("GPL", {"name": "GPL"}),
        ("BSD-2", {"name": "BSD-2"}),
        ("bsd-2", {"name": "bsd-2"}),
        ("GPL 2.0", {"name": "GPL 2.0"}),
        ("MIT OR Apache-2.0", {"name": "MIT OR Apache-2.0"}),
        ("LicenseRef-Acme", {"name": "LicenseRef-Acme"}),
        ("licenseref-scancode-public-domain", {"name": "licenseref-scancode-public-domain"}),
        ("NOASSERTION", {"name": "NOASSERTION"}),
        ("noassertion", {"name": "noassertion"}),
        ("NONE", {"name": "NONE"}),
        ("none", {"name": "none"}),
    ],
)
@pytest.mark.parametrize("field", ["id", "name"])
def test_only_listed_identifiers_are_written_as_an_id(
    name: str, expected: dict[str, str], field: str, version: str
) -> None:
    choices = [LicenseChoice(license=License(**{field: name}))]
    document = _document(choices, version)
    assert document["components"][0]["licenses"] == [{"license": expected}]
    assert document["metadata"]["licenses"] == [{"license": expected}]
    assert _schema_errors(document) == []


def test_an_identifier_newer_than_the_schema_is_a_name() -> None:
    """Artistic-dist joined the list between CycloneDX 1.6 and 1.7."""
    assert _written(_named("Artistic-dist"), "1.6") == [{"license": {"name": "Artistic-dist"}}]
    assert _written(_named("Artistic-dist"), "1.7") == [{"license": {"id": "Artistic-dist"}}]


@pytest.mark.parametrize("version", VERSIONS)
def test_every_identifier_we_list_is_in_the_schema(version: str) -> None:
    ids = [i for release, added in ADDED_IN.items() if release <= version for i in added.split()]
    assert len(ids) == len(set(ids)) >= 499
    document = _document([LicenseChoice(license=License(id=i)) for i in ids], version)
    assert [entry["license"].get("id") for entry in document["components"][0]["licenses"]] == ids
    assert _schema_errors(document) == []


@pytest.mark.parametrize("version", ["1.5", "1.6", "1.7"])
def test_a_debian_package_with_several_licences_is_valid(version: str) -> None:
    """As syft lists the licences of a Debian package."""
    text = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "libexpat1",
                    "version": "2.7.1-2",
                    "purl": "pkg:deb/debian/libexpat1@2.7.1-2",
                    "licenses": [
                        {"license": {"name": "GPL"}},
                        {"license": {"name": "BSD-2"}},
                        {"license": {"id": "MIT"}},
                    ],
                }
            ],
        }
    )
    document = to_cyclonedx_json(load(text), version)
    assert document["components"][0]["licenses"] == [
        {"license": {"name": "GPL"}},
        {"license": {"name": "BSD-2"}},
        {"license": {"id": "MIT"}},
    ]
    assert _schema_errors(document) == []


@pytest.mark.parametrize(
    ("choices", "expected"),
    [
        (["MIT OR Apache-2.0", "ISC"], [{"expression": "(MIT OR Apache-2.0) AND ISC"}]),
        (["mit or apache-2.0", "isc"], [{"expression": "(MIT OR Apache-2.0) AND ISC"}]),
        (
            ["GPL-2.0-only WITH Classpath-exception-2.0", "LicenseRef-Acme"],
            [{"expression": "(GPL-2.0-only WITH Classpath-exception-2.0) AND LicenseRef-Acme"}],
        ),
        (["MIT", "GPL"], [{"license": {"id": "MIT"}}, {"license": {"name": "GPL"}}]),
        (
            ["MIT OR BSD-2", "ISC"],
            [{"license": {"name": "MIT OR BSD-2"}}, {"license": {"id": "ISC"}}],
        ),
        (["MIT", "NOASSERTION"], [{"license": {"id": "MIT"}}, {"license": {"name": "NOASSERTION"}}]),
        (["MIT OR Apache-2.0"], [{"expression": "MIT OR Apache-2.0"}]),
        (["mit or apache-2.0"], [{"expression": "MIT OR Apache-2.0"}]),
        (["GPL"], [{"license": {"name": "GPL"}}]),
        (["GPL OR MIT"], [{"license": {"name": "GPL OR MIT"}}]),
        (["NONE"], [{"license": {"name": "NONE"}}]),
        # Not one we know: what the document called an expression stays one.
        (["Brand-New-1.0 OR MIT"], [{"expression": "Brand-New-1.0 OR MIT"}]),
    ],
)
@pytest.mark.parametrize("version", ["1.5", "1.6", "1.7"])
def test_an_expression_holds_only_spdx_identifiers(
    choices: list[str], expected: list[dict[str, Any]], version: str
) -> None:
    document = _document([LicenseChoice(expression=c) for c in choices], version)
    assert document["components"][0]["licenses"] == expected
    assert _schema_errors(document) == []


@pytest.mark.parametrize(
    ("name", "expected"),
    [("GPL", "GPL-1.0-or-later"), ("BSD-2", "BSD-2-Clause"), ("mit", "MIT"), ("none", "NOASSERTION")],
)
def test_spdx_spells_out_what_an_alias_stands_for(name: str, expected: str) -> None:
    """An SPDX file has no field for a plain name, so an alias becomes the licence it means."""
    assert to_spdx_json(_sbom(_named(name)))["packages"][0]["licenseDeclared"] == expected
