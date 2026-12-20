"""Yocto create-spdx archives merge into one SBOM rooted at the image."""

from __future__ import annotations

import gzip
import io
import json
import tarfile

import pytest

from sbombox_core.errors import MalformedDocumentError
from sbombox_core.parse import yocto


def _doc(name: str, pkgs: list[tuple[str, str]], rels: list[tuple[str, str]] = ()) -> bytes:
    return json.dumps({
        "spdxVersion": "SPDX-2.2", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": name,
        "documentNamespace": f"http://spdx.org/spdxdocs/{name}",
        "creationInfo": {"created": "2026-11-30T10:00:00Z", "creators": ["Tool: OpenEmbedded Core create-spdx.bbclass"]},
        "packages": [{"SPDXID": f"SPDXRef-{n}", "name": n, "versionInfo": v, "downloadLocation": "NOASSERTION"} for n, v in pkgs],
        "relationships": [{"spdxElementId": f"SPDXRef-{a}", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": f"SPDXRef-{b}"} for a, b in rels],
    }).encode()


def _tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


ARCHIVE = _tar({
    "index.json": b'{"documents": []}',
    "recipe-busybox.spdx.json": _doc("busybox", [("busybox", "1.36.1")]),
    "recipe-openssl.spdx.json": _doc("openssl", [("openssl", "3.0.13"), ("zlib", "1.3.1")], [("openssl", "zlib")]),
    "packages/busybox.spdx.json": _doc("busybox-pkg", [("busybox", "1.36.1")]),
})


def test_detects_plain_and_gzipped_archives():
    assert yocto.is_archive(ARCHIVE)
    assert yocto.is_archive(gzip.compress(ARCHIVE))
    assert not yocto.is_archive(b'{"spdxVersion":"SPDX-2.3"}')
    assert not yocto.is_archive(gzip.compress(b'{"a":1}'))


def test_merge_dedupes_and_roots_at_image():
    sbom = yocto.merge_archive(gzip.compress(ARCHIVE), name="core-image-minimal")
    names = sorted(c.name for c in sbom.components)
    assert names == ["busybox", "openssl", "zlib"]
    assert sbom.metadata.component.name == "core-image-minimal"
    root = next(d for d in sbom.dependencies if d.ref == "SPDXRef-core-image-minimal")
    assert "SPDXRef-zlib" not in root.depends_on  # zlib is reached through openssl
    assert "SPDXRef-openssl" in root.depends_on
    assert sbom.metadata.properties["sbombox:yocto:documents"] == "3"


def test_member_limit(monkeypatch):
    monkeypatch.setattr(yocto, "MAX_MEMBERS", 2)
    with pytest.raises(MalformedDocumentError, match="more than 2 files"):
        yocto.merge_archive(ARCHIVE)


def test_zstd_needs_extra_or_works():
    try:
        import zstandard
    except ImportError:
        with pytest.raises(MalformedDocumentError, match="yocto extra"):
            yocto.merge_archive(b"\x28\xb5\x2f\xfd" + b"\x00" * 20)
        return
    data = zstandard.ZstdCompressor().compress(ARCHIVE)
    assert yocto.is_archive(data)
    assert len(yocto.merge_archive(data).components) == 3


def test_empty_archive_rejected():
    with pytest.raises(MalformedDocumentError, match="no SPDX JSON"):
        yocto.merge_archive(_tar({"readme.txt": b"hi"}))


def test_bomb_is_capped_without_full_decompression(monkeypatch):
    import bz2

    monkeypatch.setattr(yocto, "MAX_TOTAL_BYTES", 1024 * 1024)
    member = b"x" * (8 * 1024 * 1024)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo("big.spdx.json")
        info.size = len(member)
        tar.addfile(info, io.BytesIO(member))
    bomb = bz2.compress(buf.getvalue())
    assert len(bomb) < 100_000 and yocto.is_archive(bomb)
    with pytest.raises(MalformedDocumentError, match="expands beyond"):
        yocto.merge_archive(bomb)


# --- Real create-spdx (Kirkstone) shape -------------------------------------
# Each recipe document DESCRIBES its recipe package and its source downloads,
# writes the CPE reference type as an RDF URI, and links recipes with
# BUILD_DEPENDENCY_OF, pointing across documents with ``DocumentRef-`` ids.


def _recipe_doc(recipe: str, version: str, *, downloads: int = 0, build_deps: tuple[str, ...] = ()) -> bytes:
    rid = f"SPDXRef-Recipe-{recipe}"
    packages = [{
        "SPDXID": rid, "name": recipe, "versionInfo": version, "downloadLocation": "NOASSERTION",
        "licenseDeclared": "BSD-3-Clause", "supplier": "Organization: OpenEmbedded ()",
        "externalRefs": [{
            "referenceCategory": "SECURITY",
            "referenceType": "http://spdx.org/rdf/references/cpe23Type",
            "referenceLocator": f"cpe:2.3:a:*:{recipe}:{version}:*:*:*:*:*:*:*",
        }],
    }]
    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": rid}]
    for n in range(1, downloads + 1):
        did = f"SPDXRef-Download-{recipe}-{n}"
        location = f"git+https://example.com/{recipe}@abc{n}"
        packages.append({"SPDXID": did, "name": f"{recipe}-source-{n}", "downloadLocation": location})
        relationships.append(
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": did}
        )
        relationships.append(
            {"spdxElementId": did, "relationshipType": "BUILD_DEPENDENCY_OF", "relatedSpdxElement": rid}
        )
    for dep in build_deps:
        relationships.append({
            "spdxElementId": f"DocumentRef-dependency-recipe-{dep}:SPDXRef-Recipe-{dep}",
            "relationshipType": "BUILD_DEPENDENCY_OF", "relatedSpdxElement": rid,
        })
    return json.dumps({
        "spdxVersion": "SPDX-2.2", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"recipe-{recipe}", "documentNamespace": f"http://spdx.org/spdxdoc/recipe-{recipe}",
        "creationInfo": {
            "created": "2026-12-17T09:54:56Z",
            "creators": ["Tool: OpenEmbedded Core create-spdx.bbclass"],
        },
        "externalDocumentRefs": [{
            "externalDocumentId": f"DocumentRef-dependency-recipe-{dep}",
            "spdxDocument": f"http://spdx.org/spdxdoc/recipe-{dep}",
            "checksum": {"algorithm": "SHA1", "checksumValue": "2f0be86e957fcc20e21225090bf5a445f5506aa0"},
        } for dep in build_deps],
        "packages": packages, "relationships": relationships,
    }).encode()


def test_recipe_document_keeps_cpe_and_build_dependencies():
    from sbombox_core.parse import parse_sbom

    sbom = parse_sbom(_recipe_doc("atf", "2.8", downloads=2, build_deps=("mbedtls",)))
    subject = sbom.metadata.component
    assert subject.name == "atf"
    assert subject.cpe == "cpe:2.3:a:*:atf:2.8:*:*:*:*:*:*:*"
    assert [c.name for c in sbom.components] == ["atf-source-1", "atf-source-2"]
    (edge,) = sbom.dependencies
    assert edge.ref == "SPDXRef-Recipe-atf"
    assert edge.depends_on == [
        "SPDXRef-Download-atf-1",
        "SPDXRef-Download-atf-2",
        "DocumentRef-dependency-recipe-mbedtls:SPDXRef-Recipe-mbedtls",
    ]


def test_merge_keeps_described_packages_and_links_documents():
    archive = _tar({
        "recipe-atf.spdx.json": _recipe_doc("atf", "2.8", downloads=1, build_deps=("mbedtls",)),
        "recipe-mbedtls.spdx.json": _recipe_doc("mbedtls", "2.28.0"),
    })
    sbom = yocto.merge_archive(archive, name="core-image-minimal")

    by_name = {c.name: c for c in sbom.components}
    assert sorted(by_name) == ["atf", "atf-source-1", "mbedtls"]
    assert by_name["atf"].version == "2.8"
    assert by_name["mbedtls"].cpe == "cpe:2.3:a:*:mbedtls:2.28.0:*:*:*:*:*:*:*"

    graph = {d.ref: d.depends_on for d in sbom.dependencies}
    assert graph["SPDXRef-Recipe-atf"] == ["SPDXRef-Download-atf-1", "SPDXRef-Recipe-mbedtls"]
    assert graph["SPDXRef-core-image-minimal"] == ["SPDXRef-Recipe-atf"]


@pytest.mark.parametrize(
    "kind",
    [
        "BUILD_DEPENDENCY_OF",
        "RUNTIME_DEPENDENCY_OF",
        "DEV_DEPENDENCY_OF",
        "OPTIONAL_DEPENDENCY_OF",
        "PROVIDED_DEPENDENCY_OF",
        "TEST_DEPENDENCY_OF",
    ],
)
def test_scoped_dependency_of_is_inverted(kind):
    from sbombox_core.parse import parse_sbom

    doc = json.loads(_doc("app", [("app", "1.0"), ("lib", "2.0")]))
    doc["relationships"] = [
        {"spdxElementId": "SPDXRef-lib", "relationshipType": kind, "relatedSpdxElement": "SPDXRef-app"}
    ]
    (edge,) = parse_sbom(json.dumps(doc)).dependencies
    assert (edge.ref, edge.depends_on) == ("SPDXRef-app", ["SPDXRef-lib"])


def test_parsed_json_is_capped_well_below_the_decompression_cap(monkeypatch):
    monkeypatch.setattr(yocto, "MAX_PARSED_BYTES", 600)
    with pytest.raises(MalformedDocumentError, match="add up to more than"):
        yocto.merge_archive(ARCHIVE)


def test_component_count_is_capped(monkeypatch):
    monkeypatch.setattr(yocto, "MAX_COMPONENTS", 2)
    with pytest.raises(MalformedDocumentError, match="more than 2 components"):
        yocto.merge_archive(ARCHIVE)
