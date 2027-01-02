"""The libraries of a project that IntelliJ IDEA builds by itself, without Maven or Gradle.

``.idea/libraries/*.xml`` holds those of the project and ``*.iml`` the modules,
with libraries of their own. Both name every file of a library, those it brings
included.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from sbombox_core.generate.formats.listing import Listing
from sbombox_core.generate.lockfiles import MAX_MANIFEST_BYTES, NOT_THE_PRODUCT, TEST_FOLDERS
from sbombox_core.generate.python import _read_text
from sbombox_core.model.common import Hash

_BUILT_OTHERWISE = ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "build.sbt")
_MAX_MODULES = 20_000
#: ``jar://$MAVEN_REPOSITORY$/org/slf4j/slf4j-api/2.0.17/slf4j-api-2.0.17.jar!/``
_FILE = re.compile(r"\$MAVEN_REPOSITORY\$/((?:[\w.+-]+/)+)([\w.+-]+)/([\w.+-]+)/\2-\3[\w.+-]*\.[a-z]+(?:!/)?$")
_WANTED = re.compile(r"([\w.-]+):([\w.-]+):([\w.+-]+)$")


def _parse(path: Path) -> Any:
    from lxml import etree

    text = _read_text(path, MAX_MANIFEST_BYTES)
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    try:
        return etree.fromstring(text.encode(), parser) if text else None
    except (etree.XMLSyntaxError, ValueError):
        return None


def _packages(library: Any) -> dict[tuple[str, str, str], str | None]:
    """The packages of a library, and the SHA-256 of their files where it is given."""
    found: dict[tuple[str, str, str], str | None] = {}
    properties = library.find("properties")
    if properties is not None and (m := _WANTED.match(properties.get("maven-id") or "")):
        found[m[1], m[2], m[3]] = None
    for root in library.iterfind("CLASSES/root"):
        if m := _FILE.search(unquote(root.get("url") or "")):
            found[m[1].rstrip("/").replace("/", "."), m[2], m[3]] = None
    for artifact in library.iterfind("properties/verification/artifact"):
        if m := _FILE.search(unquote(artifact.get("url") or "")):
            digest = (artifact.findtext("sha256sum") or "").strip().lower()
            if (key := (m[1].rstrip("/").replace("/", "."), m[2], m[3])) in found and re.fullmatch(r"[0-9a-f]{64}", digest):
                found[key] = digest
    return found


def _modules(root: Path) -> list[tuple[Path, bool]]:
    """Every module, and whether it is one of tests."""
    found: list[tuple[Path, bool]] = []
    for directory, folders, names in os.walk(root):
        parts = Path(directory).relative_to(root).parts
        folders[:] = sorted(f for f in folders if not NOT_THE_PRODUCT.fullmatch(f) or TEST_FOLDERS.fullmatch(f) or f == "build")
        tests = any(map(TEST_FOLDERS.fullmatch, parts))
        found += [
            (Path(directory, n), tests or n.lower().endswith((".tests.iml", ".test.iml", "-tests.iml"))) for n in sorted(names) if n.endswith(".iml")
        ]
        if len(found) >= _MAX_MODULES:
            break
    return found


def intellij(root: Path) -> Listing | None:
    """What the modules of the project below ``root`` use."""
    folder = root / ".idea" / "libraries"
    if not folder.is_dir() or any((root / name).exists() for name in _BUILT_OTHERWISE):
        return None
    shared = {
        library.get("name"): _packages(library)
        for path in sorted(folder.glob("*.xml"))
        if (document := _parse(path)) is not None
        for library in document.iterfind("library")
    }
    listing = Listing("IntelliJ IDEA", folder)
    used: dict[str, bool] = {}  # by something that ships
    for path, tests in _modules(root):
        document = _parse(path)
        for entry in document.iterfind("component/orderEntry") if document is not None else ():
            ships = not tests and entry.get("scope") != "TEST"
            if entry.get("type") == "library" and entry.get("level") == "project" and (name := entry.get("name")):
                used[name] = used.get(name, False) or ships
            elif entry.get("type") == "module-library" and (library := entry.find("library")) is not None:
                _add(listing, _packages(library), development=not ships)
    for name, packages in shared.items():
        _add(listing, packages, development=not used.get(name or "", True))
    return listing.finish() if listing.components else None


def _add(listing: Listing, packages: dict[tuple[str, str, str], str | None], *, development: bool) -> None:
    for (group, name, version), digest in packages.items():
        hashes = [Hash(alg="SHA-256", content=digest)] if digest else None
        listing.package("maven", f"{group}/{name}", version, hashes=hashes, direct=True, development=development)
