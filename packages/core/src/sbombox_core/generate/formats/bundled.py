"""Packages kept in the project as files, and lockfiles that others leave unread."""

from __future__ import annotations

import re
from pathlib import Path

from sbombox_core.generate.formats.languages import _text
from sbombox_core.generate.formats.listing import Listing

__all__: list[str] = []

_TESTS = re.compile(r"(?i)(?:.*(?:Android|Unit))?tests?[A-Z]\w*|.*AndroidTest\w*|.*UnitTest\w*|test\w*|jacoco\w*|ktlint\w*|detekt\w*|checkstyle|spotless\w*")


def gradle(path: Path) -> Listing | None:
    """A lockfile of Gradle's other than ``gradle.lockfile``: of the build script, or one for each configuration."""
    text = _text(path)
    if path.name == "gradle.lockfile" or "Gradle generated file for dependency locking" not in text[:300]:
        return None
    if _TESTS.fullmatch(path.stem):
        return None
    building = path.name.startswith(("buildscript", "settings", "classpath"))
    found = Listing("Gradle", path)
    for line in text.splitlines():
        coordinates, _, uses = line.strip().partition("=")
        parts = coordinates.split(":")
        if line.startswith("#") or len(parts) != 3:
            continue
        needed = [u for u in uses.split(",") if u and not _TESTS.fullmatch(u)]
        if uses and not needed:
            continue
        compiled = bool(needed) and all(re.search(r"(?i)kotlin.*classpath|annotationprocessor|kapt|ksp|lint|compilerplugin", u) for u in needed)
        found.package("maven", f"{parts[0]}/{parts[1]}", parts[2], optional=building or compiled)
    return found.finish() if found.components else None


def packages_config(path: Path) -> Listing | None:
    """The packages of a C++ or old .NET project."""
    from sbombox_core.generate.dotnet import _TEST_NAME, OPTIONAL, _packages_config

    if any(_TEST_NAME.fullmatch(p.stem) for p in path.parent.glob("*.*proj")):
        return None
    found = Listing("NuGet", path)
    for package in _packages_config(path):
        found.package("nuget", package.name, package.version, optional=OPTIONAL in package.properties, direct=True)
    return found.finish() if found.components else None


def bundler(path: Path) -> Listing | None:
    """The Bundler that wrote a lockfile, which a project is built with."""
    m = re.search(r"^BUNDLED WITH\n\s+(\d[\w.]*)", _text(path), re.M)
    if not m:
        return None
    found = Listing("Ruby", path)
    found.package("gem", "bundler", m[1], optional=True, direct=True)
    return found.finish()


def wheel(path: Path) -> Listing | None:
    m = re.fullmatch(r"([A-Za-z0-9][\w.]*)-(\d[\w.!+]*)(?:-\d\w*)?-[\w.]+-[\w.]+-[\w.]+\.whl", path.name)
    return _kept("Python", path, "pypi", m[1].replace("_", "-"), m[2]) if m else None


def nupkg(path: Path) -> Listing | None:
    m = re.fullmatch(r"([A-Za-z][\w.-]*?)\.(\d+(?:\.\d+){1,3}(?:-[\w.-]+)?)\.nupkg", path.name)
    return _kept("NuGet", path, "nuget", m[1], m[2]) if m else None


def gem(path: Path) -> Listing | None:
    m = re.fullmatch(r"([A-Za-z0-9][\w.-]*?)-(\d[\w.]*?)(?:-[a-z][\w-]*)?\.gem", path.name)
    return _kept("Ruby", path, "gem", m[1], m[2]) if m else None


def _kept(label: str, path: Path, kind: str, name: str, version: str) -> Listing:
    found = Listing(label, path)
    found.package(kind, name, version, direct=True)
    return found.finish()
