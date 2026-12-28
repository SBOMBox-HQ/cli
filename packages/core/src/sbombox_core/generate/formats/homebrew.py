"""Homebrew's ``Brewfile``: the programs a project is built and run with on a developer's machine."""

from __future__ import annotations

import re
from pathlib import Path

from sbombox_core.generate.formats.languages import _text
from sbombox_core.generate.formats.listing import Listing
from sbombox_core.generate.lockfiles import _dict, _json, _str

__all__ = ["brewfile", "brewfile_lock"]

_ENTRY = re.compile(r"^\s*(brew|cask|mas|vscode|cargo|go|uv|npm)\s*\(?\s*(?:\"([^\"\n]+)\"|'([^'\n]+)')", re.M)
_REGISTRIES = {"vscode": "vscode-extension", "cargo": "cargo", "go": "golang", "uv": "pypi", "npm": "npm", "mas": "generic"}


def _named(kind: str, name: str) -> tuple[str, str]:
    """The purl type of an entry, and its name with the namespace."""
    if kind == "cask" and "/" not in name:
        return "brew", f"homebrew/cask/{name}"
    if kind in ("brew", "cask"):
        return "brew", name.removeprefix("homebrew/core/")
    return _REGISTRIES[kind], name.replace(".", "/", 1).lower() if kind == "vscode" else name


def brewfile(path: Path) -> Listing | None:
    """Entries have no version; ``Brewfile.lock.json``, which older Homebrews write, has those that were installed."""
    found = Listing("Homebrew", path)
    text = re.sub(r"(?m)(?:^|\s)#.*$", "", _text(path))
    for m in _ENTRY.finditer(text):
        kind, name = _named(m[1], (m[2] or m[3]).strip())
        found.package(kind, name, None, wanted="*", direct=True, optional=True)
    return found.finish() if found.components else None


def brewfile_lock(path: Path) -> Listing | None:
    found = Listing("Homebrew", path)
    for kind, entries in _dict(_dict(_json(path)).get("entries")).items():
        if kind not in ("brew", "cask", *_REGISTRIES):
            continue
        for name, entry in _dict(entries).items():
            version = _str(_dict(entry).get("version"))
            if version and re.match(r"v?\d", version):
                found.package(*_named(kind, name), version.split(",")[0], direct=True, optional=True)
    return found.finish() if found.components else None
