"""``maven_install.json``, where Bazel's rules_jvm_external keep what they resolved."""

from __future__ import annotations

from pathlib import Path

from sbombox_core.generate.formats.listing import Listing, sha256
from sbombox_core.generate.lockfiles import _dict, _json, _str


def maven_install(path: Path) -> Listing | None:
    data = _dict(_json(path))
    found = Listing("Maven", path)
    needs = _dict(data.get("dependencies"))
    for name, entry in _dict(data.get("artifacts")).items():
        entry, parts = _dict(entry), str(name).split(":")
        version = _str(entry.get("version"))
        if len(parts) < 2 or not version or (len(parts) == 4 and parts[3] in ("sources", "javadoc")):
            continue
        digests = _dict(entry.get("shasums"))
        found.package("maven", f"{parts[0]}/{parts[1]}", version, key=str(name), hashes=sha256(digests.get("jar")))
    old = _dict(data.get("dependency_tree")).get("dependencies")
    for entry in old if isinstance(old, list) else ():  # the first form of the file
        parts = str(_dict(entry).get("coord")).split(":")
        if len(parts) >= 3 and "sources" not in parts and "javadoc" not in parts:
            key = ":".join(parts)
            found.package("maven", f"{parts[0]}/{parts[1]}", parts[-1], key=key, hashes=sha256(entry.get("sha256")))
            for other in entry.get("directDependencies") or []:
                found.link(key, str(other))
    for name, others in needs.items():
        for other in others if isinstance(others, list) else ():
            found.link(str(name), str(other))
    return found.finish() if found.components else None
