"""Swift packages are written as their repository's address, which is what advisories go by."""

from __future__ import annotations

import json
from pathlib import Path

from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.sources import ProjectFiles

from .test_package_sources import _sbom, _write


def test_the_products_name_is_not_part_of_the_address(tmp_path: Path) -> None:
    pin = {"package": "AppAuth", "repositoryURL": "https://github.com/openid/AppAuth-iOS.git", "state": {"version": "1.7.6"}}
    _write(tmp_path, {"Package.resolved": json.dumps({"object": {"pins": [pin]}, "version": 1})})
    sbom = _sbom(["pkg:swift/github.com/openid/AppAuth-iOS/AppAuth@1.7.6"])  # as Syft writes it
    complete_sbom(sbom, tmp_path, ["swift"], registry=False, files=ProjectFiles(tmp_path))
    assert [c.purl for c in sbom.components if (c.purl or "").startswith("pkg:swift/")] == ["pkg:swift/github.com/openid/AppAuth-iOS@1.7.6"]
