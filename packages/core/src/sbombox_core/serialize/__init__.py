"""SBOM serialisation - model to CycloneDX / SPDX output.

Converts an :class:`~sbombox_core.model.Sbom` back into a serialised document:
CycloneDX 1.4 to 1.7 JSON, SPDX 2.3 JSON or SPDX 3.0.1 JSON-LD.

Usage::

    from sbombox_core.serialize import to_cyclonedx_json, to_spdx_json
    doc = to_cyclonedx_json(sbom, version="1.6")
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from sbombox_core.serialize.cyclonedx import VERSIONS, to_cyclonedx_json
from sbombox_core.serialize.spdx2 import to_spdx_json
from sbombox_core.serialize.spdx3 import to_spdx3_json

if TYPE_CHECKING:
    from sbombox_core.model.sbom import Sbom

__all__ = ["FORMATS", "serialize_sbom", "to_cyclonedx_json", "to_spdx3_json", "to_spdx_json"]

#: Every format :func:`serialize_sbom` writes.
FORMATS = (*(f"cyclonedx-{v}" for v in VERSIONS), "spdx-2.3", "spdx-3.0")
_ALIASES = {"cyclonedx": "cyclonedx-1.6", "spdx": "spdx-2.3", "spdx-3.0.1": "spdx-3.0"}


def serialize_sbom(sbom: Sbom, fmt: str = "cyclonedx-1.6") -> str:
    """Serialise *sbom* as JSON text in ``fmt``, one of :data:`FORMATS`.

    ``cyclonedx`` alone means 1.6 and ``spdx`` means 2.3.

    Raises:
        ValueError: for any other format or version.
    """
    wanted = fmt.lower().replace(" ", "")
    wanted = _ALIASES.get(wanted, wanted)
    if wanted not in FORMATS:
        raise ValueError(f"Unsupported SBOM format: {fmt}. Use one of: {', '.join(FORMATS)}.")
    if wanted.startswith("cyclonedx-"):
        document = to_cyclonedx_json(sbom, version=wanted.partition("-")[2])
    else:
        document = to_spdx3_json(sbom) if wanted == "spdx-3.0" else to_spdx_json(sbom)
    return json.dumps(document, indent=2)
