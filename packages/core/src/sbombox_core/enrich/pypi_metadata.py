"""Licence, supplier and author from Python package metadata.

The same fields arrive from two places: a ``METADATA`` file in an installed
environment (core metadata, PEP 566/639) and the ``info`` object of PyPI's
JSON API. Both are mapped here, so an SBOM says the same thing whichever one
was available.

Licences are only written as SPDX expressions when they are one: a PEP 639
``License-Expression``, a ``License`` field that is a valid identifier, or a
trove classifier that names exactly one licence. Anything less certain (the
"BSD License" classifier, say) is kept as a licence *name*, never guessed
into an identifier.
"""

from __future__ import annotations

import re
from email.utils import getaddresses
from typing import Any

from sbombox_core.model.common import Hash, License, LicenseChoice, Supplier
from sbombox_core.util.licenses import is_valid_spdx_license, normalize_license_expression
from sbombox_core.util.links import add_source_link, repository_url
from sbombox_core.util.supplier import SOURCE_REGISTRY, fill_supplier

__all__ = [
    "apply_metadata",
    "metadata_from_pypi_json",
    "metadata_license",
    "metadata_people",
    "sdist_sha256",
]

#: Longest licence or name string copied into an SBOM; longer values are
#: usually a whole licence text pasted into the field.
_MAX_FIELD = 200

#: ``License`` field values seen in the wild that mean one SPDX licence.
_LICENSE_ALIASES = {
    "mit license": "MIT",
    "the mit license": "MIT",
    "isc license": "ISC",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache license version 2.0": "Apache-2.0",
    "apache software license 2.0": "Apache-2.0",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd-2": "BSD-2-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd-3": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "mozilla public license 2.0": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "psf": "PSF-2.0",
    "psf license": "PSF-2.0",
    "python software foundation license": "PSF-2.0",
}

#: Trove classifiers (after ``License :: OSI Approved ::``) that name exactly
#: one SPDX licence. Ambiguous ones ("BSD License", "Apache Software License",
#: "GNU General Public License (GPL)") are deliberately absent.
_CLASSIFIER_LICENSES = {
    "MIT License": "MIT",
    "MIT No Attribution License (MIT-0)": "MIT-0",
    "ISC License (ISCL)": "ISC",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "Mozilla Public License 1.1 (MPL 1.1)": "MPL-1.1",
    "Python Software Foundation License": "PSF-2.0",
    "The Unlicense (Unlicense)": "Unlicense",
    "zlib/libpng License": "Zlib",
    "GNU General Public License v2 or later (GPLv2+)": "GPL-2.0-or-later",
    "GNU General Public License v3 or later (GPLv3+)": "GPL-3.0-or-later",
    "GNU Lesser General Public License v2 or later (LGPLv2+)": "LGPL-2.0-or-later",
    "GNU Lesser General Public License v3 or later (LGPLv3+)": "LGPL-3.0-or-later",
    "GNU Affero General Public License v3 or later (AGPLv3+)": "AGPL-3.0-or-later",
    "Historical Permission Notice and Disclaimer (HPND)": "HPND",
}


def metadata_from_pypi_json(info: dict[str, Any]) -> dict[str, Any]:
    """The ``info`` object of a PyPI JSON response, in the shape :func:`metadata_license` reads."""
    classifiers = info.get("classifiers")
    return {
        "license_expression": info.get("license_expression"),
        "license": info.get("license"),
        "classifiers": [c for c in classifiers if isinstance(c, str)] if isinstance(classifiers, list) else [],
        "author": info.get("author"),
        "author_email": info.get("author_email"),
        "maintainer": info.get("maintainer"),
        "maintainer_email": info.get("maintainer_email"),
        "source_repo": _source_link(info.get("project_urls")),
    }


def _source_link(links: Any) -> str | None:
    """The repository among a project's links, by the labels PyPI knows; labels are free text."""
    if not isinstance(links, dict):
        return None
    by_label = {re.sub(r"[^a-z]", "", k.lower()): v for k, v in links.items() if isinstance(k, str)}
    for label in ("source", "sourcecode", "repository", "code", "github", "gitlab"):
        if found := repository_url(by_label.get(label)):
            return found
    homepage = repository_url(by_label.get("homepage"))
    return homepage if homepage and re.match(r"https://(github\.com|gitlab\.com|bitbucket\.org)/", homepage) else None


def metadata_license(meta: dict[str, Any]) -> LicenseChoice | None:
    """The package's licence, as an SPDX expression where the metadata states one."""
    expression = _text(meta.get("license_expression"))
    if expression and is_valid_spdx_license(expression):
        return LicenseChoice(expression=normalize_license_expression(expression))

    declared = _text(meta.get("license"))
    if declared and "\n" not in declared and len(declared) <= _MAX_FIELD:
        alias = _LICENSE_ALIASES.get(declared.lower())
        if alias:
            return LicenseChoice(expression=alias)
        if _looks_like_identifier(declared) and is_valid_spdx_license(declared):
            return LicenseChoice(expression=normalize_license_expression(declared))

    names = _license_classifiers(meta.get("classifiers") or [])
    if len(names) == 1:
        mapped = _CLASSIFIER_LICENSES.get(names[0]) or _identifier_in_parentheses(names[0])
        if mapped:
            return LicenseChoice(expression=mapped)
    if names:
        return LicenseChoice(license=License(name=" / ".join(names)[:_MAX_FIELD]))
    if declared and "\n" not in declared and len(declared) <= 60 and not declared.lower().startswith("copyright"):
        return LicenseChoice(license=License(name=declared))
    return None


def metadata_people(meta: dict[str, Any]) -> tuple[Supplier | None, str | None]:
    """``(supplier, author)``: the maintainers supply the package, the authors wrote it.

    With no maintainer recorded the authors are the supplier too.
    """
    authors = _people(meta.get("author"), meta.get("author_email"))
    maintainers = _people(meta.get("maintainer"), meta.get("maintainer_email"))
    supplier_name = maintainers or authors
    return (Supplier(name=supplier_name) if supplier_name else None), authors


def apply_metadata(component: Any, meta: dict[str, Any], source: str = SOURCE_REGISTRY) -> bool:
    """Fill ``component``'s missing licence, supplier and author from ``meta``; True if any was added.

    ``source`` is recorded as where the supplier came from.
    """
    changed = False
    if not component.licenses:
        choice = metadata_license(meta)
        if choice is not None:
            component.licenses = [choice]
            changed = True
    supplier, author = metadata_people(meta)
    if supplier is not None and fill_supplier(component, supplier.name, source):
        changed = True
    if author and not component.author:
        component.author = author
        changed = True
    if add_source_link(component, meta.get("source_repo")):
        changed = True
    return changed


def sdist_sha256(files: list[dict[str, Any]], allowed: set[str] | None = None) -> Hash | None:
    """SHA-256 of the source distribution among PyPI ``urls``, else of the only file.

    The sdist is the one artifact every platform shares, so it is the digest
    that identifies the release (the same rule as for ``uv export``). With
    ``allowed``, only a digest in that set counts (e.g. the ``--hash`` values
    a requirements file pins).
    """
    candidates = []
    for f in files:
        if not isinstance(f, dict):
            continue
        digest = (f.get("digests") or {}).get("sha256")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            continue
        if allowed is not None and digest.lower() not in allowed:
            continue
        candidates.append((f.get("packagetype"), digest.lower()))
    sdists = [d for kind, d in candidates if kind == "sdist"]
    if sdists:
        return Hash(alg="SHA-256", content=sdists[0])
    if len(candidates) == 1:
        return Hash(alg="SHA-256", content=candidates[0][1])
    return None


# ------------------------------------------------------------------ helpers


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _looks_like_identifier(value: str) -> bool:
    """An SPDX id or expression, not prose such as "Dual License"."""
    return bool(re.fullmatch(r"[A-Za-z0-9.+\-() ]+", value)) and (
        " " not in value or bool(re.search(r"\s(AND|OR|WITH)\s", value))
    )


def _license_classifiers(classifiers: list[Any]) -> list[str]:
    names = []
    for c in classifiers:
        if not isinstance(c, str) or not c.startswith("License ::"):
            continue
        name = c.split("::")[-1].strip()
        if name and name not in ("OSI Approved", "Other/Proprietary License") and name not in names:
            names.append(name)
    return names


def _identifier_in_parentheses(name: str) -> str | None:
    """``Boost Software License 1.0 (BSL-1.0)`` names its SPDX id; use it when it is one."""
    match = re.search(r"\(([A-Za-z0-9.+\-]+)\)\s*$", name)
    if match and is_valid_spdx_license(match.group(1)):
        return normalize_license_expression(match.group(1))
    return None


def _people(names: Any, emails: Any) -> str | None:
    """One display string from a name field and an RFC 822 address list."""
    named = _text(names).strip('"').strip()
    found: list[str] = [named] if named else []
    if not found:
        for name, address in getaddresses([_text(emails)]):
            label = name.strip() or address.strip()
            if label and label not in found:
                found.append(label)
    if not found:
        return None
    return ", ".join(found)[:_MAX_FIELD]
