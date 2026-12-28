"""How a component is named in advisories.

Most ecosystems publish advisories under the package's own name. Linux
distributions do not: Debian, Ubuntu and Alpine publish them under the *source*
package, per release. ``libssl3`` on Debian 12 is covered by the ``openssl``
advisories for ``Debian:12``. SBOM tools record the source package in the
purl's ``upstream`` qualifier and the release in ``distro``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from sbombox_core.util.purl import parse_purl
from sbombox_core.vulns import versions

#: purl types whose advisories name the source package and the release.
DISTRO_TYPES = ("deb", "apk")

_DEBIAN_CODENAMES = {
    "stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
}
_UBUNTU_CODENAMES = {
    "trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04",
    "resolute": "26.04",
}
#: ``1.2-3+deb12u4`` was built for Debian 12.
_DEBIAN_BUILD = re.compile(r"[+~]deb(\d+)u\d+")
#: ``1.2-3+b1`` is a rebuild of source version ``1.2-3``.
_BINARY_REBUILD = re.compile(r"\+b\d+$")


@dataclass(frozen=True)
class DistroPackage:
    """The source package, its version and the distribution release of a deb or apk component."""

    distro: str  # "debian", "ubuntu", "alpine", "wolfi", ...
    name: str
    version: str
    release: str  # "12", "24.04", "v3.21"; empty when the purl does not say

    @property
    def osv_ecosystem(self) -> str:
        """OSV's name for this release (``Debian:12``), or "" when it cannot be named."""
        if not self.release:
            return ""
        if self.distro == "debian":
            return f"Debian:{self.release}"
        if self.distro == "alpine":
            return f"Alpine:{self.release}"
        if self.distro == "ubuntu":
            year, _, month = self.release.partition(".")
            long_term = month == "04" and year.isdigit() and int(year) % 2 == 0
            return f"Ubuntu:{self.release}{':LTS' if long_term else ''}"
        return ""


def distro_package(parsed_purl) -> DistroPackage | None:
    """The distribution package behind *parsed_purl*, or None for other ecosystems."""
    if parsed_purl is None or parsed_purl.type not in DISTRO_TYPES:
        return None
    qualifiers = parsed_purl.qualifiers if isinstance(parsed_purl.qualifiers, dict) else {}
    version = parsed_purl.version or ""
    name, _, source_version = str(qualifiers.get("upstream") or "").partition("@")
    distro = (parsed_purl.namespace or "").lower()
    if parsed_purl.type == "deb" and not source_version:
        source_version = _BINARY_REBUILD.sub("", version)
    return DistroPackage(
        distro=distro,
        name=name or parsed_purl.name,
        version=source_version or version,
        release=_release(distro, str(qualifiers.get("distro") or ""), version),
    )


def _release(distro: str, qualifier: str, version: str) -> str:
    value = qualifier.strip().lower().removeprefix(f"{distro}-")
    if distro == "debian":
        if value in _DEBIAN_CODENAMES:
            return _DEBIAN_CODENAMES[value]
        major = value.split(".", 1)[0]
        if major.isdigit():
            return major
        built_for = _DEBIAN_BUILD.search(version)
        return built_for.group(1) if built_for and not value else ""
    if distro == "ubuntu":
        value = _UBUNTU_CODENAMES.get(value, value)
        match = re.match(r"\d+\.\d+", value)
        return match.group(0) if match else ""
    if distro == "alpine":
        match = re.match(r"v?(\d+\.\d+)", value)
        return f"v{match.group(1)}" if match else ""
    return ""


def covers_release(package: DistroPackage, ecosystem: str, namespace: str = "") -> bool:
    """True when an advisory row for *ecosystem* (``Debian:12``) is about *package*'s distribution and release.

    A row or component that does not state its release is not excluded.
    """
    parts = (ecosystem or "").split(":")
    owner = (namespace or parts[0]).strip().lower()
    if package.distro and owner and owner != package.distro:
        return False
    if len(parts) == 1 or not package.release:
        return True
    if package.distro == "ubuntu" and parts[1] == "Pro":
        # Ubuntu Pro rows for the plain release; FIPS builds are other packages.
        return len(parts) > 2 and parts[2] == package.release
    return parts[1] == package.release


def advisory_names(component_name: str, parsed_purl) -> set[str]:
    """The names an advisory may use for this component."""
    package = distro_package(parsed_purl)
    if package is not None:
        return {package.name}
    if parsed_purl is not None and parsed_purl.type == "npm" and parsed_purl.namespace:
        # "@types/katex" is not "katex": the scope is part of an npm name.
        return {f"{parsed_purl.namespace}/{parsed_purl.name}"}
    names = {component_name}
    if parsed_purl is not None:
        names.add(parsed_purl.name)
        if parsed_purl.namespace:
            names.update({
                f"{parsed_purl.namespace}/{parsed_purl.name}",
                f"{parsed_purl.namespace}:{parsed_purl.name}",
                f"{parsed_purl.namespace}.{parsed_purl.name}",
            })
        if parsed_purl.type == "pypi":
            # PyPI names compare case-insensitively with -, _ and . equivalent.
            canonical = parsed_purl.name.lower().replace("_", "-").replace(".", "-")
            names.update({canonical, canonical.replace("-", "_"), canonical.replace("-", ".")})
    return {name for name in names if name}


def bounded_ranges(affected: dict) -> list:
    """The ranges of an OSV ``affected`` entry, ending where GitHub says the last affected version is.

    GitHub writes "< 3.0.0" without a fixed version beside the range, not in it;
    left out, every later version counts as affected for ever.
    """
    ranges = affected.get("ranges") or []
    limit = re.fullmatch(
        r"(<=?)\s*(\S+)", str((affected.get("database_specific") or {}).get("last_known_affected_version_range") or "")
    )
    if limit is None:
        return ranges
    ends = ("fixed", "limit", "last_affected")
    event = {"last_affected" if limit[1] == "<=" else "limit": limit[2]}
    return [
        r if r.get("type") == "GIT" or any(e.get(end) for e in r.get("events") or [] for end in ends)
        else {**r, "events": [*(r.get("events") or []), event]}
        for r in ranges
    ]


def osv_query(purl: str) -> dict:
    """The OSV query for *purl*. Distribution packages are asked for by source package and release."""
    package = distro_package(parse_purl(purl))
    if package is not None and package.osv_ecosystem and package.version:
        return {
            "package": {"name": package.name, "ecosystem": package.osv_ecosystem},
            "version": package.version,
        }
    return {"package": {"purl": purl}}


def fixed_version(affected_rows, occurrence) -> str:
    """The lowest published fix above the component's version, or "" when there is none.

    An advisory can list a fix per release line and per distribution release;
    the one to show is the next one up from what is installed.
    """
    parsed_purl = parse_purl(occurrence.purl or occurrence.inferred_purl)
    package = distro_package(parsed_purl)
    names = advisory_names(occurrence.name, parsed_purl)
    rows = [row for row in affected_rows if row.package_name in names]
    if package is not None:
        rows = [row for row in rows if covers_release(package, row.ecosystem, row.purl_namespace)]
    elif not rows and len(affected_rows) == 1:
        rows = list(affected_rows)
    version = package.version if package is not None else occurrence.version
    ecosystem = parsed_purl.type if parsed_purl is not None else occurrence.type
    fixes = [str(fix) for row in rows for fix in row.fixed_versions or []]
    best = ""
    for fix in fixes:
        if (versions.compare(fix, version, ecosystem) or 0) > 0 and (
            not best or versions.compare(fix, best, ecosystem) == -1
        ):
            best = fix
    readable = any(versions.compare(fix, version, ecosystem) is not None for fix in fixes)
    return best if readable or not fixes else fixes[0]
