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
DISTRO_TYPES = ("deb", "apk", "rpm")
#: rpm distributions OSV has advisories for, by the names tools give them.
_RPM_DISTROS = {
    "rocky": "Rocky Linux", "rockylinux": "Rocky Linux", "rocky-linux": "Rocky Linux",
    "almalinux": "AlmaLinux", "alma": "AlmaLinux",
    "redhat": "Red Hat", "rhel": "Red Hat",
}  # fmt: skip

#: purl types OSV has advisories for under the package's own name.
NAMED_TYPES = {
    "npm", "pypi", "maven", "golang", "cargo", "nuget", "gem", "composer", "hex", "pub", "hackage", "cran", "bitnami",
    "opam",
}  # fmt: skip
#: Language runtimes and servers, which Bitnami publishes advisories for by version number.
_RUNTIMES = {
    "apache": "apache", "consul": "consul", "elasticsearch": "elasticsearch", "etcd": "etcd", "go": "golang",
    "golang": "golang", "grafana": "grafana", "haproxy": "haproxy", "httpd": "apache", "kafka": "kafka",
    "mariadb": "mariadb", "memcached": "memcached", "mongodb": "mongodb", "nginx": "nginx",
    "node": "node", "nodejs": "node", "php": "php", "postgresql": "postgresql", "python": "python",
    "rabbitmq": "rabbitmq", "redis": "redis", "vault": "vault", "wordpress": "wordpress",
    "git": "git", "gradle": "gradle", "helm": "helm", "java": "java", "jenkins": "jenkins", "kibana": "kibana",
    "powershell": "powershell", "ruby": "ruby", "solr": "solr", "subversion": "subversion", "tomcat": "tomcat", "valkey": "valkey",
}  # fmt: skip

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
    """The package name in advisories, its version and the distribution release of a deb, apk or rpm component."""

    distro: str  # "debian", "ubuntu", "alpine", "wolfi", ...
    name: str
    version: str
    release: str  # "12", "24.04", "v3.21"; empty when the purl does not say
    #: The package an rpm was built from, when it has the same version and another name. OSV leaves some packages
    #: out of an advisory that has their source: ``vim-minimal`` where it lists ``vim``, and most in Rocky Linux.
    source: str = ""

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
        if self.distro in ("Rocky Linux", "AlmaLinux"):
            return f"{self.distro}:{self.release}"
        if self.distro == "Red Hat":
            # Its advisories are filed per repository ("Red Hat:enterprise_linux:9::baseos"), which a package
            # does not say, so OSV is asked about all of Red Hat and :func:`covers_release` picks from the answer.
            return self.distro
        return ""

    @property
    def covered(self) -> bool:
        """Whether OSV has advisories for this distribution that can be told apart for its release."""
        if self.distro == "Red Hat":
            return bool(self.release)
        return self.distro in ("debian", "ubuntu", "alpine", "wolfi", "chainguard", "Rocky Linux", "AlmaLinux")


def distro_package(parsed_purl) -> DistroPackage | None:
    """The distribution package behind *parsed_purl*, or None for other ecosystems."""
    if parsed_purl is None or parsed_purl.type not in DISTRO_TYPES:
        return None
    qualifiers = parsed_purl.qualifiers if isinstance(parsed_purl.qualifiers, dict) else {}
    version = parsed_purl.version or ""
    if parsed_purl.type == "rpm":
        return _rpm_package(parsed_purl, qualifiers, version)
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


def _rpm_package(parsed_purl, qualifiers: dict, version: str) -> DistroPackage:
    """rpm advisories name the package itself, and compare the epoch too, which a purl has in a qualifier."""
    stated, _, release = str(qualifiers.get("distro") or "").lower().rpartition("-")
    namespace = (parsed_purl.namespace or "").lower()
    distro = _RPM_DISTROS.get(stated) or _RPM_DISTROS.get(namespace) or stated or namespace
    built_for = re.search(r"\.el(\d+)", version)
    major = release.split(".")[0] if release[:1].isdigit() else built_for[1] if built_for else ""
    if version and ":" not in version:
        version = f"{qualifiers.get('epoch') or 0}:{version}"
    built_from = re.fullmatch(r"(.+)-([^-]+-[^-]+)\.src\.rpm", str(qualifiers.get("upstream") or ""))
    source = built_from[1] if built_from and built_from[2] == version.partition(":")[2] else ""
    return DistroPackage(
        distro=distro, name=parsed_purl.name, version=version, release=major,
        source=source if source != parsed_purl.name else "",
    )  # fmt: skip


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
    if parts[0] in _RPM_DISTROS.values():
        if parts[0] != package.distro:
            return False
        if parts[0] == "Red Hat":
            # "Red Hat:enterprise_linux:8::baseos"; the rest are other products and extended support.
            return len(parts) > 2 and parts[1] == "enterprise_linux" and parts[2].split(".")[0] == package.release
        return len(parts) == 1 or not package.release or parts[1].split(".")[0] == package.release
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
        return {package.name, package.source} - {""}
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


def action_name(parsed_purl) -> str:
    """``owner/repository`` of a GitHub Action, also of one in a folder of its repository."""
    return "/".join([*(parsed_purl.namespace or "").split("/"), parsed_purl.name][:2])


def action_version(version: str) -> str:
    """The version of a GitHub Action to compare; empty when it is a commit or branch.

    ``v4`` and ``v4.1`` are tags that move to the newest release of that line.
    """
    version = version.removeprefix("v")
    if not re.fullmatch(r"\d{1,6}(?:\.\d+)*", version):
        return ""
    return version + ".999999" * max(0, 2 - version.count("."))


def action_of(component) -> tuple[str, str] | None:
    """The name and version of a component that is a GitHub Action, ``None`` for anything else."""
    parsed = parse_purl(component.purl) if component.purl else None
    if parsed is None or not (
        parsed.type == "githubactions"
        or (parsed.type == "github" and any(
            ".github/" in str(v) or str(v).endswith(("action.yml", "action.yaml"))
            for v in (component.properties or {}).values()
        ))
    ):  # fmt: skip
        return None
    return action_name(parsed), action_version(parsed.version or component.version or "")


def runtime_of(parsed_purl, version: str) -> tuple[str, str] | None:
    """Bitnami's name and version for a language runtime or server, ``None`` for anything else.

    The version is empty when it does not name one release.
    """
    # With a namespace it is something else for the program, such as an orb of CircleCI.
    if parsed_purl is None or parsed_purl.type != "generic" or parsed_purl.namespace:
        return None
    name = _RUNTIMES.get(parsed_purl.name.lower())
    number = re.fullmatch(r"(\d+)(\.\d+)?(\.\d+)?(?:\+.*)?", version.removeprefix("v"))
    if name is None:
        return None
    if number is None or (name == "java" and not number[3]):  # any release of Java 21, not its first
        return name, ""
    return name, f"{number[1]}{number[2] or '.0'}{number[3] or '.0'}"


def last_known_affected(affected: dict) -> list[str]:
    """``["<", "3.0.0"]`` when GitHub says only beside the ranges of an OSV entry where they end."""
    ranges = affected.get("ranges") or []
    ended = bounded_ranges(affected)
    if ended == ranges:
        return []
    event = next(new for old, new in zip(ranges, ended, strict=True) if new != old)["events"][-1]
    return ["<=", event["last_affected"]] if "last_affected" in event else ["<", event["limit"]]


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


def osv_queries(purl: str) -> list[dict]:
    """Every OSV query for *purl*, for a caller that knows no more of the component than that.

    GitHub Actions and runtimes have advisories under names their package URL does not give.
    """
    parsed = parse_purl(purl)
    if parsed is not None and parsed.type in ("github", "githubactions"):
        # OSV does not compare the versions of actions, so all advisories are asked for.
        return [{"package": {"ecosystem": "GitHub Actions", "name": action_name(parsed)}}]
    if parsed is not None and parsed.type == "generic":
        runtime = runtime_of(parsed, parsed.version or "")
        if runtime is None or not runtime[1]:
            return []
        return [{"package": {"ecosystem": "Bitnami", "name": runtime[0]}, "version": runtime[1]}]
    if parsed is not None and parsed.type == "julia":  # OSV wants an id there that few tools write
        package = {"ecosystem": "Julia", "name": parsed.name}
        return [{"package": package, "version": parsed.version} if parsed.version else {"package": package}]
    query, package = osv_query(purl), distro_package(parsed)
    if package is not None and package.source and "version" in query:
        return [query, {**query, "package": {**query["package"], "name": package.source}}]
    return [query]


def fixed_version(affected_rows, occurrence) -> str:
    """The lowest published fix above the component's version, or "" when there is none.

    An advisory can list a fix per release line and per distribution release;
    the one to show is the next one up from what is installed.
    """
    parsed_purl = parse_purl(occurrence.purl or occurrence.inferred_purl)
    package = distro_package(parsed_purl)
    names = advisory_names(occurrence.name, parsed_purl)
    rows = [row for row in affected_rows if row.package_name in names]
    if not rows and parsed_purl is not None and parsed_purl.type == "swift":  # an address, whose capitals differ
        names = {name.lower() for name in names}
        rows = [row for row in affected_rows if (row.package_name or "").lower() in names]
    if package is not None:
        rows = [row for row in rows if covers_release(package, row.ecosystem, row.purl_namespace)]
    elif not rows and len(affected_rows) == 1:
        rows = list(affected_rows)
    version = package.version if package is not None else occurrence.version
    ecosystem = parsed_purl.type if parsed_purl is not None else occurrence.type
    fixes = [
        str(fix) for row in rows for fix in row.fixed_versions or []
        if not versions.other_build(str(version or ""), str(fix), ecosystem or "")
    ]  # fmt: skip
    best = ""
    for fix in fixes:
        if (versions.compare(fix, version, ecosystem) or 0) > 0 and (
            not best or versions.compare(fix, best, ecosystem) == -1
        ):
            best = fix
    readable = any(versions.compare(fix, version, ecosystem) is not None for fix in fixes)
    return best if readable or not fixes else fixes[0]
