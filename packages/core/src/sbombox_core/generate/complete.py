"""Complete a generated SBOM from the project's lockfiles, manifests and registries.

Universal generators such as syft find the packages of most ecosystems but
leave them thin. This module, run after every generator, in order:

1. **Tidies the document.** A root that is a local directory path (syft writes
   the absolute path of the scanned folder, which would leak into uploaded
   SBOMs) is replaced by the project's name and version from its manifest, or
   by the directory's base name. The project's own package is moved out of the
   component list into that root. ``file`` components without a purl (the
   lockfiles and manifests syft lists) are dropped, and components listed
   twice with the same purl are merged.
2. **Fills from lockfiles** (see :mod:`sbombox_core.generate.lockfiles`):
   versions, archive digests (for Go, ``go.sum``'s ``h1:`` dirhash), licences
   (``composer.lock``, which also has authors, and ``package-lock.json``), and
   the dependency graph where the lockfile records it (``package-lock.json``,
   ``pnpm-lock.yaml``, ``Cargo.lock``, ``packages.lock.json``,
   ``composer.lock``, ``Gemfile.lock``, ``Podfile.lock``, ``mix.lock``), plus
   the root's direct dependencies from the manifest or lockfile.
   Where the generator says which lockfiles a package is from (syft does), its
   links become exactly those its lockfiles record: syft links a package to
   every version of what it requires, and across lockfiles. A package is left
   as it is if any of its lockfiles cannot be read.
3. **Reads installed copies** of npm, NuGet and Maven packages for licences and
   suppliers still missing (see :mod:`sbombox_core.generate.installed`).
4. Optionally, **asks public registries**, about packages that are from one as
   far as :mod:`sbombox_core.generate.sources` can tell, for licences, suppliers and archive
   digests still missing (see :mod:`sbombox_core.enrich.registries`), with a
   timeout per request, a cap on concurrent requests to each host, and a stop
   at the first network failure. Answers can come from a local cache.

Nothing already in a component is overwritten; only links are. Python packages are left to
:mod:`sbombox_core.generate.python`.
"""

from __future__ import annotations

import fnmatch
import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any

from packageurl import PackageURL

from sbombox_core.generate.installed import INSTALLED_TYPES, InstalledPackages, _nuspec, _pom, downloaded_versions
from sbombox_core.generate.lockfiles import (
    MAX_MANIFEST_BYTES,
    TEST_FOLDERS,
    LockedPackage,
    Lockfile,
    _split_name,
    manifest_root,
    npm_manifests,
    package_key,
    read_lockfiles,
)
from sbombox_core.generate.native import is_native
from sbombox_core.generate.python import _read_text
from sbombox_core.generate.ranges import RANGE
from sbombox_core.generate.scala import JVM_BUILDS
from sbombox_core.generate.sources import LISTED, PackageSources, ProjectFiles, purl_origins
from sbombox_core.model.common import Hash, License, LicenseChoice
from sbombox_core.model.component import Component, ComponentType
from sbombox_core.model.dependency import Dependency
from sbombox_core.util.cpes import known_cpe
from sbombox_core.util.licenses import is_valid_spdx_license, normalize_license_expression
from sbombox_core.util.links import add_source_link
from sbombox_core.util.purl import parse_purl
from sbombox_core.util.supplier import SOURCE_LOCKFILE, fill_supplier, has_supplier, inferred_from

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from datetime import datetime

    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import Answer, RegistryClient
    from sbombox_core.generate.formats.listing import Listing
    from sbombox_core.generate.java import JavaProject
    from sbombox_core.model.sbom import Sbom

__all__ = ["CompletionDetails", "complete_sbom", "state_licenses"]

_log = logging.getLogger(__name__)

#: Lockfiles from which generators leave out packages that ship.
#: The version Yarn gives a workspace member.
_USE_LOCAL = "0.0.0-use.local"
#: Lockfiles that do not say which packages are for development only.
UNMARKED = ("yarn.lock", "bun.lock")
_INCOMPLETE_LOCKFILES = ("yarn.lock", "bun.lock", "go.mod")
_ARCHIVES = (".jar", ".war", ".ear", ".aar", ".hpi", ".dll", ".exe", ".deps.json", ".nupkg")
_POM_READERS = 32
#: Component property: the file a component was read from, when no generator listed it.
SOURCE_PROPERTY = "sbombox:component:source"
_LOCATION = re.compile(r"syft:location:\d+:path")
_STRONG = ("SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512", "BLAKE3")


@dataclass
class CompletionDetails:
    """What completion changed, for the generate summary."""

    packages: int = 0
    with_version: int = 0
    with_hash: int = 0
    with_license: int = 0
    with_supplier: int = 0
    #: Of ``with_supplier``, those inferred from a repository, module path or home page.
    inferred_supplier: int = 0
    #: Components given something from a lockfile, and from a registry.
    from_lockfile: int = 0
    from_registry: int = 0
    #: Components given something from a copy installed on this machine.
    from_installed: int = 0
    #: Lookups answered by the local cache instead of a registry.
    from_cache: int = 0
    lockfiles: list[str] = field(default_factory=list)
    #: ``"name version (from file)"`` when the root was replaced or completed.
    root: str | None = None
    dropped_files: int = 0
    #: Packages the generator left out, added from a lockfile.
    added: int = 0
    merged_duplicates: int = 0
    #: ``"Maven"``, ``"Gradle"`` and ``".NET"`` projects whose packages were resolved here, without the build tool.
    resolved: list[str] = field(default_factory=list)
    #: Of ``added``, those.
    from_build_files: int = 0
    #: ``"name version"`` of those whose version was picked from a range.
    from_ranges: list[str] = field(default_factory=list)
    #: Packages whose licence the user stated, and ``"name version"`` of those without one.
    stated_licenses: int = 0
    without_license: list[str] = field(default_factory=list)
    #: Dependencies in its build files that could not be read, or have no version.
    unread: int = 0
    #: What the other formats that were read are for, such as ``"Julia"``, and the packages only they list.
    formats: list[str] = field(default_factory=list)
    from_formats: int = 0
    #: Development dependencies added, as asked for.
    development: int = 0
    #: Development packages in the lockfiles read that the SBOM does not list.
    development_left_out: int = 0
    #: C and C++ libraries added, the files they were read from, and those without a known version.
    native: int = 0
    native_sources: list[str] = field(default_factory=list)
    native_unversioned: list[str] = field(default_factory=list)
    #: Copied libraries whose version was told by comparing their files with the library's releases.
    compared: list[str] = field(default_factory=list)
    graph_edges: int = 0
    #: Links the generator made that the package's own lockfiles do not have.
    wrong_edges: int = 0
    #: Why a lockfile's graph was not used, leaving the generator's own.
    graph_problems: list[str] = field(default_factory=list)
    registry_error: str | None = None
    #: Packages not looked up because they are not from a public registry, by where they come from.
    withheld: dict[str, int] = field(default_factory=dict)
    #: ``"name version"`` of packages whose registry answer was about another archive, and so not used.
    mismatched: list[str] = field(default_factory=list)
    #: Hosts whose rate limit made us skip lookups, and those that answered after a wait.
    throttled: list[str] = field(default_factory=list)
    #: Packages asked for by a range, without a lockfile, that now have the newest version in it.
    chosen: int = 0
    #: Hosts that did not answer every lookup, when others did.
    unreachable: list[str] = field(default_factory=list)
    slowed: list[str] = field(default_factory=list)


def complete_sbom(
    sbom: Sbom,
    project_path: str | Path,
    ecosystems: list[str],
    *,
    registry: bool = False,
    facts: bool = True,
    client: Any = None,
    cache: LookupCache | None = None,
    files: ProjectFiles | None = None,
    sources: PackageSources | None = None,
    as_of: datetime | None = None,
    development: Sequence[Component] = (),
) -> CompletionDetails:
    """Complete ``sbom`` in place; see the module docstring for what is filled.

    ``client`` (an ``httpx.Client``), ``cache`` and ``sources`` are only used with
    ``registry``. ``files`` and ``sources`` are read from the project if ``None``.
    Without ``facts``, registries are asked which packages there are, but not for licences, suppliers and hashes.
    A version range means the newest release ``as_of`` then. ``development`` holds packages of which those not
    in ``sbom`` are added as not part of the software.
    """
    root_path = Path(project_path).resolve()
    files = files or ProjectFiles(root_path)
    details = CompletionDetails()
    files.located = lockfiles_of_packages(sbom)
    details.dropped_files = _drop_file_components(sbom)
    details.dropped_files += _drop_local_workflows(sbom)
    details.merged_duplicates = _merge_duplicates(sbom)
    _name_after_purls(sbom)
    _version_members(sbom, files)
    known = [e for e in ecosystems if e != "generic"]
    native = is_native(root_path)
    _fix_root(sbom, root_path, [*known, "c/c++"] if native else known, details)

    drop_development(sbom, files, files.located)
    _add_missing(sbom, known, files, details)
    _state_commits(sbom, files)
    resolved: list[Lockfile] = []
    answers: dict[str, Answer] = {}
    if registry:
        sources = sources or PackageSources(files)
        for ecosystem, resolve in (("maven", _resolve_java), ("nuget", _resolve_dotnet)):
            if ecosystem in known or (ecosystem == "maven" and (files.named(*JVM_BUILDS) or files.eclipse)):
                resolved += resolve(sbom, files, details, client, cache, sources, answers, as_of)

    # Licences a lockfile spells in a way SPDX does not know. A registry may have
    # the SPDX id, so it is asked first.
    unclear: list[tuple[Component, LockedPackage]] = []
    locks = [*read_lockfiles(root_path, known), *resolved]
    for lock in locks:
        name = str(lock.path.relative_to(root_path))
        if name not in details.lockfiles:  # a pnpm-lock.yaml can hold two
            details.lockfiles.append(name)
        _apply_lockfile(sbom, lock, details, unclear if registry else None)
        if lock.graph_problem:
            details.graph_problems.append(lock.graph_problem)
    _add_formats(sbom, files, details, _eclipse(sbom, files, details, client, sources if registry else None, as_of))
    _add_development(sbom, files, development, details)
    if not files.include_dev:
        details.development_left_out = _left_out(sbom, files)
    if native:
        _add_native(sbom, files, details, client if registry else None, cache, sources, registry)
    _merge_looked_for(sbom)
    if registry:
        sources = sources or PackageSources(files)
        _know_public_packages(sbom, sources, client, details)
        _choose_versions(sbom, files, details, client, cache, sources, as_of)
        _compare_copies(sbom, files, details, client, cache, sources)

    if files.located:
        _fill_from_own_lockfiles(sbom, files, details)
        _correct_links(sbom, files, details)

    unclear_installed = _from_installed(sbom, details, InstalledPackages(files))

    if registry and sources is not None:
        _name_jenkins_plugins(sbom, client, sources)
    if registry and facts:
        _from_registries(sbom, details, client, cache, sources or PackageSources(files), answers)
    for component, package in unclear:
        if _fill_from_lock(component, package):
            details.from_lockfile += 1
    for component, licenses in unclear_installed:
        if not component.licenses:
            component.licenses = _license_choices(licenses)

    for component in sbom.components:
        if component.cpe is None and _purl_type(component) == "conan":
            component.cpe = known_cpe(component.name, component.version)

    # Python packages are counted by the Python step; so are purl-less ones (workspace members) in Python projects.
    python = "pypi" in ecosystems or any(_purl_type(c) == "pypi" for c in sbom.components)
    components = [c for c in sbom.components if _purl_type(c) != "pypi" and not (python and c.purl is None)]
    details.packages = len(components)
    details.with_version = sum(1 for c in components if c.version)
    details.with_hash = sum(1 for c in components if any(h.alg in _STRONG for h in c.hashes))
    details.with_license = sum(1 for c in components if c.licenses)
    details.with_supplier = sum(1 for c in components if has_supplier(c))
    details.inferred_supplier = sum(1 for c in components if inferred_from(c))
    return details


# ------------------------------------------------------------------ tidy


def _drop_file_components(sbom: Sbom) -> int:
    """Remove ``file`` components without a purl: syft's lockfiles and manifests."""
    dropped = [c for c in sbom.components if c.type == ComponentType.FILE and not c.purl]
    if not dropped:
        return 0
    refs = {c.bom_ref for c in dropped if c.bom_ref}
    sbom.components = [c for c in sbom.components if not (c.type == ComponentType.FILE and not c.purl)]
    sbom.dependencies = [d for d in sbom.dependencies if d.ref not in refs]
    for dep in sbom.dependencies:
        dep.depends_on = [r for r in dep.depends_on if r not in refs]
    return len(dropped)


def _drop_local_workflows(sbom: Sbom) -> int:
    """Remove the project's own workflows and actions, which syft lists as packages; mark the others as build tools."""
    own = {
        c.bom_ref
        for c in sbom.components
        if c.name.startswith("./") and (c.purl is None or c.purl.startswith("pkg:github/"))
        or (c.purl or "").startswith("pkg:github/.")
    }
    sbom.components = [c for c in sbom.components if c.bom_ref not in own or c.bom_ref is None]
    sbom.dependencies = [d for d in sbom.dependencies if d.ref not in own]
    for dependency in sbom.dependencies:
        dependency.depends_on = [r for r in dependency.depends_on if r not in own]
    for component in sbom.components:
        if (component.purl or "").startswith("pkg:github/") and "/.github/" in "".join(component.properties.values()):
            component.scope = component.scope or "optional"
    return len(own)


def _merge_duplicates(sbom: Sbom) -> int:
    """Keep one component per purl (syft lists Conan packages once per file that names them)."""
    chosen: dict[str, Component] = {}
    for component in sbom.components:  # not the first: their order changes from run to run
        if component.purl:
            best = chosen.setdefault(component.purl, component)
            if (component.bom_ref != component.purl, component.bom_ref or "") < (best.bom_ref != best.purl, best.bom_ref or ""):
                chosen[component.purl] = component
    met: set[str] = set()
    renamed: dict[str, str] = {}
    kept: list[Component] = []
    for component in sbom.components:
        original = chosen.get(component.purl) if component.purl else component
        assert original is not None
        if component.purl not in met:
            kept.append(original)
            if component.purl:
                met.add(component.purl)
        if original is component:
            continue
        original.licenses = original.licenses or component.licenses
        original.hashes = original.hashes or component.hashes
        original.supplier = original.supplier or component.supplier
        original.cpe = original.cpe or component.cpe
        if component.bom_ref and original.bom_ref:
            renamed[component.bom_ref] = original.bom_ref
    if len(kept) == len(sbom.components):
        return 0
    merged = len(sbom.components) - len(kept)
    sbom.components = kept
    _rename_refs(sbom, renamed)
    return merged


def _name_after_purls(sbom: Sbom) -> None:
    """Refer to npm packages by purl alone.

    Syft adds an identifier of the lockfile entry. Where two entries give the
    same version, as a patched package has, it takes either one, so the
    identifier changes from run to run.
    """
    taken = {c.bom_ref for c in sbom.components}
    renamed = {
        c.bom_ref: c.purl
        for c in sbom.components
        if c.bom_ref and c.purl and c.purl.startswith("pkg:npm/") and c.purl not in taken
        and c.bom_ref.startswith(f"{c.purl}?package-id=")
    }  # fmt: skip
    for component in sbom.components:
        component.bom_ref = renamed.get(component.bom_ref or "", component.bom_ref)
    _rename_refs(sbom, renamed)


def _version_members(sbom: Sbom, files: ProjectFiles) -> None:
    """Give Yarn workspace members the version in their own manifest, in the place of the ``0.0.0-use.local`` Yarn writes."""
    members = [c for c in sbom.components if c.version == _USE_LOCAL and c.bom_ref and (c.purl or "").startswith("pkg:npm/")]
    if not members:
        return
    stated: dict[str, str | None] = {}
    itself = None
    for lock in files.locks:
        if lock.path.name == "yarn.lock":
            for number, manifest in enumerate(npm_manifests(lock.path.parent)):
                name = str(manifest.get("name") or "").lower()
                version = manifest.get("version")
                stated.setdefault(name, version if isinstance(version, str) and version.strip() else None)
                if not number and lock.path.parent == files.root:
                    itself = name
    root = sbom.metadata.component
    renamed: dict[str, str] = {}
    for component in members:
        parsed = parse_purl(component.purl or "")
        if parsed is None or component.bom_ref is None:
            continue
        name = f"{parsed.namespace}/{parsed.name}" if parsed.namespace else parsed.name
        if name.lower() == itself and root is not None and root.bom_ref:
            renamed[component.bom_ref] = root.bom_ref
            sbom.components.remove(component)
            continue
        component.version = stated.get(name.lower())
        located = files.located.pop(component.purl or "", set())
        component.purl = parsed._replace(version=component.version).to_string()
        files.located.setdefault(component.purl, set()).update(located)
        component.cpe = None
        for key in [k for k, v in component.properties.items() if _USE_LOCAL in v]:
            del component.properties[key]
        renamed[component.bom_ref] = component.purl
        component.bom_ref = component.purl
    _rename_refs(sbom, renamed)


def _merge_looked_for(sbom: Sbom) -> None:
    """A library a C or C++ build looks for by name is the one the project has a version of, when it has one."""

    def plain(name: str) -> str:
        return re.sub(r"[^a-z0-9]", "", name.lower().removeprefix("lib")).rstrip("0123456789")

    versioned: dict[str, str] = {}
    for component in sbom.components:
        if component.version and component.bom_ref and _purl_type(component) in ("generic", "github", "vcpkg", "conan", None):
            versioned.setdefault(plain(component.name), component.bom_ref)
    renamed = {
        c.bom_ref: versioned[plain(c.name)]
        for c in sbom.components
        if c.bom_ref and not c.version and _purl_type(c) == "generic" and plain(c.name) in versioned
    }
    sbom.components = [c for c in sbom.components if c.bom_ref not in renamed]
    _rename_refs(sbom, renamed)


def _rename_refs(sbom: Sbom, renamed: dict[str, str]) -> None:
    """Point every graph reference in ``renamed`` at its new ref, merging nodes."""
    if not renamed:
        return
    nodes: dict[str, Dependency] = {}
    for dep in sbom.dependencies:
        ref = renamed.get(dep.ref, dep.ref)
        targets = [renamed.get(r, r) for r in dep.depends_on]
        node = nodes.setdefault(ref, Dependency(ref=ref))
        for target in targets:
            if target != ref and target not in node.depends_on:
                node.depends_on.append(target)
    sbom.dependencies = list(nodes.values())


def _looks_like_path(name: str, project_path: Path) -> bool:
    return (
        name.startswith(("/", "\\", "./", "~")) or bool(re.match(r"^[A-Za-z]:[\\/]", name)) or name == str(project_path)
    )


def _fix_root(sbom: Sbom, project_path: Path, ecosystems: list[str], details: CompletionDetails) -> None:
    """Give the SBOM a root named after the project, never after a local path."""
    root = sbom.metadata.component
    manifest = manifest_root(project_path, ecosystems)
    if root is None or root.type == ComponentType.FILE or _looks_like_path(root.name or "", project_path):
        name = manifest.name if manifest else project_path.name or "project"
        root = Component(
            type=ComponentType.APPLICATION,
            name=name,
            version=manifest.version if manifest else None,
            group=manifest.group if manifest else None,
            bom_ref=root.bom_ref if root is not None and root.bom_ref else None,
        )
        sbom.metadata.component = root
        source = f"from {manifest.source}" if manifest else "from the directory name"
        details.root = f"{name}{' ' + root.version if root.version else ''} ({source})"
    elif manifest and not root.version and manifest.version and root.name.lower() == manifest.name.lower():
        root.version = manifest.version
        details.root = f"{root.name} {root.version} (version from {manifest.source})"

    # The project's own package, listed as a component: fold it into the root.
    names = {root.name.lower()}
    if root.group:
        names.add(f"{root.group}/{root.name}".lower())
    own = [
        c
        for c in sbom.components
        if names & _component_names(c)
        and (not root.version or not c.version or c.version == root.version)
        and c.type != ComponentType.FILE
        and (root.group is None or _purl_namespace(c) in ("", root.group.lower()))
    ]
    if len(own) != 1 or not _is_project_package(own[0], ecosystems):
        return
    package = own[0]
    sbom.components = [c for c in sbom.components if c is not package]
    root.version = root.version or package.version
    root.licenses = root.licenses or package.licenses
    if package.bom_ref:
        if root.bom_ref is None:
            root.bom_ref = package.bom_ref
        else:
            _rename_refs(sbom, {package.bom_ref: root.bom_ref})


def _is_project_package(component: Component, ecosystems: list[str]) -> bool:
    """A component named like the root is the project itself only in that project's ecosystem."""
    purl_type = _purl_type(component)
    return purl_type is None or purl_type in ecosystems or (purl_type == "maven" and "maven" in ecosystems)


def _component_names(component: Component) -> set[str]:
    names = {component.name.lower()}
    parsed = parse_purl(component.purl) if component.purl else None
    if parsed is not None:
        names.add(parsed.name.lower())
        if parsed.namespace:
            names.add(f"{parsed.namespace}/{parsed.name}".lower())
    return names


# ------------------------------------------------------------------ lockfiles


def _component_key(component: Component, default_type: str) -> str | None:
    parsed = parse_purl(component.purl) if component.purl else None
    if parsed is not None:
        name = parsed.name
        if parsed.type == "cocoapods":
            name = name.split("/")[0]
        return package_key(parsed.type, parsed.namespace, name)
    if component.type == ComponentType.FILE:
        return None
    return package_key(default_type, component.group, component.name)


def _same_version(a: str | None, b: str | None) -> bool:
    return bool(a and b and (a == b or a.lstrip("vV") == b.lstrip("vV")))


def _apply_lockfile(
    sbom: Sbom,
    lock: Lockfile,
    details: CompletionDetails,
    unclear: list[tuple[Component, LockedPackage]] | None = None,
) -> None:
    """Fill components from ``lock`` and add the graph it records.

    Given ``unclear``, licences that are not SPDX are added to it instead.
    """
    by_key: dict[str, list[Component]] = {}
    for component in sbom.components:
        key = _component_key(component, lock.type)
        if key is not None and key.startswith(f"{lock.type}:"):
            by_key.setdefault(key, []).append(component)

    matched: dict[int, Component] = {}
    for package in lock.packages:
        candidates = by_key.get(package.key, [])
        exact = [c for c in candidates if _same_version(c.version, package.version)]
        loose = candidates[0] if len(candidates) == 1 and not candidates[0].version else None
        found = exact[0] if exact else loose
        if found is None:
            continue
        matched[id(package)] = found
        later = unclear is not None and not all(is_valid_spdx_license(v) for v in package.licenses)
        if later and unclear is not None and not found.licenses:
            unclear.append((found, package))
        if _fill_from_lock(found, package, licenses=not later):
            details.from_lockfile += 1

    root = sbom.metadata.component
    if root is not None and root.bom_ref is None:
        root.bom_ref = "root"
    nodes = {d.ref: d for d in sbom.dependencies}
    edges = {(d.ref, target) for d in sbom.dependencies for target in d.depends_on}

    def node(ref: str) -> Dependency:
        if ref not in nodes:
            nodes[ref] = Dependency(ref=ref)
            sbom.dependencies.append(nodes[ref])
        return nodes[ref]

    def add_edge(source: str, target: str) -> None:
        dep = node(source)
        if target != source and (source, target) not in edges:
            edges.add((source, target))
            dep.depends_on.append(target)
            details.graph_edges += 1

    required: set[int] = set()
    for package in lock.packages:
        source = matched.get(id(package))
        for name, version in package.requires:
            target_package = lock.resolve(name, version)
            if target_package is None:
                continue
            required.add(id(target_package))
            target = matched.get(id(target_package))
            if lock.graph and source is not None and source.bom_ref and target is not None and target.bom_ref:
                add_edge(source.bom_ref, target.bom_ref)
        if lock.graph and source is not None and source.bom_ref:
            node(source.bom_ref)  # a leaf is declared with an empty list

    if root is None or root.bom_ref is None:
        return
    direct: list[LockedPackage | None] = []
    if lock.direct is not None:
        direct = [lock.resolve(name, version) for name, version in lock.direct]
    elif lock.graph:
        # Nothing else in the lockfile requires these, so the project does.
        direct = [p for p in lock.packages if id(p) not in required and not p.local]
    for wanted in direct:
        target = matched.get(id(wanted)) if wanted is not None else None
        if target is not None and target.bom_ref:
            add_edge(root.bom_ref, target.bom_ref)


def drop_development(sbom: Sbom, files: ProjectFiles, located: dict[str, set[str]], names: tuple[str, ...] = UNMARKED) -> None:
    """Remove packages that only development needs, of Yarn and Bun projects unless ``names`` has other lockfiles.

    These lockfiles do not mark them. Syft works it out in an order that
    changes from run to run, and lists other ones each time. Only packages it
    found in nothing but such lockfiles are removed.
    """
    known: dict[str, tuple[set[tuple[str, str | None]], set[tuple[str, str | None]]]] = {}
    for lock in files.locks:
        if lock.path.name in names and lock.shipped is not None:
            listed, shipped = ({(p.key, p.version) for p in packages if not p.local} for packages in (lock.packages, lock.shipped))
            known[f"/{lock.path.relative_to(files.root).as_posix()}"] = (listed, shipped)

    def only_for_development(component: Component) -> bool:
        paths = located.get(component.purl or "", set())
        key = (_component_key(component, "") or "", component.version)
        return bool(paths) and all(p in known and key in known[p][0] and key not in known[p][1] for p in paths)

    dropped = {c.bom_ref for c in sbom.components if known and c.bom_ref and only_for_development(c)}
    if dropped:
        sbom.components = [c for c in sbom.components if c.bom_ref not in dropped]
        sbom.dependencies = [d for d in sbom.dependencies if d.ref not in dropped]
        for dependency in sbom.dependencies:
            dependency.depends_on = [r for r in dependency.depends_on if r not in dropped]


def _add_missing(sbom: Sbom, ecosystems: list[str], files: ProjectFiles, details: CompletionDetails) -> None:
    """Add packages a release contains that the generator left out.

    Syft takes what a Yarn or Bun workspace member requires for a development
    dependency. Only lockfiles the generator read are used: the project's own,
    and those it found a package in.
    """
    seen = {path for paths in files.located.values() for path in paths}
    present = {(_component_key(c, ""), _bare(c.version)) for c in sbom.components if c.purl}
    for lock in files.locks:
        path = f"/{lock.path.relative_to(files.root).as_posix()}"
        own = lock.path.parent == files.root and lock.type in ecosystems
        if lock.path.name not in _INCOMPLETE_LOCKFILES or not (own or path in seen):
            continue
        excluded = _excluded_modules(lock.path) if lock.path.name == "go.mod" else None
        for package in (lock.shipped if excluded is None else lock.packages) or ():
            key = (package.key, _bare(package.version))
            if excluded is not None and "/".join(filter(None, (package.namespace, package.name))) not in excluded:
                continue
            if package.local or not package.version or key in present or (excluded is not None and package.origins):
                continue
            present.add(key)
            purl = PackageURL(package.type, package.namespace or None, package.name, package.version).to_string()
            sbom.components.append(
                Component(
                    type=ComponentType.LIBRARY,
                    name=package.name,
                    group=package.namespace or None,
                    version=package.version,
                    purl=purl,
                    bom_ref=purl,
                    properties={SOURCE_PROPERTY: path.lstrip("/")},
                )
            )
            if files.located:
                files.located.setdefault(purl, set()).add(path)
            details.added += 1


def _state_commits(sbom: Sbom, files: ProjectFiles) -> None:
    """Give Swift packages pinned to a commit that commit as their version. The generator leaves it out."""
    commits = {p.key: p.version for lock in files.locks if lock.type == "swift" for p in lock.packages if re.fullmatch(r"[0-9a-f]{40}", p.version or "")}
    for component in sbom.components:
        if component.version not in (None, "", "UNKNOWN") or not (component.purl or "").startswith("pkg:swift/"):
            continue
        if commit := commits.get(_component_key(component, "") or ""):
            before, component.version = component.purl or "", commit
            component.purl = PackageURL.from_string(before)._replace(version=commit).to_string()
            if before in files.located:
                files.located[component.purl] = files.located[before]


def _excluded_modules(path: Path) -> set[str]:
    """The modules of which a ``go.mod`` excludes a version. Syft before 1.58 leaves them out whatever version is used."""
    text = _read_text(path, MAX_MANIFEST_BYTES) or ""
    lines = [*re.findall(r"^exclude\s+([^\s(]+)\s+v", text, re.M)]
    for block in re.findall(r"^exclude\s*\((.*?)^\)", text, re.M | re.S):
        lines += re.findall(r"^\s*([^\s/]\S*)\s+v", block, re.M)
    return set(lines)


def _left_out(sbom: Sbom, files: ProjectFiles) -> int:
    """How many packages lockfiles have only for development, of those that say which."""
    listed = {(_component_key(c, ""), c.version) for c in sbom.components if c.purl}
    found: set[tuple[str, str | None]] = set()
    for lock in files.locks:
        if lock.shipped is None:
            continue
        folders = lock.path.relative_to(files.root).parts[:-1]
        if files.include_tests or not any(map(TEST_FOLDERS.fullmatch, folders)):
            shipped = {(p.key, p.version) for p in lock.shipped}
            found |= {(p.key, p.version) for p in lock.packages if not p.local} - shipped
    return len(found - listed)


def _add_development(sbom: Sbom, files: ProjectFiles, development: Sequence[Component], details: CompletionDetails) -> None:
    present = {(key, _bare(c.version)) for c in sbom.components if c.purl and (key := _component_key(c, ""))}
    declared = [
        Component(name=name, group=group, version=version, purl=PackageURL("maven", group, name, version).to_string())
        for group, name, version in sorted(files.development)
    ]
    for component in [*declared, *development]:
        if _purl_type(component) == "maven" and component.name in files.java_modules:
            if component.group in {component.name, *files.java_modules[component.name]}:  # Syft repeats the name for want of a group
                continue
        key = _component_key(component, "") if component.purl else None
        if key is None or key in files.own_formats or (key, _bare(component.version)) in present or component.type == ComponentType.FILE:
            continue
        if component.version in (None, "", "UNKNOWN") and any(k == key for k, _ in present):
            continue
        present.add((key, _bare(component.version)))
        component.scope = "excluded"
        component.properties["sbombox:component:development"] = "true"
        component.bom_ref = component.purl
        sbom.components.append(component)
        details.development += 1
    refs = {c.purl: c.bom_ref for c in sbom.components if c.purl and c.purl.startswith("pkg:maven/") and c.bom_ref}

    def ref(package: tuple[str, str, str]) -> str | None:
        return refs.get(PackageURL("maven", *package).to_string())

    nodes = {d.ref: d for d in sbom.dependencies}
    for package, needed in sorted(files.development_needs.items()):
        source, targets = ref(package), [r for p in sorted(needed) if (r := ref(p))]
        if source is None or source in nodes or not targets:
            continue
        nodes[source] = Dependency(ref=source, depends_on=[t for t in targets if t != source])
        sbom.dependencies.append(nodes[source])
        details.graph_edges += len(targets)


def _eclipse(
    sbom: Sbom, files: ProjectFiles, details: CompletionDetails, client: Any, sources: PackageSources | None, as_of: datetime | None
) -> list[Listing]:
    """What the project's Eclipse plug-ins need: with ``sources``, as found in the p2 repositories they name."""
    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError
    from sbombox_core.generate.eclipse import declared, resolve_eclipse

    if (project := files.eclipse) is None:
        return []
    # What came with the Maven artifacts of the target definition, which p2 calls by names of its own.
    for component in sbom.components:
        if component.group and _purl_type(component) == "maven" and project.brings(f"{component.group}.{component.name}"):
            component.scope = "required"
    if sources is not None:
        with RegistryClient(client) as http:
            try:
                is_public = partial(sources.is_public_address, "p2")
                found = resolve_eclipse(project, http, is_public, as_of=as_of, include_dev=files.include_dev)
                files.from_registry |= found.published
                _note_unreachable(details, http)
                return [found]
            except RegistryUnreachableError as exc:
                details.registry_error = details.registry_error or f"registry unreachable: {exc}"
    return [declared(project, include_dev=files.include_dev)]


def _add_formats(sbom: Sbom, files: ProjectFiles, details: CompletionDetails, more: Sequence[Listing] = ()) -> None:
    """Add what the files in :mod:`sbombox_core.generate.formats` list, and what they say about packages already there."""
    from sbombox_core.generate.formats import key_of, read_project

    root = sbom.metadata.component
    npm: dict[str, set[str]] = {}
    for package in (p for lock in files.locks if lock.type == "npm" for p in lock.packages if p.version and not p.local):
        npm.setdefault(f"{package.namespace}/{package.name}" if package.namespace else package.name, set()).add(package.version or "")
    listings, files.own_formats = read_project(files.root, include_tests=files.include_tests, npm=npm, more=more)
    if not listings:
        return
    present: dict[str, dict[str | None, Component]] = {}
    for component in sbom.components:
        if component.purl and parse_purl(component.purl) is not None:
            present.setdefault(key_of(component), {}).setdefault(_bare(component.version), component)
    # A release somewhere in the project says more than a range elsewhere.
    known = {key_of(c) for listing in listings for c in listing.components if c.version}
    nodes = {d.ref: d for d in sbom.dependencies}
    for listing in sorted(listings, key=lambda x: x.fallback):
        path = listing.path.relative_to(files.root).as_posix()
        refs: dict[str, str] = {}
        if listing.public:
            files.from_registry.update(c.purl for c in listing.components)
        names = {c.name.lower() for c in sbom.components} | {f"{c.group}/{c.name}".lower() for c in sbom.components} if listing.fallback else set()
        if listing.fallback and sum(c.name.lower() in names or f"{c.group}/{c.name}".lower() in names for c in listing.components) * 2 > len(listing.components):
            continue  # what is left was in the release the notices were written for
        for component in listing.components:
            if (f"{component.group}/{component.name}" if component.group else component.name).lower() in names:
                continue
            versions = present.setdefault(key := key_of(component), {})
            same = versions.get(_bare(component.version))
            if same is None and not component.version and versions:
                same = next(iter(versions.values()))
            elif same is None and None in versions and component.version:
                same = versions.pop(None)
                same.version, same.purl = component.version, component.purl
                same.properties.pop(RANGE, None)
                versions[_bare(component.version)] = same
            if same is None:
                if not component.version and key in known:
                    continue
                component.properties.setdefault(SOURCE_PROPERTY, path)
                versions[_bare(component.version)] = component
                sbom.components.append(component)
                details.from_formats += 1
                same = component
            elif same is not component:
                same.hashes = same.hashes or component.hashes
                same.licenses = same.licenses or component.licenses
                same.cpe = same.cpe or component.cpe
                if component.scope == "required" and SOURCE_PROPERTY in same.properties:
                    same.scope = "required"
            if component.purl:
                same.bom_ref = same.bom_ref or same.purl
                refs[component.purl] = same.bom_ref or component.purl
        edges = {refs[s]: [refs[t] for t in targets if t in refs] for s, targets in listing.edges.items() if s in refs}
        if root is not None:
            root.bom_ref = root.bom_ref or "root"
            edges[root.bom_ref] = [refs[r] for r in listing.direct if r in refs]
        for source, targets in edges.items():
            node = nodes.get(source)
            if node is None:
                node = nodes[source] = Dependency(ref=source)
                sbom.dependencies.append(node)
            linked = set(node.depends_on)
            for target in dict.fromkeys(targets):
                if target != source and target not in linked:
                    node.depends_on.append(target)
                    details.graph_edges += 1
        if refs and listing.label not in details.formats:
            details.formats.append(listing.label)
        if path not in details.lockfiles:
            details.lockfiles.append(path)


def _add_native(
    sbom: Sbom,
    files: ProjectFiles,
    details: CompletionDetails,
    client: Any,
    cache: LookupCache | None,
    sources: PackageSources | None,
    registry: bool,
) -> None:
    """Add a C or C++ project's libraries, which generators do not list."""
    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError
    from sbombox_core.enrich.registries import facts_from_address
    from sbombox_core.generate.native import read_native

    def may_ask(name: str) -> bool:
        return sources is None or not sources.is_listed("vcpkg", None, name)

    try:
        with RegistryClient(client) as http:
            native = read_native(files, http if registry else None, cache, may_ask)
    except RegistryUnreachableError as exc:
        details.registry_error = f"registry unreachable: {exc}"
        native = read_native(files)
    if not native.components:
        return
    # A generator that knows vcpkg lists the names alone.
    names = {c.name for c in native.components if _purl_type(c) == "vcpkg"}
    replaced = {c.bom_ref for c in sbom.components if _purl_type(c) == "vcpkg" and c.name in names}
    present = {c.purl for c in sbom.components if c.bom_ref not in replaced}
    new = [c for c in native.components if c.purl not in present]
    sbom.components = [c for c in sbom.components if c.bom_ref not in replaced] + new
    for dependency in sbom.dependencies:
        dependency.depends_on = [r for r in dependency.depends_on if r not in replaced]
    sbom.dependencies = [d for d in sbom.dependencies if d.ref not in replaced]
    root = sbom.metadata.component
    if root is not None:
        root.bom_ref = root.bom_ref or "root"
        native.edges[root.bom_ref] = native.direct
    refs = {c.bom_ref for c in new}
    nodes = {d.ref: d for d in sbom.dependencies}
    for source, targets in native.edges.items():
        node = nodes.get(source)
        if node is None:
            node = nodes[source] = Dependency(ref=source)
            sbom.dependencies.append(node)
        added = [t for t in targets if t in refs and t not in node.depends_on]
        node.depends_on += added
        details.graph_edges += len(added)
    for component in new:
        source_link = next((r.url for r in component.external_references if r.type == "vcs"), None)
        facts = facts_from_address("generic", None, component.name, source_link)
        fill_supplier(component, facts.supplier, facts.supplier_source, facts.supplier_url)
    details.native = len(new)
    details.native_sources = native.sources
    details.native_unversioned = native.unversioned


def _resolve_java(
    sbom: Sbom,
    files: ProjectFiles,
    details: CompletionDetails,
    client: Any,
    cache: LookupCache | None,
    sources: PackageSources,
    answers: dict[str, Answer],
    as_of: datetime | None,
) -> list[Lockfile]:
    """Replace what a generator read in a ``pom.xml`` or ``build.gradle`` with everything that comes with it.

    The registry's answers, which hold licences too, go into ``answers``.
    """
    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError
    from sbombox_core.generate.java import SCOPE, java_projects, read_java_project
    from sbombox_core.generate.poms import PomReader

    if _build_tool_ran(sbom, "maven"):
        return []

    def may_ask(group: str, name: str, version: str) -> bool:
        return sources.withheld("maven", group, name, version) is None

    with RegistryClient(client) as http, ThreadPoolExecutor(max_workers=_POM_READERS) as pool:
        others = sources.public_maven_repositories()
        reader = PomReader(
            client=http, cache=cache, may_ask=may_ask, installed=_pom, repositories=others,
            central_only=lambda group, name: sources.central_first("maven", group, name), as_of=as_of,
            downloaded=downloaded_versions(files.root),
        )  # fmt: skip
        projects: list[JavaProject] = []
        locks: list[Lockfile] = []
        try:
            for folder in java_projects(files):
                own = files if folder == files.root else ProjectFiles(folder)
                project = read_java_project(own, reader, _react_native_versions(files, folder))
                if project is not None:
                    for module in project.modules:
                        files.java_modules.setdefault(module.name, set()).add(module.group)
                if project is not None and files.include_dev:
                    files.development |= project.development()
                    needs = project.development_packages(reader, pool)
                    files.development |= set(needs)
                    for package, needed in needs.items():
                        files.development_needs.setdefault(package, set()).update(needed)
                if project is not None and (lock := project.resolve(reader, pool)).packages:
                    projects.append(project)
                    locks.append(lock)
            if files.eclipse is not None and (target := files.eclipse.maven_project()) is not None:
                if (lock := target.resolve(reader, pool)).packages:
                    projects.append(target)
                    locks.append(lock)
        except RegistryUnreachableError as exc:
            details.registry_error = f"registry unreachable: {exc}"
            return []
        details.throttled += [h for h in http.skipped_hosts if h not in details.throttled]
        details.slowed += [h for h in http.slowed_hosts if h not in details.slowed]
        _note_unreachable(details, http)
    details.unread += sum(p.unread + len(p.unresolved) for p in projects)
    if not locks:
        return []
    answers.update(reader.answers)
    details.resolved += dict.fromkeys(p.tool.capitalize() for p in projects)
    unresolved = {key for p in projects for key in p.unresolved}
    _replace_named(sbom, files, details, locks, unresolved, lambda p: p.properties[SCOPE] == "provided")
    return locks


#: Every public Julia and Swift package there is an index of. Reading these says nothing about which of them are used here.
_JULIA_PACKAGES = "https://raw.githubusercontent.com/JuliaRegistries/General/HEAD/Registry.toml"
_SWIFT_PACKAGES = "https://raw.githubusercontent.com/SwiftPackageIndex/PackageList/main/packages.json"


def _know_public_packages(sbom: Sbom, sources: PackageSources, client: Any, details: CompletionDetails) -> None:
    """Tell the Swift and Julia packages that are public from those that may not be, without naming any of them to anyone."""
    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError

    swift = [c for c in sbom.components if _purl_type(c) == "swift"]
    is_julia = any(_purl_type(c) == "julia" for c in sbom.components)
    is_swift = any(sources.withheld_component(c) not in (None, LISTED) for c in swift)
    listed: Any = None
    with RegistryClient(client) as http:
        try:
            if is_julia:
                sources.julia = frozenset()
                text = http.fetch(_JULIA_PACKAGES, accept_json=False).value
                sources.julia = frozenset(re.findall(r"^([0-9a-f-]{36}) = ", text if isinstance(text, str) else "", re.M))
            if is_swift:
                listed = http.fetch(_SWIFT_PACKAGES).value
        except RegistryUnreachableError as exc:
            details.registry_error = details.registry_error or f"registry unreachable: {exc}"
            return
    if isinstance(listed, list):
        sources.public_repositories = frozenset(
            u.lower().removeprefix("https://").removesuffix(".git") for u in listed if isinstance(u, str)
        )


def _choose_versions(
    sbom: Sbom,
    files: ProjectFiles,
    details: CompletionDetails,
    client: Any,
    cache: LookupCache | None,
    sources: PackageSources,
    as_of: datetime | None,
) -> None:
    """Give packages asked for by a range the newest release in it, as a build without a lockfile does."""
    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError
    from sbombox_core.generate.upstream import is_public
    from sbombox_core.generate.versions import ASKED, branch_head, charts, choose, perl_release, public_charts, releases, repository_of

    todo = []
    for component in sbom.components:
        wanted = component.properties.get(RANGE)
        parsed = parse_purl(component.purl) if component.purl and wanted and not component.version else None
        if parsed is None:
            continue
        elm = parsed.type == "github" and wanted is not None and "<= v <" in wanted
        if elm:  # the registry minds the case, which a purl does not keep
            source = next((r.url for r in component.external_references if r.type == "vcs"), "").removesuffix(".git").split("/")
            parsed = parsed._replace(namespace=source[-2], name=source[-1]) if len(source) > 4 else parsed
        branch = not elm and wanted != "*" and as_of is None and repository_of(component)
        index = parsed.type == "helm" and public_charts((parsed.qualifiers or {}).get("repository_url"))
        if not (parsed.type in ASKED or parsed.type == "cpan" or elm or branch or index):
            continue
        origins = purl_origins(component)
        if (
            sources.withheld(parsed.type, parsed.namespace, parsed.name, None, purl=component.purl, origins=origins) is None
            or branch and is_public(branch.partition("/")[2], sources) and not sources.is_listed(parsed.type, parsed.namespace, parsed.name)
        ):
            todo.append((component, parsed, wanted))
    if not todo:
        return

    def find(item: tuple[Component, Any, str]) -> tuple[str | None, str, str] | None:
        """The namespace, name and version of the release; a Perl module is found by its own name, and is in a distribution."""
        component, parsed, wanted = item
        try:
            if parsed.type == "helm":
                version = choose("helm", wanted, indexes[public_charts(parsed.qualifiers["repository_url"])].get(parsed.name, []), as_of)
                return (parsed.namespace, parsed.name, version) if version else None
            if parsed.type == "cpan":
                release = perl_release(parsed.name.replace("-", "::"), wanted, http)
                if release is None or as_of is not None and (release[2] is None or release[2] > as_of):
                    return None
                return None if release[0] == "perl" else (release[3], *release[:2])
            if parsed.type not in ASKED and not (parsed.type == "github" and "<= v <" in wanted):
                version = branch_head(repository_of(component) or "", wanted, http)
                return (parsed.namespace, parsed.name, version) if version else None
            version = choose(parsed.type, wanted, releases(parsed.type, parsed.namespace, parsed.name, http, cache), as_of)
        except RegistryUnreachableError as exc:
            details.registry_error = details.registry_error or f"registry unreachable: {exc}"
            return None
        return (parsed.namespace, parsed.name, version) if version else None

    def read(index: str) -> dict[str, Any]:
        try:
            return charts(index, http)
        except RegistryUnreachableError as exc:
            details.registry_error = details.registry_error or f"registry unreachable: {exc}"
            return {}

    with RegistryClient(client) as http, ThreadPoolExecutor(max_workers=_POM_READERS) as pool:
        wanted_charts = {i for _, p, _ in todo if p.type == "helm" and (i := public_charts(p.qualifiers["repository_url"]))}
        indexes = dict(zip(wanted_charts, pool.map(read, wanted_charts), strict=True))
        found = list(pool.map(find, todo))
        details.throttled += [h for h in http.skipped_hosts if h not in details.throttled]
        details.slowed += [h for h in http.slowed_hosts if h not in details.slowed]
        if http.answered_hosts:
            details.registry_error = None if (details.registry_error or "").startswith("registry unreachable") else details.registry_error
        _note_unreachable(details, http)
    present = {c.purl: c.bom_ref for c in sbom.components}
    renamed: dict[str, str] = {}
    dropped: set[int] = set()
    for (component, parsed, _), release in zip(todo, found, strict=True):
        if release is None:
            continue
        namespace, name, version = release
        purl = parsed._replace(namespace=namespace, name=name, version=version).to_string()
        if (other := present.get(purl)) is not None:
            dropped.add(id(component))
        else:
            other = present[purl] = purl
            if component.purl in files.from_registry:
                files.from_registry.add(purl)
            if parsed.type == "cpan":
                component.name, component.group = name, namespace
            component.version, component.purl = version, purl
            if parsed.type == "brew":
                component.cpe = known_cpe(name.partition("@")[0], version, programs=True)
            details.chosen += 1
        if component.bom_ref:
            renamed[component.bom_ref] = other
        if id(component) not in dropped:
            component.bom_ref = purl
    sbom.components = [c for c in sbom.components if id(c) not in dropped]
    for dependency in sbom.dependencies:
        dependency.ref = renamed.get(dependency.ref, dependency.ref)
        dependency.depends_on = list(dict.fromkeys(renamed.get(r, r) for r in dependency.depends_on))


def _react_native_versions(files: ProjectFiles, folder: Path) -> dict[str, str]:
    """The versions of React Native's npm packages in the lockfile nearest above ``folder``."""
    locks = [k for k in files.locks if k.type == "npm" and folder.is_relative_to(k.path.parent)]
    for lock in sorted(locks, key=lambda k: -len(k.path.parts)):
        found = {n: p.version for n in ("react-native", "hermes-compiler") if (p := lock.resolve(n)) and p.version}
        if "react-native" in found:
            return found
    return {}


def _resolve_dotnet(
    sbom: Sbom,
    files: ProjectFiles,
    details: CompletionDetails,
    client: Any,
    cache: LookupCache | None,
    sources: PackageSources,
    answers: dict[str, Answer],
    as_of: datetime | None,
) -> list[Lockfile]:
    """The same for .NET projects without a ``packages.lock.json``."""
    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError
    from sbombox_core.generate.dotnet import OPTIONAL, NuspecReader, read_dotnet_project

    if _build_tool_ran(sbom, "nuget"):
        return []
    project = read_dotnet_project(files)
    if project is None:
        return []
    with RegistryClient(client) as http, ThreadPoolExecutor(max_workers=_POM_READERS) as pool:
        reader = NuspecReader(
            http, cache, installed=_nuspec, as_of=as_of,
            may_ask=lambda name: sources.withheld("nuget", None, name, None) is None,
        )  # fmt: skip
        try:
            lock = project.resolve(reader, pool)
        except RegistryUnreachableError as exc:
            details.registry_error = f"registry unreachable: {exc}"
            return []
        details.throttled += [h for h in http.skipped_hosts if h not in details.throttled]
        details.slowed += [h for h in http.slowed_hosts if h not in details.slowed]
        _note_unreachable(details, http)
    details.unread += len(project.unresolved)
    if not lock.packages:
        return []
    answers.update(reader.answers)
    details.resolved.append(".NET")
    unresolved = {("", name) for name in project.unresolved}
    _replace_named(sbom, files, details, [lock], unresolved, lambda p: OPTIONAL in p.properties)
    return [lock]


def _build_tool_ran(sbom: Sbom, purl_type: str) -> bool:
    """Whether the generator had the build tool's own answer, which has links between packages.

    Others list what a build file names, often without a version.
    """
    found = {c.bom_ref for c in sbom.components if _purl_type(c) == purl_type and c.bom_ref}
    linked = any(d.ref in found and any(t in found for t in d.depends_on) for d in sbom.dependencies)
    return linked and not any(t.name == "syft" for t in sbom.metadata.tools)


def _replace_named(
    sbom: Sbom,
    files: ProjectFiles,
    details: CompletionDetails,
    resolved: list[Lockfile],
    unresolved: set[tuple[str, str]],
    optional: Callable[[LockedPackage], bool],
) -> None:
    """Put the packages of ``resolved``, one per build, in the place of those a generator read in the same build files.

    Packages found in a built archive or a lockfile are really there and stay,
    as do those in ``unresolved``, whose version could not be told.
    """
    kind = resolved[0].type
    folders = [f"/{lock.path.parent.relative_to(files.root).as_posix()}/".replace("/./", "/") for lock in resolved]
    others = [*files.locks, *(read_lockfiles(files.root, ["nuget"]) if kind == "nuget" else [])]
    locked = {(p.key, p.version) for other in others if other.type == kind for p in other.packages}

    def elsewhere(purl: str | None) -> bool:
        """Whether a build file that was not resolved names the package."""
        return kind == "maven" and any(not p.startswith(tuple(folders)) for p in files.located.get(purl or "", ()))

    named = {
        c.bom_ref
        for c in sbom.components
        if _purl_type(c) == kind and c.bom_ref and not elsewhere(c.purl)
        and not any(p.endswith(_ARCHIVES) for p in files.located.get(c.purl or "", ())) and not c.hashes
        and (_component_key(c, ""), c.version) not in locked
        and not ((p := parse_purl(c.purl or "")) and (p.namespace or "", p.name) in unresolved)
    }  # fmt: skip
    sbom.components = [c for c in sbom.components if c.bom_ref not in named]
    present = {(_component_key(c, ""), c.version) for c in sbom.components if _purl_type(c) == kind}
    sbom.dependencies = [d for d in sbom.dependencies if d.ref not in named]
    for dependency in sbom.dependencies:
        dependency.depends_on = [r for r in dependency.depends_on if r not in named]
    for source, package in (
        (lock.path.relative_to(files.root).as_posix(), p) for lock in resolved for p in lock.packages
    ):
        if (package.key, package.version) in present:
            continue
        present.add((package.key, package.version))
        purl = PackageURL(kind, package.namespace, package.name, package.version).to_string()
        component = Component(
            name=package.name, group=package.namespace, version=package.version, purl=purl, bom_ref=purl,
            scope="optional" if optional(package) else "required",
            properties={SOURCE_PROPERTY: source, **package.properties},
        )  # fmt: skip
        sbom.components.append(component)
        details.added += 1
        details.from_build_files += 1
        if RANGE in package.properties:
            details.from_ranges.append(f"{package.name} {package.version}")


def lockfiles_of_packages(sbom: Sbom) -> dict[str, set[str]]:
    """purl -> the files syft found the package in. Read before duplicates are merged, which keeps one's."""
    located: dict[str, set[str]] = {}
    for component in sbom.components:
        if component.purl:
            paths = {v for k, v in component.properties.items() if _LOCATION.fullmatch(k)}
            if paths:
                located.setdefault(component.purl, set()).update(paths)
    return located


def _fill_from_own_lockfiles(sbom: Sbom, files: ProjectFiles, details: CompletionDetails) -> None:
    """Fill what is missing from the lockfiles a package is in, for those below the project's root.

    A digest is used only if every one of them that has one agrees.
    """
    entries: dict[str, dict[tuple[str, str | None], LockedPackage]] = {}
    for lock in files.locks:
        if lock.path.parent != files.root:
            path = f"/{lock.path.relative_to(files.root).as_posix()}"
            entries.setdefault(path, {}).update({(p.key, _bare(p.version)): p for p in lock.packages if not p.local})
    for component in sbom.components:
        if component.hashes and component.licenses:
            continue
        name = _component_key(component, "") if component.purl else None
        if name is None:
            continue
        key = (name, _bare(component.version))
        paths = files.located.get(component.purl or "", ())
        found = [entries[p][key] for p in sorted(paths) if key in entries.get(p, ())]
        if not found:
            continue
        digests = {(h.alg, h.content.lower()) for p in found for h in p.hashes}
        algorithms = {alg for alg, _ in digests}
        best = next((p for p in found if p.hashes), found[0])
        if len(digests) == len(algorithms):
            spdx = all(is_valid_spdx_license(v) for v in best.licenses)
            details.from_lockfile += _fill_from_lock(component, best, licenses=spdx)


def _correct_links(sbom: Sbom, files: ProjectFiles, details: CompletionDetails) -> None:
    """Make each package's links those of the lockfiles it is in (see the module docstring)."""
    # A pnpm-lock.yaml can hold two trees; a package's links are then those of both.
    trees: dict[str, list[dict[tuple[str, str | None], tuple[Lockfile, LockedPackage]]]] = {}
    unusable: set[str] = set()
    for lock in files.locks:
        path = f"/{lock.path.relative_to(files.root).as_posix()}"
        # CocoaPods is read per pod, while components are per subspec.
        if not lock.graph or lock.type == "cocoapods":
            unusable.add(path)
        trees.setdefault(path, []).append({(p.key, _bare(p.version)): (lock, p) for p in lock.packages})

    refs: dict[tuple[str, str | None], str] = {}
    packages: dict[str, tuple[str, str | None]] = {}
    for component in sbom.components:
        key = _component_key(component, "") if component.purl else None
        if key is not None and component.bom_ref:
            packages[component.bom_ref] = (key, _bare(component.version))
            refs.setdefault((key, _bare(component.version)), component.bom_ref)
    nodes = {d.ref: d for d in sbom.dependencies}

    for component in sbom.components:
        paths = files.located.get(component.purl or "")
        if not paths or component.bom_ref not in packages or any(p in unusable or p not in trees for p in paths):
            continue
        ref = component.bom_ref
        found = [[tree[packages[ref]] for tree in trees[p] if packages[ref] in tree] for p in sorted(paths)]
        if not all(found):
            continue
        targets: dict[str, None] = {}
        unknown: set[str] = set()
        for lock, package in (entry for entries in found for entry in entries):
            for name, version in package.requires:
                target = lock.resolve(name, version)
                if target is None:
                    unknown.add(package_key(lock.type, *_split_name(lock.type, name)))
                elif (wanted := refs.get((target.key, _bare(target.version)))) and wanted != ref:
                    targets[wanted] = None
        ecosystem = packages[ref][0].partition(":")[0]
        node = nodes.get(ref)
        before = node.depends_on if node is not None else []
        kept = [
            r
            for r in before
            if r in targets
            or r not in packages
            or packages[r][0] in unknown
            or packages[r][0].partition(":")[0] != ecosystem
        ]
        added = [r for r in targets if r not in before]
        details.wrong_edges += len(before) - len(kept)
        details.graph_edges += len(added)
        if node is None:
            sbom.dependencies.append(Dependency(ref=ref, depends_on=added))
        elif added or len(kept) != len(before):
            node.depends_on = kept + added


def _bare(version: str | None) -> str | None:
    return version.lstrip("vV") if version else None


def _fill_from_lock(component: Component, package: LockedPackage, *, licenses: bool = True) -> bool:
    changed = False
    if not component.version and package.version:
        component.version = package.version
        if component.purl and (parsed := parse_purl(component.purl)) is not None and not parsed.version:
            component.purl = parsed._replace(version=package.version).to_string()
        changed = True
    if not component.hashes and package.hashes and _same_version(component.version, package.version):
        component.hashes = list(package.hashes)
        for key, value in package.properties.items():
            component.properties.setdefault(key, value)
        changed = True
    if licenses and not component.licenses and package.licenses:
        component.licenses = _license_choices(package.licenses)
        changed = True
    if package.authors and not component.author:
        component.author = ", ".join(package.authors)[:200]
        changed = True
    if fill_supplier(component, ", ".join(package.authors[:5])[:200], SOURCE_LOCKFILE):
        changed = True
    return changed


def _license_choices(values: list[str], url: str | None = None) -> list[LicenseChoice]:
    """SPDX expressions as one expression; anything else as named licences, to be read at ``url``."""
    values = [v.strip() for v in values if isinstance(v, str) and v.strip()][:10]
    if values and all(is_valid_spdx_license(v) for v in values):
        if len(values) == 1:
            return [LicenseChoice(expression=normalize_license_expression(values[0]))]
        joined = " AND ".join(f"({v})" if " " in v else v for v in values)
        return [LicenseChoice(expression=normalize_license_expression(joined))]
    return [LicenseChoice(license=License(name=v[:200], url=url)) for v in values]


# ------------------------------------------------------------------ installed copies


def state_licenses(sbom: Sbom, licenses: Mapping[str, str], details: CompletionDetails) -> None:
    """Use the licences the user states, and note which packages still have none.

    ``licenses`` holds them by package name or pattern. Nothing else overrules them.
    """
    for component in sbom.components:
        parsed = parse_purl(component.purl) if component.purl else None
        if parsed is None:
            continue
        names = {n.lower() for n in _written_names(parsed.type, parsed.namespace, parsed.name)}
        names |= {f"{n}@{component.version}".lower() for n in names if component.version}
        said = next((v for p, v in licenses.items() if any(fnmatch.fnmatchcase(n, p.lower()) for n in names)), None)
        if said is not None:
            component.licenses = _license_choices([said])
            for choice in component.licenses:
                choice.acknowledgement = "concluded"
                if choice.license is not None:
                    choice.license.acknowledgement = "concluded"
            details.stated_licenses += 1
        elif not component.licenses:
            details.without_license.append(f"{component.name} {component.version or ''}".strip())


def _written_names(purl_type: str, namespace: str | None, name: str) -> tuple[str, ...]:
    """A package's name as people write it, alone and after its type: ``com.acme:api``, ``maven/com.acme:api``."""
    full = name if not namespace else f"{namespace}{':' if purl_type == 'maven' else '/'}{name}"
    return full, f"{purl_type}/{full}"


def _compare_copies(
    sbom: Sbom, files: ProjectFiles, details: CompletionDetails, client: Any, cache: LookupCache | None, sources: PackageSources
) -> None:
    """Tell the version of a copied C or C++ library that states none, by comparing it with the library's releases."""
    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError
    from sbombox_core.generate.upstream import COMPARED, Match, closest, is_public, public_library

    todo: list[tuple[Component, str, tuple[str, ...]]] = []
    for component in sbom.components:
        place = component.properties.get(SOURCE_PROPERTY, "")
        if component.version or not place.endswith("/") or not (component.purl or "").startswith("pkg:generic/"):
            continue
        said = next((m[1] for r in component.external_references if r.type == "vcs"
                     and (m := re.fullmatch(r"https://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?/?", r.url))), None)  # fmt: skip
        repository, paths = public_library(component.name) or (said, ())
        if repository and not sources.is_listed("generic", None, component.name) and is_public(repository, sources):
            todo.append((component, repository, paths if said in (None, repository) else ()))
    if not todo:
        return
    with RegistryClient(client) as http, ThreadPoolExecutor(max_workers=4) as pool:

        def compare(item: tuple[Component, str, tuple[str, ...]]) -> Match | None:
            component, repository, paths = item
            try:
                return closest(files.root / component.properties[SOURCE_PROPERTY], repository, paths, http, cache)
            except RegistryUnreachableError as exc:
                details.registry_error = details.registry_error or f"registry unreachable: {exc}"
                return None

        found = list(pool.map(compare, todo))
        _note_unreachable(details, http)
    for (component, _, _), match in zip(todo, found, strict=True):
        if match is None:
            continue
        before = component.bom_ref
        component.version = match.version
        component.purl = component.bom_ref = PackageURL("generic", None, component.name, match.version).to_string()
        component.cpe = known_cpe(component.name, match.version)
        component.properties.pop(RANGE, None)
        component.properties[COMPARED] = match.note
        details.compared.append(f"{component.name} {match.version[:12]}")
        add_source_link(component, f"https://github.com/{match.repository}")
        if before:
            _rename_refs(sbom, {before: component.purl})


def _from_installed(
    sbom: Sbom, details: CompletionDetails, installed: InstalledPackages
) -> list[tuple[Component, list[str]]]:
    """Fill licences, suppliers and, for Maven, digests from installed copies.

    Returns the licences that are not SPDX: a registry may know the id, so
    they are only used if it does not answer.
    """
    unclear: list[tuple[Component, list[str]]] = []
    for component in sbom.components:
        parsed = parse_purl(component.purl) if component.purl else None
        if parsed is None or parsed.type not in INSTALLED_TYPES:
            continue
        if component.licenses and has_supplier(component) and (component.hashes or parsed.type != "maven"):
            continue
        version = parsed.version or component.version
        found = installed.facts(parsed.type, parsed.namespace, parsed.name, version) if version else None
        if found is None:
            continue
        facts, licenses = found
        waiting = bool(licenses) and not component.licenses
        if waiting:
            unclear.append((component, licenses))
        details.from_installed += _apply_facts(component, facts) or waiting
    return unclear


# ------------------------------------------------------------------ registries


#: Where the files of Jenkins plugins are.
_JENKINS = "https://repo.jenkins-ci.org/releases"


def _name_jenkins_plugins(sbom: Sbom, client: Any, sources: PackageSources) -> None:
    """Give plugins their Maven group: Jenkins knows them by their short name, vulnerability databases by both."""
    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError

    plugins = [c for c in sbom.components if (c.purl or "").endswith("type=hpi") and SOURCE_PROPERTY in c.properties]
    if not plugins:
        return
    renamed: dict[str, str] = {}

    def ask(plugin: Component) -> None:
        if sources.withheld_component(plugin):
            return
        try:
            answer = http.fetch(f"https://plugins.jenkins.io/api/plugin/{plugin.name}").value
        except RegistryUnreachableError:
            return
        group = str(answer.get("gav") or "").split(":")[0] if isinstance(answer, dict) else ""
        if re.fullmatch(r"[\w.-]+", group) and group != plugin.group and plugin.purl:
            purl = PackageURL.from_string(plugin.purl)._replace(namespace=group).to_string()
            renamed[plugin.bom_ref or plugin.purl] = purl
            plugin.group, plugin.purl, plugin.bom_ref = group, purl, purl

    with RegistryClient(client) as http, ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(ask, plugins))
    for node in sbom.dependencies:
        node.ref = renamed.get(node.ref, node.ref)
        node.depends_on = [renamed.get(r, r) for r in node.depends_on]


def _from_registries(
    sbom: Sbom,
    details: CompletionDetails,
    client: Any,
    cache: LookupCache | None,
    sources: PackageSources,
    answers: dict[str, Answer],
) -> None:
    """Ask registries for what is still missing, one lookup per package, in parallel."""
    from sbombox_core.enrich.registries import REGISTRY_TYPES, facts_from_address

    todo: list[tuple[Component, Any, set[str]]] = []
    for component in sbom.components:
        parsed = parse_purl(component.purl) if component.purl else None
        if parsed is None or parsed.type not in REGISTRY_TYPES or not (parsed.version or component.version):
            continue
        if parsed.type == "generic" and not {"download_url", "vcs_url"} & set(parsed.qualifiers or {}):
            continue  # nobody to ask
        needs = set()
        if not component.licenses:
            needs.add("license")
        if component.supplier is None or not component.supplier.name:
            needs.add("supplier")
        if not component.hashes:
            needs.add("hash")
        if not needs:
            continue
        name = parsed.name.split("/")[0] if parsed.type == "cocoapods" else parsed.name
        version = parsed.version or component.version
        source = sources.withheld(
            parsed.type, parsed.namespace, name, version, purl=component.purl, origins=purl_origins(component)
        )
        if source is None:
            todo.append((component, parsed, needs))
        else:
            details.withheld[source] = details.withheld.get(source, 0) + 1
            # The owner can still be read from the package's own address, without asking anyone.
            repository = sources.repository(parsed.type, parsed.namespace, name, version)
            _apply_facts(component, facts_from_address(parsed.type, parsed.namespace, name, repository))
    if not todo:
        return

    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError, host_limit
    from sbombox_core.enrich.registries import first_host, lookup, prefetch

    def central_first(parsed: Any) -> bool:
        return sources.central_first(parsed.type, parsed.namespace, parsed.name)

    lock = threading.Lock()
    failure: list[str] = []
    others = sources.public_maven_repositories()

    def fetch(item: tuple[Component, Any, set[str]]) -> None:
        component, parsed, needs = item
        if http.stopped:
            return
        name = parsed.name
        if parsed.type == "cocoapods":
            name = name.split("/")[0]
        version = parsed.version or component.version or ""
        try:
            facts = lookup(
                parsed.type, parsed.namespace, name, version, http, needs, cache, central_first=central_first(parsed),
                feeds=sources.nuget_feeds(name, component.purl) if parsed.type == "nuget" else [*others, *([_JENKINS] if parsed.qualifiers.get("type") == "hpi" else [])] if parsed.type == "maven" else (),
                qualifiers=parsed.qualifiers if isinstance(parsed.qualifiers, dict) else None,
            )  # fmt: skip
        except RegistryUnreachableError as exc:
            with lock:
                failure.append(f"registry unreachable: {exc}")
            return
        with lock:
            details.from_cache += facts.cached
            if parsed.type == "npm" and _another_archive(component, facts):
                details.mismatched.append(f"{component.name} {version}")
            else:
                details.from_registry += _apply_facts(component, facts)

    # One pool per ecosystem, so packages waiting for one registry do not hold up another's.
    by_type: dict[str, list[tuple[Component, Any, set[str]]]] = {}
    for item in todo:
        by_type.setdefault(item[1].type, []).append(item)
    with RegistryClient(client) as http, ThreadPoolExecutor(max_workers=len(by_type)) as ecosystems:
        http.known.update(answers)
        try:
            prefetch(
                [
                    (p.type, p.namespace, p.name, p.version or c.version or "", needs)
                    for c, p, needs in todo
                    if not central_first(p)
                ],
                http,
                cache,
            )
        except RegistryUnreachableError as exc:
            failure.append(f"registry unreachable: {exc}")

        def fetch_all(purl_type: str) -> None:
            with ThreadPoolExecutor(max_workers=host_limit(first_host(purl_type))) as pool:
                list(pool.map(fetch, by_type[purl_type]))

        list(ecosystems.map(fetch_all, by_type))
        if http.unreachable_hosts and not http.answered_hosts:
            details.registry_error = details.registry_error or next(iter(failure), None)
        else:
            _note_unreachable(details, http)
    details.throttled = sorted({*details.throttled, *http.skipped_hosts})
    details.slowed = sorted({*details.slowed, *http.slowed_hosts} - set(details.throttled))


def _note_unreachable(details: CompletionDetails, http: RegistryClient) -> None:
    details.unreachable = sorted({*details.unreachable, *http.unreachable_hosts})


def _another_archive(component: Component, facts: Any) -> bool:
    """Whether the registry's archive differs from the one used: a package of the same name, not this one.

    Only for npm, where a version has one archive. A gem or a Python release has
    several (see :func:`sbombox_core.generate.python._from_pypi` for those).
    """
    if not facts.hash:
        return False
    algorithm, digest = facts.hash
    known = {h.content.lower() for h in component.hashes if h.alg == algorithm}
    return bool(known) and digest.lower() not in known


def _apply_facts(component: Component, facts: Any) -> bool:
    changed = False
    if not component.licenses and facts.licenses:
        component.licenses = _license_choices(facts.licenses, facts.license_url)
        changed = True
    if fill_supplier(component, facts.supplier, facts.supplier_source, facts.supplier_url):
        changed = True
    if not component.author and facts.authors:
        component.author = ", ".join(facts.authors)[:200]
        changed = True
    if not component.publisher and facts.publisher:
        component.publisher = facts.publisher
        changed = True
    if not component.hashes and facts.hash:
        component.hashes = [Hash(alg=facts.hash[0], content=facts.hash[1])]
        changed = True
    if add_source_link(component, facts.source_repo):
        changed = True
    return changed


# ------------------------------------------------------------------ helpers


def _purl_type(component: Component) -> str | None:
    parsed = parse_purl(component.purl) if component.purl else None
    return parsed.type if parsed is not None else None


def _purl_namespace(component: Component) -> str:
    parsed = parse_purl(component.purl) if component.purl else None
    return (parsed.namespace or "").lower() if parsed is not None else ""
