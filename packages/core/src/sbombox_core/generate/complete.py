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
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any

from packageurl import PackageURL

from packaging.version import InvalidVersion, Version

from sbombox_core.generate.development import DEVELOPMENT, development_packages, python_listings
from sbombox_core.generate.installed import INSTALLED_TYPES, InstalledPackages, JavaCopies, _nuspec
from sbombox_core.generate.lockfiles import (
    MAX_MANIFEST_BYTES,
    TEST_FOLDERS,
    LockedPackage,
    Lockfile,
    _gem_version,
    _split_name,
    manifest_root,
    npm_manifests,
    npm_members,
    package_key,
    read_lockfiles,
)
from sbombox_core.generate.native import is_native
from sbombox_core.generate.python import _read_text, canonical_name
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
    from sbombox_core.enrich.registries import PackageFacts
    from sbombox_core.generate.ahead import LookupsAhead
    from sbombox_core.generate.formats.listing import Listing
    from sbombox_core.generate.java import JavaProject
    from sbombox_core.model.sbom import Sbom

__all__ = ["CompletionDetails", "complete_sbom", "state_licenses"]

_log = logging.getLogger(__name__)

#: The version Yarn gives a workspace member.
_USE_LOCAL = "0.0.0-use.local"
#: Lockfiles that SBOMBox itself follows to tell what ships: generators list development packages of some
#: of them, leave out packages that ship from others, or cannot read a newer format.
FOLLOWED = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock")
#: A lockfile in a hidden folder such as ``.github`` or ``.ci`` is of the tools for the project's builds and releases.
_TOOLS = re.compile(r"/\.[^/]+/.+|(?:/.+)?/gradle/wrapper/gradle-wrapper\.jar|/.+/\.mvn/wrapper/.+")
#: Package types of programming languages, not of images or systems.
_LANGUAGES = {"npm", "pypi", "gem", "cargo", "composer", "golang", "hex", "maven", "nuget", "pub"}
#: Package types whose registries know nothing of a package without its version, such as an unversioned ``gradle-wrapper.jar``.
_ASKED_BY_VERSION = {"npm", "pypi", "gem", "cargo", "maven", "nuget"}
_ARCHIVES = (".jar", ".war", ".ear", ".aar", ".hpi", ".dll", ".exe", ".deps.json", ".nupkg")
_POM_READERS = 32
#: Times a Java project is read, as every POM can name more that may be looked up.
_MAX_READINGS = 8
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
    #: The build tools that were asked for their packages, and for those that gave no answer, why.
    asked: list[str] = field(default_factory=list)
    not_asked: list[str] = field(default_factory=list)
    #: Java packages whose own needs are not known, as nothing may be looked up and there is no copy here.
    not_here: int = 0
    #: Of ``added``, those.
    from_build_files: int = 0
    #: ``"name version"`` of those whose version was picked from a range.
    from_ranges: list[str] = field(default_factory=list)
    #: Packages whose licence the user stated, and ``"name version"`` of those without one.
    stated_licenses: int = 0
    without_license: list[str] = field(default_factory=list)
    #: Dependencies in its build files that could not be read, or have no version.
    unread: int = 0
    #: SDKs of .NET projects without a lockfile that can bring packages which are not listed.
    other_sdks: list[str] = field(default_factory=list)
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
    #: Purl type -> how many packages were added because those of a project without a lockfile bring them.
    followed: dict[str, int] = field(default_factory=dict)
    #: Ecosystems with packages whose own dependencies could not be asked for: private, from Git or without a version.
    unfollowed: set[str] = field(default_factory=set)
    #: Hosts that did not answer every lookup, when others did.
    unreachable: list[str] = field(default_factory=list)
    slowed: list[str] = field(default_factory=list)
    #: Hosts that limited or blocked us, whose public copy was asked instead.
    copied: list[str] = field(default_factory=list)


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
    ahead: LookupsAhead | None = None,
    meanwhile: Callable[[], object] = lambda: None,
) -> CompletionDetails:
    """Complete ``sbom`` in place; see the module docstring for what is filled.

    ``client`` (an ``httpx.Client``), ``cache`` and ``sources`` are only used with
    ``registry``. ``files`` and ``sources`` are read from the project if ``None``.
    Without ``facts``, registries are asked which packages there are, but not for licences, suppliers and hashes.
    A version range means the newest release ``as_of`` then. ``development`` holds packages of which those not
    in ``sbom`` are added as not part of the software. ``ahead`` holds lookups made
    already, and ``meanwhile`` is called once the packages are known, while others are made.
    """
    root_path = Path(project_path).resolve()
    files = files or ProjectFiles(root_path)
    details = CompletionDetails()
    files.located = lockfiles_of_packages(sbom)
    details.dropped_files = _drop_file_components(sbom)
    details.dropped_files += _drop_local_workflows(sbom)
    _name_npm_members(sbom, files)
    _name_gems(sbom, files)
    details.merged_duplicates = _merge_duplicates(sbom)
    _name_after_purls(sbom)
    _settle_members(sbom, files)
    _version_members(sbom, files)
    known = [e for e in ecosystems if e != "generic"]
    native = is_native(root_path)
    _fix_root(sbom, root_path, [*known, "c/c++"] if native else known, details)

    if registry:
        sources = sources or PackageSources(files)
        _ask_what_dart_packages_need(files, details, client, cache, sources)
    _name_hex_packages(sbom, files)
    _name_swift_packages(sbom, files)
    files.only_development = development_packages(files)
    drop_development(sbom, files, files.located)
    _add_missing(sbom, known, files, details)
    _state_commits(sbom, files)
    resolved: list[Lockfile] = []
    answers: dict[str, Answer] = {}
    from sbombox_core.generate.java import ant_poms

    if "maven" in known or files.named(*JVM_BUILDS) or files.eclipse or ant_poms(files.root):
        resolved += _resolve_java(sbom, files, details, client, cache, sources if registry else None, answers, as_of)
    if registry and sources is not None and "nuget" in known:
        resolved += _resolve_dotnet(sbom, files, details, client, cache, sources, answers, as_of)

    if "maven" in known and not any(lock.type == "maven" for lock in resolved):
        _drop_java_tests(sbom, files)

    # Licences a lockfile spells in a way SPDX does not know. A registry may have
    # the SPDX id, so it is asked first.
    unclear: list[tuple[Component, LockedPackage]] = []
    locks = [*read_lockfiles(root_path, known), *resolved]
    dart = {lock.path: lock for lock in files.locks if lock.type == "pub"}
    locks = [dart.get(lock.path, lock) for lock in locks]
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
    _drop_the_project(sbom, files, details, native)
    _merge_looked_for(sbom)
    if registry:
        sources = sources or PackageSources(files)
        know_public_packages(sbom, sources, client, details)
        _choose_versions(sbom, files, details, client, cache, sources, as_of)
        _follow(sbom, files, details, client, cache, sources, as_of)
        _compare_copies(sbom, files, details, client, cache, sources)

    if files.located:
        _fill_from_own_lockfiles(sbom, files, details)
        _correct_links(sbom, files, details)

    unclear_installed = _from_installed(sbom, details, InstalledPackages(files))

    if registry and sources is not None:
        _name_jenkins_plugins(sbom, client, sources)
    with ThreadPoolExecutor(1) as beside:
        done = beside.submit(meanwhile)
        if registry and facts:
            _from_registries(sbom, details, client, cache, sources or PackageSources(files), answers, ahead)
        done.result()
    for component, package in unclear:
        if _fill_from_lock(component, package):
            details.from_lockfile += 1
    for component, licenses in unclear_installed:
        if not component.licenses:
            component.licenses = _license_choices(licenses)

    _merge_same(sbom)
    _drop_stray_links(sbom)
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
        # "./" is the checked-out repository, "$/" the one the workflow is in.
        if c.name.startswith(("./", "$/")) and (c.purl is None or c.purl.startswith("pkg:github/"))
        or (c.purl or "").startswith(("pkg:github/.", "pkg:github/%24/", "pkg:github/$/"))
    }
    sbom.components = [c for c in sbom.components if c.bom_ref not in own or c.bom_ref is None]
    sbom.dependencies = [d for d in sbom.dependencies if d.ref not in own]
    for dependency in sbom.dependencies:
        dependency.depends_on = [r for r in dependency.depends_on if r not in own]
    for component in sbom.components:
        if (component.purl or "").startswith("pkg:github/") and "/.github/" in "".join(component.properties.values()):
            component.scope = component.scope or "optional"
    return len(own)


def _name_gems(sbom: Sbom, files: ProjectFiles) -> None:
    """Give gems the version RubyGems knows them by, and tell the project's own from the rest.

    A ``Gemfile.lock`` has ``nokogiri (1.16.0-x86_64-linux)`` for each platform a gem is
    built for: they are one release. A gem of which only the ``.gemspec`` was found is one the project has the code of.
    """
    own: set[str] = set()
    for component in sbom.components:
        purl = parse_purl(component.purl) if component.purl and component.purl.startswith("pkg:gem/") else None
        if purl is None:
            continue
        if component.version in (None, "", "UNKNOWN"):
            if any(p.endswith(".gemspec") for p in files.located.get(component.purl or "", ())):
                own.add(package_key("gem", None, purl.name))
            continue
        bare = _gem_version(component.version or "")
        if bare != component.version:
            before, component.version = component.purl or "", bare
            component.purl = purl._replace(version=bare).to_string()
            files.located.setdefault(component.purl, set()).update(files.located.get(before, ()))
    if own:
        files.own_gems |= own
        versioned = {_component_key(c, "") for c in sbom.components if c.purl and c.version not in (None, "", "UNKNOWN")}
        sbom.components = [
            c for c in sbom.components
            if c.version not in (None, "", "UNKNOWN") or not (c.purl or "").startswith("pkg:gem/") or _component_key(c, "") not in own & versioned
        ]  # fmt: skip


def _merge_duplicates(sbom: Sbom) -> int:
    """Keep one component per purl (syft lists Conan packages once per file that names them)."""
    chosen: dict[str, Component] = {}
    for component in sbom.components:  # not the first: their order changes from run to run
        if component.purl:
            best = chosen.setdefault(component.purl, component)
            if (component.bom_ref != component.purl, component.bom_ref or "") < (best.bom_ref != best.purl, best.bom_ref or ""):
                chosen[component.purl] = component
    located = lockfiles_of_packages(sbom)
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
        if component.scope is None:  # a build tool in one place, part of the software in another
            original.scope = None
        original.properties = {
            **{k: v for k, v in original.properties.items() if not _LOCATION.fullmatch(k)},
            **{f"syft:location:{i}:path": path for i, path in enumerate(sorted(located.get(component.purl or "", ())))},
        }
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


def _settle_members(sbom: Sbom, files: ProjectFiles) -> None:
    """List every member of a Yarn workspace, as npm does for its own.

    Syft leaves out those it takes for development packages. That can be wrong,
    as applications that are bundled name what they contain there, and where
    members need each other in a circle it is other ones in each run.
    """
    present = {c.purl for c in sbom.components}
    # Other generators list no member, and then none is added.
    seen = {path for c in sbom.components if c.version == _USE_LOCAL for path in files.located.get(c.purl or "", ())}
    for lock in files.locks:
        path = f"/{lock.path.relative_to(files.root).as_posix()}"
        if lock.path.name != "yarn.lock" or path not in seen:
            continue
        first, *others = npm_manifests(lock.path.parent)
        members = {m.get("name") for m in others} - {first.get("name")}
        for package in lock.packages:
            purl = PackageURL("npm", package.namespace or None, package.name, _USE_LOCAL).to_string()
            if not package.local or purl in present or "/".join(filter(None, (package.namespace, package.name))) not in members:
                continue
            present.add(purl)
            sbom.components.append(
                Component(
                    type=ComponentType.LIBRARY, name=package.name, group=package.namespace or None, version=_USE_LOCAL,
                    purl=purl, bom_ref=purl, properties={SOURCE_PROPERTY: path.lstrip("/")},
                )
            )  # fmt: skip
            files.located.setdefault(purl, set()).add(path)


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


def _name_npm_members(sbom: Sbom, files: ProjectFiles) -> None:
    """Give npm workspace members one name and version: syft lists the link to one and its folder as two packages."""
    members = {
        f"/{path.relative_to(files.root).as_posix()}": found
        for path in files.named("package-lock.json", "npm-shrinkwrap.json") if (found := npm_members(path))
    }  # fmt: skip
    if not members:
        return
    renamed: dict[str, str] = {}
    for component in sbom.components:
        parsed = parse_purl(component.purl or "")
        if parsed is None or parsed.type != "npm":
            continue
        paths = {v for k, v in component.properties.items() if _LOCATION.fullmatch(k)}
        named = f"{parsed.namespace}/{parsed.name}" if parsed.namespace else parsed.name, parsed.version or None
        real = {members.get(path, {}).get(named) for path in paths}
        if len(real) != 1 or (member := real.pop()) is None or member == named:
            continue
        namespace, _, component.name = member[0].rpartition("/")
        component.group, component.version, component.cpe = namespace or None, member[1], None
        component.purl = PackageURL("npm", namespace or None, component.name, member[1]).to_string()
        if component.bom_ref:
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


def _merge_same(sbom: Sbom) -> None:
    """List a package once that two files, or two copies in one tree, gave the same purl. References have to be unique."""
    first: dict[str, Component] = {}
    kept: list[Component] = []
    renamed: dict[str, str] = {}
    for component in sbom.components:
        same = first.setdefault(component.purl, component) if component.purl else component
        if same is component or component.components:
            kept.append(component)
            continue
        same.hashes = same.hashes or component.hashes
        same.licenses = same.licenses or component.licenses
        same.supplier = same.supplier or component.supplier
        same.cpe = same.cpe or component.cpe
        same.properties = {**component.properties, **same.properties}
        if "required" in (same.scope, component.scope) or None in (same.scope, component.scope):  # one of them ships
            same.scope = "required" if "required" in (same.scope, component.scope) else None
        same.bom_ref = same.bom_ref or component.bom_ref
        if component.bom_ref and same.bom_ref and component.bom_ref != same.bom_ref:
            renamed[component.bom_ref] = same.bom_ref
    sbom.components = kept
    _rename_refs(sbom, renamed)


def _drop_stray_links(sbom: Sbom) -> None:
    """Remove links from and to what is not in the SBOM any more, such as a copy inside a package that was left out."""
    root = sbom.metadata.component
    if root is not None and not root.bom_ref:
        return  # which of the refs is the project is not known
    known: set[str | None] = set()
    waiting = [*sbom.components, *([root] if root is not None else [])]
    while waiting:
        component = waiting.pop()
        known.add(component.bom_ref or component.purl)
        waiting += component.components
    if root is None:  # it can still have an entry
        known |= {d.ref for d in sbom.dependencies} - {r for d in sbom.dependencies for r in d.depends_on}
    sbom.dependencies = [d for d in sbom.dependencies if d.ref in known]
    for dependency in sbom.dependencies:
        dependency.depends_on = [r for r in dependency.depends_on if r in known]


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

    if root.purl and not root.version:
        # A generator that knows the root's purl has already told it apart from its
        # packages: a dependency of the same name must not lend it a version.
        return

    # The project's own package, listed as a component: fold it into the root.
    names = {root.name.lower()}
    if root.group:
        names.add(f"{root.group}/{root.name}".lower())
    own = [
        c
        for c in sbom.components
        if names & _component_names(c)
        and (not root.version or not c.version or _same_release(c.version, root.version))
        and c.type != ComponentType.FILE
        and (root.group is None or _purl_namespace(c) in ("", root.group.lower()))
    ]
    own = [c for c in own if _is_project_package(c, ecosystems)]
    # A project of two languages is a package of each, in the same version.
    if not own or len(own) > 1 and not (root.version and all(c.version for c in own) and len({_purl_type(c) for c in own}) == len(own)):
        return
    sbom.components = [c for c in sbom.components if not any(c is o for o in own)]
    root.version = root.version or own[0].version
    root.licenses = root.licenses or next((c.licenses for c in own if c.licenses), [])
    refs = [c.bom_ref for c in own if c.bom_ref]
    if refs:
        root.bom_ref = root.bom_ref or refs[0]
        _rename_refs(sbom, {ref: root.bom_ref for ref in refs if ref != root.bom_ref})


def _same_release(a: str, b: str) -> bool:
    """Whether two spellings are one version: Python makes ``2.3.0.dev0`` of ``2.3.0.dev``."""
    if a == b:
        return True
    try:
        return Version(a) == Version(b)
    except InvalidVersion:
        return False


#: A package's own description, at the top of the project it is of. LuaRocks authors keep one for each release.
_DESCRIBES_ITSELF = re.compile(r"/(?:(?:rockspecs?/)?[^/]+\.rockspec|DESCRIPTION|ebin/[^/]+\.app|[^/]+\.opam)")


def _drop_the_project(sbom: Sbom, files: ProjectFiles, details: CompletionDetails, native: bool) -> None:
    """Take out what is the project itself: Syft lists what a ``DESCRIPTION``, rockspec or ``.app`` file describes as a package."""
    root = sbom.metadata.component
    if root is None:
        return
    own: list[Component] = []
    for component in sbom.components:
        purl = parse_purl(component.purl) if component.purl else None
        if purl is None:
            continue
        places = files.located.get(component.purl or "", ())
        if places and all(map(_DESCRIBES_ITSELF.fullmatch, places)):
            stems = {Path(p).stem for p in places}
            if _component_key(component, "") in files.own_formats or stems == {purl.name}:
                own.append(component)
        elif purl.type == "generic" and native and not component.version and component.name.lower() == (root.name or "").lower():
            own.append(component)  # one part of a C library that looks for the library
    if not own:
        return
    sbom.components = [c for c in sbom.components if not any(c is o for o in own)]
    root.bom_ref = root.bom_ref or "root"
    _rename_refs(sbom, {c.bom_ref: root.bom_ref for c in own if c.bom_ref})
    names = {c.name for c in own if not (c.purl or "").startswith("pkg:generic/")}
    if len(names) == 1 and details.root and details.root.endswith("(from the directory name)"):
        root.name = names.pop()
        versions = {c.version for c in own} - {None, "", "UNKNOWN"}
        root.version = versions.pop() if len(versions) == 1 else None
        root.licenses = root.licenses or own[0].licenses
        place = min(p for c in own for p in files.located[c.purl or ""]).lstrip("/")
        details.root = f"{root.name}{' ' + root.version if root.version else ''} (from {place})"


def _drop_java_tests(sbom: Sbom, files: ProjectFiles) -> None:
    """Take out what Syft read in a ``pom.xml`` that only tests use, when the build itself could not be followed.

    That needs lookups. Which packages the project asks for itself, and what for, is in its own files.
    """
    from sbombox_core.generate.java import java_projects, read_java_project
    from sbombox_core.generate.poms import PomReader

    if _build_tool_ran(sbom, "maven"):
        return
    listed = [
        c for c in sbom.components
        if _purl_type(c) == "maven" and (places := files.located.get(c.purl or "")) and all(p.endswith("/pom.xml") for p in places)
    ]  # fmt: skip
    if not listed:
        return
    here = JavaCopies(files.root)
    reader = PomReader(may_ask=lambda *_: False, installed=here.pom, told_catalog=here.catalog, downloaded=here.versions)
    shipped: set[tuple[str, str]] = set()
    tests: set[tuple[str, str]] = set()
    for folder in java_projects(files):
        project = read_java_project(files if folder == files.root else ProjectFiles(folder), reader)
        for module in project.modules if project is not None else []:
            tests |= {d.key[:2] for d in module.development} | {d.key[:2] for d in module.dependencies if d.scope == "test"}
            shipped |= {d.key[:2] for d in module.dependencies if d.scope != "test"}
    gone: set[str | None] = set()
    for component in listed:
        purl = parse_purl(component.purl or "")
        if purl is None or (purl.namespace or "", purl.name) not in tests - shipped:
            continue
        if files.include_dev:
            component.scope = "excluded"
            component.properties[DEVELOPMENT] = "true"
        else:
            gone.add(component.bom_ref)
            files.declared_development.add(_component_key(component, "") or "")
    sbom.components = [c for c in sbom.components if c.bom_ref is None or c.bom_ref not in gone]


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

    own = {p.key for p in lock.packages if p.local}  # a release of the same name is another package
    matched: dict[int, Component] = {}
    for package in lock.packages:
        candidates = by_key.get(package.key, [])
        exact = [c for c in candidates if _same_version(c.version, package.version)]
        loose = candidates[0] if len(candidates) == 1 and not candidates[0].version and (package.local or package.key not in own) else None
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
        for name, version in package.requires if package.needs is None else package.needs:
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


def drop_development(sbom: Sbom, files: ProjectFiles, located: dict[str, set[str]], names: tuple[str, ...] = FOLLOWED) -> None:
    """Remove packages that only development needs: those of ``files.only_development``, and of JavaScript projects.

    Most of their lockfiles do not mark them. Syft lists those of pnpm, and for
    Yarn and Bun other ones in each run. ``names`` has the lockfiles to do this
    for. Only packages found in nothing but such lockfiles are removed. Generators
    other than Syft do not say where they found a package, so that is looked up.
    """
    unplaced = {_locked_key(c) for c in sbom.components if c.purl and not located.get(c.purl)}
    listing = _lockfiles_listing(files, unplaced) if unplaced else {}
    in_tests: set[tuple[str, str | None]] = set()
    if not files.include_tests:  # Syft was told to leave their folders out, unless there is nothing else
        outside = {k: {p for p in paths if not any(map(TEST_FOLDERS.fullmatch, p.split("/")[1:-1]))} for k, paths in listing.items()}
        if any(outside.values()):
            in_tests = {k for k, paths in outside.items() if not paths}
            listing = {k: paths for k, paths in outside.items() if paths}
    marked = {f"/{path.relative_to(files.root).as_posix()}": packages for path, packages in files.only_development.items()}
    known: dict[str, tuple[set[tuple[str, str | None]], set[tuple[str, str | None]]]] = {}
    for lock in files.locks:
        if lock.path.name in names and lock.shipped is not None:
            listed, shipped = ({(p.key, p.version) for p in packages if not p.local} for packages in (lock.packages, lock.shipped))
            every, kept = known.setdefault(f"/{lock.path.relative_to(files.root).as_posix()}", (set(), set()))
            every |= listed  # a pnpm-lock.yaml can hold two
            kept |= shipped

    dropped = set()
    for component in sbom.components:
        key = _locked_key(component)
        paths = located.get(component.purl or "") or listing.get(key, set())
        ships = [p for p in paths if key not in marked.get(p, ()) and not (p in known and key in known[p][0] and key not in known[p][1])]
        if component.bom_ref and not ships and (paths or key in in_tests):
            dropped.add(component.bom_ref)
        elif ships and all(map(_TOOLS.match, ships)):
            component.scope = component.scope or "optional"  # what the project is only built or released with
    if dropped:
        sbom.components = [c for c in sbom.components if c.bom_ref not in dropped]
        sbom.dependencies = [d for d in sbom.dependencies if d.ref not in dropped]
        for dependency in sbom.dependencies:
            dependency.depends_on = [r for r in dependency.depends_on if r not in dropped]


def _lockfiles_listing(files: ProjectFiles, wanted: set[tuple[str, str | None]]) -> dict[tuple[str, str | None], set[str]]:
    """Which lockfiles and requirements files have each of the ``wanted`` packages, as ``/path/from/root``."""
    found: dict[tuple[str, str | None], set[str]] = {}
    listed = [(lock.path, {(p.key, p.version) for p in lock.packages if not p.local}) for lock in files.locks]
    for path, packages in [*listed, *python_listings(files).items(), *files.only_development.items()]:
        for key in packages & wanted:
            found.setdefault(key, set()).add(f"/{path.relative_to(files.root).as_posix()}")
    return found


def _locked_key(component: Component) -> tuple[str, str | None]:
    """The key and version of ``component`` as lockfiles have it: Python names can be written in more than one way."""
    if _purl_type(component) == "pypi":
        return package_key("pypi", None, canonical_name(component.name)), component.version
    return _component_key(component, "") or "", component.version


def _ask_what_dart_packages_need(
    files: ProjectFiles, details: CompletionDetails, client: Any, cache: LookupCache | None, sources: PackageSources
) -> None:
    """Give the packages of each ``pubspec.lock`` what they require, which only pub.dev and an installation say."""
    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError
    from sbombox_core.generate.versions import dart_requirements

    locks = [lock for lock in files.locks if lock.type == "pub" and not lock.graph]
    wanted = {
        (p.name, p.version) for lock in locks for p in lock.packages
        if p.version and p.unread and sources.withheld("pub", None, p.name, p.version, origins=p.origins) is None
    }  # fmt: skip
    if not wanted:
        return
    with RegistryClient(client) as http, ThreadPoolExecutor(max_workers=_POM_READERS) as pool:
        try:
            found = dict(zip(wanted, pool.map(lambda p: dart_requirements(p[0], p[1], http, cache), wanted), strict=True))
        except RegistryUnreachableError as exc:
            details.registry_error = details.registry_error or f"registry unreachable: {exc}"
            return
        _note_hosts(details, http)
    for lock in locks:
        for package in lock.packages:
            if package.unread and (needs := found.get((package.name, package.version or ""))) is not None:
                package.requires, package.unread = [(name, None) for name in needs], False
        lock.graph = not any(p.unread for p in lock.packages)


def _add_missing(sbom: Sbom, ecosystems: list[str], files: ProjectFiles, details: CompletionDetails) -> None:
    """Add packages a release contains that the generator left out.

    Syft takes what a Yarn or Bun workspace member requires for a development
    dependency, and reads only the first part of a newer ``pnpm-lock.yaml``.
    ``npm sbom`` leaves out packages that ``npm ls`` lists. Only lockfiles of
    the ecosystems found are used, and those the generator found a package in.
    """
    seen = {path for paths in files.located.values() for path in paths}
    present = {(_component_key(c, ""), _bare(c.version)): c.purl for c in sbom.components if c.purl}
    for lock in files.locks:
        path = f"/{lock.path.relative_to(files.root).as_posix()}"
        own = lock.path.parent == files.root and lock.type in ecosystems
        read = own or path in seen or (lock.path.name in FOLLOWED and "npm" in ecosystems and _in_product(lock.path, files))
        if not read or lock.path.name not in (*FOLLOWED, "go.mod"):
            continue
        excluded = _excluded_modules(lock.path) if lock.path.name == "go.mod" else None
        for package in (lock.shipped if excluded is None else lock.packages) or ():
            key = (package.key, _bare(package.version))
            if excluded is not None and "/".join(filter(None, (package.namespace, package.name))) not in excluded:
                continue
            if package.local or not package.version or (excluded is not None and package.origins):
                continue
            if key in present:
                if path in seen and lock.path.name == "yarn.lock":  # Syft names other ones of several in each run
                    files.located.setdefault(present[key], set()).add(path)
                continue
            purl = PackageURL(package.type, package.namespace or None, package.name, package.version).to_string()
            present[key] = purl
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


def _name_hex_packages(sbom: Sbom, files: ProjectFiles) -> None:
    """Name Hex packages as hex.pm does. The generator takes the name of the application in them: ``hpack`` for ``hpack_erl``."""
    names = {(p.alias.lower(), p.version): p.name for lock in files.locks if lock.type == "hex" for p in lock.packages if p.alias}
    for component in sbom.components if names else ():
        if (component.purl or "").startswith("pkg:hex/") and (name := names.get((component.name.lower(), component.version))):
            before, component.name = component.purl or "", name
            component.purl = PackageURL.from_string(before)._replace(name=name).to_string()
            if before in files.located:
                files.located.setdefault(component.purl, set()).update(files.located[before])


def _name_swift_packages(sbom: Sbom, files: ProjectFiles) -> None:
    """Write Swift packages as their address does. The generator writes ``Sparkle`` in lower case, and advisories go by the case."""
    names = {f"{p.namespace}/{p.name}".lower(): p for lock in files.locks if lock.type == "swift" for p in lock.packages if p.namespace}
    for component in sbom.components if names else ():
        if not (component.purl or "").startswith("pkg:swift/"):
            continue
        before = component.purl or ""
        purl = PackageURL.from_string(before)
        # Syft adds the product's name to those of the first version of Package.resolved.
        package = names.get(f"{purl.namespace}/{purl.name}".lower()) or names.get((purl.namespace or "").lower())
        if package is not None and (package.namespace, package.name) != (purl.namespace, purl.name):
            component.name = package.name if component.name.lower() == purl.name.lower() else component.name
            component.purl = purl._replace(namespace=package.namespace, name=package.name).to_string()
            if before in files.located:
                files.located.setdefault(component.purl, set()).update(files.located[before])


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
    """The modules Syft leaves out though they are used: before 1.58, those of which ``go.mod`` excludes a version."""
    text = _read_text(path, MAX_MANIFEST_BYTES) or ""
    lines = [*re.findall(r"^exclude\s+([^\s(]+)\s+v", text, re.M)]
    for block in re.findall(r"^exclude\s*\((.*?)^\)", text, re.M | re.S):
        lines += re.findall(r"^\s*([^\s/]\S*)\s+v", block, re.M)
    # A module that stands in for another, in a version of its own next to the one required. Syft keeps one of the two.
    swapped = re.findall(r"^\s*(?:replace\s+)?([^\s()]+)(?:\s+v\S+)?\s+=>\s+([^\s./]\S*)\s+v", text, re.M)
    lines += {new for _, new in swapped} - {old for old, _ in swapped}
    return set(lines)


def _in_product(path: Path, files: ProjectFiles) -> bool:
    return files.include_tests or not any(map(TEST_FOLDERS.fullmatch, path.relative_to(files.root).parts[:-1]))


def _left_out(sbom: Sbom, files: ProjectFiles) -> int:
    """How many packages lockfiles have only for development, of those that say which."""
    listed = {_locked_key(c) for c in sbom.components if c.purl}
    found: set[tuple[str, str | None]] = set()

    for lock in files.locks:
        if lock.shipped is not None and _in_product(lock.path, files):
            shipped = {(p.key, p.version) for p in lock.shipped}
            found |= {(p.key, p.version) for p in lock.packages if not p.local} - shipped
    for path, packages in files.only_development.items():
        if _in_product(path, files):
            found |= packages
    return len(found - listed) + len({key for key in files.declared_development if key not in {k for k, _ in listed | found}})


def locked_to_ship(files: ProjectFiles) -> bool:
    """Whether a lockfile lists packages that are not known to be for development only."""
    only_development = files.only_development or development_packages(files)
    for lock in files.locks:
        if _in_product(lock.path, files):
            packages = lock.packages if lock.shipped is None else lock.shipped
            if {(p.key, p.version) for p in packages if not p.local} - only_development.get(lock.path, set()):
                return True
    return False


def _add_development(sbom: Sbom, files: ProjectFiles, development: Sequence[Component], details: CompletionDetails) -> None:
    present = {(key, _bare(c.version)) for c in sbom.components if c.purl and (key := _component_key(c, ""))}
    declared = [
        Component(name=name, group=group, version=version, purl=PackageURL("maven", group, name, version).to_string())
        for group, name, version in sorted(files.development)
    ]
    # Those of lockfiles in which the generator lists only what is shipped.
    unlisted = [
        Component(name=key.rpartition("/")[2], version=version, purl=PackageURL("pypi", None, key.rpartition("/")[2], version).to_string())
        for path, packages in files.only_development.items() if files.include_dev and _in_product(path, files)
        for key, version in sorted(packages, key=str) if version and key.startswith("pypi:")
    ]  # fmt: skip
    for component in [*declared, *development, *unlisted]:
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
        component.properties[DEVELOPMENT] = "true"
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
                _note_hosts(details, http)
                return [found]
            except RegistryUnreachableError as exc:
                details.registry_error = details.registry_error or f"registry unreachable: {exc}"
    return [declared(project, include_dev=files.include_dev)]


def read_format_files(files: ProjectFiles) -> tuple[list[Listing], set[str]]:
    """What the files in :mod:`sbombox_core.generate.formats` list, which can be read before the generator is ready."""
    from sbombox_core.generate.formats import read_files

    npm: dict[str, set[str]] = {}
    for package in (p for lock in files.locks if lock.type == "npm" for p in lock.packages if p.version and not p.local):
        npm.setdefault(f"{package.namespace}/{package.name}" if package.namespace else package.name, set()).add(package.version or "")
    return read_files(files.root, include_tests=files.include_tests, npm=npm)


def _add_formats(sbom: Sbom, files: ProjectFiles, details: CompletionDetails, more: Sequence[Listing] = ()) -> None:
    """Add what the files in :mod:`sbombox_core.generate.formats` list, and what they say about packages already there."""
    from sbombox_core.generate.formats import key_of, read_project

    root = sbom.metadata.component
    read = files.formats_read if files.formats_read is not None else read_format_files(files)
    files.formats_read = None  # what it holds is changed from here on
    listings, files.own_formats = read_project(files.root, more=more, read=read)
    if not listings:
        return
    present: dict[str, dict[str | None, Component]] = {}
    for component in sbom.components:
        if component.purl and parse_purl(component.purl) is not None:
            present.setdefault(key_of(component), {}).setdefault(_bare(component.version), component)
    # A release somewhere in the project says more than a range elsewhere.
    known = {key_of(c) for listing in listings for c in listing.components if c.version}
    nodes = {d.ref: d for d in sbom.dependencies}
    #: Asked for in a manifest for development alone, by a generator that does not say so.
    only_development: dict[str, str] = {}
    shipped = {p.key for lock in files.locks for p in lock.packages}
    for listing in sorted(listings, key=lambda x: x.fallback):
        path = listing.path.relative_to(files.root).as_posix()
        refs: dict[str, str] = {}
        for asked, extras in listing.extras.items():
            files.extras.setdefault(asked, set()).update(extras)
        if listing.path.parent == files.root and listing.path.name in _NAMES_PYTHON and _in_lockfile_above(sbom, files, listing):
            continue  # what it asks for is listed already, in the versions of the workspace's uv.lock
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
            if component.scope == "required" and _TOOLS.match(f"/{path}") and _purl_type(component) in _LANGUAGES:
                component.scope = "optional"
            if DEVELOPMENT in component.properties:
                if not files.include_dev and same is None:
                    files.declared_development.add(key)
                    continue
                if not files.include_dev and not _placed(same):
                    only_development.setdefault(key, path)
                    continue
                component.scope = "excluded"
            else:
                shipped.add(key)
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
                if not _placed(same):
                    # cyclonedx-py and cdxgen do not say which file asks for a package, or in which range, in a way this knows.
                    same.properties[SOURCE_PROPERTY] = path
                    if not same.version and RANGE in component.properties:
                        same.properties[RANGE] = component.properties[RANGE]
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
    if gone := {key for key in only_development if key not in shipped}:
        files.declared_development |= gone
        refs_gone = {c.bom_ref for c in sbom.components if c.purl and key_of(c) in gone}
        sbom.components = [c for c in sbom.components if not (c.purl and key_of(c) in gone)]
        sbom.dependencies = [d for d in sbom.dependencies if d.ref not in refs_gone]
        for dependency in sbom.dependencies:
            dependency.depends_on = [r for r in dependency.depends_on if r not in refs_gone]


#: The files in which a Python project names what it needs.
_NAMES_PYTHON = ("pyproject.toml", "setup.py", "setup.cfg", "Pipfile")


def _in_lockfile_above(sbom: Sbom, files: ProjectFiles, listing: Listing) -> bool:
    """Whether the generator read what ``listing`` asks for in the ``uv.lock`` of the workspace the project is a member of.

    Only uv reads a lockfile above the project. Without it, or if it failed, the manifest is all there is.
    """
    from sbombox_core.generate.python import canonical_name, find_uv_project, read_uv_lock

    uv = find_uv_project(files.root)
    if uv is None or uv.package is None:
        return False
    root = sbom.metadata.component
    if root is not None and any(k.startswith("uv:") for k in root.properties):
        return True
    locked = read_uv_lock(uv.lockfile)
    found = {(canonical_name(c.name), c.version) for c in sbom.components if _purl_type(c) == "pypi"}
    asked = {canonical_name(c.name) for c in listing.components if DEVELOPMENT not in c.properties}
    from_index = [n for n in asked if n in locked and not any(r.local_path for r in locked[n])]
    return bool(from_index) and all(any((n, r.version) in found for r in locked[n]) for n in from_index)


def _placed(component: Component) -> bool:
    """Whether it is known which file in the project a component is from."""
    return any(k == SOURCE_PROPERTY or _LOCATION.fullmatch(k) for k in component.properties)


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
    sources: PackageSources | None,
    answers: dict[str, Answer],
    as_of: datetime | None,
) -> list[Lockfile]:
    """Replace what a generator read in a ``pom.xml`` or ``build.gradle`` with everything that comes with it.

    Without ``sources`` nothing is looked up, and only what Maven and Gradle have downloaded here is followed.

    The registry's answers, which hold licences too, go into ``answers``.
    """
    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError
    from sbombox_core.generate.java import SCOPE, java_projects, read_java_project
    from sbombox_core.generate.poms import PomReader

    if _build_tool_ran(sbom, "maven"):
        if files.use_build and "cdxgen" not in details.asked:
            details.asked.append("cdxgen")
        return []
    here = JavaCopies(files.root)

    def may_ask(group: str, name: str, version: str) -> bool:
        return sources is not None and sources.withheld("maven", group, name, version) is None

    with RegistryClient(client) as http, ThreadPoolExecutor(max_workers=_POM_READERS) as pool:
        copies: dict[str, Any] = dict(installed=here.pom, module=here.module, told_catalog=here.catalog, downloaded=here.versions)
        reader = PomReader(may_ask=may_ask, as_of=as_of, **copies) if sources is None else PomReader(
            client=http, cache=cache, may_ask=may_ask, repositories=sources.public_maven_repositories(), as_of=as_of,
            central_only=lambda group, name: sources.central_first("maven", group, name),
            in_public=sources.named_in_public, may_fetch_from=sources.is_another_public_repository, **copies,
        )  # fmt: skip
        by_build: list[Lockfile] = []
        projects: list[JavaProject] = []
        locks: list[Lockfile] = []
        try:
            for folder in java_projects(files):
                own = files if folder == files.root else ProjectFiles(folder)
                for _ in range(_MAX_READINGS):
                    project = read_java_project(own, reader, _react_native_versions(files, folder))
                    if answer := _ask_build(files, own, project, reader, details):
                        break
                    lock = project.resolve(reader, pool) if project is not None else None
                    if not reader.again():
                        break
                if project is not None:
                    for module in project.modules:
                        files.java_modules.setdefault(module.name, set()).add(module.group)
                if answer is not None:
                    by_build.append(answer.lock)
                    _add_tests_of_build(files, project, answer)
                    continue
                if project is not None and files.include_dev:
                    files.development |= project.development()
                    needs = project.development_packages(reader, pool)
                    files.development |= set(needs)
                    for package, needed in needs.items():
                        files.development_needs.setdefault(package, set()).update(needed)
                if project is None or lock is None:
                    continue
                if lock.packages:
                    projects.append(project)
                    locks.append(lock)
                else:
                    details.unread += project.unread
            if files.eclipse is not None and (target := files.eclipse.maven_project()) is not None:
                if (lock := target.resolve(reader, pool)).packages:
                    projects.append(target)
                    locks.append(lock)
        except RegistryUnreachableError as exc:
            details.registry_error = f"registry unreachable: {exc}"
            details.unread = 0
            return _resolve_java(sbom, files, details, client, cache, None, answers, as_of)  # with what is on this machine
        if sources is not None:
            details.throttled += [h for h in http.skipped_hosts if h not in details.throttled]
            details.slowed += [h for h in http.slowed_hosts if h not in details.slowed]
            _note_hosts(details, http)
    if sources is None:
        if not reader.found_here:  # the generator read the same files
            projects, locks = [], []
        listed = {(p.namespace, p.name, p.version) for lock in locks for p in lock.packages}
        details.not_here = len(listed & reader.not_found)
    details.unread += sum(p.unread + len(p.unresolved) for p in projects)
    locks += by_build
    if not locks:
        return []
    answers.update(reader.answers)
    details.resolved += dict.fromkeys(p.tool.capitalize() for p in projects)
    unresolved = {key for p in projects for key in p.unresolved}
    _replace_named(sbom, files, details, locks, unresolved, lambda p: p.properties[SCOPE] == "provided")
    return locks


def _ask_build(files: ProjectFiles, own: ProjectFiles, project: JavaProject | None, reader: Any, details: CompletionDetails) -> Any:
    """What the Maven or Gradle build in ``own`` says it ships, if the user lets it run and it gives an answer."""
    from sbombox_core.generate import _resolve_command
    from sbombox_core.generate.java_build import BuildFailed, ask_gradle, ask_maven, build_tool

    folder = own.root
    if not files.use_build:
        return None
    if folder in files.built:
        return files.built[folder]
    files.built[folder] = None
    tool = "maven" if (folder / "pom.xml").is_file() else "gradle"
    if tool == "gradle" and (own.named("gradle.lockfile") or not any((folder / f"{n}.gradle{e}").is_file() for n in ("build", "settings") for e in ("", ".kts"))):
        return None  # the lockfile is the build's own answer, or it is a build of another kind
    try:
        command = build_tool(folder, tool, files.root, lambda name: _resolve_command(name, files.root))
        if tool == "maven":
            ships = {(m.group, m.name) for m in project.modules} if project is not None else set(reader.local)
            answer = ask_maven(folder, command, lambda *module: module in reader.local and module not in ships, lambda *module: module in reader.local)
        else:
            leaves_out = project.leaves_out if project is not None else lambda *_: False
            answer = ask_gradle(folder, command, leaves_out, tests=files.include_dev)
    except BuildFailed as exc:
        where = "" if folder == files.root else f" in {folder.relative_to(files.root).as_posix()}"
        details.not_asked.append(f"{exc}{where}")
        return None
    if tool.capitalize() not in details.asked:
        details.asked.append(tool.capitalize())
    files.built[folder] = answer
    return answer


def _add_tests_of_build(files: ProjectFiles, project: JavaProject | None, answer: Any) -> None:
    if not files.include_dev:
        return
    files.development |= set(answer.development)
    for package, needed in answer.development.items():
        files.development_needs.setdefault(package, set()).update(needed)
    # Annotation processors are on no class path of the software or its tests.
    told = {(p.namespace, p.name) for p in answer.lock.packages} | {p[:2] for p in answer.development}
    files.development |= {p for p in (project.development() if project is not None else ()) if p[:2] not in told}


#: Every public Julia and Swift package there is an index of. Reading these says nothing about which of them are used here.
_JULIA_PACKAGES = "https://raw.githubusercontent.com/JuliaRegistries/General/HEAD/Registry.toml"
_SWIFT_PACKAGES = "https://raw.githubusercontent.com/SwiftPackageIndex/PackageList/main/packages.json"


def know_public_packages(sbom: Sbom, sources: PackageSources, client: Any = None, details: CompletionDetails | None = None) -> None:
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
            if details is not None:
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
    from sbombox_core.generate.versions import (
        ASKED,
        branch_head,
        charts,
        choose,
        perl_release,
        public_charts,
        releases,
        repository_of,
    )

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
        _note_hosts(details, http)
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


#: Files that name packages and not what these bring.
_NAMING = re.compile(
    r"(?i).*requirements[^/]*\.(?:txt|in)|requirements/[^/]+\.(?:txt|in)|pyproject\.toml|setup\.(?:py|cfg)|pipfile|package\.json|deno\.jsonc?|gemfile|"
    r"gems\.rb|[^/]+\.gemspec|composer\.json|cargo\.toml|mix\.exs|pubspec\.ya?ml|description|environment\.ya?ml|[^/]*(?:dockerfile|containerfile)[^/]*"
)
#: The kind of package that each of these files names.
_NAMED_IN = {
    "npm": re.compile(r"(?i)package\.json|deno\.jsonc?"), "gem": re.compile(r"(?i)gemfile|gems\.rb|.+\.gemspec"), "composer": re.compile(r"(?i)composer\.json"),
    "pypi": re.compile(r"(?i).*\.(?:txt|in)|pyproject\.toml|setup\.(?:py|cfg)|pipfile"), "cargo": re.compile(r"(?i)cargo\.toml"),
    "hex": re.compile(r"(?i)mix\.exs"), "pub": re.compile(r"(?i)pubspec\.ya?ml"), "cran": re.compile("DESCRIPTION"),
}  # fmt: skip
_COMPILED = re.compile(r"--hash=sha256:|(?i:autogenerated|generated) by|pip-compile|uv pip compile|pip freeze")


def _follow(
    sbom: Sbom, files: ProjectFiles, details: CompletionDetails, client: Any, cache: LookupCache | None, sources: PackageSources, as_of: datetime | None
) -> None:
    """Add what the packages of projects without a lockfile bring, in the versions a build gets today."""
    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError
    from sbombox_core.generate.followed import FOLLOWED_TYPES, Node, follow, python_name
    from sbombox_core.generate.formats import key_of
    from sbombox_core.generate.formats.manifests import _PYTHON_LOCKS, _locked, scanned

    complete: dict[str, bool] = {}

    def names_only(component: Component) -> str | None:
        """The file that asks for a package, if that does not say what this brings."""
        for place in [component.properties.get(SOURCE_PROPERTY), *(v for k, v in component.properties.items() if _LOCATION.fullmatch(k))]:
            place = (place or "").lstrip("/")
            if not _NAMING.fullmatch("/".join(place.split("/")[-2:])) and not _NAMING.fullmatch(place.rpartition("/")[2]):
                continue
            if place not in complete:
                path = files.root / place
                text = (_read_text(path, MAX_MANIFEST_BYTES) or "") if place.endswith((".txt", ".in")) else ""
                with scanned(files.root):
                    complete[place] = bool(_COMPILED.search(text[:200_000])) or path.suffix in (".txt", ".in") and _locked(path, *_PYTHON_LOCKS)
            if not complete[place]:
                return place
        return None

    asked: dict[str, list[tuple[Component, Any, str]]] = {}
    for component in sbom.components:
        parsed = parse_purl(component.purl) if component.purl else None
        if parsed is None or component.scope not in (None, "required") or DEVELOPMENT in component.properties:
            continue
        place = names_only(component)
        if not place:
            continue
        if parsed.type in FOLLOWED_TYPES and component.version and sources.withheld_component(component) is None:
            asked.setdefault(parsed.type, []).append((component, parsed, place))
        else:  # private, from Git or without a version: what it brings is not known
            details.unfollowed.update(kind for kind, names in _NAMED_IN.items() if names.fullmatch(place.rpartition("/")[2]))
    details.followed.update({kind: 0 for kind in FOLLOWED_TYPES if kind not in asked and kind not in details.unfollowed})
    if not asked:
        return
    present = {(key_of(c), c.version): c for c in reversed(sbom.components) if c.purl and c.version and parse_purl(c.purl) is not None}
    links = {d.ref: d for d in sbom.dependencies}
    renamed: dict[str, str] = {}
    dropped: set[int] = set()
    with RegistryClient(client) as http:
        for kind, items in sorted(asked.items()):
            extras: dict[str, set[str]] = {}
            for (of, name), some in files.extras.items():
                extras.setdefault(python_name(name) if kind == "pypi" else name.lower(), set()).update(some if of == kind else ())
            direct = []
            for component, parsed, _ in items:
                name = f"{parsed.namespace}/{parsed.name}" if parsed.namespace else parsed.name
                wanted = component.properties.get(RANGE)
                named = python_name(name) if kind == "pypi" else name.lower()
                direct.append(Node(name, component.version or "", pinned=wanted is None, wants=[wanted] if wanted else [],
                                   extras=set(extras.get(named, ("default",) if kind == "cargo" else ()))))  # fmt: skip

            def may_ask(name: str, kind: str = kind) -> bool:
                namespace, short = _split_name(kind, name)
                return package_key(kind, namespace, short) not in files.own_formats and not sources.is_listed(kind, namespace, short)

            try:
                nodes = follow(kind, direct, http, cache, as_of, _pythons(files), may_ask)
            except RegistryUnreachableError as exc:
                details.registry_error = details.registry_error or f"registry unreachable: {exc}"
                continue
            refs: dict[int, str] = {}
            for node, (component, parsed, _) in zip(direct, items, strict=True):
                if node.version != component.version:  # what others allow decides it too
                    old, component.version = component.bom_ref, node.version
                    component.purl = parsed._replace(version=node.version).to_string()
                    other = present.setdefault((key_of(component), node.version), component)
                    if other is not component:
                        dropped.add(id(component))
                    else:
                        component.bom_ref = component.purl
                    if old and other.bom_ref:
                        renamed[old] = other.bom_ref
                    component = other
                component.bom_ref = component.bom_ref or component.purl
                refs[id(node)] = component.bom_ref or ""
                if component.purl:
                    files.from_registry.add(component.purl)
            came_from = {id(node): place for node, (_, _, place) in zip(direct, items, strict=True)}
            for node in nodes:
                for _, target in node.needs:
                    came_from.setdefault(id(target), came_from.get(id(node), ""))
                if id(node) in refs:
                    continue
                namespace, short = _split_name(kind, node.name)
                purl = PackageURL(kind, namespace or None, short, node.version).to_string()
                component = Component(name=short, group=namespace or None, version=node.version, purl=purl, bom_ref=purl)
                known = present.setdefault((key_of(component), node.version), component)
                if known is component:
                    component.type = ComponentType.LIBRARY
                    component.scope = "optional" if node.optional else "required"
                    component.properties = {SOURCE_PROPERTY: came_from.get(id(node), ""), **({RANGE: node.wants[0][:200]} if node.wants else {})}
                    sbom.components.append(component)
                    files.from_registry.add(purl)
                    details.followed[kind] = details.followed.get(kind, 0) + 1
                elif known.scope == "optional" and not node.optional:
                    known.scope = "required"
                known.bom_ref = known.bom_ref or known.purl
                refs[id(node)] = known.bom_ref or ""
            for node in nodes:
                source = refs[id(node)]
                if source not in links:
                    links[source] = Dependency(ref=source)
                    sbom.dependencies.append(links[source])
                for _, target in node.needs:
                    if (ref := refs.get(id(target))) and ref != source and ref not in links[source].depends_on:
                        links[source].depends_on.append(ref)
                        details.graph_edges += 1
            details.followed.setdefault(kind, 0)
        details.throttled += [h for h in http.skipped_hosts if h not in details.throttled]
        details.slowed += [h for h in http.slowed_hosts if h not in details.slowed]
        _note_hosts(details, http)
    sbom.components = [c for c in sbom.components if id(c) not in dropped]
    _rename_refs(sbom, renamed)


def _pythons(files: ProjectFiles) -> tuple[str, ...]:
    """The versions of Python the project says it runs on, of those that still get updates."""
    from sbombox_core.generate.followed import PYTHONS
    from sbombox_core.generate.versions import fits, requirements

    text = "\n".join(_read_text(files.root / name, MAX_MANIFEST_BYTES) or "" for name in ("pyproject.toml", "setup.cfg", "setup.py"))
    m = re.search(r"""\b(?:requires-python|python_requires)\s*=\s*["']?([^"'\n]+)""", text)
    stated = m[1].strip() if m else ""
    alternatives = requirements("pypi", stated)
    return tuple(p for p in PYTHONS if alternatives and any(fits("pypi", tests, f"{p}.99") for tests in alternatives)) or PYTHONS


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
            http, cache, installed=_nuspec, as_of=as_of, users=files.nuget_users,
            may_ask=lambda name: sources.withheld("nuget", None, name, None) is None,
            feeds=lambda name, version: sources.nuget_feeds(name, None, version), found_in=sources.nuget_found,
        )  # fmt: skip
        try:
            lock = project.resolve(reader, pool)
        except RegistryUnreachableError as exc:
            details.registry_error = f"registry unreachable: {exc}"
            return []
        details.throttled += [h for h in http.skipped_hosts if h not in details.throttled]
        details.slowed += [h for h in http.slowed_hosts if h not in details.slowed]
        _note_hosts(details, http)
    details.unread += len(project.unresolved)
    details.other_sdks = sorted({sdk for target in project.targets if not target.test for sdk in target.sdks})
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
    """purl -> the files syft found the package in."""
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

    def entries(path: str, package: tuple[str, str | None]) -> list[tuple[Lockfile, LockedPackage]]:
        """What the lockfile says about ``package``. Of a Yarn workspace member it does not say the version.

        A project can also use the published copy of a member. In one version, the two are one component.
        """
        found = [tree[package] for tree in trees[path] if package in tree]
        if path.endswith("/yarn.lock") and (not found or named[package[0]] == 1):
            found += [tree[package[0], None] for tree in trees[path] if package[1] is not None and (package[0], None) in tree and tree[package[0], None][1].local]
        return found

    refs: dict[tuple[str, str | None], str] = {}
    packages: dict[str, tuple[str, str | None]] = {}
    for component in sbom.components:
        key = _component_key(component, "") if component.purl else None
        if key is not None and component.bom_ref:
            packages[component.bom_ref] = (key, _bare(component.version))
            refs.setdefault((key, _bare(component.version)), component.bom_ref)
    named = Counter(key for key, _ in packages.values())
    nodes = {d.ref: d for d in sbom.dependencies}
    members = {
        (path, package[0]): ref
        for component in sbom.components if (ref := component.bom_ref or "") in packages
        for path in files.located.get(component.purl or "", ()) if path in trees
        for package in [packages[ref]] if any(p.local for _, p in entries(path, package))
    }  # fmt: skip

    for component in sbom.components:
        paths = files.located.get(component.purl or "")
        if not paths or component.bom_ref not in packages or any(p in unusable or p not in trees for p in paths):
            continue
        ref = component.bom_ref
        found = [[(p, *entry) for entry in entries(p, packages[ref])] for p in sorted(paths)]
        if not all(found):
            continue
        targets: dict[str, None] = {}
        unknown: set[str] = set()
        for path, lock, package in (entry for of_path in found for entry in of_path):
            for name, version in package.requires if package.needs is None or files.include_dev else package.needs:
                target = lock.resolve(name, version)
                if target is None:
                    unknown.add(package_key(lock.type, *_split_name(lock.type, name)))
                elif (wanted := (members.get((path, target.key)) if target.local else None) or refs.get((target.key, _bare(target.version)))) and wanted != ref:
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
        _note_hosts(details, http)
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
    ahead: LookupsAhead | None = None,
) -> None:
    """Ask registries for what is still missing, one lookup per package, in parallel."""
    from sbombox_core.enrich.registries import REGISTRY_TYPES, facts_from_address

    todo: list[tuple[Component, Any, set[str]]] = []
    judged: list[tuple[Component, str | None]] = []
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
        judged.append((component, source))
        if source is None:
            if version != "UNKNOWN" or parsed.type not in _ASKED_BY_VERSION:
                todo.append((component, parsed, needs))
        else:
            details.withheld[source] = details.withheld.get(source, 0) + 1
            # The owner can still be read from the package's own address, without asking anyone.
            repository = sources.repository(parsed.type, parsed.namespace, name, version)
            _apply_facts(component, facts_from_address(parsed.type, parsed.namespace, name, repository))
    if not todo:
        return
    if any(c.purl and c.purl.startswith("pkg:npm/") and s is not None and sources.is_registry(s) for c, s in judged):
        # With a private registry about, npm's digest shows whether a package is the public one of that name.
        for component, parsed, needs in todo:
            if parsed.type == "npm" and not sources.is_stated("npm", parsed.namespace, parsed.name, component.version):
                needs.add("hash")

    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError, host_limit
    from sbombox_core.enrich.registries import first_host, lookup, prefetch

    def central_first(parsed: Any) -> bool:
        return sources.central_first(parsed.type, parsed.namespace, parsed.name)

    def apply(component: Component, parsed: Any, facts: PackageFacts) -> None:
        details.from_cache += facts.cached
        if parsed.type == "npm" and _another_archive(component, facts):
            details.mismatched.append(f"{component.name} {parsed.version or component.version or ''}")
        else:
            details.from_registry += _apply_facts(component, facts)

    if ahead is not None:
        ahead.wait()
        left = []
        for component, parsed, needs in todo:
            facts = None if parsed.qualifiers else ahead.facts(parsed.type, parsed.namespace, parsed.name, parsed.version or component.version or "", needs)
            if facts is None:
                left.append((component, parsed, needs))
            else:
                apply(component, parsed, facts)
        if not (todo := left):
            return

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
            apply(component, parsed, facts)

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
            _note_hosts(details, http)
    details.throttled = sorted({*details.throttled, *http.skipped_hosts})
    details.slowed = sorted({*details.slowed, *http.slowed_hosts} - set(details.throttled))


def _note_hosts(details: CompletionDetails, http: RegistryClient) -> None:
    details.unreachable = sorted({*details.unreachable, *http.unreachable_hosts})
    details.copied = sorted({*details.copied, *http.copied_hosts})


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
