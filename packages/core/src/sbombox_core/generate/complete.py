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
   versions, archive digests (for Go, ``go.sum``'s ``h1:`` dirhash), Composer's
   licences and authors, and the
   dependency graph where the lockfile records it (``Cargo.lock``,
   ``packages.lock.json``, ``composer.lock``, ``Gemfile.lock``,
   ``Podfile.lock``, ``mix.lock``), plus the root's direct dependencies from
   the manifest or lockfile.
3. Optionally, **asks public registries** for licences, suppliers and archive
   digests still missing (see :mod:`sbombox_core.enrich.registries`), with a
   timeout per request, a cap on concurrent requests, and a stop at the first
   network failure.

Nothing already in a component is overwritten. Python packages are left to
:mod:`sbombox_core.generate.python`.
"""

from __future__ import annotations

import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sbombox_core.generate.lockfiles import LockedPackage, Lockfile, manifest_root, package_key, read_lockfiles
from sbombox_core.model.common import Hash, License, LicenseChoice, Supplier
from sbombox_core.model.component import Component, ComponentType
from sbombox_core.model.dependency import Dependency
from sbombox_core.util.licenses import is_valid_spdx_license, normalize_license_expression
from sbombox_core.util.purl import parse_purl

if TYPE_CHECKING:
    from sbombox_core.model.sbom import Sbom

__all__ = ["CompletionDetails", "complete_sbom"]

_log = logging.getLogger(__name__)

#: Concurrent registry requests and the timeout of each, in seconds.
REGISTRY_WORKERS = 8
REGISTRY_TIMEOUT = 10.0
#: purl qualifiers that name a registry other than the ecosystem's public one.
_PRIVATE_QUALIFIERS = ("repository_url", "download_url")
_STRONG = ("SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512", "BLAKE3")


@dataclass
class CompletionDetails:
    """What completion changed, for the generate summary."""

    packages: int = 0
    with_version: int = 0
    with_hash: int = 0
    with_license: int = 0
    with_supplier: int = 0
    #: Components given something from a lockfile, and from a registry.
    from_lockfile: int = 0
    from_registry: int = 0
    lockfiles: list[str] = field(default_factory=list)
    #: ``"name version (from file)"`` when the root was replaced or completed.
    root: str | None = None
    dropped_files: int = 0
    merged_duplicates: int = 0
    graph_edges: int = 0
    registry_error: str | None = None
    throttled: list[str] = field(default_factory=list)


def complete_sbom(
    sbom: Sbom,
    project_path: str | Path,
    ecosystems: list[str],
    *,
    registry: bool = False,
    client: Any = None,
) -> CompletionDetails:
    """Complete ``sbom`` in place; see the module docstring for what is filled."""
    root_path = Path(project_path).resolve()
    details = CompletionDetails()
    details.dropped_files = _drop_file_components(sbom)
    details.merged_duplicates = _merge_duplicates(sbom)
    known = [e for e in ecosystems if e != "generic"]
    _fix_root(sbom, root_path, known, details)

    locks = read_lockfiles(root_path, known)
    for lock in locks:
        details.lockfiles.append(str(lock.path.relative_to(root_path)))
        _apply_lockfile(sbom, lock, details)

    if registry:
        _from_registries(sbom, details, client)

    # Python packages are counted by the Python step; so are purl-less ones (workspace members) in Python projects.
    python = "pypi" in ecosystems
    components = [c for c in sbom.components if _purl_type(c) != "pypi" and not (python and c.purl is None)]
    details.packages = len(components)
    details.with_version = sum(1 for c in components if c.version)
    details.with_hash = sum(1 for c in components if any(h.alg in _STRONG for h in c.hashes))
    details.with_license = sum(1 for c in components if c.licenses)
    details.with_supplier = sum(1 for c in components if c.supplier and c.supplier.name)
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


def _merge_duplicates(sbom: Sbom) -> int:
    """Keep one component per purl (syft lists Conan packages once per file that names them)."""
    first: dict[str, Component] = {}
    renamed: dict[str, str] = {}
    kept: list[Component] = []
    for component in sbom.components:
        original = first.get(component.purl) if component.purl else None
        if original is None:
            if component.purl:
                first[component.purl] = component
            kept.append(component)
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


def _apply_lockfile(sbom: Sbom, lock: Lockfile, details: CompletionDetails) -> None:
    """Fill components from ``lock`` and add the graph it records."""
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
        if _fill_from_lock(found, package):
            details.from_lockfile += 1

    root = sbom.metadata.component
    if root is not None and root.bom_ref is None:
        root.bom_ref = "root"
    nodes = {d.ref: d for d in sbom.dependencies}

    def node(ref: str) -> Dependency:
        if ref not in nodes:
            nodes[ref] = Dependency(ref=ref)
            sbom.dependencies.append(nodes[ref])
        return nodes[ref]

    def add_edge(source: str, target: str) -> None:
        dep = node(source)
        if target != source and target not in dep.depends_on:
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


def _fill_from_lock(component: Component, package: LockedPackage) -> bool:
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
    if not component.licenses and package.licenses:
        component.licenses = _license_choices(package.licenses)
        changed = True
    if package.authors and not component.author:
        component.author = ", ".join(package.authors)[:200]
        changed = True
    if package.authors and component.supplier is None:
        component.supplier = Supplier(name=", ".join(package.authors[:5])[:200])
        changed = True
    return changed


def _license_choices(values: list[str]) -> list[LicenseChoice]:
    """SPDX expressions as one expression; anything else as named licences."""
    values = [v.strip() for v in values if isinstance(v, str) and v.strip()][:10]
    if values and all(is_valid_spdx_license(v) for v in values):
        if len(values) == 1:
            return [LicenseChoice(expression=normalize_license_expression(values[0]))]
        joined = " AND ".join(f"({v})" if " " in v else v for v in values)
        return [LicenseChoice(expression=normalize_license_expression(joined))]
    return [LicenseChoice(license=License(name=v[:200])) for v in values]


# ------------------------------------------------------------------ registries


def _from_registries(sbom: Sbom, details: CompletionDetails, client: Any) -> None:
    """Ask registries for what is still missing, one lookup per package, in parallel."""
    from sbombox_core.enrich.registries import REGISTRY_TYPES

    todo: list[tuple[Component, Any, set[str]]] = []
    for component in sbom.components:
        parsed = parse_purl(component.purl) if component.purl else None
        if parsed is None or parsed.type not in REGISTRY_TYPES or not (parsed.version or component.version):
            continue
        qualifiers = parsed.qualifiers or {}
        if any(q in qualifiers for q in _PRIVATE_QUALIFIERS) or qualifiers.get("hosted_url", "pub.dev") not in (
            "pub.dev",
            "https://pub.dev",
            "https://pub.dartlang.org",
        ):
            continue
        needs = set()
        if not component.licenses:
            needs.add("license")
        if component.supplier is None or not component.supplier.name:
            needs.add("supplier")
        if not component.hashes:
            needs.add("hash")
        if needs:
            todo.append((component, parsed, needs))
    if not todo:
        return

    import httpx

    from sbombox_core.enrich.registries import USER_AGENT, HostThrottledError, RegistryUnreachableError, _Http, lookup

    owned = client is None
    raw = (
        client
        if client is not None
        else httpx.Client(
            timeout=REGISTRY_TIMEOUT,
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        )
    )
    lock = threading.Lock()
    throttled: set[str] = set()
    http = _Http(raw, throttled, lock)
    stop = threading.Event()

    def fetch(item: tuple[Component, Any, set[str]]) -> None:
        component, parsed, needs = item
        if stop.is_set():
            return
        name = parsed.name
        if parsed.type == "cocoapods":
            name = name.split("/")[0]
        try:
            facts = lookup(parsed.type, parsed.namespace, name, parsed.version or component.version or "", http, needs)
        except RegistryUnreachableError as exc:
            with lock:
                details.registry_error = details.registry_error or f"registry unreachable: {exc}"
            stop.set()
            return
        except HostThrottledError:
            return
        with lock:
            details.from_registry += _apply_facts(component, facts)

    try:
        with ThreadPoolExecutor(max_workers=REGISTRY_WORKERS) as pool:
            list(pool.map(fetch, todo))
    finally:
        if owned:
            raw.close()
    details.throttled = sorted(throttled)


def _apply_facts(component: Component, facts: Any) -> bool:
    changed = False
    if not component.licenses and facts.licenses:
        component.licenses = _license_choices(facts.licenses)
        changed = True
    if (component.supplier is None or not component.supplier.name) and facts.supplier:
        component.supplier = Supplier(name=facts.supplier, url=[facts.supplier_url] if facts.supplier_url else [])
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
    return changed


# ------------------------------------------------------------------ helpers


def _purl_type(component: Component) -> str | None:
    parsed = parse_purl(component.purl) if component.purl else None
    return parsed.type if parsed is not None else None


def _purl_namespace(component: Component) -> str:
    parsed = parse_purl(component.purl) if component.purl else None
    return (parsed.namespace or "").lower() if parsed is not None else ""
