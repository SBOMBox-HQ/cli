"""Assemble one product SBOM from the SBOMs of its parts.

A product release is usually several independently built pieces - a backend,
a web app, a container, firmware. ``aggregate`` nests each part's components
under a component that stands for the part, and the parts under the product:

    product (metadata.component)
    ├── part: checkout-api 2.14.0
    │   ├── openssl 3.0.11
    │   └── …
    └── part: web 5.2.0
        └── …

Every ``bom-ref`` is namespaced by its part (``checkout-api@2.14.0:<ref>``) so
two parts that both contain ``lodash`` stay distinct, and each part's
dependency graph is kept, re-rooted under the part. Serialise the result with
:func:`sbombox_core.serialize.serialize_sbom` as CycloneDX 1.6/1.7 (nested
components) or SPDX 2.3 (``DESCRIBES`` / ``CONTAINS`` relationships).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sbombox_core.model.component import Component, ComponentType
from sbombox_core.model.dependency import Dependency
from sbombox_core.model.metadata import Metadata, Tool
from sbombox_core.model.sbom import Sbom, SbomFormat

__all__ = ["Part", "aggregate"]


@dataclass
class Part:
    """One piece of the product: its SBOM and how to name it."""

    name: str
    version: str
    sbom: Sbom
    type: ComponentType = ComponentType.APPLICATION
    purl: str | None = None

    @property
    def ref(self) -> str:
        return f"{self.name}@{self.version}" if self.version else self.name


def _key(component: Component) -> str:
    return component.purl or f"{component.group or ''}/{component.name}@{component.version or ''}"


def _local_ref(component: Component) -> str:
    return component.bom_ref or _key(component)


def _copy(component: Component, namespace: str) -> Component:
    clone = component.model_copy(deep=True)
    clone.bom_ref = f"{namespace}:{_local_ref(component)}"
    clone.components = [_copy(child, namespace) for child in component.components]
    return clone


def aggregate(parts: list[Part], root: Component, *, timestamp: datetime | None = None) -> Sbom:
    """Return a product SBOM containing ``parts`` under ``root``.

    ``root`` describes the product release (name, version, supplier). Its
    ``bom_ref`` defaults to ``name@version``.
    """
    if not parts:
        raise ValueError("A product SBOM needs at least one part.")
    root = root.model_copy(deep=True)
    root.bom_ref = root.bom_ref or (f"{root.name}@{root.version}" if root.version else root.name)
    root.components = []

    part_components: list[Component] = []
    dependencies: dict[str, set[str]] = {root.bom_ref: set()}
    seen_parts: set[str] = set()

    for part in parts:
        namespace = part.ref
        if namespace in seen_parts:
            raise ValueError(f"Part {namespace} appears twice.")
        seen_parts.add(namespace)

        # De-duplicate within the part: same purl (or name+version) once.
        unique: dict[str, Component] = {}
        ref_alias: dict[str, str] = {}
        for component in part.sbom.components:
            key = _key(component)
            kept = unique.setdefault(key, component)
            ref_alias[_local_ref(component)] = f"{namespace}:{_local_ref(kept)}"

        part_component = Component(
            name=part.name,
            version=part.version or None,
            type=part.type,
            purl=part.purl,
            bom_ref=namespace,
            components=[_copy(c, namespace) for c in unique.values()],
            properties={"sbombox:part": "true"},
        )
        part_components.append(part_component)
        dependencies[root.bom_ref].add(namespace)

        source_root = part.sbom.metadata.component if part.sbom.metadata else None
        source_root_ref = _local_ref(source_root) if source_root else None

        def mapped(ref: str) -> str | None:
            if source_root_ref and ref == source_root_ref:
                return namespace
            return ref_alias.get(ref)

        direct: set[str] = set()
        for dep in part.sbom.dependencies:
            src = mapped(dep.ref)
            if src is None:
                continue
            targets = {t for t in (mapped(r) for r in dep.depends_on) if t and t != src}
            dependencies.setdefault(src, set()).update(targets)
            if src == namespace:
                direct.update(targets)
        if not direct:
            # No graph from the root: treat every component as a direct dependency.
            direct = {f"{namespace}:{_local_ref(c)}" for c in unique.values()}
        dependencies.setdefault(namespace, set()).update(direct)

    metadata = Metadata(
        timestamp=timestamp or datetime.now(UTC),
        tools=[Tool(vendor="SBOMBox", name="sbombox-core aggregate")],
        component=root,
        supplier=root.supplier,
        properties={"sbombox:aggregate:parts": str(len(parts))},
    )
    return Sbom(
        format=SbomFormat.CYCLONEDX,
        spec_version="1.6",
        metadata=metadata,
        components=part_components,
        dependencies=[Dependency(ref=ref, depends_on=sorted(targets)) for ref, targets in sorted(dependencies.items())],
    )
