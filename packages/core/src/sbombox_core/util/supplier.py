"""Fill a missing supplier and record where the name came from.

Some suppliers are stated by a registry or by the package itself; others are
worked out from a repository address. The component property
``sbombox:supplier:source`` says which, so a reader can tell a stated supplier
from an inferred one. A supplier without the property was in the SBOM already.

Usage::

    from sbombox_core.util.supplier import SOURCE_REPOSITORY_OWNER, fill_supplier
    fill_supplier(component, "serde-rs", SOURCE_REPOSITORY_OWNER, "https://github.com/serde-rs")
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from sbombox_core.model.common import Supplier

if TYPE_CHECKING:
    from sbombox_core.model.component import Component

__all__ = ["INFERRED_SOURCES", "SUPPLIER_SOURCE", "fill_supplier", "has_supplier", "inferred_from"]

#: Component property that names where the supplier came from.
SUPPLIER_SOURCE = "sbombox:supplier:source"

#: The registry's author, organisation, owner or publisher field for the package.
SOURCE_REGISTRY = "registry"
#: Usernames of the registry accounts that maintain the package; it declares no author.
SOURCE_REGISTRY_MAINTAINERS = "registry-maintainers"
#: The authors recorded in the project's lockfile.
SOURCE_LOCKFILE = "lockfile"
#: The package's own metadata: an installed distribution or a workspace member's manifest.
SOURCE_PACKAGE_METADATA = "package-metadata"
#: The component's own ``author`` or ``publisher`` field. For OS packages in
#: images, ``publisher`` is the distribution's maintainer or vendor field.
SOURCE_AUTHOR = "author"
SOURCE_PUBLISHER = "publisher"
#: Inferred: the owner of the source repository, e.g. ``serde-rs`` for ``github.com/serde-rs/serde``.
SOURCE_REPOSITORY_OWNER = "repository-owner"
#: Inferred: the host of a Go or Swift module path, e.g. ``k8s.io``.
SOURCE_MODULE_PATH = "module-path"
#: Inferred: the host of the package's home page.
SOURCE_HOMEPAGE = "homepage"

#: Sources that are a guess read from an address, not a statement of who supplies the package.
INFERRED_SOURCES: dict[str, str] = {
    SOURCE_REPOSITORY_OWNER: "the owner of the source repository",
    SOURCE_MODULE_PATH: "the host in the module path",
    SOURCE_HOMEPAGE: "the host of the home page",
}


def has_supplier(component: Component) -> bool:
    return bool(component.supplier and component.supplier.name)


def fill_supplier(component: Component, name: str | None, source: str, url: str | None = None) -> bool:
    """Give ``component`` the supplier ``name`` and record ``source``; an existing supplier is never changed."""
    if not name or has_supplier(component):
        return False
    if component.supplier is None:
        component.supplier = Supplier(name=name, url=[url] if url else [])
    else:  # contact details without a name: keep them
        component.supplier.name = name
        component.supplier.url = component.supplier.url or ([url] if url else [])
    component.properties[SUPPLIER_SOURCE] = source
    return True


def inferred_from(component: Component) -> str | None:
    """What an inferred supplier was read from, in words; ``None`` when it is stated or missing."""
    if not has_supplier(component):
        return None
    return INFERRED_SOURCES.get(component.properties.get(SUPPLIER_SOURCE, ""))
