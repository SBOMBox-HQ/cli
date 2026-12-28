"""Links to a package's source repository."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from sbombox_core.model.common import ExternalReference

if TYPE_CHECKING:
    from sbombox_core.model.component import Component

__all__ = ["add_source_link", "repository_url"]

_MAX_TEXT = 200


def repository_url(value: Any) -> str | None:
    """A repository's web address, from the ways manifests write one: ``git+https://...``, ``github:acme/x``."""
    if not isinstance(value, str) or len(value) > _MAX_TEXT:
        return None
    text = re.sub(r"^(?:git\+|scm:(?:git:|svn:|hg:)?)+", "", value.strip())
    text = re.sub(r"[#?].*$", "", text)
    if m := re.fullmatch(r"(?:github:)?([\w.-]+/[\w.-]+)", text):
        text = f"https://github.com/{m[1]}"
    elif m := re.fullmatch(r"(?:ssh://|git://|http://)?(?:git@)?([\w-]+(?:\.[\w-]+)+)[:/]([\w./~-]+)", text):
        text = f"https://{m[1]}/{m[2]}"
    text = re.sub(r"(?:\.git)?/?$", "", text)
    return text if re.fullmatch(r"https://[\w.-]+(?::\d+)?/[\w./~%+@-]+", text) else None


def add_source_link(component: Component, url: str | None) -> bool:
    """Give ``component`` a ``vcs`` reference to ``url``, unless it has one."""
    if not url or any(r.type == "vcs" for r in component.external_references):
        return False
    component.external_references = [*component.external_references, ExternalReference(type="vcs", url=url)]
    return True
