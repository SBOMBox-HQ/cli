"""What a reader found in one file: components, and what needs what."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from packageurl import PackageURL

from sbombox_core.generate.development import DEVELOPMENT
from sbombox_core.generate.lockfiles import _split_name, package_key
from sbombox_core.generate.native import _from_archive, _from_repository, _without_credentials
from sbombox_core.generate.ranges import RANGE
from sbombox_core.model.common import Hash
from sbombox_core.model.component import Component, ComponentType
from sbombox_core.util.cpes import known_cpe
from sbombox_core.util.links import add_source_link

__all__ = ["Listing", "exact_version", "file_in", "sha256"]

_SIZES = {"SHA-1": 40, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128}
_MAX_ENTRIES = 50_000
#: Whose packages may be named after a library or program without being it: a binding, plugin, cookbook or role.
_NAMED_AFTER = {
    "Ada", "Ansible", "Bower", "Cairo", "Chef", "Crystal", "D", "Deno", "Drupal", "Elm", "Erlang", "Fortran", "Gleam", "Haskell",
    "Haxe", "Jenkins", "Lean", "Lua", "Meteor", "Move", "Nim", "OCaml", "Perl", "PlatformIO", "Puppet", "PureScript", "Raku",
    "Unity", "V", "Wally", "WordPress",
}  # fmt: skip
#: What lists the programs themselves.
_OF_PROGRAMS = {
    "Buildroot", "Component manifest", "Conda", "Depends", "Docker", "Flatpak", "Nix", "Omnibus", "OpenWrt", "Snap", "Spack", "Yocto",
}  # fmt: skip
#: What lists them too, but where "3.11" is any 3.11.
_OF_TOOLS = {"CI", "Dev Container", "Hooks", "Tools"}


def sha256(value: Any) -> list[Hash]:
    """The digest, if ``value`` is one of SHA-256 in hexadecimal."""
    text = str(value or "").lower().removeprefix("sha256:")
    return [Hash(alg="SHA-256", content=text)] if re.fullmatch(r"[0-9a-f]{64}", text) else []


def exact_version(text: str | None) -> str | None:
    """The version ``text`` asks for, unless it leaves a choice."""
    m = re.fullmatch(r"\s*(?:==?\s*)?[vV]?(\d[\w.+-]*)\s*", text or "")
    return m[1] if m else None


def file_in(url: str | None) -> str:
    """The name of the file at ``url``, without its archive ending."""
    name = re.split(r"[?#]", (url or "").rstrip("/"))[0].rpartition("/")[2]
    return re.sub(r"\.(?:zip|tgz|tbz2|txz|7z|gz|conda|whl|tar(?:\.\w+)?)$", "", name)


@dataclass
class Listing:
    """The packages one file lists. ``label`` is the ecosystem, as shown to the user."""

    label: str
    path: Path
    #: Whether everything in it comes from a registry that has public packages only.
    public: bool = field(default=False, kw_only=True)
    #: Whether it repeats what other files say better: what has the name of a package found elsewhere is left out.
    fallback: bool = field(default=False, kw_only=True)
    components: list[Component] = field(default_factory=list)
    #: Reference -> the references of what it needs.
    edges: dict[str, list[str]] = field(default_factory=dict)
    direct: list[str] = field(default_factory=list)
    #: The purl type and name of the packages the file is of, which are not dependencies wherever they are asked for.
    own: list[tuple[str, str]] = field(default_factory=list)
    #: purls of those that are in a public registry, whatever else the project uses.
    published: set[str | None] = field(default_factory=set)
    #: purl type and name -> the extras or features of the package that are asked for.
    extras: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    _refs: dict[str, str] = field(default_factory=dict, repr=False)
    _wanted: list[tuple[str, str]] = field(default_factory=list, repr=False)
    _by_ref: dict[str, Component] = field(default_factory=dict, repr=False)

    def package(
        self,
        purl_type: str,
        name: str,
        version: str | None,
        *,
        key: str | None = None,
        wanted: str | None = None,
        qualifiers: dict[str, str] | None = None,
        hashes: list[Hash] | None = None,
        licenses: list[str] | None = None,
        direct: bool = False,
        optional: bool = False,
        development: bool = False,
        source: str | None = None,
    ) -> Component | None:
        """Add a package of a registry. ``name`` may hold the namespace, as its ecosystem writes it.

        ``key`` is what the file calls it, for :meth:`link`. ``wanted`` is the
        range it was asked for in, when the version is not known.
        """
        namespace, short = _split_name(purl_type, name)
        if not namespace and "/" in short and purl_type not in ("cocoapods",):
            namespace, _, short = short.rpartition("/")
        if not short or len(name) > 400:
            return None
        purl = PackageURL(purl_type, namespace or None, short, version or None, qualifiers or None).to_string()
        component = Component(name=short, group=namespace or None, version=version or None, purl=purl)
        if purl_type in ("generic", "conda"):
            if self.label not in _NAMED_AFTER and not (namespace and self.label == "CI"):  # an orb of CircleCI
                component.cpe = known_cpe(short, version, programs=self.label in _OF_PROGRAMS or self.label in _OF_TOOLS and (version or "").count(".") > 1)
        add_source_link(component, source)
        return self.add(
            component, key=key or name, wanted=wanted, hashes=hashes, licenses=licenses, direct=direct, optional=optional, development=development
        )

    def repository(
        self,
        url: str,
        revision: str | None,
        *,
        name: str | None = None,
        version: str | None = None,
        key: str | None = None,
        **more: Any,
    ) -> Component | None:
        """Add code taken from a Git repository at ``revision``, a tag or commit; ``version`` if the file has both."""
        component = _from_repository(_without_credentials(url), revision)
        component.name = name or component.name
        component.version = version or component.version
        if not component.version and "$" not in (revision or ""):
            more["wanted"] = more.get("wanted") or revision or "HEAD"  # the end of a branch, whatever that is on the day
        return self.add(component, key=key or name or component.name, **more)

    def archive(self, url: str, *, name: str | None = None, version: str | None = None, key: str | None = None,
                **more: Any) -> Component | None:  # fmt: skip
        """Add an archive downloaded from ``url``."""
        component = _from_archive(_without_credentials(url), name)
        if version and component.purl and not re.fullmatch(r"\d+(?:\.\d+)+[a-z]?", component.version or ""):
            # The file says which release it is; the address has a commit, or nothing.
            if not component.version or component.purl.startswith("pkg:generic/"):
                component.purl = PackageURL.from_string(component.purl)._replace(version=version).to_string()
            component.version = version
        if name and not (component.purl or "").startswith("pkg:maven/"):
            component.name = name
        return self.add(component, key=key or name or component.name, **more)

    def add(
        self,
        component: Component,
        *,
        key: str,
        wanted: str | None = None,
        hashes: list[Hash] | None = None,
        licenses: list[str] | None = None,
        direct: bool = False,
        optional: bool = False,
        development: bool = False,
    ) -> Component | None:
        """``optional`` is for what is not needed to run it, ``development`` for what is not part of the software at all."""
        from sbombox_core.generate.complete import _license_choices

        if len(self.components) >= _MAX_ENTRIES or not component.purl:
            return None
        ref = component.purl
        self._refs.setdefault(key, ref)
        if direct and ref not in self.direct:
            self.direct.append(ref)
        if (known := self._by_ref.get(ref)) is not None:
            if not development:
                known.scope = "required" if not optional else known.scope
                known.properties.pop(DEVELOPMENT, None)
            if hashes and known.hashes and hashes != known.hashes:  # one release, another file for each platform
                known.hashes = []
            return known
        component.bom_ref = ref
        component.scope = "optional" if optional or development else "required"
        if development:
            component.properties[DEVELOPMENT] = "true"
        component.hashes = [h for h in hashes or component.hashes if len(h.content) == _SIZES.get(h.alg.value)]
        if licenses:
            component.licenses = _license_choices(licenses)
        if wanted and not component.version:
            component.properties[RANGE] = wanted.strip()[:200]
        component.type = component.type or ComponentType.LIBRARY
        self._by_ref[ref] = component
        self.components.append(component)
        self.edges.setdefault(ref, [])
        return component

    def ask_for(self, purl_type: str, name: str, extras: Iterable[str]) -> None:
        """Note that ``name`` is wanted with ``extras``, which bring more packages."""
        self.extras.setdefault((purl_type, name), set()).update(e.strip() for e in extras if e.strip())

    def link(self, source: str, target: str) -> None:
        """What the file calls ``source`` needs what it calls ``target``; either may come later."""
        self._wanted.append((source, target))

    def finish(self) -> Listing:
        """Turn the names in :meth:`link` into references. What the file does not list is left out."""
        for source, target in self._wanted:
            a, b = self._refs.get(source), self._refs.get(target)
            if a and b and a != b and b not in self.edges[a]:
                self.edges[a].append(b)
        self._wanted = []
        if not self.direct:  # nothing else needs these, so the project does
            needed = {t for targets in self.edges.values() for t in targets}
            self.direct = [r for r in self.edges if r not in needed]
        return self

    def mark_direct(self, *names: str) -> None:
        for name in names:
            if (ref := self._refs.get(name)) and ref not in self.direct:
                self.direct.append(ref)


def key_of(component: Component) -> str:
    """What a package is matched on, whatever else its purl says."""
    parsed = PackageURL.from_string(component.purl or "")
    return package_key(parsed.type, parsed.namespace, parsed.name)
