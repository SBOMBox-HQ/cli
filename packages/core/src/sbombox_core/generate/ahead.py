"""Asks registries about what the lockfiles have while the generator still runs.

Most of the time a scan takes is spent waiting: for the generator to read the
project, and for registries to answer. Lockfiles say what will be asked about, so
the questions are sent at once. The answers wait in :attr:`LookupsAhead.found`
for :mod:`sbombox_core.generate.complete`, which asks itself about anything else.
Only what a lookup there would ask about is asked: a package that may be private
is not (see :mod:`sbombox_core.generate.sources`).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

from packageurl import PackageURL

from sbombox_core.generate.lockfiles import TEST_FOLDERS

if TYPE_CHECKING:
    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import RegistryClient
    from sbombox_core.enrich.registries import PackageFacts
    from sbombox_core.generate.sources import PackageSources, ProjectFiles

__all__ = ["LookupsAhead"]

_log = logging.getLogger(__name__)

#: Those a lookup needs nothing but the lockfile for. Java's are asked about when it is known which there are.
_TYPES = frozenset(("npm", "cargo", "gem", "golang", "nuget", "hex", "pub"))

Key = tuple[str, str, str, str]


class LookupsAhead:
    """The lookups for one project. :meth:`stop` ends them early; :meth:`wait` gives them time to finish."""

    def __init__(self, files: ProjectFiles, sources: PackageSources, cache: LookupCache | None, client: RegistryClient | None = None) -> None:
        self._cache = cache
        self._client = client
        self._stopped = threading.Event()
        self._found: dict[Key, tuple[set[str], PackageFacts]] = {}
        self._todo = _wanted(files, sources)
        self._thread = threading.Thread(target=self._run, name="lookups", daemon=True)
        if self._todo:
            self._thread.start()

    def stop(self) -> None:
        self._stopped.set()

    def wait(self) -> None:
        if self._todo:
            self._thread.join()

    def facts(self, purl_type: str, namespace: str | None, name: str, version: str, needs: set[str]) -> PackageFacts | None:
        """What was found about a package, if that was looked for."""
        asked, facts = self._found.get((purl_type, namespace or "", name, version), (set(), None))
        return facts if needs <= asked else None

    def _run(self) -> None:
        from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError, host_limit
        from sbombox_core.enrich.registries import first_host, lookup, prefetch

        by_type: dict[str, list[tuple[Key, set[str], list[str]]]] = {}
        for key, (needs, feeds) in self._todo.items():
            by_type.setdefault(key[0], []).append((key, needs, feeds))

        def ask(item: tuple[Key, set[str], list[str]]) -> None:
            (purl_type, namespace, name, version), needs, feeds = item
            if self._stopped.is_set() or http.stopped:
                return
            try:
                facts = lookup(purl_type, namespace or None, name, version, http, set(needs), self._cache, feeds=feeds)
            except RegistryUnreachableError:
                return
            self._found[item[0]] = (needs, facts)

        def ask_all(purl_type: str) -> None:
            with ThreadPoolExecutor(max_workers=host_limit(first_host(purl_type))) as pool:
                list(pool.map(ask, by_type[purl_type]))

        try:
            with RegistryClient(self._client) as http, ThreadPoolExecutor(max_workers=len(by_type)) as ecosystems:
                try:
                    prefetch([(t, ns or None, n, v, needs) for (t, ns, n, v), (needs, _) in self._todo.items()], http, self._cache)
                except RegistryUnreachableError:
                    return
                list(ecosystems.map(ask_all, by_type))
                if http.skipped_hosts or http.unreachable_hosts:  # asked again later, which also tells the user
                    self._found = {k: v for k, v in self._found.items() if not _missing(*v)}
        except Exception:  # what is not found here is looked up later, where a failure is reported
            _log.info("Lookups ahead failed", exc_info=True)


def _missing(needs: set[str], facts: PackageFacts) -> bool:
    has: dict[str, Any] = {"license": facts.licenses, "supplier": facts.supplier, "hash": facts.hash}
    return any(not has[need] for need in needs)


def _wanted(files: ProjectFiles, sources: PackageSources) -> dict[Key, tuple[set[str], list[str]]]:
    """The packages of the lockfiles that will be asked about, what is needed, and other feeds that may have them."""
    wanted: dict[Key, tuple[set[str], list[str]]] = {}
    packages: list[tuple[str, Any]] = []
    located: dict[str | None, set[str]] = {}
    for lock in files.locks:
        folder = lock.path.relative_to(files.root)
        if lock.type not in _TYPES or not files.include_tests and any(map(TEST_FOLDERS.fullmatch, folder.parts[:-1])):
            continue
        for package in lock.packages if lock.shipped is None or files.include_dev else lock.shipped:
            if package.version and not package.local:
                try:
                    purl = PackageURL(package.type, package.namespace or None, package.name, package.version).to_string()
                except ValueError:
                    continue
                located.setdefault(purl, set()).add(f"/{folder.as_posix()}")
                packages.append((purl, package))
    judge: Callable[..., str | None] = sources.withheld
    before, files.located = files.located, located  # type: ignore[assignment]
    try:
        for purl, package in packages:
            key = (package.type, package.namespace or "", package.name, package.version)
            if key in wanted or judge(package.type, package.namespace or None, package.name, package.version, purl=purl) is not None:
                continue
            needs = {"supplier", *(() if package.licenses else ("license",)), *(() if package.hashes else ("hash",))}
            wanted[key] = (needs, sources.nuget_feeds(package.name, purl) if package.type == "nuget" else [])
    finally:
        files.located = before
    return wanted
