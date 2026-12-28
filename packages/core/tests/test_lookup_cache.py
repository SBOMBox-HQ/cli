"""The local cache of registry answers: what it keeps, for how long, and what it refuses to trust."""

from __future__ import annotations

import json
import os
import stat
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from sbombox_core import load
from sbombox_core.enrich import cache as module
from sbombox_core.enrich.cache import GAP_AGE, MAX_AGE, LookupCache, default_directory
from sbombox_core.enrich.client import RegistryClient
from sbombox_core.enrich.registries import lookup
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.python import complete_python_sbom

if TYPE_CHECKING:
    from pathlib import Path

posix = pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX permissions")
INTEGRITY = "sha512-" + "A" * 86 + "=="
LODASH = {"license": "MIT", "author": {"name": "John-David Dalton"}, "dist": {"integrity": INTEGRITY}}
ALL = {"license", "supplier", "hash"}


@pytest.fixture(autouse=True)
def _environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("CI", "XDG_CACHE_HOME", "SBOMBOX_CACHE_DIR", "SBOMBOX_NO_CACHE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))


@pytest.fixture
def cache(tmp_path: Path) -> LookupCache:
    return LookupCache(tmp_path / "cache")


def _entries(cache: LookupCache) -> list[Path]:
    return sorted(cache.directory.glob("lookups/*/*.json"))


def _http(routes: dict[str, Any], seen: list[str] | None = None) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(str(request.url))
        for prefix, body in routes.items():
            if str(request.url).startswith(prefix):
                return httpx.Response(body) if isinstance(body, int) else httpx.Response(200, json=body)
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


def _ask(cache: LookupCache, routes: dict[str, Any], needs: set[str], name: str = "lodash") -> tuple[Any, list[str]]:
    seen: list[str] = []
    facts = lookup("npm", None, name, "4.17.21", RegistryClient(_http(routes, seen)), needs, cache)
    return facts, seen


NPM = "https://registry.npmjs.org/"


# ------------------------------------------------------------------ storage


def test_values_come_back_until_they_expire(cache: LookupCache, monkeypatch: pytest.MonkeyPatch) -> None:
    cache.put("a", {"x": 1})
    cache.put("b", {"x": 2}, max_age=GAP_AGE)
    assert (cache.get("a"), cache.get("b"), cache.get("c")) == ({"x": 1}, {"x": 2}, None)
    now = time.time()
    monkeypatch.setattr(module.time, "time", lambda: now + GAP_AGE + 1)
    assert (cache.get("a"), cache.get("b")) == ({"x": 1}, None)
    monkeypatch.setattr(module.time, "time", lambda: now + MAX_AGE + 1)
    assert cache.get("a") is None


@pytest.mark.parametrize(
    "damage",
    [
        b"",
        b"{",
        b"[]",
        b"\xff\xfe",
        b"[" * 100_000,
        b"x" * (module._MAX_BYTES + 1),
        {"format": 0},
        {"key": "other"},
        {"value": []},
        {"saved": "now"},
        {"saved": 4_000_000_000},
        {"max_age": None},
    ],
)
def test_a_damaged_entry_is_a_miss_and_is_replaced(cache: LookupCache, damage: bytes | dict[str, Any]) -> None:
    cache.put("a", {"x": 1})
    [path] = _entries(cache)
    if isinstance(damage, dict):
        damage = json.dumps({**json.loads(path.read_text()), **damage}).encode()
    path.write_bytes(damage)
    assert cache.get("a") is None and cache.problem is None
    cache.put("a", {"x": 2})
    assert cache.get("a") == {"x": 2}


def test_an_entry_cannot_extend_its_own_life(cache: LookupCache) -> None:
    cache.put("a", {"x": 1})
    [path] = _entries(cache)
    entry = json.loads(path.read_text())
    path.write_text(json.dumps({**entry, "saved": entry["saved"] - MAX_AGE - 1, "max_age": 1e12}))
    assert cache.get("a") is None


@posix
def test_files_and_folders_are_private_and_no_temporary_file_is_left(cache: LookupCache) -> None:
    old = os.umask(0)
    try:
        cache.put("a", {"x": 1})
    finally:
        os.umask(old)
    for path in [cache.directory, *cache.directory.rglob("*")]:
        assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600), path
    assert not list(cache.directory.rglob(".new-*"))


@posix
@pytest.mark.parametrize("how", ["shared", "symlink", "file"])
def test_a_folder_others_could_have_written_is_not_used(tmp_path: Path, how: str) -> None:
    root = tmp_path / "cache" / "lookups"
    root.parent.mkdir()
    if how == "shared":
        root.mkdir()
        root.chmod(0o777)
    elif how == "symlink":
        (tmp_path / "elsewhere").mkdir()
        root.symlink_to(tmp_path / "elsewhere")
    else:
        root.write_text("")
    cache = LookupCache(tmp_path / "cache")
    cache.put("a", {"x": 1})
    assert cache.get("a") is None and cache.problem and str(root) in cache.problem


@posix
def test_a_folder_of_another_user_is_not_used(cache: LookupCache, monkeypatch: pytest.MonkeyPatch) -> None:
    uid = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: uid + 1)
    assert cache.get("a") is None and cache.problem and "another user" in cache.problem


@posix
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can write anywhere")
def test_an_unwritable_folder_turns_the_cache_off_quietly(tmp_path: Path) -> None:
    (tmp_path / "locked").mkdir(mode=0o500)
    cache = LookupCache(tmp_path / "locked" / "cache")
    facts, _ = _ask(cache, {NPM: LODASH}, ALL)
    assert facts.licenses == ["MIT"] and cache.problem and "cannot create" in cache.problem

    readonly = LookupCache(tmp_path / "readonly")
    readonly.put("a", {"x": 1})
    (tmp_path / "readonly" / "lookups").chmod(0o500)
    for i in range(20):
        readonly.put(f"k{i}", {"x": 1})
    (tmp_path / "readonly" / "lookups").chmod(0o700)
    assert readonly.problem and "cannot write" in readonly.problem


@posix
def test_a_linked_entry_is_not_followed(cache: LookupCache, tmp_path: Path) -> None:
    cache.put("a", {"x": 1})
    [path] = _entries(cache)
    path.rename(tmp_path / "moved.json")
    path.symlink_to(tmp_path / "moved.json")
    assert cache.get("a") is None


def test_parallel_writers_leave_one_whole_entry(cache: LookupCache) -> None:
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda i: LookupCache(cache.directory).put("a", {"x": "y" * 5000, "i": i}), range(64)))
    value = cache.get("a")
    assert value is not None and len(value["x"]) == 5000 and len(_entries(cache)) == 1


def test_old_entries_are_deleted_once_a_day_and_other_files_never(cache: LookupCache) -> None:
    cache.put("old", {"x": 1})
    [old] = _entries(cache)
    cache.put("new", {"x": 1})
    mine = old.parent / "notes.txt"
    mine.write_text("keep")
    past = time.time() - MAX_AGE - 10
    os.utime(old, (past, past))
    os.utime(mine, (past, past))
    LookupCache(cache.directory).get("new")
    assert old.exists()  # pruned today already
    os.utime(cache.directory / "lookups" / "pruned", (past, past))
    again = LookupCache(cache.directory)
    assert again.get("new") == {"x": 1}
    assert not old.exists() and mine.exists()


# ------------------------------------------------------------------ where it is


def test_the_folder_follows_the_environment_then_the_platform(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    home = tmp_path / "home"
    monkeypatch.setattr(sys, "platform", "linux")
    assert default_directory() == home / ".cache" / "sbombox"
    monkeypatch.setattr(sys, "platform", "darwin")
    assert default_directory() == home / "Library" / "Caches" / "sbombox"
    monkeypatch.setenv("XDG_CACHE_HOME", "relative")
    assert default_directory() == home / "Library" / "Caches" / "sbombox"
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    assert default_directory() == tmp_path / "xdg" / "sbombox"
    monkeypatch.setenv("SBOMBOX_CACHE_DIR", str(tmp_path / "mine"))
    chosen = LookupCache.from_environment()
    assert chosen is not None and chosen.directory == tmp_path / "mine"
    assert not (tmp_path / "mine").exists()  # nothing is created before it is needed


def test_the_cache_can_be_turned_off_and_is_off_in_ci_unless_a_folder_is_named(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert LookupCache.from_environment() is not None
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    assert LookupCache.from_environment() is None
    monkeypatch.setenv("SBOMBOX_CACHE_DIR", str(tmp_path / "mine"))
    assert LookupCache.from_environment() is not None
    monkeypatch.setenv("SBOMBOX_NO_CACHE", "1")
    assert LookupCache.from_environment() is None


# ------------------------------------------------------------------ lookups


def test_a_second_lookup_asks_nothing_and_says_the_same(cache: LookupCache) -> None:
    first, seen = _ask(cache, {NPM: LODASH}, ALL)
    assert len(seen) == 1 and not first.cached
    second, seen = _ask(cache, {}, ALL)
    assert seen == [] and second.cached and second == first
    assert second.hash == ("SHA-512", "0" * 128) and second.supplier_source == "registry"
    _, seen = _ask(cache, {}, {"license"})
    assert seen == []


def test_an_entry_that_was_asked_for_less_is_completed(cache: LookupCache) -> None:
    routes = {NPM: {**LODASH, "license": "SEE LICENSE IN x"}, "https://api.deps.dev/": {"licenses": ["MIT"]}}
    facts, seen = _ask(cache, routes, {"hash"})
    assert facts.licenses == ["SEE LICENSE IN x"] and len(seen) == 1
    facts, seen = _ask(cache, routes, {"license"})
    assert facts.licenses == ["MIT"] and len(seen) == 2
    facts, seen = _ask(cache, routes, {"license", "hash"})
    assert facts.licenses == ["MIT"] and facts.hash and seen == []


@pytest.mark.parametrize("failure", [429, 403, 500, 302])
def test_an_answer_with_a_failure_in_it_is_not_kept(
    cache: LookupCache, failure: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sbombox_core.enrich.client.BACKOFF", 0.001)
    # npm answers without a licence; deps.dev, which might have one, fails.
    facts, _ = _ask(cache, {NPM: {"author": "A"}, "https://api.deps.dev/": failure}, ALL)
    assert facts.supplier == "A" and _entries(cache) == []


def test_not_found_is_not_kept_and_a_gap_is_asked_about_sooner(cache: LookupCache) -> None:
    _ask(cache, {}, ALL)
    assert _entries(cache) == []
    _ask(cache, {NPM: {"license": "MIT", "author": "A"}}, ALL)  # no digest
    [entry] = [json.loads(p.read_text()) for p in _entries(cache)]
    assert entry["max_age"] == GAP_AGE


@pytest.mark.parametrize(
    "change",
    [
        {"hash": ["SHA-512", "../../etc"]},
        {"hash": ["MD5", "a" * 32]},
        {"hash": "a"},
        {"supplier": {"name": "x"}},
        {"supplier_url": "javascript:alert(1)"},
        {"supplier_source": "stated-by-me"},
        {"supplier_source": ["registry"]},
        {"licenses": "MIT"},
        {"licenses": [1]},
        {"authors": ["x" * 5000]},
        {"extra": 1},
    ],
)
def test_fields_a_lookup_could_not_have_written_are_a_miss(cache: LookupCache, change: dict[str, Any]) -> None:
    _ask(cache, {NPM: LODASH}, ALL)
    [path] = _entries(cache)
    entry = json.loads(path.read_text())
    entry["value"]["facts"].update(change)
    path.write_text(json.dumps(entry))
    facts, seen = _ask(cache, {NPM: LODASH}, ALL)
    assert len(seen) == 1 and facts.licenses == ["MIT"] and facts.supplier == "John-David Dalton"


@pytest.mark.parametrize("asked", [None, "license", [["license"]], [{}]])
def test_an_entry_that_does_not_say_what_was_asked_is_a_miss(cache: LookupCache, asked: Any) -> None:
    _ask(cache, {NPM: LODASH}, ALL)
    [path] = _entries(cache)
    entry = json.loads(path.read_text())
    entry["value"]["asked"] = asked
    path.write_text(json.dumps(entry))
    assert len(_ask(cache, {NPM: LODASH}, ALL)[1]) == 1


def test_an_entry_moved_to_another_package_is_a_miss(cache: LookupCache) -> None:
    _ask(cache, {NPM: LODASH}, ALL)
    [path] = _entries(cache)
    _ask(cache, {NPM: {"license": "ISC", "author": "E"}}, ALL, name="evil")
    [other] = [p for p in _entries(cache) if p != path]
    path.write_bytes(other.read_bytes())
    facts, seen = _ask(cache, {NPM: LODASH}, ALL)
    assert len(seen) == 1 and facts.licenses == ["MIT"]


# ------------------------------------------------------------------ whole SBOMs


def _sbom(purl: str) -> Any:
    lib = {"type": "library", "name": purl.split("/")[1].split("@")[0], "version": purl.split("@")[1], "purl": purl}
    return load(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [lib]}))


def test_a_repeat_run_gives_the_same_sbom_without_requests(cache: LookupCache, tmp_path: Path) -> None:
    dumps = []
    for routes in ({NPM: LODASH}, {}):
        seen: list[str] = []
        sbom = _sbom("pkg:npm/lodash@4.17.21")
        details = complete_sbom(sbom, tmp_path, ["npm"], registry=True, client=_http(routes, seen), cache=cache)
        dumps.append(sbom.components[0].model_dump())
        assert (len(seen), details.from_cache) == ((1, 0) if routes else (0, 1))
        assert details.from_registry == 1
    assert dumps[0] == dumps[1] and dumps[0]["properties"]["sbombox:supplier:source"] == "registry"


def test_python_answers_are_kept_too(cache: LookupCache, tmp_path: Path) -> None:
    body = {
        "info": {"license": "x" * 9000, "author": "Kenneth", "summary": "HTTP", "description": "long " * 9000,
                 "classifiers": ["License :: OSI Approved :: MIT License", 3]},
        "urls": [{"packagetype": "sdist", "digests": {"sha256": "a" * 64}, "url": "https://x"}, "junk"],
    }
    dumps = []
    for routes in ({"https://pypi.org/pypi/requests/2.32.3/json": body}, {}):
        seen: list[str] = []
        sbom = _sbom("pkg:pypi/requests@2.32.3")
        details = complete_python_sbom(sbom, tmp_path, registry=True, client=_http(routes, seen), cache=cache)
        dumps.append(sbom.components[0].model_dump())
        assert (len(seen), details.from_cache) == ((1, 0) if routes else (0, 1))
    assert dumps[0] == dumps[1]
    component = sbom.components[0]
    assert component.licenses[0].expression == "MIT" and component.supplier.name == "Kenneth"
    assert component.description == "HTTP" and component.hashes[0].content == "a" * 64
    assert _entries(cache)[0].stat().st_size < 1000


def test_without_registry_the_cache_is_not_even_read(cache: LookupCache, tmp_path: Path) -> None:
    _ask(cache, {NPM: LODASH}, ALL)
    sbom = _sbom("pkg:npm/lodash@4.17.21")
    complete_sbom(sbom, tmp_path, ["npm"], registry=False, cache=cache)
    assert sbom.components[0].licenses == [] and sbom.components[0].supplier is None
