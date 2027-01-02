"""HTTP for registry lookups: per-host limits, connection reuse and polite retries.

One :class:`RegistryClient` serves a whole run and is shared by its threads:

* Each host has its own cap on requests in flight (:func:`host_limit`), so a
  registry that copes with many does not wait for one that does not.
* A host that answers 429 (or 503 with ``Retry-After``) is left alone for the
  time it asks, by every thread, then asked again at half the concurrency. A
  wait longer than :data:`MAX_RETRY_AFTER`, more than :data:`MAX_HOST_WAIT` in
  total, or :data:`MAX_TRIES` refusals of one request end the lookups at that
  host for this run; other hosts carry on.
* Maven Central limits what one address downloads in a day, and blocks one that
  asks for too much. It is not waited for or asked again: the same files are
  taken from the public copy in :data:`COPIES`, and :attr:`RegistryClient.copied_hosts` says so.
* The first network failure stops every lookup, so an offline machine loses
  one timeout, not one per package.

Redirects are not followed and every request has a timeout.
"""

from __future__ import annotations

import contextlib
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlparse

if TYPE_CHECKING:
    from types import TracebackType

__all__ = ["Answer", "RegistryClient", "RegistryUnreachableError", "USER_AGENT", "host_limit"]

USER_AGENT = "sbombox (+https://sbombox.com)"
#: Seconds before a request is given up.
TIMEOUT = 10.0
#: Requests in flight per host. npm and deps.dev document no rate limit and
#: served these without throttling. PyPI asks clients to keep parallel requests
#: few and the RubyGems API allows 10 a second, so they stay at the default.
#: The list of gems Bundler reads and Maven Central are files on a content network.
HOST_LIMITS = {
    "registry.npmjs.org": 64, "api.deps.dev": 16, "api.osv.dev": 24, "api.nuget.org": 32, "index.rubygems.org": 24,
    "repo1.maven.org": 32, "maven-central.storage-download.googleapis.com": 32, "raw.githubusercontent.com": 48,
    "pkgs.dev.azure.com": 24,
}  # fmt: skip
DEFAULT_HOST_LIMIT = 8
#: A public copy, with the same paths, to go on with when a host refuses.
COPIES = {"repo1.maven.org": "maven-central.storage-download.googleapis.com"}
#: Addresses tried for one document that moved on its own host.
_MAX_MOVES = 4
#: Bytes of answers held on to during a run.
_MAX_KEPT = 48_000_000
#: Times one request is sent to a host that keeps refusing it.
MAX_TRIES = 3
#: Longest single wait accepted from a host, and the most waited for it in one run, in seconds.
MAX_RETRY_AFTER = 10.0
MAX_HOST_WAIT = 20.0
#: First wait when a host throttles without saying for how long; doubles each time.
BACKOFF = 1.0
#: Failed requests after which a host that did answer others is given up on.
MAX_FAILURES = 3


class RegistryUnreachableError(Exception):
    """A host could not be reached; :attr:`RegistryClient.stopped` says whether any other could."""


@dataclass(frozen=True)
class Answer:
    """A response body, or ``None``; ``final`` is false when asking again later could give more."""

    value: Any = None
    final: bool = True
    #: When the file was put there, as far as its server says.
    modified: datetime | None = None
    #: Where the server says it is instead; asking there is up to the caller.
    moved: str | None = None
    #: The server could not make sense of the request.
    malformed: bool = False


@dataclass
class _Host:
    name: str
    limit: int
    changed: threading.Condition = field(default_factory=threading.Condition)
    active: int = 0
    resume_at: float = 0.0
    waited: float = 0.0
    #: Number of pauses so far. Requests refused in the same burst share one.
    pauses: int = 0
    throttled: bool = False
    given_up: bool = False
    #: Whether a copy of it is asked instead since it refused.
    copied: bool = False
    answered: bool = False
    failures: int = 0


def host_limit(host: str) -> int:
    """Most requests in flight to ``host``."""
    return HOST_LIMITS.get(host, DEFAULT_HOST_LIMIT)


class _Answers:
    """Answers of this run, as different steps ask the same, and which are on their way."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.had: dict[tuple[str, bool], Answer] = {}
        self.size = 0
        self.asking: dict[tuple[str, bool], threading.Event] = {}
        #: Hosts that refused, whose copy every step asks from then on.
        self.refused: set[str] = set()


class RegistryClient:
    """Fetches registry documents; safe to share between threads.

    One made from another shares its connections and answers, but counts by itself which hosts failed.
    """

    def __init__(self, client: Any = None) -> None:
        self._shared = client if isinstance(client, RegistryClient) else None
        self._answers: _Answers = self._shared._answers if self._shared is not None else _Answers()
        self._client = client if self._shared is None else None
        self._owned = client is None
        self._lock = threading.Lock()
        self._hosts: dict[str, _Host] = {}
        self._stopped = threading.Event()
        #: URL -> an answer already had, from a request for many at once.
        self.known: dict[str, Answer] = {}

    def __enter__(self) -> RegistryClient:
        return self

    def __exit__(self, kind: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        if self._owned and self._client is not None:
            self._client.close()

    @property
    def stopped(self) -> bool:
        """True once several hosts failed and none answered: there is no network."""
        return self._stopped.is_set()

    @property
    def skipped_hosts(self) -> list[str]:
        """Hosts given up on because they limited or blocked us: some lookups are missing."""
        return sorted(h.name for h in self._hosts.values() if h.given_up and not h.failures and not h.copied)

    @property
    def copied_hosts(self) -> list[str]:
        """Hosts that limited or blocked us in this run, at any step, whose copy was asked instead."""
        return sorted(self._answers.refused)

    @property
    def answered_hosts(self) -> list[str]:
        return sorted(h.name for h in self._hosts.values() if h.answered)

    @property
    def unreachable_hosts(self) -> list[str]:
        """Hosts that did not answer every request: some lookups are missing."""
        return sorted(h.name for h in self._hosts.values() if h.failures)

    @property
    def slowed_hosts(self) -> list[str]:
        """Hosts that rate-limited us but answered after a wait: nothing is missing."""
        return sorted(h.name for h in self._hosts.values() if h.throttled and not h.given_up)

    def fetch(self, url: str, *, accept_json: bool = True, body: Any = None, span: str = "", raw: int = 0, head: bool = False) -> Answer:
        """GET ``url``, or POST ``body`` to it. Raises :class:`RegistryUnreachableError` when the host never answered.

        One host that fails does not hold up the others: it is not asked again.
        A host that did answer before may miss a few requests.

        With ``span``, an HTTP range such as ``0-99`` or ``-100``, the answer is
        ``(those bytes, where they start, the size of the whole file)``, or
        nothing from a host that cannot send a part. With ``raw`` it is the bytes
        of the file, if there are no more than that. With ``head`` only the
        headers are asked for, and are the answer, by lower-case name.
        """
        if url in self.known and not (span or raw or head):
            return self.known[url]
        if body is not None or span or raw or head:
            return self._fetch(url, accept_json, body, span, raw, head)
        key, answers = (url, accept_json), self._answers
        while True:
            with answers.lock:
                if key in answers.had:
                    return answers.had[key]
                if (other := answers.asking.get(key)) is None:
                    mine = answers.asking[key] = threading.Event()
                    break
            other.wait()
        try:
            return self._fetch(url, accept_json, keep=True)
        finally:
            with answers.lock:
                del answers.asking[key]
            mine.set()

    def _fetch(
        self, url: str, accept_json: bool, body: Any = None, span: str = "", raw: int = 0, head: bool = False, keep: bool = False
    ) -> Answer:
        host = self._host(urlparse(url).hostname or "")
        for _ in range(MAX_TRIES):
            burst = self._enter(host)
            if burst is None:
                if host.copied:
                    return self._fetch(_at_the_copy(url), accept_json, body, span, raw, head, keep)
                return Answer(final=False)
            try:
                resp = self._send(url, host, body, span, raw, head)
                if resp is None:
                    return Answer(final=False)
            finally:
                self._leave(host)
            # Maven Central answers 403 for every file once it has blocked an address for asking too much.
            blocked = resp.status_code == 403 and (host.name in COPIES or host.name in COPIES.values())
            wait = _throttle_wait(resp, host)
            if wait is None and not blocked:
                if head:
                    found = {k.lower(): v for k, v in resp.headers.items()} if resp.status_code == 200 else None
                    return Answer(found, final=resp.status_code in (200, 404, 410))
                answer = _part(resp) if span else _whole(resp) if raw else _read(resp, accept_json)
                if keep and answer.final:
                    with self._answers.lock:
                        if (size := self._answers.size + len(resp.content)) <= _MAX_KEPT:
                            self._answers.had[url, accept_json], self._answers.size = answer, size
                return answer
            if host.name in COPIES:
                self._answers.refused.add(host.name)
                with host.changed:
                    host.given_up = host.copied = True
                    host.changed.notify_all()
                return self._fetch(_at_the_copy(url), accept_json, body, span, raw, head, keep)
            if wait is None:  # the copy has blocked us too
                break
            if not self._pause(host, wait, burst):
                return Answer(final=False)
        with host.changed:
            host.given_up = True
            host.changed.notify_all()
        return Answer(final=False)

    def _send(self, url: str, host: _Host, body: Any = None, span: str = "", raw: int = 0, head: bool = False) -> Any:
        """The response, or ``None`` when a host that answered before did not this time."""
        import httpx

        client = self._http()

        def send() -> Any:
            if span:
                with client.stream(
                    "GET", url, headers={"Range": f"bytes={span}", "Accept-Encoding": "identity"}
                ) as resp:
                    if resp.status_code == 206:  # anything else could be the whole file
                        resp.read()
                    return resp
            if raw:
                with client.stream("GET", url) as resp:
                    data = bytearray()
                    for chunk in resp.iter_bytes() if resp.status_code == 200 else ():
                        data += chunk
                        if len(data) > raw:
                            break
                    resp.extensions["sbombox.body"] = bytes(data) if len(data) <= raw else None
                    return resp
            if head:
                return client.head(url)
            if body is not None:
                return client.post(url, json=body)
            place = url
            for _ in range(_MAX_MOVES):
                resp = client.get(place)
                if resp.status_code not in (301, 302, 303, 307, 308) or not (moved := _moved_within(place, resp)):
                    break
                place = moved
            return resp

        try:
            try:
                resp = send()
            except httpx.TransportError as exc:
                # The server closed a connection we were reusing, or was slow once. Twice is a failure.
                if not (host.answered or isinstance(exc, (httpx.RemoteProtocolError, httpx.ReadError))):
                    raise
                resp = send()
        except httpx.TransportError as exc:
            with host.changed:
                host.failures += 1
                if host.answered and host.failures < MAX_FAILURES:
                    return None
                host.given_up = True
                host.changed.notify_all()
            if host.answered:
                return None
            if self._no_network():
                self._stop()
            raise RegistryUnreachableError(f"{host.name}: {exc}") from exc
        host.answered = True
        return resp

    def _no_network(self) -> bool:
        with self._lock:
            hosts = list(self._hosts.values())
        return sum(h.failures > 0 for h in hosts) > 1 and not any(h.answered for h in hosts)

    def _http(self) -> Any:
        if self._shared is not None:
            return self._shared._http()
        with self._lock:
            if self._client is None:
                import httpx

                # Concurrency is capped per host here, so the pool only has to keep connections open.
                self._client = httpx.Client(
                    timeout=TIMEOUT,
                    follow_redirects=False,
                    headers={"User-Agent": USER_AGENT},
                    limits=httpx.Limits(max_connections=None, max_keepalive_connections=256),
                )
            return self._client

    def _host(self, name: str) -> _Host:
        with self._lock:
            if name not in self._hosts:
                refused = name in self._answers.refused
                self._hosts[name] = _Host(name, host_limit(name), given_up=refused, copied=refused)
            return self._hosts[name]

    def _stop(self) -> None:
        self._stopped.set()
        with self._lock:
            hosts = list(self._hosts.values())
        for host in hosts:
            with host.changed:
                host.changed.notify_all()

    def _enter(self, host: _Host) -> int | None:
        """Take a slot at ``host``, waiting for one and for any pause; ``None`` when not to ask."""
        with host.changed:
            while not (host.given_up or self.stopped):
                pause = host.resume_at - time.monotonic()
                if pause <= 0 and host.active < host.limit:
                    host.active += 1
                    return host.pauses
                host.changed.wait(pause if pause > 0 else None)
            return None

    def _leave(self, host: _Host) -> None:
        with host.changed:
            host.active -= 1
            host.changed.notify()

    def _pause(self, host: _Host, wait: float, burst: int) -> bool:
        """Leave ``host`` alone for ``wait`` seconds; false when that is not worth it."""
        with host.changed:
            host.throttled = True
            if host.given_up:
                return False
            if host.pauses != burst:  # refused in a burst another thread has already paused for
                return True
            if wait > MAX_RETRY_AFTER or host.waited + wait > MAX_HOST_WAIT:
                host.given_up = True
                host.changed.notify_all()
                return False
            host.pauses += 1
            host.waited += wait
            host.resume_at = time.monotonic() + wait
            host.limit = max(1, host.limit // 2)
            host.changed.notify_all()
            return True


def _at_the_copy(url: str) -> str:
    host = urlparse(url).hostname or ""
    return url.replace(f"://{host}/", f"://{COPIES[host]}/", 1)


def _moved_within(url: str, resp: Any) -> str | None:
    """Where a document moved to, if that is on the same host."""
    target = urljoin(url, resp.headers.get("Location") or url)
    old, new = urlparse(url), urlparse(target)
    return target if target != url and new.scheme == "https" and new.netloc == old.netloc else None


def _throttle_wait(resp: Any, host: _Host) -> float | None:
    """Seconds to wait when ``resp`` is a rate limit, else ``None``."""
    retry_after = _retry_after(resp.headers.get("Retry-After"))
    if resp.status_code == 429:
        return retry_after if retry_after is not None else BACKOFF * 2**host.pauses
    if resp.status_code == 503 and retry_after is not None:
        return retry_after
    if resp.status_code == 403 and host.name == "api.github.com":
        # GitHub's hourly quota: without a Retry-After it is not worth waiting for.
        return retry_after if retry_after is not None else float("inf")
    return None


def _date(value: str | None) -> datetime | None:
    try:
        when = parsedate_to_datetime(value) if value else None
    except ValueError:
        return None
    return when.replace(tzinfo=UTC) if when is not None and when.tzinfo is None else when


def _modified(resp: Any) -> datetime | None:
    """When a file was published. Google's copy of Maven Central keeps that apart from when it took the file."""
    if original := _date(resp.headers.get("x-goog-meta-last-modified")):
        return original
    if original := resp.headers.get("x-goog-meta-mtime"):  # those it took before 2019
        with contextlib.suppress(ValueError):
            return datetime.fromisoformat(original[:19]).replace(tzinfo=UTC)
    return _date(resp.headers.get("Last-Modified"))


def _retry_after(value: str | None) -> float | None:
    """A ``Retry-After`` header (seconds or an HTTP date) in seconds from now."""
    if not value:
        return None
    if value.strip().isdecimal():
        return float(value.strip()[:9])
    when = _date(value)
    return None if when is None else max(0.0, (when - datetime.now(UTC)).total_seconds())


def _part(resp: Any) -> Answer:
    place = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", resp.headers.get("Content-Range", ""))
    if resp.status_code != 206 or place is None or len(resp.content) != int(place[2]) - int(place[1]) + 1:
        return Answer(final=resp.status_code < 500)
    return Answer((resp.content, int(place[1]), int(place[3])))


def _whole(resp: Any) -> Answer:
    if resp.status_code in (301, 302, 303, 307, 308):
        return Answer(moved=resp.headers.get("Location"))
    if resp.status_code != 200:
        return Answer(final=resp.status_code in (404, 410))
    return Answer(resp.extensions["sbombox.body"])


def _read(resp: Any, accept_json: bool) -> Answer:
    if resp.status_code != 200:
        moved = resp.headers.get("Location") if resp.status_code in (301, 302, 303, 307, 308) else None
        return Answer(final=resp.status_code in (404, 410), malformed=resp.status_code == 400, moved=moved)
    if not accept_json:
        return Answer(resp.text, modified=_modified(resp))
    try:
        return Answer(resp.json())
    except ValueError:
        return Answer(final=False)
