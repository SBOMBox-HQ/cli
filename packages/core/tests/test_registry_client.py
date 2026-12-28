"""Per-host limits, rate-limit waits and network failures of registry lookups. No test uses the network."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import httpx
import pytest
from sbombox_core.enrich import client as module
from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError

if TYPE_CHECKING:
    from collections.abc import Callable

NPM = "https://registry.npmjs.org/"
HEX = "https://hex.pm/"


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> RegistryClient:
    return RegistryClient(httpx.Client(transport=httpx.MockTransport(handler)))


def _sequence(*responses: httpx.Response | Exception) -> tuple[RegistryClient, list[str]]:
    """A client that gets ``responses`` in order, then 200s."""
    left, seen = list(responses), []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        answer = left.pop(0) if left else httpx.Response(200, json={"ok": True})
        if isinstance(answer, Exception):
            raise answer
        return answer

    return _client(handler), seen


def test_each_host_has_its_own_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "HOST_LIMITS", {"registry.npmjs.org": 6})
    monkeypatch.setattr(module, "DEFAULT_HOST_LIMIT", 2)
    lock, active, most = threading.Lock(), {}, {}

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        with lock:
            active[host] = active.get(host, 0) + 1
            most[host] = max(most.get(host, 0), active[host])
        time.sleep(0.01)
        with lock:
            active[host] -= 1
        return httpx.Response(200, json={})

    client = _client(handler)
    urls = [f"{base}{i}" for i in range(24) for base in (NPM, HEX)]
    with ThreadPoolExecutor(20) as pool:
        assert all(a.final for a in pool.map(client.fetch, urls))
    assert most["hex.pm"] == 2 and 2 < most["registry.npmjs.org"] <= 6


def test_a_throttled_request_is_retried_after_the_time_the_host_asks() -> None:
    client, seen = _sequence(httpx.Response(429, headers={"Retry-After": "1"}))
    started = time.monotonic()
    answer = client.fetch(NPM + "a")
    assert time.monotonic() - started >= 0.95
    assert answer.value == {"ok": True} and answer.final and len(seen) == 2
    assert client.slowed_hosts == ["registry.npmjs.org"] and client.skipped_hosts == []


def test_a_burst_of_refusals_is_one_wait_and_halves_the_concurrency() -> None:
    lock, count = threading.Lock(), [0]
    together = threading.Barrier(8)

    def handler(request: httpx.Request) -> httpx.Response:
        with lock:
            count[0] += 1
            first = count[0] <= 8
        if first:
            together.wait(5)
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(200, json={})

    client = _client(handler)
    with ThreadPoolExecutor(8) as pool:
        assert all(a.final for a in pool.map(client.fetch, [f"{HEX}{i}" for i in range(8)]))
    host = client._hosts["hex.pm"]
    assert (host.pauses, host.limit) == (1, 4) and client.skipped_hosts == []


@pytest.mark.parametrize("retry_after", ["3600", format_datetime(datetime.now(UTC) + timedelta(hours=2))], ids=["seconds", "date"])
def test_a_long_wait_ends_lookups_at_that_host_only(retry_after: str) -> None:
    client, seen = _sequence(httpx.Response(429, headers={"Retry-After": retry_after}))
    assert not client.fetch(HEX + "a").final
    assert not client.fetch(HEX + "b").final
    assert client.fetch(NPM + "a").value == {"ok": True}
    assert seen == [HEX + "a", NPM + "a"]
    assert client.skipped_hosts == ["hex.pm"] and client.slowed_hosts == []


def test_a_host_that_keeps_refusing_is_given_up_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "BACKOFF", 0.001)
    client, seen = _sequence(*[httpx.Response(429) for _ in range(10)])
    assert not client.fetch(HEX + "a").final
    assert not client.fetch(HEX + "b").final
    assert len(seen) == module.MAX_TRIES and client.skipped_hosts == ["hex.pm"]


def test_total_wait_for_a_host_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "BACKOFF", 0.01)
    monkeypatch.setattr(module, "MAX_HOST_WAIT", 0.025)
    client, seen = _sequence(*[httpx.Response(429) for _ in range(10)])
    client.fetch(HEX + "a")
    assert len(seen) == 2 and client.skipped_hosts == ["hex.pm"]  # 0.01, then 0.02 would exceed the total


def test_github_quota_is_not_waited_for_but_other_refusals_are_plain_misses() -> None:
    client, seen = _sequence(httpx.Response(403), httpx.Response(403))
    assert not client.fetch("https://api.github.com/repos/a/b/license").final
    assert not client.fetch(NPM + "a").final
    assert client.skipped_hosts == ["api.github.com"] and len(seen) == 2


def test_unavailable_with_a_retry_after_is_a_rate_limit_and_without_one_is_not() -> None:
    client, seen = _sequence(httpx.Response(503, headers={"Retry-After": "0"}), httpx.Response(200, json=1))
    assert client.fetch(NPM + "a").value == 1
    client, seen = _sequence(httpx.Response(503))
    assert not client.fetch(NPM + "a").final
    assert len(seen) == 1 and client.slowed_hosts == []


@pytest.mark.parametrize(("status", "final"), [(404, True), (410, True), (401, False), (302, False), (500, False)])
def test_only_not_found_is_a_final_answer_without_a_body(status: int, final: bool) -> None:
    client, _ = _sequence(httpx.Response(status))
    answer = client.fetch(NPM + "a")
    assert answer.value is None and answer.final is final


def test_a_body_that_is_not_json_is_not_final() -> None:
    client, _ = _sequence(httpx.Response(200, text="<html>"))
    assert not client.fetch(NPM + "a").final


def test_a_dropped_connection_is_tried_once_more() -> None:
    client, seen = _sequence(httpx.RemoteProtocolError("server disconnected"))
    assert client.fetch(NPM + "a").value == {"ok": True} and len(seen) == 2


@pytest.mark.parametrize("error", [httpx.ConnectError("offline"), httpx.ReadTimeout("slow")])
def test_two_hosts_that_never_answered_stop_every_lookup(error: Exception) -> None:
    client, seen = _sequence(error, error)
    with pytest.raises(RegistryUnreachableError, match="registry.npmjs.org"):
        client.fetch(NPM + "a")
    assert not client.stopped and not client.fetch(NPM + "b").final and len(seen) == 1
    with pytest.raises(RegistryUnreachableError, match="hex.pm"):
        client.fetch(HEX + "a")
    assert client.stopped and not client.fetch("https://pub.dev/a").final and len(seen) == 2


def test_one_unreachable_host_does_not_stop_the_others() -> None:
    client, seen = _sequence(httpx.ConnectTimeout("slow"))
    with pytest.raises(RegistryUnreachableError):
        client.fetch(HEX + "a")
    assert client.fetch(NPM + "a").value == {"ok": True}
    assert client.fetch(NPM + "b").value == {"ok": True}
    assert not client.stopped and len(seen) == 3
    assert (client.unreachable_hosts, client.skipped_hosts) == (["hex.pm"], [])


def test_a_host_that_answered_may_be_slow_a_few_times() -> None:
    slow = httpx.ReadTimeout("slow")
    client, seen = _sequence(httpx.Response(200, json={}), slow, httpx.Response(200, json={"late": 1}), *[slow] * 6)
    client.fetch(NPM + "a")
    assert client.fetch(NPM + "b").value == {"late": 1}
    assert client.unreachable_hosts == []
    assert [client.fetch(NPM + n).final for n in "cdef"] == [False] * 4
    assert len(seen) == 9  # the last was not sent
    assert client.unreachable_hosts == ["registry.npmjs.org"]


def test_a_failure_elsewhere_does_not_end_the_wait_for_a_rate_limited_host() -> None:
    client, _ = _sequence(httpx.Response(429, headers={"Retry-After": "1"}), httpx.ConnectError("offline"))
    with ThreadPoolExecutor(1) as pool:
        waiting = pool.submit(client.fetch, HEX + "a")
        while not client.slowed_hosts:
            time.sleep(0.001)
        with pytest.raises(RegistryUnreachableError):
            client.fetch(NPM + "a")
        assert waiting.result(5).value == {"ok": True}


def test_no_client_is_made_until_something_is_asked() -> None:
    with patch("httpx.Client", side_effect=AssertionError("no client")), RegistryClient() as client:
        assert client.skipped_hosts == []


def test_own_client_is_closed_and_a_given_one_is_not() -> None:
    made: list[Any] = []
    real = httpx.Client

    def make(**kwargs: Any) -> httpx.Client:
        assert kwargs["follow_redirects"] is False and kwargs["timeout"] == module.TIMEOUT
        made.append(real(transport=httpx.MockTransport(lambda _: httpx.Response(200, json={}))))
        return made[-1]

    with patch("httpx.Client", make), RegistryClient() as client:
        client.fetch(NPM + "a")
        client.fetch(NPM + "b")
    assert len(made) == 1 and made[0].is_closed
    given = real(transport=httpx.MockTransport(lambda _: httpx.Response(200, json={})))
    with RegistryClient(given) as client:
        client.fetch(NPM + "a")
    assert not given.is_closed
