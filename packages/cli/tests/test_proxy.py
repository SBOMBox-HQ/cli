"""The API client honours the environment's proxy and CA settings, and keeps its connect retries."""
from __future__ import annotations

import ssl
from typing import TYPE_CHECKING

import httpx
import pytest
from sbombox_cli.api_client import _MAX_RETRIES, ApiClient, _ConnectRetry
from sbombox_cli.config import CliConfig

if TYPE_CHECKING:
    from pathlib import Path

API = "https://api.sbombox.com"


@pytest.fixture(autouse=True)
def _no_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)


def _transport_for(url: str) -> httpx.BaseTransport:
    with ApiClient(CliConfig(api_url=API, token="t")) as client:
        return client._client._transport_for_url(httpx.URL(url))


def _proxy_url(transport: httpx.BaseTransport) -> str | None:
    assert isinstance(transport, _ConnectRetry) and transport.retries == _MAX_RETRIES
    proxy = getattr(transport.inner._pool, "_proxy_url", None)  # httpcore.HTTPProxy
    return None if proxy is None else f"{proxy.scheme.decode()}://{proxy.host.decode()}:{proxy.port}"


def test_https_proxy_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
    transport = _transport_for(f"{API}/api/v1/sboms/")
    assert _proxy_url(transport) == "http://proxy.corp.example:3128"


def test_no_proxy_bypasses_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
    monkeypatch.setenv("NO_PROXY", "api.sbombox.com")
    transport = _transport_for(f"{API}/api/v1/sboms/")
    assert _proxy_url(transport) is None
    # Other hosts still go through the proxy.
    assert _proxy_url(_transport_for("https://other.example/")) == "http://proxy.corp.example:3128"


def test_all_proxy_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALL_PROXY", "http://proxy.corp.example:8080")
    assert _proxy_url(_transport_for(f"{API}/")) == "http://proxy.corp.example:8080"


def test_without_a_proxy_the_direct_transport_is_used() -> None:
    assert _proxy_url(_transport_for(f"{API}/")) is None


def test_connect_failures_are_retried_and_nothing_else(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sbombox_cli.api_client.time.sleep", lambda s: None)
    calls: list[int] = []

    def flaky(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        if len(calls) < 3:
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(500)

    transport = _ConnectRetry(httpx.MockTransport(flaky), retries=_MAX_RETRIES)
    with httpx.Client(transport=transport) as client:
        assert client.get(f"{API}/").status_code == 500
    assert len(calls) == 3  # two refused connects, then one answer, which is never retried

    calls.clear()

    def down(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        raise httpx.ConnectError("refused", request=request)

    with httpx.Client(transport=_ConnectRetry(httpx.MockTransport(down), retries=2)) as client, \
            pytest.raises(httpx.ConnectError):
        client.get(f"{API}/")
    assert len(calls) == 3


def test_ssl_cert_file_is_read(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A corporate CA bundle in SSL_CERT_FILE is loaded (a broken one fails loudly)."""
    bundle = tmp_path / "ca.pem"
    bundle.write_text("not a certificate\n")
    monkeypatch.setenv("SSL_CERT_FILE", str(bundle))
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
    with pytest.raises(ssl.SSLError):
        ApiClient(CliConfig(api_url=API, token="t"))
