"""HTTP API client for the SBOMBox backend.

Uses ``httpx`` with automatic retries and structured error handling.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import httpx

from sbombox_cli.config import CliConfig

# Exit codes -----------------------------------------------------------------

EXIT_OK = 0
EXIT_POLICY_FAIL = 1
EXIT_USAGE = 2
EXIT_NETWORK = 3
EXIT_GENERATION = 4
EXIT_AUTH = 5
EXIT_UPGRADE = 6
EXIT_VERIFY = 7
#: HTTP 402: the organization's plan does not allow this (limit reached, feature not included).
EXIT_PLAN = 8
#: HTTP 422: the server understood the request but rejected the SBOM or its fields.
EXIT_REJECTED = 9

_MAX_RETRIES = 3
_BACKOFF_FACTOR = 0.5


def user_agent() -> str:
    """``sbombox-cli/<version> (<ci>)`` - lets the server's audit log tell CLI
    and CI traffic apart, and shows which CI systems people actually use."""
    from sbombox_cli import __version__
    from sbombox_cli.ci_detect import detect_ci

    return f"sbombox-cli/{__version__} ({detect_ci().ci_name})"


def _problem_detail(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return ""
    if not isinstance(body, dict):
        return ""
    detail = str(body.get("detail") or body.get("error_description") or "")
    if not detail and isinstance(body.get("errors"), list):
        detail = "; ".join(
            str(item.get("message") or item.get("detail") or item)
            for item in body["errors"]
        )
    return detail


class _HostBoundAuth(httpx.Auth):
    """Adds the bearer token only to requests for the host that issued it.

    The client never follows redirects, and a request for any other origin
    (an absolute URL in a server-supplied ``next`` link, say) goes out without
    the token.
    """

    def __init__(self, origin: str, token: str) -> None:
        self.origin = origin
        self.token = token

    def auth_flow(self, request: httpx.Request) -> Any:
        if _origin_of(request.url) == self.origin:
            request.headers["Authorization"] = f"Bearer {self.token}"
        else:
            request.headers.pop("Authorization", None)
        yield request


def _origin_of(url: httpx.URL) -> str:
    from sbombox_cli.config import api_origin

    return api_origin(str(url))


class ApiError(Exception):
    """Raised when an API request fails."""

    def __init__(self, message: str, exit_code: int = EXIT_NETWORK) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def exit_code_for_status(status: int) -> int:
    """CLI exit code for an HTTP error status."""
    if status in (401, 403):
        return EXIT_AUTH
    if status == 402:
        return EXIT_PLAN
    if status == 422:
        return EXIT_REJECTED
    if status == 426:
        return EXIT_UPGRADE
    return EXIT_NETWORK


class _ConnectRetry(httpx.BaseTransport):
    """Retry a request whose connection could not be made, with a short backoff.

    Only connect failures are retried: nothing has reached the server, so an
    upload is never sent twice. httpx's own ``HTTPTransport(retries=...)``
    does the same but drops the setting for proxied connections.
    """

    def __init__(self, inner: httpx.BaseTransport, retries: int) -> None:
        self.inner = inner
        self.retries = retries

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        for attempt in range(self.retries + 1):
            try:
                return self.inner.handle_request(request)
            except (httpx.ConnectError, httpx.ConnectTimeout):
                if attempt == self.retries:
                    raise
                time.sleep(min(0.5 * 2**attempt, 4.0))
        raise AssertionError("unreachable")  # pragma: no cover

    def close(self) -> None:
        self.inner.close()


def retrying_transports(retries: int = _MAX_RETRIES) -> Dict[str, Any]:
    """``transport`` and ``mounts`` for ``httpx.Client`` that retry connects and still honour proxies.

    Given its own ``transport``, httpx stops reading ``HTTPS_PROXY``,
    ``HTTP_PROXY``, ``ALL_PROXY`` and ``NO_PROXY``, which broke uploads from
    behind a corporate proxy. So each proxy from the environment gets its own
    transport, and ``NO_PROXY`` hosts map to ``None`` (the direct transport),
    exactly as httpx would map them. ``SSL_CERT_FILE`` and ``SSL_CERT_DIR``
    still apply: every transport keeps ``trust_env``.
    """
    try:
        from httpx._utils import get_environment_proxies
    except ImportError:  # pragma: no cover - a future httpx: keep its proxy handling, lose connect retries
        return {}
    mounts: Dict[str, Optional[httpx.BaseTransport]] = {
        pattern: None if proxy is None else _ConnectRetry(httpx.HTTPTransport(proxy=proxy), retries)
        for pattern, proxy in get_environment_proxies().items()
    }
    return {"transport": _ConnectRetry(httpx.HTTPTransport(), retries), "mounts": mounts}


class ApiClient:
    """Thin wrapper around ``httpx.Client`` with auth + retry logic."""

    def __init__(self, config: CliConfig) -> None:
        if config.token:
            from sbombox_cli.config import refuse_credentials_on_conflict

            refuse_credentials_on_conflict(config)
        self._config = config
        self._client = self._build_client()

    # -- lifecycle ------------------------------------------------------------

    def _build_client(self) -> httpx.Client:
        """Create an ``httpx.Client`` with auth headers, connect retries and the environment's proxies."""
        from sbombox_cli.config import api_origin

        headers: Dict[str, str] = {"Accept": "application/json", "User-Agent": user_agent()}
        self._auth = _HostBoundAuth(api_origin(self._config.api_url), self._config.token or "")
        return httpx.Client(
            base_url=self._config.api_url,
            headers=headers,
            auth=self._auth if self._config.token else None,
            timeout=30.0,
            follow_redirects=False,
            **retrying_transports(),
        )

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._client.close()

    def __enter__(self) -> ApiClient:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- helpers --------------------------------------------------------------

    def _request(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Optional[Dict[str, Any]] = None,
        files: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
    ) -> Any:
        """Execute an HTTP request and return parsed JSON.

        Raises
        ------
        ApiError
            On network failures or non-2xx responses.
        """
        try:
            resp = self._client.request(method, path, json=json, params=params, files=files, data=data)
            if resp.status_code == 401 and self._refresh_access_token():
                resp = self._client.request(method, path, json=json, params=params, files=files, data=data)
            resp.raise_for_status()
            if resp.status_code == 204:
                return None
            return resp.json()
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            if status == 426:
                raise ApiError(_problem_detail(exc.response) or "This CLI version is no longer supported. "
                               "Run `sbombox upgrade`.", exit_code=EXIT_UPGRADE) from exc
            detail = _problem_detail(exc.response)
            if status == 401 and not self._config.token:
                from sbombox_cli.commands.login import not_logged_in_hint

                raise ApiError(f"Not logged in to {self._config.api_url}. {not_logged_in_hint()}",
                               exit_code=EXIT_AUTH) from exc
            if status in (401, 403):
                message = "Authentication failed" + (f": {detail}" if detail else f": {exc}")
                raise ApiError(message, exit_code=EXIT_AUTH) from exc
            if not detail:
                try:
                    body = exc.response.json()
                    detail = str(body.get("title") or "") if isinstance(body, dict) else ""
                except ValueError:
                    pass
            message = f"API error {status}" + (f": {detail}" if detail else f": {exc}")
            raise ApiError(message, exit_code=exit_code_for_status(status)) from exc
        except httpx.RequestError as exc:
            raise ApiError(f"Network error: {exc}", exit_code=EXIT_NETWORK) from exc

    def _refresh_access_token(self) -> bool:
        """Rotate the refresh token stored for this API host and update this client once.

        Only a token from ``sbombox login`` is refreshed: one passed in
        ``SBOMBOX_TOKEN`` (or minted by a CI exchange) belongs to someone else.
        """
        if self._config.token_source != "login":
            return False
        from sbombox_cli.auth import load_refresh_token, store_refresh_token, store_token

        api_url = self._config.api_url
        refresh_token = load_refresh_token(api_url)
        if not refresh_token:
            return False
        try:
            response = httpx.post(
                f"{api_url}/oauth/token",
                json={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": "sbombox-cli",
                },
                timeout=30.0,
                follow_redirects=False,
            )
            if response.status_code != 200:
                return False
            grant = response.json()
            access_token = grant["access_token"]
            store_token(api_url, access_token)
            if grant.get("refresh_token"):
                store_refresh_token(api_url, grant["refresh_token"])
            self._config.token = access_token
            self._auth.token = access_token
            return True
        except (httpx.HTTPError, KeyError, ValueError):
            return False

    def resolve_project(self, identifier: str) -> str:
        """Resolve a UUID, project slug, or org/project path to a project UUID."""
        from uuid import UUID

        try:
            UUID(identifier)
            return identifier
        except ValueError:
            pass
        try:
            matches = self._request("GET", "/v1/projects/lookup/", params={"project": identifier}).get("results") or []
        except ApiError as exc:
            if "API error 404" not in str(exc):
                raise
            # A server from before 0.1.6: look through every project instead.
            matches = [
                project
                for project in self.list_projects()
                if project.get("slug") == identifier
                or f"{project.get('organization')}/{project.get('slug')}" == identifier
            ]
        if len(matches) != 1:
            raise ApiError(
                f"Project '{identifier}' was not found or is ambiguous; use org/project or a UUID.",
                exit_code=EXIT_USAGE,
            )
        return str(matches[0]["id"])

    # -- public API -----------------------------------------------------------

    def upload_sbom(
        self,
        project_id: str,
        sbom_path: Path,
        *,
        branch: str = "main",
        version_label: str = "",
        sbom_format: str | None = None,
        ci: Optional[Dict[str, str]] = None,
        bundle: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Upload an SBOM document to a project.

        SBOMs are nested under their project (``/v1/sboms/projects/<id>/sboms/``)
        and sent as JSON so the server can hash and store the exact bytes.
        """
        raw = sbom_path.read_bytes()
        from sbombox_core.parse.yocto import is_archive

        if is_archive(raw):
            # Yocto create-spdx archive: upload as a file; the API merges it.
            form: Dict[str, Any] = {"branch": branch}
            if version_label:
                form["version_label"] = version_label
            return self._request(
                "POST", f"/v1/sboms/projects/{project_id}/sboms/",
                files={"file": (sbom_path.name, raw, "application/octet-stream")}, data=form,
            )
        payload: Dict[str, Any] = {
            "content": raw.decode("utf-8"),
            "branch": branch,
        }
        if version_label:
            payload["version_label"] = version_label
        if sbom_format:
            payload["format"] = sbom_format
        if ci:
            payload["ci"] = ci
        if bundle:
            payload["signature_bundle"] = bundle
        return self._request("POST", f"/v1/sboms/projects/{project_id}/sboms/", json=payload)

    def get_gate(self, project_id: str, sbom_id: str) -> Dict[str, Any]:
        """The server's pass/fail decision for an uploaded SBOM.

        ``status`` is ``pending`` while processing runs, then ``pass``,
        ``fail`` (a policy or gate failed) or ``error`` (the SBOM was rejected).
        """
        try:
            return self._request("GET", f"/v1/sboms/projects/{project_id}/sboms/{sbom_id}/gate/")
        except ApiError as exc:
            if "API error 404" in str(exc):
                raise ApiError(
                    "This SBOMBox server does not report gate results yet; upload without --wait.",
                    exit_code=EXIT_USAGE,
                ) from exc
            raise

    def wait_for_gate(
        self, project_id: str, sbom_id: str, *, timeout: float, interval: float = 3.0,
        sleep: Any = None, clock: Any = None,
    ) -> Dict[str, Any]:
        """Poll :meth:`get_gate` until it is no longer ``pending`` or *timeout* seconds pass.

        Returns the last answer, which is still ``pending`` on timeout.
        """
        import time

        sleep = sleep or time.sleep
        clock = clock or time.monotonic
        deadline = clock() + max(timeout, 0)
        delay = interval
        while True:
            gate = self.get_gate(project_id, sbom_id)
            if gate.get("status") != "pending" or clock() >= deadline:
                return gate
            sleep(min(delay, max(deadline - clock(), 0)))
            delay = min(delay * 1.5, 15.0)

    def get_project(self, project_id: str) -> Dict[str, Any]:
        """Retrieve project metadata."""
        return self._request("GET", f"/v1/projects/{project_id}/")

    def list_projects(self) -> List[Dict[str, Any]]:
        """List every project in every organization visible to the token."""
        return [
            project
            for org in self._pages("/v1/orgs/")
            for project in self._pages(f"/v1/orgs/{org['slug']}/projects/")
        ]

    def _pages(self, path: str) -> Iterator[Dict[str, Any]]:
        """Every row of a list, page after page."""
        params = {"limit": "100"}
        seen: set[str] = set()
        while True:
            data = self._request("GET", path, params=params)
            yield from (data.get("results") if isinstance(data, dict) else data) or []
            following = data.get("next") if isinstance(data, dict) else None
            # Only the cursor is used, so a link to another host leads nowhere.
            cursor = httpx.URL(str(following)).params.get("cursor") if following else None
            if not cursor or cursor in seen:
                return
            seen.add(cursor)
            params = {"limit": "100", "cursor": cursor}

    def latest_sbom(self, project_id: str) -> Dict[str, Any]:
        """Return the most recent SBOM for a project, or an empty dict."""
        listing = self._request("GET", f"/v1/sboms/projects/{project_id}/sboms/")
        results = listing.get("results") if isinstance(listing, dict) else listing
        return (results or [{}])[0]

    def get_score(self, project_id: str, sbom_id: Optional[str] = None) -> Dict[str, Any]:
        """Retrieve the latest score run for a project's SBOM."""
        if not sbom_id:
            sbom_id = self.latest_sbom(project_id).get("id")
            if not sbom_id:
                return {}
        data = self._request(
            "GET", f"/v1/sboms/projects/{project_id}/sboms/{sbom_id}/scores/"
        )
        results = data.get("results") if isinstance(data, dict) else data
        return (results or [{}])[0]

    def get_vulnerabilities(
        self,
        project_id: str,
        *,
        severity: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List vulnerability findings for a project."""
        params: Dict[str, Any] = {}
        if severity:
            params["severity"] = severity
        data = self._request(
            "GET", f"/v1/vulns/projects/{project_id}/vulnerabilities/", params=params
        )
        results = data.get("results") if isinstance(data, dict) else data
        return results or []

    def count_vulnerabilities(self, project_id: str, *, max_pages: int = 20) -> tuple[int, bool]:
        """``(total, exact)`` vulnerability findings for a project.

        Uses the list's ``count`` when the server sends one; otherwise follows
        the ``next`` links (same API host only) for up to ``max_pages`` pages,
        and ``exact`` is ``False`` if there were more.
        """
        data = self._request("GET", f"/v1/vulns/projects/{project_id}/vulnerabilities/", params={"limit": 100})
        if not isinstance(data, dict):
            return len(data or []), True
        if isinstance(data.get("count"), int):
            return int(data["count"]), True
        total = len(data.get("results") or [])
        for _ in range(max_pages - 1):
            next_url = data.get("next")
            if not next_url:
                return total, True
            data = self._request("GET", self._same_origin(str(next_url)))
            total += len(data.get("results") or []) if isinstance(data, dict) else 0
        return total, not (isinstance(data, dict) and data.get("next"))

    def _same_origin(self, url: str) -> str:
        """``url`` if it is on this client's API host; a pagination link elsewhere is refused."""
        from sbombox_cli.config import api_origin

        try:
            other = api_origin(url)
        except ValueError as exc:
            raise ApiError(f"The server sent an invalid link: {url!r}") from exc
        if other != api_origin(self._config.api_url):
            raise ApiError(f"The server sent a link to another host ({other}); not following it.")
        return url

    def get_trust_rules(self, project_id: str) -> Dict[str, Any]:
        """Return the project's CI (OIDC) trust rules."""
        data = self._request("GET", f"/v1/projects/{project_id}/trust-rules/")
        rules = data.get("trust_rules") if isinstance(data, dict) else None
        return rules if isinstance(rules, dict) else {}

    def set_trust_rules(self, project_id: str, trust_rules: Dict[str, Any]) -> Dict[str, Any]:
        """Replace the project's CI trust rules (project admin only)."""
        return self._request(
            "PATCH", f"/v1/projects/{project_id}/trust-rules/", json={"trust_rules": trust_rules}
        )

    def whoami(self) -> Dict[str, Any]:
        """Return information about the authenticated user."""
        return self._request("GET", "/v1/me/")
