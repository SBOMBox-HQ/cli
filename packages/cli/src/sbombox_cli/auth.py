"""OAuth device-flow authentication and credential storage for the SBOMBox CLI.

Credentials are stored **per API host** (``scheme://host[:port]``) and only
ever sent back to the host that issued them. They live in the OS keyring when
one is available, otherwise in ``~/.sbombox/credentials.json`` (mode ``0600``,
in a ``0700`` directory).

Credentials saved by sbombox 0.1.2 and earlier did not record which host
issued them, so they are no longer used: run ``sbombox login`` again.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

import httpx

from sbombox_cli.config import api_origin, is_local_host, state_dir

_KEYRING_SERVICE = "sbombox-cli"
#: Keyring entries written by sbombox 0.1.2 and earlier (host unknown).
_LEGACY_KEYRING_USERS = ("sbombox-user", "sbombox-refresh")
_LEGACY_FILES = ("token.json", "refresh.json")
_CREDENTIALS_FILE = "credentials.json"
#: Public OAuth client registered for the device-code grant. The server grants
#: this client's full scope set when ``scope`` is omitted.
_CLIENT_ID = "sbombox-cli"

_POLL_INTERVAL = 5  # seconds
_SLOW_DOWN_STEP = 5  # seconds added on ``slow_down`` (RFC 8628 §3.5)
_DEFAULT_TIMEOUT = 30.0

ACCESS = "access"
REFRESH = "refresh"


# -- private files ------------------------------------------------------------


def ensure_private_dir() -> Path:
    """Create ``~/.sbombox`` if needed and make it ``0700``."""
    directory = state_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(directory, 0o700)
    return directory


def write_private_file(path: Path, text: str) -> None:
    """Atomically write ``text`` to ``path``, created ``0600`` and never through a symlink."""
    ensure_private_dir()
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.unlink(missing_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


# -- keyring ------------------------------------------------------------------


def _keyring() -> Any:
    """The ``keyring`` module, or ``None`` when it cannot be imported."""
    try:
        import keyring

        return keyring
    except Exception:  # noqa: BLE001
        return None


def _kr_user(origin: str, kind: str) -> str:
    return f"{origin}|{kind}"


def _kr_set(origin: str, kind: str, value: str) -> bool:
    kr = _keyring()
    if kr is None:
        return False
    try:
        kr.set_password(_KEYRING_SERVICE, _kr_user(origin, kind), value)
        return True
    except Exception:  # noqa: BLE001 - no usable backend
        return False


def _kr_get(user: str) -> Optional[str]:
    kr = _keyring()
    if kr is None:
        return None
    try:
        return kr.get_password(_KEYRING_SERVICE, user)
    except Exception:  # noqa: BLE001
        return None


def _kr_delete(user: str) -> None:
    kr = _keyring()
    if kr is None:
        return
    with contextlib.suppress(Exception):
        kr.delete_password(_KEYRING_SERVICE, user)


# -- file store ---------------------------------------------------------------


def _credentials_path() -> Path:
    return state_dir() / _CREDENTIALS_FILE


def _read_file_store() -> Dict[str, Dict[str, str]]:
    try:
        data = json.loads(_credentials_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    hosts = data.get("hosts") if isinstance(data, dict) else None
    return {k: v for k, v in hosts.items() if isinstance(v, dict)} if isinstance(hosts, dict) else {}


def _write_file_store(hosts: Dict[str, Dict[str, str]]) -> None:
    path = _credentials_path()
    if not hosts:
        path.unlink(missing_ok=True)
        return
    write_private_file(path, json.dumps({"version": 1, "hosts": hosts}, indent=2))


# -- public API ---------------------------------------------------------------


def _store(api_url: str, kind: str, token: str) -> None:
    origin = api_origin(api_url)
    hosts = _read_file_store()
    if _kr_set(origin, kind, token):
        # Never leave an older copy of the same credential in the file.
        if hosts.get(origin, {}).pop(kind, None) is not None:
            hosts = {k: v for k, v in hosts.items() if v}
            _write_file_store(hosts)
        return
    hosts.setdefault(origin, {})[kind] = token
    _write_file_store(hosts)


def _load(api_url: str, kind: str) -> Optional[str]:
    origin = api_origin(api_url)
    return _kr_get(_kr_user(origin, kind)) or _read_file_store().get(origin, {}).get(kind) or None


def store_token(api_url: str, token: str) -> None:
    """Save the access token issued by ``api_url``."""
    _store(api_url, ACCESS, token)


def load_token(api_url: str) -> Optional[str]:
    """The access token issued by ``api_url``, or ``None``."""
    return _load(api_url, ACCESS)


def store_refresh_token(api_url: str, token: str) -> None:
    """Save the rotating refresh token issued by ``api_url``."""
    _store(api_url, REFRESH, token)


def load_refresh_token(api_url: str) -> Optional[str]:
    return _load(api_url, REFRESH)


def has_legacy_credentials() -> bool:
    """Whether credentials from sbombox 0.1.2 or earlier (host unknown) are still stored."""
    return any((state_dir() / name).is_file() for name in _LEGACY_FILES) or any(
        _kr_get(user) for user in _LEGACY_KEYRING_USERS
    )


def clear_legacy_credentials() -> None:
    for user in _LEGACY_KEYRING_USERS:
        _kr_delete(user)
    for name in _LEGACY_FILES:
        (state_dir() / name).unlink(missing_ok=True)


def clear_token(api_url: str) -> None:
    """Remove the access and refresh tokens stored for ``api_url``, and any legacy ones."""
    origin = api_origin(api_url)
    for kind in (ACCESS, REFRESH):
        _kr_delete(_kr_user(origin, kind))
    hosts = _read_file_store()
    if hosts.pop(origin, None) is not None:
        _write_file_store(hosts)
    clear_legacy_credentials()


def revoke_token(api_url: str, token: str) -> None:
    """Best-effort server-side revocation at the host that issued ``token``."""
    if not token:
        return
    try:
        httpx.post(
            f"{api_url.rstrip('/')}/oauth/revoke",
            json={"client_id": _CLIENT_ID, "token": token},
            timeout=_DEFAULT_TIMEOUT,
            follow_redirects=False,
        ).raise_for_status()
    except httpx.HTTPError:
        return


def _safe_browser_url(value: Any) -> Optional[str]:
    """A server-supplied verification URL, only if it is https (or http to this machine)."""
    if not isinstance(value, str) or not value or any(ch.isspace() or ord(ch) < 32 for ch in value):
        return None
    try:
        parts = urlsplit(value)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    if parts.username or parts.password or not host:
        return None
    if parts.scheme == "https" or (parts.scheme == "http" and is_local_host(host)):
        return value
    return None


def _open_browser(url: str) -> bool:
    """Open ``url`` in a browser when someone is at the keyboard. Never raises."""
    if os.environ.get("CI") or not sys.stdin.isatty():
        return False
    try:
        import webbrowser

        return bool(webbrowser.open(url, new=2))
    except Exception:  # noqa: BLE001
        return False


def device_flow(api_url: str, *, open_browser: bool = True) -> str:
    """Execute the OAuth device-authorization flow against ``api_url``.

    Stores the resulting tokens under ``api_url``'s host and returns the access
    token. Exits with code 5 if the flow fails or times out.
    """
    import typer

    # Step 1: request device + user codes ------------------------------------
    try:
        resp = httpx.post(
            f"{api_url}/oauth/device-authorization",
            json={"client_id": _CLIENT_ID},
            timeout=_DEFAULT_TIMEOUT,
        )
        resp.raise_for_status()
        data: Dict[str, Any] = resp.json()
    except httpx.RequestError as exc:
        typer.echo(f"Error: could not reach auth endpoint: {exc}", err=True)
        raise typer.Exit(code=5) from exc
    except httpx.HTTPStatusError as exc:
        typer.echo(f"Error: auth endpoint returned {exc.response.status_code}", err=True)
        raise typer.Exit(code=5) from exc

    user_code = str(data["user_code"])
    device_code = str(data["device_code"])
    verification_uri = _safe_browser_url(data.get("verification_uri"))
    complete_uri = _safe_browser_url(data.get("verification_uri_complete"))
    if not verification_uri and not complete_uri:
        typer.echo("Error: the server sent no usable https verification URL.", err=True)
        raise typer.Exit(code=5)
    interval = max(int(data.get("interval") or _POLL_INTERVAL), 1)
    expires_in = int(data.get("expires_in") or 900)

    # Step 2: show the code, open the browser on the pre-filled page --------
    typer.echo(f"\nOpen this URL in your browser:\n\n  {verification_uri or complete_uri}\n")
    typer.echo(f"Enter code: {user_code}\n")
    if open_browser and complete_uri and _open_browser(complete_uri):
        typer.echo("Opened your browser; check that it shows the same code.")
    typer.echo("Waiting for authorization…")

    # Step 3: poll for token -------------------------------------------------
    deadline = time.monotonic() + expires_in
    while time.monotonic() < deadline:
        time.sleep(interval)
        try:
            token_resp = httpx.post(
                f"{api_url}/oauth/token",
                json={
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    "device_code": device_code,
                    # Public clients identify themselves in the body: there is no
                    # secret to put in an HTTP Basic header.
                    "client_id": _CLIENT_ID,
                },
                timeout=_DEFAULT_TIMEOUT,
            )
        except httpx.RequestError:
            continue

        if token_resp.status_code == 200:
            token_data = token_resp.json()
            access_token: str = token_data["access_token"]
            store_token(api_url, access_token)
            if token_data.get("refresh_token"):
                store_refresh_token(api_url, token_data["refresh_token"])
            clear_legacy_credentials()
            typer.echo("\nAuthorization successful!")
            return access_token

        if token_resp.status_code == 400:
            try:
                err = token_resp.json().get("error", "")
            except ValueError:
                err = ""
            if err == "slow_down":
                interval += _SLOW_DOWN_STEP
                continue
            if err == "authorization_pending":
                continue
            message = {
                "access_denied": "authorization was denied in the browser",
                "expired_token": "the code expired; run `sbombox login` again",
            }.get(err, err or "invalid response")
            typer.echo(f"\nAuth error: {message}", err=True)
            raise typer.Exit(code=5)
        typer.echo(f"\nUnexpected auth response: {token_resp.status_code}", err=True)
        raise typer.Exit(code=5)

    typer.echo("\nTimed out waiting for authorization.", err=True)
    raise typer.Exit(code=5)
