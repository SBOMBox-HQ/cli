"""Configuration loader for the SBOMBox CLI.

Settings come from three places, each trusted for different things:

* **Environment variables** (``SBOMBOX_API_URL``, ``SBOMBOX_TOKEN``,
  ``SBOMBOX_PROJECT``) win over everything.
* **The user's own config**, ``~/.sbombox/config.yml``, may set ``api_url``
  (for a self-hosted SBOMBox). Only the user can write this file.
* **The repository's** ``.sbombox.yml`` may set ``project_id``,
  ``default_format`` and ``telemetry: false``. It is part of the checkout, so
  anyone who can open a pull request controls it: it can never choose the
  server credentials are sent to, nor supply a token. A ``token`` there is
  ignored with a warning. An ``api_url`` there is ignored when it matches the
  API in effect; when it differs the CLI stops (exit 2) before sending
  anything, so a self-hosted user's token never falls back to SBOMBox's API.

The API URL must use https. Plain http is accepted only for a server on this
machine (``localhost``, ``127.0.0.1``, ``::1``), for local development.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

from ruamel.yaml import YAML

_DEFAULT_API_URL = "https://api.sbombox.com"
_CONFIG_FILENAME = ".sbombox.yml"
_USER_CONFIG_FILENAME = "config.yml"

#: Output formats ``default_format`` may name.
_FORMATS = ("cyclonedx", "spdx")

# Environment-variable names -------------------------------------------------

_ENV_TOKEN = "SBOMBOX_TOKEN"
_ENV_PROJECT = "SBOMBOX_PROJECT"
_ENV_API_URL = "SBOMBOX_API_URL"

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_warned: set[str] = set()


class ConfigError(ValueError):
    """The configuration is unusable; the message says how to fix it."""


def state_dir() -> Path:
    """``~/.sbombox``: the user's config, credentials and caches."""
    return Path.home() / ".sbombox"


def user_config_path() -> Path:
    return state_dir() / _USER_CONFIG_FILENAME


def _load_yaml(path: Path) -> Dict[str, Any]:
    """Return parsed YAML dict or empty dict when file is missing/empty."""
    if not path.is_file():
        return {}
    yaml = YAML(typ="safe")
    data = yaml.load(path)
    return dict(data) if isinstance(data, dict) else {}


def is_local_host(host: str) -> bool:
    return host in _LOCAL_HOSTS or host.endswith(".localhost")


def normalize_api_url(url: str, *, source: str = "api_url") -> str:
    """Validate ``url`` as an SBOMBox API origin and return it without a trailing slash.

    Raises :class:`ConfigError` for anything but ``https://host[:port][/path]``,
    or ``http://`` to this machine.
    """
    text = str(url).strip()
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
        parts.port  # noqa: B018 - raises ValueError on a bad port
    except ValueError as exc:
        raise ConfigError(f"{source} is not a valid URL: {text!r}") from exc
    if not host or parts.scheme not in ("https", "http"):
        raise ConfigError(f"{source} must be an https:// URL, got {text!r}")
    if parts.scheme == "http" and not is_local_host(host):
        raise ConfigError(
            f"{source} must use https ({text!r}). Plain http is only allowed for localhost."
        )
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ConfigError(f"{source} must not contain credentials, a query or a fragment: {text!r}")
    return text.rstrip("/")


def api_origin(url: str) -> str:
    """``scheme://host[:port]`` of ``url``: the key credentials are stored and checked under."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    default_port = {"https": 443, "http": 80}.get(parts.scheme)
    port = f":{parts.port}" if parts.port and parts.port != default_port else ""
    return f"{parts.scheme}://{host}{port}"


def _warn_once(message: str) -> None:
    if message in _warned:
        return
    _warned.add(message)
    sys.stderr.write(f"sbombox: {message}\n")


def _repo_api_url_conflict(repo_value: Any, api_url: str) -> Optional[str]:
    """Why the repository's ``api_url`` disagrees with the API in effect, or ``None`` if it does not.

    Older ``sbombox init`` and ``sbombox config --init`` wrote ``api_url`` into
    the repository file. It is no longer used, but silently falling back to
    SBOMBox's own API would send a self-hosted user's ``SBOMBOX_TOKEN`` (or
    agent or CI token) there, so commands that send credentials refuse to run
    (:func:`refuse_credentials_on_conflict`). The same value as the URL in
    effect is harmless and passes without a word.
    """
    if repo_value is None or str(repo_value).strip() == "":
        return None
    text = str(repo_value).strip()
    try:
        if normalize_api_url(text) == api_url:
            return None
    except ConfigError:
        pass
    return (
        f"{_CONFIG_FILENAME} sets api_url: {text}, but the API in effect is {api_url}. A repository can no "
        "longer choose the API, and nothing was sent. If that server is yours, set SBOMBOX_API_URL or "
        "api_url in ~/.sbombox/config.yml; either way, remove api_url from " + _CONFIG_FILENAME + "."
    )


def refuse_credentials_on_conflict(config: CliConfig) -> None:
    """Exit 2 before any credential is sent while the repository names another API.

    Commands that only work locally (``generate``, ``config``, ``init`` without
    a login) carry on after the warning :meth:`CliConfig.load` prints.
    """
    if config.api_url_conflict:
        sys.stderr.write(f"sbombox: {config.api_url_conflict}\n")
        raise SystemExit(2)


@dataclass
class CliConfig:
    """Resolved CLI configuration."""

    api_url: str = _DEFAULT_API_URL
    token: Optional[str] = None
    project_id: Optional[str] = None
    default_format: str = "cyclonedx"
    #: Where ``token`` came from: ``"env"``, ``"login"`` (the per-host store) or ``None``.
    token_source: Optional[str] = None
    #: Set when the repository's ``.sbombox.yml`` names another API (see :func:`refuse_credentials_on_conflict`).
    api_url_conflict: Optional[str] = None
    _raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    # -- factory --------------------------------------------------------------

    @classmethod
    def load(cls, config_path: Optional[Path] = None, user_config: Optional[Path] = None) -> CliConfig:
        """Build config from the environment, the user's config and the repository's.

        Parameters
        ----------
        config_path:
            Override the repository ``.sbombox.yml`` path (tests).
        user_config:
            Override the user config path (tests).
        """
        raw = _load_yaml(config_path or Path.cwd() / _CONFIG_FILENAME)
        repo_api_url = raw.pop("api_url", None)
        if "token" in raw:
            raw.pop("token")
            _warn_once(f"ignoring 'token' in {_CONFIG_FILENAME}: a repository cannot set it. "
                       "Use SBOMBOX_TOKEN or `sbombox login`.")
        user = _load_yaml(user_config or user_config_path())

        if os.environ.get(_ENV_API_URL):
            api_url = normalize_api_url(os.environ[_ENV_API_URL], source=_ENV_API_URL)
        elif user.get("api_url"):
            api_url = normalize_api_url(user["api_url"], source=f"api_url in {user_config or user_config_path()}")
        else:
            api_url = _DEFAULT_API_URL
        api_url_conflict = _repo_api_url_conflict(repo_api_url, api_url)
        if api_url_conflict:
            _warn_once(f"ignoring api_url in {_CONFIG_FILENAME} ({str(repo_api_url).strip()}); using {api_url}. "
                       "Commands that send credentials will stop until it is removed.")

        project_id = os.environ.get(_ENV_PROJECT) or raw.get("project_id") or None
        default_format = str(raw.get("default_format") or "cyclonedx").strip().lower()
        if default_format.split("-")[0] not in _FORMATS:
            _warn_once(f"ignoring default_format {default_format!r} in {_CONFIG_FILENAME}; use cyclonedx or spdx.")
            default_format = "cyclonedx"

        token: Optional[str] = os.environ.get(_ENV_TOKEN) or None
        token_source: Optional[str] = "env" if token else None
        if not token:
            # The token ``sbombox login`` stored for this API host, and only that host.
            from sbombox_cli.auth import load_token

            token = load_token(api_url)
            token_source = "login" if token else None

        return cls(
            api_url=api_url,
            token=token,
            project_id=str(project_id) if project_id else None,
            default_format=default_format,
            token_source=token_source,
            api_url_conflict=api_url_conflict,
            _raw=raw,
        )


def load_config(config_path: Optional[Path] = None) -> CliConfig:
    """Load the effective CLI configuration.

    Thin module-level wrapper so commands can ``from sbombox_cli.config import
    load_config`` without depending on the dataclass name.
    """
    return CliConfig.load(config_path)
