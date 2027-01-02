"""Configuration loader for the SBOMBox CLI.

Settings come from three places, each trusted for different things:

* **Environment variables** (``SBOMBOX_API_URL``, ``SBOMBOX_TOKEN``,
  ``SBOMBOX_PROJECT``) win over everything.
* **The user's own config**, ``~/.sbombox/config.yml``, may set ``api_url``
  (for a self-hosted SBOMBox). Only the user can write this file.
* **The repository's** ``.sbombox.yml`` may set ``project_id``,
  ``default_format``, ``private_packages``, ``licenses``, ``ignore_vulnerabilities``, ``telemetry: false``, and what an
  SBOM says about itself: ``author``, ``supplier`` and ``sbom_license``
  (``SBOMBOX_AUTHOR`` and so on override them). It is part of the checkout, so anyone who can open a pull request controls it: it can never choose the
  server credentials are sent to, nor supply a token. A ``token`` there is
  ignored with a warning. An ``api_url`` there is ignored when it matches the
  API in effect; when it differs the CLI stops (exit 2) before sending
  anything, so a self-hosted user's token never falls back to SBOMBox's API.

The API URL must use https. Plain http is accepted only for a server on this
machine (``localhost``, ``127.0.0.1``, ``::1``), for local development.
"""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Optional
from urllib.parse import urlsplit

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

if TYPE_CHECKING:
    from sbombox_core.generate.document import DocumentInfo

_DEFAULT_API_URL = "https://api.sbombox.com"
_CONFIG_FILENAME = ".sbombox.yml"
_USER_CONFIG_FILENAME = "config.yml"

#: Output formats ``default_format`` may name.
FORMATS = ("cyclonedx", "cyclonedx-1.5", "cyclonedx-1.6", "cyclonedx-1.7", "spdx", "spdx-2.3", "spdx-3.0")

# Environment-variable names -------------------------------------------------

_ENV_TOKEN = "SBOMBOX_TOKEN"
_ENV_PROJECT = "SBOMBOX_PROJECT"
_ENV_API_URL = "SBOMBOX_API_URL"
_ENV_PRIVATE_PACKAGES = "SBOMBOX_PRIVATE_PACKAGES"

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
        if default_format not in FORMATS:
            _warn_once(f"ignoring default_format {default_format!r} in {_CONFIG_FILENAME}; use {', '.join(FORMATS)}.")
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


def private_packages(*directories: Path) -> list[str]:
    """Name patterns of packages ``generate`` must never look up.

    They come from ``SBOMBOX_PRIVATE_PACKAGES`` and from ``private_packages``
    in the ``.sbombox.yml`` of each directory and of its parents up to the
    root of the Git repository. Every list counts: a pattern can only stop a
    name from being sent. For the same reason a list that cannot be read is a
    :class:`ConfigError`, not a warning.
    """
    patterns = [p for p in re.split(r"[,\s]+", os.environ.get(_ENV_PRIVATE_PACKAGES, "")) if p]
    for path in dict.fromkeys(p / _CONFIG_FILENAME for d in directories for p in _up_to_repository(d.resolve())):
        try:
            value = _load_yaml(path).get("private_packages")
        except (YAMLError, OSError, UnicodeDecodeError) as exc:
            raise ConfigError(
                f"{path} could not be read, so its private_packages are unknown and nothing was looked up. "
                "Put names that start with @ or * in quotes, for example \"@acme/*\"."
            ) from exc
        names = [value] if isinstance(value, str) else [] if value is None else value
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            raise ConfigError(f"private_packages in {path} must be a list of names, for example [\"@acme/*\"].")
        patterns += [n for n in names if n.strip()]
    return list(dict.fromkeys(patterns))


def ignored_vulnerabilities(*directories: Path) -> list[str]:
    """The ids ``scan`` leaves out: ``ignore_vulnerabilities`` in the nearest ``.sbombox.yml`` that has it."""
    for path in dict.fromkeys(p / _CONFIG_FILENAME for d in directories for p in _up_to_repository(d.resolve())):
        try:
            value = _load_yaml(path).get("ignore_vulnerabilities")
        except (YAMLError, OSError, UnicodeDecodeError) as exc:
            raise ConfigError(f"{path} could not be read: {exc}") from exc
        if value is None:
            continue
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ConfigError(f"ignore_vulnerabilities in {path} must be a list of ids, for example [CVE-2024-1234].")
        return value
    return []


def stated_licenses(*directories: Path) -> Dict[str, str]:
    """The licences the user knows: ``licenses`` in every ``.sbombox.yml`` that applies, the nearest first."""
    found: Dict[str, str] = {}
    for path in dict.fromkeys(p / _CONFIG_FILENAME for d in directories for p in _up_to_repository(d.resolve())):
        try:
            value = _load_yaml(path).get("licenses")
        except (YAMLError, OSError, UnicodeDecodeError) as exc:
            raise ConfigError(f"{path} could not be read: {exc}") from exc
        if value is None:
            continue
        if not isinstance(value, dict) or not all(
            isinstance(k, str) and isinstance(v, str) and v.strip() and v.isprintable() for k, v in value.items()
        ):
            raise ConfigError(f"licenses in {path} must give a licence for each package, for example acme-ui: MIT.")
        for name, licence in value.items():
            found.setdefault(name, licence.strip())
    return found


def states_no_dependencies(*directories: Path) -> bool:
    """Whether the user says there are none: ``no_dependencies`` in the nearest ``.sbombox.yml`` that has it."""
    for path in dict.fromkeys(p / _CONFIG_FILENAME for d in directories for p in _up_to_repository(d.resolve())):
        try:
            value = _load_yaml(path).get("no_dependencies")
        except (YAMLError, OSError, UnicodeDecodeError) as exc:
            raise ConfigError(f"{path} could not be read: {exc}") from exc
        if value is None:
            continue
        if not isinstance(value, bool):
            raise ConfigError(f"no_dependencies in {path} must be true or false.")
        return value
    return False


def document_info(*directories: Path) -> DocumentInfo:
    """What to write in an SBOM about the SBOM: its author, the software's supplier and the file's licence.

    An environment variable wins; then the first ``.sbombox.yml`` that has the
    key, looking in each directory and its parents up to the repository's root.
    """
    from sbombox_core.generate.document import DocumentInfo
    from sbombox_core.util.licenses import is_valid_spdx_license

    configs = []
    for path in dict.fromkeys(p / _CONFIG_FILENAME for d in directories for p in _up_to_repository(d.resolve())):
        try:
            configs.append(_load_yaml(path))
        except (YAMLError, OSError, UnicodeDecodeError) as exc:
            raise ConfigError(f"{path} could not be read: {exc}") from exc
    found: Dict[str, Optional[str]] = {}
    for key in ("author", "supplier", "sbom_license"):
        value = os.environ.get(f"SBOMBOX_{key.upper()}", "").strip() or next((c[key] for c in configs if c.get(key)), None)
        if value is not None and (not isinstance(value, str) or not value.isprintable() or len(value) > 200):
            raise ConfigError(f"{key} must be one line of text, for example {key}: {_EXAMPLES[key]}")
        found[key] = value.strip() if value else None
    licence = found["sbom_license"]
    if licence and not is_valid_spdx_license(licence):
        raise ConfigError(f"sbom_license {licence!r} is not an SPDX licence. Example: {_EXAMPLES['sbom_license']}")
    return DocumentInfo(**found)


_EXAMPLES = {"author": "Acme Ltd", "supplier": "Acme Ltd", "sbom_license": "CC0-1.0"}


def _up_to_repository(directory: Path) -> list[Path]:
    """``directory`` and its parents up to the repository's root; only itself outside a repository."""
    found: list[Path] = []
    for path in (directory, *directory.parents):
        found.append(path)
        if (path / ".git").exists():
            return found
    return [directory]


def load_config(config_path: Optional[Path] = None) -> CliConfig:
    """Load the effective CLI configuration.

    Thin module-level wrapper so commands can ``from sbombox_cli.config import
    load_config`` without depending on the dataclass name.
    """
    return CliConfig.load(config_path)
