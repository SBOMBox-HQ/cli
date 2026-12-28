"""Registry answers kept on this machine, so a repeat run asks for little or nothing.

One small JSON file per package version, in ``lookups`` below:

* ``SBOMBOX_CACHE_DIR`` if set, else
* ``$XDG_CACHE_HOME/sbombox``, else the platform's cache folder:
  ``~/Library/Caches/sbombox``, ``%LOCALAPPDATA%\\sbombox\\Cache`` or
  ``~/.cache/sbombox``.

``SBOMBOX_NO_CACHE=1`` turns it off. Only complete answers are written (never
a failure, a refusal or a "not found"), and they expire: :data:`MAX_AGE`, or
:data:`GAP_AGE` when the registry had no answer for part of the question.
Reading and writing never raise: a damaged entry is a miss, and a folder that
cannot be used turns the cache off (:attr:`LookupCache.problem` says why).

**Trust.** Whoever can write this folder can put false licences, suppliers and
digests in later SBOMs, and nothing in an entry can prove otherwise: a key kept
beside the cache would be readable by the same writer. So:

* Folders are created ``0700`` and files ``0600``. A folder that belongs to
  another user, is a symlink, or is writable by others is not used.
* In CI (``CI`` is set) the cache is off unless ``SBOMBOX_CACHE_DIR`` is set.
  Hosted runners start empty and gain nothing from it, while a self-hosted
  runner would share one home folder between jobs that should not trust each
  other. Naming a folder is a decision to trust every job that can write it.
* Entries are bound to their package version, checked field by field when
  read, and short-lived, which limits how long a false one lasts.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

__all__ = ["CACHE_DIR_ENV", "NO_CACHE_ENV", "LookupCache", "default_directory"]

_log = logging.getLogger(__name__)

CACHE_DIR_ENV = "SBOMBOX_CACHE_DIR"
NO_CACHE_ENV = "SBOMBOX_NO_CACHE"
#: Seconds a complete answer is used, and one that lacks something asked for.
MAX_AGE = 7 * 24 * 3600
GAP_AGE = 24 * 3600
#: Raise when the meaning of a stored value changes; older entries are then misses.
_FORMAT = 1
_MAX_BYTES = 256 * 1024
_CLOCK_SKEW = 300
_OFF = ("", "0", "false")


def _set(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() not in _OFF


def default_directory() -> Path:
    """SBOMBox's folder in the user's cache folder. Raises ``RuntimeError`` without a home folder."""
    xdg = os.environ.get("XDG_CACHE_HOME", "")
    if os.path.isabs(xdg):  # the specification says to ignore a relative path
        return Path(xdg) / "sbombox"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "sbombox"
    if sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA")
        return (Path(local) if local else Path.home() / "AppData" / "Local") / "sbombox" / "Cache"
    return Path.home() / ".cache" / "sbombox"


class LookupCache:
    """Answers by package version; safe to share between threads and processes."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        #: Why the cache is not in use, or ``None``.
        self.problem: str | None = None
        self._root = self.directory / "lookups"
        self._lock = threading.Lock()
        self._ready = False

    @classmethod
    def from_environment(cls) -> LookupCache | None:
        """The cache the environment asks for; ``None`` when it is off."""
        if _set(NO_CACHE_ENV):
            return None
        chosen = os.environ.get(CACHE_DIR_ENV, "").strip()
        if chosen:
            return cls(Path(chosen).expanduser().absolute())
        if _set("CI"):
            return None
        try:
            return cls(default_directory())
        except RuntimeError:  # no home folder
            return None

    def get(self, key: str) -> dict[str, Any] | None:
        """The value stored for ``key``, unless it is missing, expired or damaged."""
        if not self._usable():
            return None
        path = self._path(key)
        entry = _read_entry(path)
        if entry is None or entry.get("format") != _FORMAT or entry.get("key") != key:
            return None
        saved, age, value = _number(entry.get("saved")), _number(entry.get("max_age")), entry.get("value")
        if saved is None or age is None or not isinstance(value, dict):
            return None
        if not -_CLOCK_SKEW <= time.time() - saved < min(age, MAX_AGE):
            return None
        return value

    def put(self, key: str, value: dict[str, Any], *, max_age: float = MAX_AGE) -> None:
        """Store ``value`` for ``key``, replacing the file in one step."""
        if not self._usable():
            return
        entry = {"format": _FORMAT, "key": key, "saved": int(time.time()), "max_age": max_age, "value": value}
        data = json.dumps(entry, separators=(",", ":")).encode()
        if len(data) > _MAX_BYTES:
            return
        path = self._path(key)
        try:
            path.parent.mkdir(mode=0o700, exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix=".new-", dir=path.parent)  # created 0600
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                os.replace(temporary, path)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(temporary)
                raise
        except OSError as exc:
            self._disable(f"cannot write to {self._root}: {exc.strerror or exc}")

    def _path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode()).hexdigest()
        return self._root / digest[:2] / f"{digest[2:]}.json"

    def _disable(self, problem: str) -> None:
        with self._lock:
            if self.problem is None:
                self.problem = problem
                _log.info("Lookup cache not used: %s", problem)

    def _usable(self) -> bool:
        with self._lock:
            if self._ready or self.problem is not None:
                return self.problem is None
            self._ready = True
            try:
                self.directory.parent.mkdir(parents=True, exist_ok=True)
                self.directory.mkdir(mode=0o700, exist_ok=True)  # with parents=True the mode would not apply here
                self._root.mkdir(mode=0o700, exist_ok=True)
                self.problem = _untrusted(self._root)
            except OSError as exc:
                self.problem = f"cannot create {self._root}: {exc.strerror or exc}"
            if self.problem is not None:
                _log.info("Lookup cache not used: %s", self.problem)
                return False
            self._prune()
            return True

    def _prune(self) -> None:
        """Once a day, delete entries too old to be used."""
        marker = self._root / "pruned"
        now = time.time()
        with contextlib.suppress(OSError):
            if now - marker.lstat().st_mtime < GAP_AGE:
                return
        with contextlib.suppress(OSError):
            marker.unlink(missing_ok=True)
            os.close(os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            for shard in self._root.iterdir():
                if not re.fullmatch(r"[0-9a-f]{2}", shard.name) or shard.is_symlink():
                    continue
                for path in shard.iterdir():
                    if not re.fullmatch(r"[0-9a-f]{62}\.json|\.new-.+", path.name):
                        continue
                    with contextlib.suppress(OSError):
                        if now - path.lstat().st_mtime > MAX_AGE:
                            path.unlink()


def _number(value: Any) -> float | None:
    return value if isinstance(value, int | float) and not isinstance(value, bool) else None


def _untrusted(directory: Path) -> str | None:
    """Why ``directory`` must not be used, or ``None`` when only this user can write it."""
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode):
        return f"{directory} is not a folder"
    if not hasattr(os, "geteuid"):  # Windows: the folder inherits the profile's access list
        return None
    if info.st_uid != os.geteuid():
        return f"{directory} belongs to another user"
    if info.st_mode & 0o022:
        return f"{directory} can be written by other users"
    return None


def _read_entry(path: Path) -> dict[str, Any] | None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return None
            data = handle.read(_MAX_BYTES + 1)
        entry = json.loads(data) if len(data) <= _MAX_BYTES else None
    except (OSError, ValueError, RecursionError):
        return None
    return entry if isinstance(entry, dict) else None
