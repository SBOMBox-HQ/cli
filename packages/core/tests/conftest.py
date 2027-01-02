"""Make ``sbombox_core`` importable whether or not the workspace is installed.

The monorepo is a uv workspace with a ``src/`` layout, so the package is only
importable after ``uv sync`` (or an editable install).  A contributor running
``pytest`` in a fresh clone has done neither, and a confusing ``ModuleNotFoundError``
is a poor first impression.  Putting the source tree on ``sys.path`` here costs
nothing when the package *is* installed - an importable distribution already
satisfies the import, and the extra entry is simply never consulted.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"

if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))


@pytest.fixture(autouse=True)
def _no_package_manager_settings(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep this machine's registries and indexes, which decide what may be looked up, out of the tests."""
    monkeypatch.setenv("HOME", str(tmp_path_factory.mktemp("home")))
    monkeypatch.setenv("USERPROFILE", str(tmp_path_factory.mktemp("home")))
    for name in (
        "SBOMBOX_PUBLIC_MIRRORS", "GOENV", "GOPRIVATE", "GONOPROXY", "GONOSUMDB", "GOPROXY", "CONAN_HOME", "APPDATA",
        "NPM_CONFIG_REGISTRY", "npm_config_registry", "NPM_CONFIG_USERCONFIG", "npm_config_userconfig",
        "PIP_CONFIG_FILE", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX", "UV_DEFAULT_INDEX", "UV_INDEX_URL",
        "UV_EXTRA_INDEX_URL", "MAVEN_OPTS", "MAVEN_ARGS", "GRADLE_USER_HOME", "GRADLE_RO_DEP_CACHE",
    ):  # fmt: skip
        monkeypatch.delenv(name, raising=False)
