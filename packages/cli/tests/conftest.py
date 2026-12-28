"""Keep CLI tests offline and away from the developer's own credentials."""
import os

import pytest

os.environ["SBOMBOX_NO_UPDATE_CHECK"] = "1"
os.environ["SBOMBOX_NO_TELEMETRY"] = "1"


@pytest.fixture(autouse=True)
def _private_home(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """A fresh ~ per test (no ~/.sbombox from this machine) and no OS keyring."""
    monkeypatch.setenv("HOME", str(tmp_path_factory.mktemp("home")))
    monkeypatch.setattr("sbombox_cli.auth._keyring", lambda: None)
    monkeypatch.setattr("sbombox_cli.config._warned", set())
    for var in ("SBOMBOX_API_URL", "SBOMBOX_TOKEN", "SBOMBOX_PROJECT", "SBOMBOX_CACHE_DIR", "SBOMBOX_NO_CACHE", "XDG_CACHE_HOME"):
        monkeypatch.delenv(var, raising=False)
