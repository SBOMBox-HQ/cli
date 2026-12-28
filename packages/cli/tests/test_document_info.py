"""Settings read from ``.sbombox.yml`` for the SBOM document itself."""

from __future__ import annotations

import pytest


def test_document_info_prefers_the_environment_then_the_nearest_config(tmp_path, monkeypatch):
    from sbombox_cli.config import document_info

    for key in ("SBOMBOX_AUTHOR", "SBOMBOX_SUPPLIER", "SBOMBOX_SBOM_LICENSE"):
        monkeypatch.delenv(key, raising=False)
    (tmp_path / ".git").mkdir()
    (tmp_path / "app").mkdir()
    (tmp_path / ".sbombox.yml").write_text("author: Acme Ltd\nsupplier: Acme Ltd\nsbom_license: CC0-1.0\n")
    (tmp_path / "app/.sbombox.yml").write_text("author: Acme Apps\n")
    info = document_info(tmp_path / "app")
    assert (info.author, info.supplier, info.sbom_license) == ("Acme Apps", "Acme Ltd", "CC0-1.0")
    monkeypatch.setenv("SBOMBOX_AUTHOR", "Release team <release@acme.com>")
    assert document_info(tmp_path / "app").author == "Release team <release@acme.com>"


@pytest.mark.parametrize("text", ["author: [a, b]\n", 'author: "a\\nb"\n', "sbom_license: Whatever\n"])
def test_document_info_refuses_unusable_values(tmp_path, text):
    from sbombox_cli.config import ConfigError, document_info

    (tmp_path / ".sbombox.yml").write_text(text)
    with pytest.raises(ConfigError):
        document_info(tmp_path)
