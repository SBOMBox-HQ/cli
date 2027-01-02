"""Scanning one folder of a repository: the names of the packages beside it are not sent anywhere, and those of public ones are."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from sbombox_core.generate.complete import complete_sbom

from .test_package_sources import _sbom, _write

_PROJECT = '[project]\nname = "{}"\nversion = "1.0"\ndependencies = [{}]\n'
_POM = (
    "<project><parent><groupId>com.acme</groupId><artifactId>root</artifactId><version>1.0</version><relativePath>../../pom.xml</relativePath></parent>"
    "<artifactId>{}</artifactId>{}</project>"
)
_NPM = json.dumps({"name": "app", "version": "1.0.0", "dependencies": {"secret-lib": "^1.0.0", "public-one": "^1.0.0"}})

#: The ecosystem, files beside the scanned folder ``packages/app``, and what is in it. Each asks for ``secret-lib`` and ``public-one``.
_LAYOUTS = {
    "python": ("pypi", {"packages/lib/pyproject.toml": _PROJECT.format("Secret_Lib", "")}, {"pyproject.toml": _PROJECT.format("app", '"secret-lib", "public-one"')}),
    "python, by address": ("pypi", {}, {"pyproject.toml": _PROJECT.format("app", '"secret-lib @ file:///src/lib", "public-one"')}),
    "python, setup.py": ("pypi", {"lib/setup.py": 'setup(\n    name="secret-lib",\n)\n'}, {"pyproject.toml": _PROJECT.format("app", '"secret-lib", "public-one"')}),
    "npm": ("npm", {"package.json": '{"workspaces": ["packages/*"]}', "packages/lib/package.json": '{"name": "secret-lib"}'}, {"package.json": _NPM}),
    "pnpm": ("npm", {"pnpm-workspace.yaml": "packages: ['packages/*']\n", "packages/lib/package.json": '{"name": "secret-lib"}'}, {"package.json": _NPM}),
    "composer": ("composer", {"lib/composer.json": '{"name": "acme/secret-lib"}'},
                 {"composer.json": '{"name": "acme/app", "require": {"acme/secret-lib": "*", "other/public-one": "*"}}'}),
    "dart": ("pub", {"packages/lib/pubspec.yaml": "name: secret_lib\nversion: 1.0.0\n"},
             {"pubspec.yaml": "name: app\ndependencies:\n  secret_lib: ^1.0.0\n  public_one: ^1.0.0\n"}),
    "maven": ("maven", {"pom.xml": "<project><groupId>com.acme</groupId><artifactId>root</artifactId><version>1.0</version></project>", "packages/lib/pom.xml": _POM.format("secret-lib", "")},
              {"pom.xml": _POM.format("app", "<dependencies>" + "".join(
                  f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>1.0</version></dependency>"
                  for g, a in (("com.acme", "secret-lib"), ("org.other", "public-one"))) + "</dependencies>")}),
}  # fmt: skip


def _asked(root: Path, ecosystem: str) -> list[str]:
    seen: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.url} {request.content.decode()}".lower().replace("_", "-"))
        return httpx.Response(404)

    complete_sbom(_sbom([]), root / "packages" / "app", [ecosystem], registry=True, client=httpx.Client(transport=httpx.MockTransport(answer)))
    return seen


@pytest.mark.parametrize("layout", _LAYOUTS)
def test_a_package_beside_the_folder_is_not_looked_up_and_a_public_one_is(tmp_path: Path, layout: str) -> None:
    ecosystem, beside, inside = _LAYOUTS[layout]
    (tmp_path / ".git").mkdir()
    _write(tmp_path, {**beside, **{f"packages/app/{name}": text for name, text in inside.items()}})
    asked = _asked(tmp_path, ecosystem)
    assert not [url for url in asked if "secret-lib" in url]
    assert [url for url in asked if "public-one" in url]


def test_a_made_up_package_of_the_tests_does_not_hide_a_public_one(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    _write(tmp_path, {
        "packages/other/__fixtures__/public-one/package.json": '{"name": "public-one", "version": "0.0.1"}',
        "packages/data/package.json": '{"name": "secret-lib", "version": "1.0.0"}',
        "packages/app/package.json": _NPM,
    })  # fmt: skip
    asked = _asked(tmp_path, "npm")
    assert [url for url in asked if "public-one" in url]
    assert not [url for url in asked if "secret-lib" in url]


def test_a_member_of_a_uv_workspace_says_so_itself_outside_a_repository(tmp_path: Path) -> None:
    _write(tmp_path, {"packages/app/pyproject.toml": _PROJECT.format("app", '"secret-lib", "public-one"') + "[tool.uv.sources]\nsecret-lib = { workspace = true }\n"})
    asked = _asked(tmp_path, "pypi")
    assert [url for url in asked if "public-one" in url]
    assert not [url for url in asked if "secret-lib" in url]
