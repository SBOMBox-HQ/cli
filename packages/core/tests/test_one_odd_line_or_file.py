"""One unusual line or unreadable file changes nothing about the rest of a project."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from sbombox_core.generate.development import DEVELOPMENT
from sbombox_core.generate.formats import read_formats
from sbombox_core.generate.formats.manifests import gemfile
from sbombox_core.generate.nothing import bundles_development_packages, says_nothing_ships
from sbombox_core.generate.sources import PackageSources, ProjectFiles

from .test_package_sources import _write
from .test_what_packages_bring import _NPM, _complete


def _shipped(root: Path) -> dict[str, bool]:
    """Name of each package found -> whether it ships."""
    return {c.name: DEVELOPMENT not in c.properties for listing in read_formats(root) for c in listing.components}


# ------------------------------------------------------------------ Dockerfile and scripts


@pytest.mark.parametrize("line", ["ENV [x y", "ENV [% NAME %] value", "ENV A\\B c", "ENV (((", "ENV *"])
def test_an_odd_variable_in_a_dockerfile(tmp_path: Path, line: str) -> None:
    _write(tmp_path, {"Dockerfile": f"FROM alpine:3.20\n{line}\nENV PATH=/x:$PATH\n", "cpanfile": "requires 'DBI';\n"})
    assert _shipped(tmp_path) == {"alpine": True, "DBI": True}


def test_what_the_image_had_before_is_still_left_out_of_a_variable(tmp_path: Path) -> None:
    _write(tmp_path, {"Dockerfile": "FROM alpine:3.20\nENV V=1.2.3$V\nRUN apk add curl=$V\n"})
    [found] = read_formats(tmp_path)
    assert {c.name: c.version for c in found.components} == {"alpine": "3.20", "curl": "1.2.3"}


@pytest.mark.parametrize("name", ["static/jquery.js", "dist/app.js", "static/lodash.min.js"])
def test_an_unreadable_script_is_skipped(tmp_path: Path, name: str) -> None:
    _write(tmp_path, {name: "/*! x */", "static/jquery-3.7.1.min.js": "/*! jQuery v3.7.1 */", "cpanfile": "requires 'DBI';\n"})
    path = tmp_path / name
    path.chmod(0)
    try:
        assert _shipped(tmp_path) == {"jquery": True, "DBI": True}
    finally:
        path.chmod(0o600)


def test_a_reader_that_fails_does_not_stop_the_others(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sbombox_core.generate.formats import cms

    def broken(_: Path) -> None:
        raise PermissionError("no")

    monkeypatch.setattr(cms, "wordpress", broken)
    _write(tmp_path, {"static/jquery-3.7.1.min.js": "/*! jQuery v3.7.1 */", "cpanfile": "requires 'DBI';\n"})
    assert _shipped(tmp_path) == {"jquery": True, "DBI": True}


# ------------------------------------------------------------------ Perl


@pytest.mark.parametrize(
    "block",
    [
        "on 'test' => sub { requires 'Test::More', '0.98'; };",
        "on 'test' => sub { requires 'Test::More'; requires 'Test::Deep'; };",
        "on 'test' => sub {\n  requires 'Test::More';\n};",
        "on test => sub\n{\n  requires 'Test::More';\n};",
        "on 'test' => sub {\n  if ($ENV{X}) {\n    requires 'Test::Deep';\n  }\n  requires 'Test::More';\n};",
    ],
)
def test_a_block_of_a_cpanfile_ends_where_it_ends(tmp_path: Path, block: str) -> None:
    _write(tmp_path, {"cpanfile": f"requires 'Mojolicious';\n{block}\nrequires 'JSON::XS';\nrequires 'DBI';\n"})
    found = _shipped(tmp_path)
    assert {name for name, ships in found.items() if ships} == {"Mojolicious", "JSON-XS", "DBI"}
    assert found["Test-More"] is False and found.get("Test-Deep", False) is False


# ------------------------------------------------------------------ private gems


@pytest.mark.parametrize(
    "inside",
    [
        "  %w[a b].each do |g|\n    gem g\n  end\n",
        "  if ENV['X']\n    gem 'one'\n  end\n",
        "  platforms :ruby do\n    gem 'one'\n  end\n",
        "  case RUBY_ENGINE\n  when 'ruby' then gem 'one'\n  end\n",
        "  wanted = if ENV['X']\n    1\n  end\n",  # a block nothing here counts
        "  names = {\n    a: 1\n  }\n",
    ],
)
@pytest.mark.parametrize("source", ['source "https://gems.acme.example" do # ours', "source('https://gems.acme.example') do"])
def test_a_private_gem_stays_private_after_another_block(tmp_path: Path, inside: str, source: str) -> None:
    text = f'source "https://rubygems.org"\ngem "rack", "3.0.8"\n{source}\n{inside}  gem "acme-secret", "1.0.0"\nend\n'
    _write(tmp_path, {"Gemfile": text})
    listing = gemfile(tmp_path / "Gemfile")
    assert listing is not None
    found = {c.name: c for c in listing.components}
    sources = PackageSources(ProjectFiles(tmp_path))
    assert sources.withheld_component(found["acme-secret"]) == "gems.acme.example"
    assert sources.withheld_component(found["rack"]) is None


def test_a_gem_after_a_private_block_is_public_again(tmp_path: Path) -> None:
    text = 'source "https://rubygems.org"\nsource "https://gems.acme.example" do\n  gem "acme-secret"\nend\ngem "rack", "3.0.8"\n'
    _write(tmp_path, {"Gemfile": text})
    listing = gemfile(tmp_path / "Gemfile")
    assert listing is not None
    [rack] = [c for c in listing.components if c.name == "rack"]
    assert PackageSources(ProjectFiles(tmp_path)).withheld_component(rack) is None


# ------------------------------------------------------------------ web apps that name everything for development


@pytest.mark.parametrize(
    ("manifest", "bundles"),
    [
        ({"devDependencies": {"svelte": "5", "vite": "7", "@sveltejs/vite-plugin-svelte": "6"}, "scripts": {"build": "vite build"}}, True),
        ({"devDependencies": {"esbuild": "0.25"}}, True),
        ({"devDependencies": {"left-pad": "1"}, "scripts": {"build": "node build.js"}}, True),
        ({"devDependencies": {"left-pad": "1"}, "scripts": {"prepublishOnly": "make dist"}}, True),
        ({"devDependencies": {"typescript": "5"}, "scripts": {"build": "rimraf dist && tsc -p .", "prepare": "husky"}}, False),
        ({"devDependencies": {"tap": "18"}, "scripts": {"test": "tap", "prepack": "npm test"}}, False),
        ({"scripts": {"build": "node build.js"}}, False),  # nothing to put in
        ({}, False),
    ],
)
def test_a_build_may_ship_development_packages(tmp_path: Path, manifest: dict[str, object], bundles: bool) -> None:
    _write(tmp_path, {"package.json": json.dumps({"name": "app", **manifest}), "src/main.js": ""})
    assert bundles_development_packages(tmp_path) is bundles
    assert says_nothing_ships(ProjectFiles(tmp_path)) == ([] if bundles else ["package.json"])


# ------------------------------------------------------------------ what is not known about a project without a lockfile


@pytest.mark.parametrize(
    ("needs", "unfollowed"),
    [
        ({"app": "^1.0.0"}, set()),
        ({"@acme/x": "^1.0.0"}, {"npm"}),
        ({"app": "^1.0.0", "@acme/x": "^1.0.0"}, {"npm"}),
        ({"thing": "github:acme/thing#v1.0.0"}, {"npm"}),
        ({"nowhere": "^1.0.0"}, {"npm"}),
        ({}, set()),
    ],
)
def test_packages_that_could_not_be_asked_about_are_not_counted_as_followed(tmp_path: Path, needs: dict[str, str], unfollowed: set[str]) -> None:
    _write(tmp_path, {
        "package.json": json.dumps({"name": "mine", "version": "1.0.0", "dependencies": needs, "devDependencies": {"@acme/dev": "1.0.0"}}),
        ".npmrc": "@acme:registry=https://npm.acme.example/\n",
    })  # fmt: skip
    _, details, asked, _ = _complete(tmp_path, _NPM)
    assert details.unfollowed == unfollowed
    assert not any("acme" in url for url in asked if "npm" in url)
    assert ("npm" in details.followed) == (not unfollowed or "app" in needs)
