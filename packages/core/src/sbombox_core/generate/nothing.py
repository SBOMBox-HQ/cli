"""Whether the project's own files say that no third-party package ships with it.

An SBOM without packages can be right, or mean that nothing here could read what
the project uses. Only the first may be stated in the SBOM, so everything has to
be accounted for: each language there is code in needs a manifest that asks for
nothing, and one file of a kind that is not checked here leaves the question open.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sbombox_core.generate.development import DEVELOPMENT_GROUP, gem_groups, is_development_requirements, mix_dependencies
from sbombox_core.generate.lockfiles import LOCKFILES, MAX_MANIFEST_BYTES, NOT_THE_PRODUCT, TEST_FOLDERS, _dict, _json, _toml, _yaml, read_lockfile
from sbombox_core.generate.python import _read_text

if TYPE_CHECKING:
    from sbombox_core.generate.sources import ProjectFiles

__all__ = ["bundles_development_packages", "manifests_of", "says_nothing_ships"]

_MAX_FILES = 50_000
#: Code of others kept in the project, in a folder that says so.
_OF_OTHERS = re.compile(r"(?i)vendor(?:ed|[_-]patched|[_-]prefixed)?|third[_-]?party|external|deps|pods|carthage|submodules")
#: Ending of a source file -> the language whose manifest has to say what it uses.
_LANGUAGES = {
    **dict.fromkeys((".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte", ".coffee"), "npm"),
    **dict.fromkeys((".py", ".pyx", ".pyi", ".ipynb"), "pypi"),
    ".rs": "cargo", ".go": "golang", ".php": "composer", ".dart": "pub", ".swift": "swift", ".rb": "gem", ".ex": "hex", ".exs": "hex",
    ".jl": "julia", ".lua": "luarocks", ".r": "cran", ".nim": "nim", ".zig": "zig", ".cr": "crystal",
}  # fmt: skip
#: Code whose libraries nothing here can rule out, and packages kept as files.
_OPEN = frozenset(
    ".c .cc .cpp .cxx .c++ .h .hh .hpp .hxx .m .mm .f .f90 .for .asm .s .d .v .sv .vhd .adb .ads .pas "
    ".java .kt .kts .scala .sc .groovy .gradle .clj .cljs .cs .fs .vb .csproj .fsproj .vbproj .vcxproj .sln .slnx "
    ".pl .pm .t .raku .hs .lhs .cabal .ml .mli .opam .erl .hrl .elm .purs .gleam .hx .lean "
    ".sol .cairo .move .tf .tofu .bzl .bazel .nix .cmake .ps1 .psm1 .bb "
    ".jar .war .ear .aar .class .dll .so .dylib .a .lib .exe .o .node .wasm .whl .egg .nupkg .gem .crate .deb .rpm .apk".split()
)
#: Names of build files and lists of packages that are not checked here.
_OPEN_NAMES = frozenset(
    "pom.xml build.sbt build.sc build.xml ivy.xml packages.config packages.lock.json Directory.Packages.props Directory.Build.props "
    "paket.dependencies CMakeLists.txt configure.ac configure.in meson.build conanfile.txt conanfile.py conan.lock vcpkg.json xmake.lua "
    "WORKSPACE BUILD MODULE.bazel DEPS SConstruct wscript premake5.lua .gitmodules Podfile Cartfile rebar.config stack.yaml "
    "setup.py environment.yml environment.yaml pixi.toml conda-lock.yml pylock.toml deno.json deno.jsonc deno.lock bower.json bun.lockb "
    "Manifest.toml JuliaProject.toml renv.lock packrat.lock cpanfile dub.json dub.sdl v.mod Scarb.toml Move.toml pubspec_overrides.yaml "
    "Chart.yaml platformio.ini snapcraft.yaml west.yml flake.nix go.work".split()
)
#: npm packages that put the code of others into the files they make, and frameworks that do.
_BUNDLERS = re.compile(
    r"(?:vite|rolldown|rolldown-vite|webpack|webpack-cli|rollup|esbuild|parcel|parcel-bundler|tsup|tsdown|unbuild|pkgroll|microbundle|bunchee|browserify|snowpack|"
    r"brunch|metro|ncc|next|nuxt|nuxi|astro|gatsby|expo|wxt|plasmo|vitepress|vinxi|laravel-mix|react-scripts|react-app-rewired|ember-cli|electron-vite|"
    r"electron-forge|browser-pack|estrella|poi|umi|svelte|sapper)|"
    r"@(?:sveltejs/(?:kit|package|vite-plugin-svelte)|parcel/.+|rspack/.+|rsbuild/.+|rslib/.+|angular/(?:cli|build|compiler-cli)|angular-devkit/.+|vue/cli-service|"
    r"vercel/ncc|remix-run/dev|react-router/dev|solidjs/start|qwik\.dev/.+|builder\.io/qwik|crxjs/vite-plugin|symfony/webpack-encore|wordpress/scripts|11ty/eleventy)"
)
#: Names of scripts that make what is released.
_BUILDS = re.compile(r"(?i)(?:pre|post)?(?:build|bundle|compile|dist|package|prepare|prepack|prepublish(?:only)?|release)(?:[:._-].*)?")
#: Commands of such scripts that only translate, check or move the project's own files.
_NO_BUNDLING = re.compile(
    r"(?:npx\s+|yarn\s+(?:run\s+)?|pnpm\s+(?:exec\s+|run\s+)?|npm\s+run\s+|cross-env\s+(?:\w+=\S*\s+)*)?"
    r"(?:tsc|vue-tsc|tspc|swc|babel|coffee|rimraf|del|del-cli|shx|cpy|copyfiles|rm|cp|mv|mkdir|chmod|echo|cd|true|exit|test|eslint|prettier|biome|husky|"
    r"lint-staged|vitest|jest|mocha|tap|ava|typedoc|api-extractor|is-ci|patch-package|changeset|np|semantic-release|lint|types?|tests?|clean|check|format)"
    r"(?:[\s:].*)?|(?:npm|yarn|pnpm)\s+(?:test|t|ci|install|publish|pack)\b.*"
)
#: What a PHP package asks of PHP itself.
_PHP = re.compile(r"(?i)php(?:-\w+)?|hhvm|composer(?:-plugin|-runtime)?-api|ext-.*|lib-.*")


def says_nothing_ships(files: ProjectFiles) -> list[str]:
    """The manifests that say so, relative to the project, or none if there is any doubt."""
    root = files.root
    if files.truncated:
        return []
    said: dict[str, list[str]] = {}
    code: set[str] = set()
    count = 0
    for directory, folders, names in os.walk(root):
        if any(_OF_OTHERS.fullmatch(f) for f in folders):
            return []
        folders[:] = sorted(
            f for f in folders if not NOT_THE_PRODUCT.fullmatch(f) or files.include_tests and TEST_FOLDERS.fullmatch(f)
        )
        for name in sorted(names):
            count += 1
            path = Path(directory, name)
            ending = path.suffix.lower()
            if count > _MAX_FILES or path.is_symlink() or name in _OPEN_NAMES or ending in _OPEN:
                return []
            if name.startswith(("Dockerfile", "Containerfile")) or name.endswith((".Dockerfile", ".podspec")):
                return []
            if ending in _LANGUAGES:
                code.add(_LANGUAGES[ending])
            if name in LOCKFILES and not read_lockfile(path):  # what it lists is not known
                return []
            language, asks = _manifest(path)
            if asks is None:
                continue
            answer = asks(path)
            if answer is False:
                return []
            if answer:
                said.setdefault(language, []).append(path.relative_to(root).as_posix())
    if code - set(said):
        return []
    return sorted((name for names in said.values() for name in names), key=lambda n: (n.count("/"), n))


#: Reads a manifest: ``True`` if it asks for nothing that ships, ``False`` if it does or may, ``None`` if it is not about that.
Asks = Callable[[Path], "bool | None"]


def _manifest(path: Path) -> tuple[str, Asks | None]:
    if path.suffix in (".txt", ".in") and ("requirements" in path.name or path.parent.name == "requirements"):
        return "pypi", _requirements
    if path.suffix in _BY_ENDING:
        return _BY_ENDING[path.suffix]
    return _MANIFESTS.get(path.name, ("", None))


def _package_json(path: Path) -> bool | None:
    data = _json(path)
    if not isinstance(data, dict):
        return False
    fields = ("dependencies", "optionalDependencies", "peerDependencies", "bundledDependencies", "bundleDependencies")
    if any(data.get(f) for f in fields) or _bundles(data):
        return False
    return True if data.get("name") or data.get("version") or "devDependencies" in data else None


def _bundles(data: dict[str, Any]) -> bool:
    """Whether a build may put development packages in what is released, going by a ``package.json``.

    A web app often names all its packages for development only, and its bundler
    copies some of them into the files it makes. Which ones, only the build knows.
    """
    development = _dict(data.get("devDependencies"))
    if not development:
        return False
    if any(_BUNDLERS.fullmatch(str(name)) for name in development):
        return True
    commands = [
        part.strip()
        for name, script in _dict(data.get("scripts")).items()
        if _BUILDS.fullmatch(str(name))
        for part in re.split(r"&&|\|\||[;&|]", str(script))
    ]
    return not all(_NO_BUNDLING.fullmatch(c) for c in commands if c)


def bundles_development_packages(root: Path) -> bool:
    """Whether the ``package.json`` at ``root`` names only development packages, some of which its build may release."""
    data = _json(root / "package.json")
    return isinstance(data, dict) and not data.get("dependencies") and _bundles(data)


def _pyproject(path: Path) -> bool | None:
    data = _toml(path)
    if not data:
        return False
    project, poetry = data.get("project"), _dict(data.get("tool")).get("poetry")
    if not isinstance(project, dict) and not isinstance(poetry, dict):
        return None  # settings of tools only
    project, poetry = _dict(project), _dict(poetry)
    if project.get("dependencies") or {"dependencies", "optional-dependencies"} & set(map(str, project.get("dynamic") or [])):
        return False
    extras = _dict(project.get("optional-dependencies"))
    if any(listed and not DEVELOPMENT_GROUP.fullmatch(str(extra)) for extra, listed in extras.items()):
        return False
    return not (set(_dict(poetry.get("dependencies"))) - {"python"})


def _setup_cfg(path: Path) -> bool | None:
    text = _read_text(path, MAX_MANIFEST_BYTES)
    return False if text is None or re.search(r"(?m)^\s*(?:install_requires|setup_requires)\b|^\[options\.extras_require\]", text) else None


def _requirements(path: Path) -> bool | None:
    if is_development_requirements(path):
        return None
    text = _read_text(path, MAX_MANIFEST_BYTES)
    return text is not None and not re.search(r"(?m)^\s*[^\s#]", text)


def _pipfile(path: Path) -> bool | None:
    data = _toml(path)
    return bool(data) and not data.get("packages")


def _cargo(path: Path) -> bool | None:
    data = _toml(path)
    if not data:
        return False
    tables = [data, *(_dict(t) for t in _dict(data.get("target")).values())]
    for table in tables:
        for field in ("dependencies", "build-dependencies", "build_dependencies"):
            if table.get(field):
                return False
    return True if "package" in data else None


def _go_mod(path: Path) -> bool | None:
    text = _read_text(path, MAX_MANIFEST_BYTES)
    return bool(text) and not re.search(r"(?m)^\s*(?:require|replace|tool)\b", text)


def _composer(path: Path) -> bool | None:
    data = _json(path)
    return isinstance(data, dict) and all(_PHP.fullmatch(str(name)) for name in _dict(data.get("require")))


def _pubspec(path: Path) -> bool | None:
    data = _yaml(path)
    return isinstance(data, dict) and not data.get("dependencies") and "flutter" not in data


def _package_swift(path: Path) -> bool | None:
    text = _read_text(path, MAX_MANIFEST_BYTES)
    return bool(text) and not re.search(r"\.(?:package|binaryTarget|systemLibrary|plugin)\s*\(", text)


def _gemspec(path: Path) -> bool | None:
    text = _read_text(path, MAX_MANIFEST_BYTES)
    return bool(text) and not re.search(r"\badd_(?:runtime_)?dependency\b|\bdependencies\s*(?:=|<<|\.)|\bextensions\b", text)


def _gemfile(path: Path) -> bool | None:
    """What a gem needs is in its ``.gemspec``: all a ``Gemfile`` may add to that is for development."""
    text = _read_text(path, MAX_MANIFEST_BYTES) or ""
    groups = gem_groups(text)
    if groups is None or not all(groups.values()) or re.search(r"\beval|\bsend\b|\b(?:git|path)\b.*\bdo\b", text):
        return False
    # A name that is worked out is not among those that were read.
    return None if len(re.findall(r"(?m)^\s*gem\b", text)) == len(re.findall(r"(?m)^\s*gem\s*\(?\s*[\"'][\w.-]+[\"']", text)) else False


def _mix(path: Path) -> bool | None:
    text = re.sub(r"(?<![\"\w])#[^\n{]*", "", _read_text(path, MAX_MANIFEST_BYTES) or "")
    asked = re.search(r"\bdeps:\s*([^,\n]*)", text)
    if asked is None:
        return "Mix.Project" in text
    if asked[1].strip() == "[]":
        return True
    listed = re.search(r"\bdefp?\s+deps\b(?:\(\))?\s*(?:do\s*\[(.*?)\]\s*end\b|,\s*do:\s*\[([^\n]*)\]\s*$)", text, re.S | re.M)
    if listed is None or not re.fullmatch(r"deps(?:\(\))?", asked[1].strip()):
        return False
    body = listed[1] or listed[2] or ""
    # Nothing but dependencies may be in the list, each for development only.
    left = re.sub(r"\{\s*:\w+\s*,(?:[^{}]|\{[^{}]*\})*\}", "", body)
    return not re.sub(r"[\s,]", "", left) and all(only for _, _, only in mix_dependencies(body))


def _julia(path: Path) -> bool | None:
    data = _toml(path)
    if not data or any(data.get(f) for f in ("deps", "weakdeps")):
        return False
    return True if data.get("name") else None


def _r(path: Path) -> bool | None:
    from sbombox_core.generate.formats.languages import _dcf, _r_needs

    records = _dcf(path)
    return bool(records and records[0].get("Package")) and not any(True for _ in _r_needs(records[0]))


def _rockspec(path: Path) -> bool | None:
    text = re.sub(r"--[^\n]*", "", _read_text(path, MAX_MANIFEST_BYTES) or "")
    if not re.search(r"(?m)^\s*package\s*=", text) or "external_dependencies" in text:
        return False
    listed = re.findall(r"(?m)^\s*dependencies\s*=\s*(\{[^{}]*\})?", text)
    return all(block and all(re.match(r"lua(?:\s|[<>=~]|$)", name) for name in re.findall(r"[\"']([^\"']+)[\"']", block)) for block in listed)


def _nimble(path: Path) -> bool | None:
    text = re.sub(r"(?m)#.*$", "", _read_text(path, MAX_MANIFEST_BYTES) or "")
    asked = re.findall(r"\brequires\b[:(\s]*((?:\"[^\"\n]*\"[\s,]*)*)", text)
    names = [n.strip() for text in asked for quoted in re.findall(r'"([^"]*)"', text) for n in quoted.split(",")]
    return bool(asked) and all(asked) and all(re.match(r"(?i)nim(?:\s|[<>=~^]|$)", n) for n in names)


def _zig(path: Path) -> bool | None:
    text = re.sub(r"//[^\n]*", "", _read_text(path, MAX_MANIFEST_BYTES) or "")
    build = _read_text(path.with_name("build.zig"), MAX_MANIFEST_BYTES) or ""
    if not re.search(r"\.name\s*=", text) or re.search(r"\blink(?:System|Framework)|@cImport", build):
        return False
    return not re.search(r"\.dependencies\s*=(?!\s*\.\{\s*\})", text)


def _shard(path: Path) -> bool | None:
    data = _yaml(path)
    return isinstance(data, dict) and bool(data.get("name")) and not data.get("dependencies") and not data.get("libraries")


_BY_ENDING: dict[str, tuple[str, Asks | None]] = {
    ".gemspec": ("gem", _gemspec), ".rockspec": ("luarocks", _rockspec), ".nimble": ("nim", _nimble),
}  # fmt: skip
_MANIFESTS: dict[str, tuple[str, Asks | None]] = {
    "package.json": ("npm", _package_json),
    "pyproject.toml": ("pypi", _pyproject),
    "setup.cfg": ("pypi", _setup_cfg),
    "Pipfile": ("pypi", _pipfile),
    "Cargo.toml": ("cargo", _cargo),
    "go.mod": ("golang", _go_mod),
    "composer.json": ("composer", _composer),
    "pubspec.yaml": ("pub", _pubspec),
    "Package.swift": ("swift", _package_swift),
    "Gemfile": ("gem", _gemfile), "gems.rb": ("gem", _gemfile),
    "mix.exs": ("hex", _mix),
    "Project.toml": ("julia", _julia),
    "DESCRIPTION": ("cran", _r),
    "build.zig.zon": ("zig", _zig),
    "shard.yml": ("crystal", _shard),
}

#: Manifests of languages that have no generator of their own.
_OTHER_LANGUAGES = re.compile(
    r"Project\.toml|build\.zig\.zon|gleam\.toml|DESCRIPTION|shard\.yml|dub\.(?:json|sdl)|elm\.json|cpanfile|Gemfile|gems\.rb|rebar\.config|erlang\.mk|"
    r"build\.(?:sbt|mill|sc)|project\.clj|deps\.edn|.+\.(?:nimble|cabal|rockspec|opam|gemspec)"
)


def manifests_of(root: Path) -> list[str]:
    """The files at the top of ``root`` that say what a project of another language uses."""
    try:
        return sorted(e.name for e in os.scandir(root) if _OTHER_LANGUAGES.fullmatch(e.name) and e.is_file())
    except OSError:
        return []
