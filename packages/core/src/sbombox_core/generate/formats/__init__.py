"""Every lockfile and manifest format read here because generators miss it or read it in part.

:data:`FORMATS` is the list: a file name or pattern, and what reads it. A
reader takes the file's path and returns a :class:`Listing`, or ``None`` if
there is nothing in it. It never runs anything and never goes online; what a
file does not say (licences, suppliers) is filled in later.

A project's own files count. Those in tests, examples, documentation and
copies of other people's code do not.
"""

from __future__ import annotations

import fnmatch
import logging
import os
import re
from collections.abc import Callable, Iterable
from functools import partial
from pathlib import Path

from sbombox_core.generate.formats import (
    builds,
    bundled,
    cms,
    copied,
    delivery,
    embedded,
    homebrew,
    jps,
    languages,
    manifests,
    projects,
    scripts,
    tooling,
)
from sbombox_core.generate.formats.jvm import maven_install
from sbombox_core.generate.formats.listing import Listing, key_of
from sbombox_core.generate.lockfiles import (
    MAX_MANIFEST_BYTES,
    NESTED_DEPTH,
    NOT_THE_PRODUCT,
    TEST_FOLDERS,
    _split_name,
    package_key,
)
from sbombox_core.generate.native import read_fetched, read_submodules
from sbombox_core.generate.python import _read_text

__all__ = ["FORMATS", "Listing", "key_of", "read_formats", "read_project"]

_log = logging.getLogger(__name__)

Reader = Callable[[Path], Listing | None]

#: File name, or pattern of one -> reader.
FORMATS: dict[str, Reader] = {
    # Julia, R, Perl, Lua, Haskell, OCaml
    "Manifest.toml": languages.julia, "Manifest-v*.toml": languages.julia, "JuliaManifest*.toml": languages.julia,
    "renv.lock": languages.renv, "packrat.lock": languages.packrat, "DESCRIPTION": languages.r_description,
    "cpanfile.snapshot": languages.cpan,
    "luarocks.lock": languages.luarocks, "*.rockspec": languages.rockspec,
    "stack.yaml.lock": builds.stack_lock, "cabal.project.freeze": builds.cabal_freeze, "*.cabal": builds.cabal,
    "*.opam.locked": languages.opam_locked, "*.opam.*.locked": languages.opam_locked, "*.opam": languages.opam,
    "lock.dune": languages.dune_lock,
    # Crystal, Nim, D, Haxe, Lean, Fortran, Ada, V, Raku, Gleam, Elm, PureScript, Zig
    "shard.lock": languages.crystal, "nimble.lock": languages.nimble, "dub.selections.json": languages.dub,
    "hmm.json": languages.haxe, "haxelib.json": languages.haxe, "lake-manifest.json": languages.lean,
    "fpm.toml": languages.fortran, "alire.toml": builds.alire, "v.mod": builds.vlang, "META6.json": builds.raku,
    "manifest.toml": languages.gleam, "elm.json": languages.elm, "spago.lock": languages.purescript,
    "build.zig.zon": builds.zig,
    # JavaScript and Python formats that others miss
    "deno.lock": languages.deno, "bower.json": languages.bower, "pylock.toml": languages.pylock,
    "pylock.*.toml": languages.pylock, "pixi.lock": languages.pixi, "conda-lock.yml": languages.conda_lock,
    "*.conda-lock.yml": languages.conda_lock, "environment.yml": languages.conda_environment,
    "environment.yaml": languages.conda_environment,
    # .NET with Paket, Swift with Carthage, Roblox, Protocol Buffers, Solidity, Unity
    "paket.lock": languages.paket, "Cartfile.resolved": languages.carthage, "wally.lock": languages.wally,
    "buf.lock": languages.buf, "soldeer.lock": languages.soldeer, "packages-lock.json": languages.unity,
    # Bazel, Nix, C and C++ builds, embedded
    "MODULE.bazel": builds.bazel_module, "WORKSPACE": builds.bazel_workspace, "WORKSPACE.bazel": builds.bazel_workspace,
    "*_install.json": maven_install, "flake.lock": builds.nix_flake, "sources.json": builds.niv,
    "*.wrap": builds.meson_wrap, "meson.build": builds.meson, "configure.ac": builds.autotools, "xmake.lua": builds.xmake,
    "platformio.ini": builds.platformio, "dependencies.lock": builds.esp_idf, "west.yml": builds.zephyr,
    "spack.lock": builds.spack,
    "CMakeLists.txt": embedded.cmake, "*.cmake": embedded.cmake, "*.mk": embedded.make_recipe, "Makefile": embedded.openwrt,
    "*.bb": embedded.bitbake, "*kas*.yml": embedded.kas, "*kas*.yaml": embedded.kas, "default.xml": embedded.repo_manifest,
    "*manifest*.xml": embedded.repo_manifest, "*.info.yml": cms.drupal, "*.libraries.yml": cms.drupal_libraries, "*.info": cms.drupal,
    # Packaging and configuration languages
    "*.*.*.json": builds.flatpak, "*.*.*.yml": builds.flatpak, "*.*.*.yaml": builds.flatpak, "snapcraft.yaml": builds.snap,
    "jsonnetfile.lock.json": builds.jsonnet, "PklProject.deps.json": builds.pkl, "module.cue": builds.cue,
    # Containers, Helm, Terraform, configuration management
    "Dockerfile": delivery.dockerfile, "Containerfile": delivery.dockerfile, "Dockerfile.*": delivery.dockerfile,
    "*.Dockerfile": delivery.dockerfile, "docker-compose*.yml": delivery.compose, "docker-compose*.yaml": delivery.compose,
    "compose*.yml": delivery.compose, "compose*.yaml": delivery.compose,
    "kustomization.yaml": delivery.kubernetes, "kustomization.yml": delivery.kubernetes, "Kustomization": delivery.kubernetes,
    "Chart.yaml": delivery.helm, "requirements.yaml": delivery.helm, "helmfile.lock": delivery.helmfile_lock,
    ".terraform.lock.hcl": delivery.terraform_lock, "*.tf": delivery.terraform, "*.tofu": delivery.terraform,
    "requirements.yml": delivery.ansible, "galaxy.yml": delivery.ansible, "Puppetfile": delivery.puppet,
    "metadata.json": delivery.puppet, "Berksfile.lock": delivery.chef, "Policyfile.lock.json": delivery.chef,
    "plugins.txt": delivery.jenkins_plugins, "plugins.yaml": delivery.jenkins_plugins,
    ".gitlab-ci.yml": delivery.ci, ".circleci/config.yml": delivery.ci, ".github/workflows/actions.lock": delivery.actions_lock,
    ".github/workflows/*": delivery.ci,
    "azure-pipelines.yml": delivery.ci, "bitbucket-pipelines.yml": delivery.ci, ".drone.yml": delivery.ci,
    ".woodpecker.yml": delivery.ci, "action.yml": delivery.ci, "action.yaml": delivery.ci, ".github/actions/*": delivery.ci,
    # GitOps, and what the development environment and copied code consist of
    "helmfile.yaml": delivery.helmfile, "helmfile.yml": delivery.helmfile,
    "cgmanifest.json": tooling.component_governance, ".meteor/versions": tooling.meteor,
    "DEPS": builds.gclient, "devenv.lock": builds.nix_flake, "Scarb.lock": tooling.scarb, "Move.lock": tooling.move,
    "*Cargo.Bazel*.lock": languages.cargo_lock, "*.Cargo.lock": languages.cargo_lock, "*conda*.lock": languages.conda_explicit,
    "conda-*.txt": languages.conda_explicit, "*linux-64*.lock": languages.conda_explicit,
    "requirements.lock": manifests.requirements_lock,
    "deps.bzl": builds.bazel_workspace, "*_deps.bzl": builds.bazel_workspace, "*repositories.bzl": builds.bazel_workspace,
    "*_dependencies.bzl": builds.bazel_workspace,
    **dict.fromkeys(tooling.VERSION_FILES, tooling.version_file), ".tool-versions": tooling.asdf, "mise.toml": tooling.mise,
    ".mise.toml": tooling.mise, ".sdkmanrc": tooling.sdkman, "rust-toolchain.toml": tooling.rust_toolchain,
    "rust-toolchain": tooling.rust_toolchain, "global.json": tooling.global_json,
    "dotnet-tools.json": tooling.dotnet_tools, ".config/dotnet-tools.json": tooling.dotnet_tools,
    ".config/mise.toml": tooling.mise, ".pre-commit-config.yaml": tooling.pre_commit,
    ".devcontainer.json": tooling.devcontainer, ".devcontainer/devcontainer.json": tooling.devcontainer,
    ".devcontainer/*/devcontainer.json": tooling.devcontainer, ".github/aw/actions-lock.json": tooling.agentic_actions,
    # Manifests, for a project without a lockfile
    "package.json": manifests.package_json, "deno.json": manifests.deno_json, "deno.jsonc": manifests.deno_json,
    "*requirements*.txt": manifests.requirements, "*requirements*.in": manifests.requirements,
    "pyproject.toml": manifests.pyproject, "Pipfile": manifests.pipfile,
    "setup.py": manifests.setup_py, "setup.cfg": manifests.setup_py, "composer.json": manifests.composer,
    "Gemfile": manifests.gemfile, "gems.rb": manifests.gemfile, "*.gemspec": manifests.gemfile, "Cargo.toml": manifests.cargo,
    "pubspec.yaml": manifests.pubspec, "mix.exs": manifests.mix, "rebar.config": manifests.rebar,
    "Package.swift": manifests.package_swift, "Podfile": manifests.podfile, "*.podspec": manifests.podfile,
    "Cartfile": manifests.cartfile, "Project.toml": manifests.julia_project, "cpanfile": manifests.cpanfile,
    "shard.yml": manifests.shard, "*.nimble": manifests.nimble_file, "dub.json": manifests.dub_file,
    "dub.sdl": manifests.dub_file, "gleam.toml": manifests.gleam_toml, "wally.toml": manifests.wally_toml,
    # Lockfiles beside the one of the build, the old kind of NuGet's, and packages kept as files
    "*.lockfile": bundled.gradle, "packages.config": bundled.packages_config, "Gemfile.lock": bundled.bundler,
    "gems.locked": bundled.bundler, "*.whl": bundled.wheel, "*.nupkg": bundled.nupkg, "*.gem": bundled.gem,
    "Brewfile": homebrew.brewfile, "Brewfile.lock.json": homebrew.brewfile_lock, "*.Brewfile": homebrew.brewfile,
    "Scarb.toml": tooling.scarb_manifest, "Move.toml": tooling.move,
    # What a project made up for itself
    "deps.yaml": projects.puppet_modules, "CMakePresets.json": projects.obs_dependencies, "buildspec.json": projects.obs_dependencies,
    "*.ts": projects.bun_dependency, "*.nuspec": projects.nuspec, ".gitrepo": projects.gitrepo, "stack.yaml": projects.stack,
    "*[Tt]hird[Pp]arty[Nn]otice*": projects.notices, "THIRD[-_]PARTY[-_]NOTICE*": projects.notices,
    "third[-_]party[-_]notice*": projects.notices,
    "deps.txt": projects.archives, "versions.txt": projects.arrow_versions, "*.version": projects.julia_sources,
    "foreign-resources.yaml": projects.foreign_resources,
    "package.yaml": manifests.hpack, "paket.dependencies": manifests.paket_dependencies,
}  # fmt: skip

_EXACT = {n: r for n, r in FORMATS.items() if not set("*/") & set(n)}
_PATTERNS = [(re.compile(fnmatch.translate(n)), r) for n, r in FORMATS.items() if "*" in n and "/" not in n]
_PLACED = [(re.compile(fnmatch.translate(n)), r) for n, r in FORMATS.items() if "/" in n]
#: Folders with a dot in front that hold something of the project's.
_DOT_FOLDERS = {".github", ".circleci", ".config", ".devcontainer", ".meteor"}
#: Those in which files are looked for by their usual names too.
_OPEN_FOLDERS = {".github", ".circleci"}
_FLATPAK = re.compile(r"[a-z]{2,}(?:\.[\w-]+){2,}\.(?:json|ya?ml)")
#: Holds chart and page templates, which are the product, and templates of projects, which are not.
_TEMPLATES = re.compile(r"(?i)templates?")
#: A folder with code of others, and the lists that a project itself keeps at the top of it.
_OF_OTHERS = re.compile(r"(?i)third[_-]?party|external|vendor(?:ed)?")
_LISTS_OF_OTHERS = (projects.archives, projects.arrow_versions, tooling.component_governance)
_MAX_FILES = 8000
_MAX_PAGES = 3000


def read_formats(root: Path) -> list[Listing]:
    """What every file in :data:`FORMATS` below ``root`` lists."""
    return read_project(root)[0]


def read_project(
    root: Path, *, include_tests: bool = False, npm: dict[str, set[str]] | None = None, more: Iterable[Listing] = (),
    read: tuple[list[Listing], set[str]] | None = None,
) -> tuple[list[Listing], set[str]]:
    """What every file in :data:`FORMATS` below ``root`` lists, and the keys of the packages the project itself is.

    ``npm`` has the npm packages in the project's lockfiles and their versions, ``more`` what was read elsewhere,
    and ``read`` what :func:`read_files` found if that was called before.
    """
    found, own = read or read_files(root, include_tests=include_tests, npm=npm)
    found += more
    named = {copied.plain_name(c.name) for listing in found for c in listing.components if c.version}
    for listing in found:  # a folder of what another list has with its version
        if listing.label == copied.LABEL:
            listing.components = [c for c in listing.components if c.version or copied.plain_name(c.name) not in named]
    own |= {package_key(kind, *_split_name(kind, name)) for listing in found for kind, name in listing.own}
    for listing in found:  # one part of the project that needs another
        listing.components = [c for c in listing.components if c.version or key_of(c) not in own]
    return [listing for listing in found if listing.components], own


def read_files(root: Path, *, include_tests: bool = False, npm: dict[str, set[str]] | None = None) -> tuple[list[Listing], set[str]]:
    """The part of :func:`read_project` that reads the files."""
    with manifests.scanned(root):
        return _read_files(root, include_tests, npm)


#: What reading a file nobody expected may end in. One such file never stops the others from being read.
_UNREADABLE = (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError, RecursionError, re.error)


def _read_files(root: Path, include_tests: bool, npm: dict[str, set[str]] | None) -> tuple[list[Listing], set[str]]:
    found: list[Listing] = []
    own: set[str] = set()
    for path, reader in _files(root, include_tests):
        own.update(package_key(kind, *_split_name(kind, name)) for kind, name in _own(path))
        try:
            listing = reader(path)
        except _UNREADABLE as exc:
            _log.warning("%s could not be read: %s", path.relative_to(root), exc)
            continue
        if listing is not None:
            found.append(listing)
    whole: tuple[Reader, ...] = (partial(scripts.bundled, locked=npm or {}), scripts.copied, copied.vendored, cms.wordpress, jps.intellij, read_submodules, read_fetched)
    for read in whole:
        try:
            listing = read(root)
        except _UNREADABLE as exc:
            _log.warning("part of %s could not be read: %s", root, exc)
            continue
        if listing is not None:
            found.append(listing)
    return found, own


def _own(path: Path) -> list[tuple[str, str]]:
    """The package a file describes, where its reader does not say."""
    if path.suffix in (".cabal", ".opam"):
        return [("hackage" if path.suffix == ".cabal" else "opam", path.stem)]
    if path.name == "DESCRIPTION" or path.suffix == ".rockspec":
        m = re.search(r"^\s*package\s*[:=]\s*[\"']?([\w.-]+)", _read_text(path, MAX_MANIFEST_BYTES) or "", re.I | re.M)
        return [("cran" if path.name == "DESCRIPTION" else "luarocks", m[1])] if m else []
    return []


def _files(root: Path, include_tests: bool = False) -> list[tuple[Path, Reader]]:
    found: list[tuple[Path, Reader]] = []
    pages = 0
    bazel = any((root / n).is_file() for n in ("WORKSPACE", "WORKSPACE.bazel", "MODULE.bazel"))
    for directory, folders, names in os.walk(root):
        here = Path(directory)
        below = here.relative_to(root)
        # Most often what a build leaves behind, but some keep the description of the build there.
        only_builds = "build" in below.parts
        only_pages = any(_TEMPLATES.fullmatch(p) for p in below.parts)
        only_lists = bool(below.parts) and bool(_OF_OTHERS.fullmatch(below.name))
        folders[:] = sorted(
            f for f in folders
            if (f in _DOT_FOLDERS and (here == root or f == ".meteor") or not NOT_THE_PRODUCT.fullmatch(f) or _TEMPLATES.fullmatch(f)
                or include_tests and TEST_FOLDERS.fullmatch(f) or f == "build" and (bazel or below.name == "scripts") or _OF_OTHERS.fullmatch(f)) and f != "pixi_envs"
        ) if len(below.parts) < NESTED_DEPTH and not only_lists else []  # fmt: skip
        for name in sorted(names):
            reader = _reader(name, below)
            if only_builds and reader not in (builds.bazel_workspace, projects.bun_dependency):
                continue
            if only_lists and reader not in _LISTS_OF_OTHERS and not (reader is builds.bazel_workspace and name.endswith(".bzl")):
                continue
            if reader is scripts.page:
                pages += 1
            if (only_pages and reader is not scripts.page) or pages > _MAX_PAGES:
                continue
            if reader is not None and not (here / name).is_symlink():
                found.append((here / name, reader))
                if len(found) >= _MAX_FILES:
                    return found
    return found


def _reader(name: str, below: Path) -> Reader | None:
    hidden = next((i for i, part in enumerate(below.parts) if part in _DOT_FOLDERS), None)
    if name in _EXACT and (hidden is None or below.parts[hidden] in _OPEN_FOLDERS):
        return None if name == "DEPS" and below.parts else _EXACT[name]
    if hidden is not None:
        place = Path(*below.parts[hidden:], name).as_posix()
        return next((r for p, r in _PLACED if p.match(place)), None)
    if below.parts and below.parts[-1] == "requirements" and name.endswith((".txt", ".in")):
        return manifests.requirements
    if below.parts[-2:] == ("config", "software") and name.endswith(".rb"):
        return embedded.omnibus
    for pattern, reader in _PATTERNS:
        if reader is projects.bun_dependency and below.parts[-3:] != ("scripts", "build", "deps"):
            continue
        if pattern.match(name) and (reader is not builds.flatpak or _FLATPAK.fullmatch(name)):
            return reader
    if name.endswith((".yaml", ".yml")):
        return delivery.kubernetes
    if name.rpartition(".")[2] in scripts.PAGES:
        return scripts.page
    return None
