"""SBOM generation - run native generators and fallback adapters.

Supports, in order of preference for a single-ecosystem project:
    - built-in package-manager commands, used when the project's lockfile and a
      new enough tool are present: ``npm sbom`` (npm 9.9 or 10.2+; not 10.0
      or 10.1), ``pnpm sbom`` (pnpm 11.1+) and ``uv export --format cyclonedx1.5``
      (uv 0.9.11+)
    - ``cyclonedx-py`` (Python)
    - ``cyclonedx-npm`` (Node.js)
    - ``cargo-cyclonedx`` (Rust)
    - ``cyclonedx-gomod`` (Go)
    - ``dotnet-CycloneDX`` (.NET / NuGet)
    - ``cdxgen`` (universal fallback)
    - ``syft`` (universal fallback)

Usage::

    from sbombox_core.generate import generate
    sbom = generate(path=".", ecosystems="auto", fmt="cyclonedx-1.6")
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import subprocess
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from packageurl import PackageURL

from sbombox_core.generate.ahead import LookupsAhead
from sbombox_core.generate.complete import (
    CompletionDetails,
    complete_sbom,
    drop_development,
    lockfiles_of_packages,
    locked_to_ship,
    read_format_files,
    state_licenses,
)
from sbombox_core.generate.document import DocumentInfo, describe_document
from sbombox_core.generate.lockfiles import (
    JAVA_BUILDS,
    MAX_MANIFEST_BYTES,
    NESTED_DEPTH,
    NOT_THE_PRODUCT,
    TEST_FOLDERS,
    _dict,
    _json,
    _str,
)
from sbombox_core.generate.native import is_native
from sbombox_core.generate.nothing import bundles_development_packages, manifests_of, says_nothing_ships
from sbombox_core.generate.npm import copy_with_versions, declared_version, needs_version
from sbombox_core.generate.python import (
    MAX_WORKSPACE_DEPTH,
    PythonDetails,
    UvProject,
    _read_text,
    complete_python_sbom,
    find_uv_project,
)
from sbombox_core.generate.sources import NPM_LOCKS, PackageSources, ProjectFiles
from sbombox_core.model.component import Component, ComponentType
from sbombox_core.model.dependency import Dependency
from sbombox_core.model.sbom import Sbom, SbomFormat

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from datetime import datetime

    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import RegistryClient

__all__ = [
    "BUILTIN_GENERATORS",
    "GENERATORS",
    "GenerationResult",
    "detect_ecosystem",
    "generate",
    "generate_with_report",
    "missing_lockfiles",
    "plan_generators",
]

#: Ecosystems with a dedicated (package-manager-native) generator.
NATIVE_ECOSYSTEMS = ("pypi", "npm", "cargo", "golang", "nuget")
#: Package managers' own SBOM commands, per ecosystem, best first. Each is
#: tried only when its lockfile is in the project and the tool is new enough
#: (see ``lockfiles``, ``min_version`` and ``version_gap`` in
#: :data:`GENERATORS`). They need nothing extra installed and read the package
#: manager's own resolution.
BUILTIN_GENERATORS: dict[str, tuple[str, ...]] = {
    "npm": ("npm-sbom", "pnpm-sbom", "pnpm-sbom-lockfile"),
    "pypi": ("uv-cyclonedx",),
}
_BUILTIN_NAMES = frozenset(name for names in BUILTIN_GENERATORS.values() for name in names)
#: Environment variable that forces the generator order, e.g.
#: ``SBOMBOX_GENERATOR=cyclonedx-npm`` or ``SBOMBOX_GENERATOR=npm-sbom,syft``.
GENERATOR_ENV = "SBOMBOX_GENERATOR"
#: Generators that read every ecosystem. cdxgen first: in published comparisons
#: it is the more complete of the two (notably for Java and Python), but it
#: needs Node.js and is much slower, so it is only used when installed.
UNIVERSAL_GENERATORS = ("cdxgen", "syft")

#: Files that pin exact (including transitive) versions, per ecosystem.
#: Without one, every generator has to guess and transitive packages go missing.
LOCKFILES: dict[str, tuple[str, ...]] = {
    "npm": ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"),
    "pypi": ("uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock", "requirements.txt"),
    "cargo": ("Cargo.lock",),
    "golang": ("go.sum",),
    "gem": ("Gemfile.lock",),
    "composer": ("composer.lock",),
    # NuGet writes one lockfile per project, usually below the solution.
    "nuget": ("packages.lock.json",),
    "pub": ("pubspec.lock",),
    "swift": ("Package.resolved",),
    "cocoapods": ("Podfile.lock",),
    "hex": ("mix.lock", "rebar.lock"),
    "conan": ("conan.lock",),
    "haskell": ("stack.yaml.lock", "cabal.project.freeze"),
}
#: Ecosystems whose lockfiles sit next to each project rather than at the root.
NESTED_LOCKFILES = {"nuget"}
#: .NET solution and project files; any of these at the root marks a NuGet project.
DOTNET_SOLUTIONS = ("*.sln", "*.slnx")
DOTNET_PROJECTS = ("*.csproj", "*.fsproj", "*.vbproj")
#: What tells cdxgen to run Maven, Gradle, sbt, Mill, Leiningen, MSBuild, SwiftPM or CocoaPods.
_BUILD = re.compile(r"(?:pom\.xml|.+\.gradle(?:\.kts)?|.+\.sbt|build\.(?:sc|mill)|project\.clj|.+\.(?:slnx?|(?:cs|fs|vb)proj)|Package\.swift|Podfile|(?:MODULE|WORKSPACE)(?:\.bazel)?)")
#: Directories never searched for nested lockfiles.
_SKIP_DIRS = {".git", "node_modules", ".venv", "target", "bin", "obj"}


@dataclass
class GenerationResult:
    """An SBOM plus how it was made, so callers can tell the user."""

    sbom: Sbom
    generator: str
    ecosystems: list[str]
    missing_lockfiles: list[str] = field(default_factory=list)
    #: Lockfiles above the scanned folder in the same repository, relative to it. They were not read.
    lockfiles_above: list[str] = field(default_factory=list)
    #: Lockfiles in a format that only the package manager reads.
    unread_lockfiles: list[str] = field(default_factory=list)
    #: For Python projects: what the lockfile and package metadata added.
    python: PythonDetails | None = None
    #: For other ecosystems: what lockfiles, manifests and registries added.
    completion: CompletionDetails | None = None
    #: One sentence per package manager whose own SBOM command was in the plan
    #: but did not make this SBOM, with the reason.
    passed_over: list[str] = field(default_factory=list)
    #: Which packages may be looked up; ``None`` when nothing was.
    sources: PackageSources | None = field(default=None, repr=False)
    #: Whether lockfiles in test and example folders were left out.
    left_out_tests: bool = False
    #: Where it says that no third-party package ships, if the SBOM is empty for that reason.
    nothing_ships: list[str] = field(default_factory=list)
    #: Whether the SBOM is empty because ``package.json`` names development packages only, some of which a build may release.
    may_bundle: bool = False
    #: The manifest to add a version to, when the SBOM's root has none for lack of it.
    unversioned_manifest: str | None = None


def plan_generators(ecosystems: list[str], path: str | Path | None = None) -> list[str]:
    """Order in which generators are tried for ``ecosystems``.

    * One ecosystem with a native generator: the package manager's built-in
      SBOM command first (when ``path`` holds its lockfile), then the native
      CycloneDX tool. Package manager tooling resolves that ecosystem's
      dependency tree most faithfully.
    * Several ecosystems (or none we recognise): a universal tool first, since a
      native tool would only see its own part of the repository.

    ``SBOMBOX_GENERATOR`` overrides the order. Unavailable tools are skipped at
    run time; a tool that fails falls through to the next.
    """
    forced = os.environ.get(GENERATOR_ENV, "").strip()
    if forced:
        names = [n.strip() for n in forced.split(",") if n.strip()]
        unknown = [n for n in names if n not in GENERATORS]
        if unknown:
            raise RuntimeError(
                f"{GENERATOR_ENV} names unknown generator(s) {', '.join(unknown)}. "
                f"Valid names: {', '.join(sorted(GENERATORS))}."
            )
        return names

    native = [eco for eco in ecosystems if eco in NATIVE_ECOSYSTEMS]
    builtin = [] if path is None else _builtin_candidates(ecosystems, Path(path))
    universal = list(UNIVERSAL_GENERATORS)
    if len(ecosystems) == 1 and native:
        return builtin + native + universal
    return universal + builtin + native


def _builtin_candidates(ecosystems: list[str], path: Path) -> list[str]:
    """Built-in package-manager generators whose lockfile is in ``path``.

    ``uv export`` also runs for a member of a uv workspace, whose ``uv.lock``
    is at the workspace root.
    """
    names: list[str] = []
    for eco in ecosystems:
        for name in BUILTIN_GENERATORS.get(eco, ()):
            if any((path / lock).is_file() for lock in GENERATORS[name]["lockfiles"]) or (
                name == "uv-cyclonedx" and find_uv_project(path) is not None
            ):
                names.append(name)
    return names


def missing_lockfiles(path: str | Path, ecosystems: list[str]) -> list[str]:
    """Ecosystems in ``ecosystems`` with no lockfile in ``path``."""
    root = Path(path)
    missing = [eco for eco in ecosystems if eco in LOCKFILES and not _has_lockfile(root, eco)]
    if not missing:
        return []
    own = _root_ecosystems(root)
    nested = _nested_ecosystems(root)  # found by their lockfiles
    return [eco for eco in missing if eco in own or eco not in nested]


def lockfiles_above(path: str | Path, ecosystems: list[str]) -> list[str]:
    """The nearest lockfile above ``path`` in the same repository, for each ecosystem that has none in ``path``."""
    root = Path(path).resolve()
    names = {name for eco in missing_lockfiles(root, ecosystems) for name in LOCKFILES[eco] if name != "requirements.txt"}
    if not names or (root / ".git").exists():
        return []
    found: list[str] = []
    for depth, folder in enumerate(root.parents[:MAX_WORKSPACE_DEPTH], 1):
        if not found:
            found = ["/".join([*[".."] * depth, name]) for name in sorted(names) if (folder / name).is_file()]
        if (folder / ".git").exists():
            return found
    return []


def _is_built(root: Path) -> bool:
    """Whether a build tool that cdxgen asks for the packages builds any part of the project."""
    for _, folders, names in os.walk(root):
        folders[:] = [f for f in folders if f not in _SKIP_DIRS and not f.startswith(".")]
        if any(_BUILD.fullmatch(name) for name in names):
            return True
    return False


def _has_lockfile(root: Path, eco: str) -> bool:
    names = LOCKFILES[eco]
    if any((root / name).is_file() for name in names):
        return True
    if eco == "pypi" and find_uv_project(root) is not None:
        return True
    if eco not in NESTED_LOCKFILES:
        return False
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
        if any(name in files for name in names):
            return True
    return False


def generate(
    path: str | Path = ".",
    ecosystems: str | list[str] = "auto",
    fmt: str = "cyclonedx-1.6",
    enrich: bool = False,
) -> Sbom:
    """Generate an SBOM from a project directory.

    Args:
        path: Path to the project root.
        ecosystems: Ecosystem(s) to scan - ``"auto"`` detects from lock files
            and manifests, or a list like ``["npm", "pypi"]``.
        fmt: Output format - ``"cyclonedx-1.6"``, ``"cyclonedx-1.7"``, ``"spdx-2.3"``.
        enrich: Whether to ask public registries (PyPI, deps.dev and each
            ecosystem's registry) for licences, suppliers and hashes that
            local files do not give.

    Returns:
        The generated :class:`Sbom`.

    Raises:
        RuntimeError: if no suitable generator is found.
    """
    return generate_with_report(path, ecosystems, fmt, enrich=enrich).sbom


def generate_with_report(
    path: str | Path = ".",
    ecosystems: str | list[str] = "auto",
    fmt: str = "cyclonedx-1.6",
    enrich: bool = False,
    cache: LookupCache | None = None,
    private_packages: Sequence[str] = (),
    document: DocumentInfo | None = None,
    facts: bool = True,
    as_of: datetime | None = None,
    licenses: Mapping[str, str] | None = None,
    include_tests: bool = False,
    include_dev: bool = False,
    no_dependencies: bool = False,
    use_build: bool = False,
) -> GenerationResult:
    """Like :func:`generate`, also saying which generator ran and which lockfiles are missing.

    The result is completed from the project's lockfiles and manifests (see
    :mod:`sbombox_core.generate.complete` and, for Python,
    :mod:`sbombox_core.generate.python`); ``enrich`` lets those steps ask
    public registries for what the local files do not say, and ``cache`` keeps
    their answers between runs (see :mod:`sbombox_core.enrich.cache`).
    ``private_packages`` holds name patterns, such as ``@acme/*``, of packages
    never to ask about, and ``document`` what the user configured about the SBOM
    itself (see :mod:`sbombox_core.generate.document`). Without ``facts``, ``enrich``
    finds the packages but leaves out their licences, suppliers and hashes.

    ``as_of`` is the day of the build, for packages asked for by a version range:
    the newest release of that day is taken. ``licenses`` holds those the user
    knows, by package name or pattern, for packages that do not state theirs.
    ``include_dev`` adds development dependencies, marked as not part of the software.
    ``include_tests`` keeps packages that only test, example and benchmark folders have.
    ``use_build`` runs the project's own Maven or Gradle build to ask which packages it ships
    (see :mod:`sbombox_core.generate.java_build`). Only for code the user trusts.

    A project whose ecosystem is not recognised (``["generic"]``) is scanned by
    the universal generators; finding no packages there is an error, unless the
    user says with ``no_dependencies`` that there are none. A project whose
    manifests say so needs no generator, and its SBOM states it.
    """
    from sbombox_core.enrich.client import RegistryClient

    with RegistryClient() as client:  # every step asks through the same connections
        return _generate(
            Path(path).resolve(), ecosystems, fmt, enrich, cache, private_packages, document, facts, as_of, licenses,
            include_tests, include_dev, no_dependencies, use_build, client,
        )  # fmt: skip


def _generate(
    project_path: Path,
    ecosystems: str | list[str],
    fmt: str,
    enrich: bool,
    cache: LookupCache | None,
    private_packages: Sequence[str],
    document: DocumentInfo | None,
    facts: bool,
    as_of: datetime | None,
    licenses: Mapping[str, str] | None,
    include_tests: bool,
    include_dev: bool,
    no_dependencies: bool,
    use_build: bool,
    client: RegistryClient,
) -> GenerationResult:
    if ecosystems == "auto":
        ecosystems = detect_ecosystem(project_path)
    if isinstance(ecosystems, str):
        ecosystems = [ecosystems]

    errors: list[str] = []
    passed_over: dict[str, str] = {}
    tried: set[tuple[str, ...]] = set()
    timed_out: set[str] = set()
    files = ProjectFiles(project_path)
    files.include_tests, files.include_dev, files.use_build = include_tests, include_dev, use_build
    sources: PackageSources | None = None
    ahead: LookupsAhead | None = None

    def meanwhile() -> None:
        """What can be done before the generator is ready."""
        nonlocal sources, ahead
        if enrich and sources is None:
            sources = PackageSources(files, private_packages)
            ahead = LookupsAhead(files, sources, cache, client) if facts else None
        if files.tests_have_locks is None:
            files.tests_have_locks = _tests_have_locks(project_path)
            files.formats_read = read_format_files(files)
            _ = files.eclipse

    said: list[str] | None = None

    def nothing() -> list[str]:
        """Where it says that nothing ships, looked for once."""
        nonlocal said
        if said is None:
            said = [] if locked_to_ship(files) else says_nothing_ships(files)
            said = said or ([_STATED] if no_dependencies else [])
        return said

    def finish(sbom: Sbom, generator: dict[str, Any], left_out: bool) -> GenerationResult:
        if ecosystems == ["generic"]:
            found = _purl_types(sbom) or ecosystems
        else:
            found = ecosystems
        meanwhile()
        python: PythonDetails | None = None

        def complete_python() -> None:
            nonlocal python
            if "pypi" in ecosystems or "pypi" in _purl_types(sbom):
                python = complete_python_sbom(sbom, project_path, registry=enrich and facts, client=client, cache=cache, sources=sources)

        completion = complete_sbom(
            sbom, project_path, found, registry=enrich, facts=facts, client=client, cache=cache, files=files, sources=sources,
            as_of=as_of, development=_with_development(project_path, fmt, include_tests) if include_dev else (),
            ahead=ahead, meanwhile=complete_python,
        )
        if completion.native:
            found = [*(e for e in found if e != "generic"), "c/c++"]
        found = [*(e for e in found if e != "generic" or not completion.formats), *completion.formats]
        nothing_ships = nothing() if not sbom.components else []
        if not sbom.components and ecosystems == ["generic"] and not nothing_ships and not manifests_of(project_path):
            raise RuntimeError(_nothing_found(project_path, generator.get("label", generator["command"])))
        if nothing_ships:
            _state_no_dependencies(sbom)
        state_licenses(sbom, licenses or {}, completion)
        describe_document(sbom, document, project_path, phase="pre-build")
        missing = missing_lockfiles(project_path, ecosystems)
        missing = [ecosystem for ecosystem in missing if ecosystem not in completion.followed or ecosystem in completion.unfollowed]
        if ".NET" in completion.resolved:  # done without one
            missing = [ecosystem for ecosystem in missing if ecosystem != "nuget"]
        if missing and nothing() not in ([], [_STATED]):  # there is nothing to lock
            missing = []
        return GenerationResult(
            sbom=sbom,
            generator=generator.get("label", generator["command"]),
            ecosystems=found,
            missing_lockfiles=missing,
            unread_lockfiles=["bun.lockb"] if (project_path / "bun.lockb").is_file() and not _has_lockfile(project_path, "npm") else [],
            lockfiles_above=lockfiles_above(project_path, sorted({*ecosystems, *_purl_types(sbom)})),
            python=python,
            completion=completion,
            passed_over=[] if nothing_ships else list(passed_over.values()),
            sources=sources,
            left_out_tests=left_out,
            nothing_ships=nothing_ships,
            may_bundle=not sbom.components and not nothing_ships and bundles_development_packages(project_path),
            unversioned_manifest=_unversioned_manifest(sbom, project_path, found),
        )

    for name in plan_generators(ecosystems, project_path):
        generator = GENERATORS[name]
        # Aliases (e.g. "npm" and "cyclonedx-npm") run the same command line once.
        key = (generator["command"], *generator.get("args", []))
        if key in tried or generator["command"] in timed_out:
            continue
        # It runs the build too, and lists what tests need with what ships. The build is asked once, for what ships.
        if use_build and name == "cdxgen" and not os.environ.get(GENERATOR_ENV) and _is_available("syft", project_path):
            continue
        if not _is_available(generator["command"], project_path) or not _new_enough(generator, project_path):
            if name in _BUILTIN_NAMES:
                passed_over[generator["command"]] = _why_unusable(generator, project_path)
            continue
        tried.add(key)
        try:
            sbom, left_out = _without_tests(generator, files, fmt, name, meanwhile)
        except RuntimeError as exc:
            errors.append(str(exc))
            if isinstance(exc.__cause__, subprocess.TimeoutExpired):
                timed_out.add(generator["command"])  # another form of the command would hang as well
            if name in _BUILTIN_NAMES:
                passed_over[generator["command"]] = _why_failed(generator, str(exc))
            continue
        passed_over.pop(generator["command"], None)  # another form of the same command worked
        return finish(sbom, generator, left_out)

    if nothing() and (ecosystems == ["generic"] or nothing() != [_STATED]):  # no generator is needed for that
        return finish(_empty_sbom(), {"command": "sbombox", "label": "SBOMBox"}, False)
    if ahead is not None:
        ahead.stop()
    if ecosystems == ["generic"] and not errors and not manifests_of(project_path):
        raise RuntimeError(_nothing_found(project_path, None))
    if errors:
        raise RuntimeError("; ".join(errors))
    hint = "Install one with: curl -fsSL https://sbombox.com/install.sh | sh"
    if ecosystems == ["nuget"]:
        hint = "Install the CycloneDX .NET tool with: dotnet tool install --global CycloneDX"
    raise RuntimeError(f"No SBOM generator found for ecosystems {ecosystems}. {hint}")


#: Where the user says that there are no dependencies.
_STATED = ".sbombox.yml"


def _nothing_found(project_path: Path, scanner: str | None) -> str:
    """Why there is no SBOM of a project that says nowhere what it uses. ``scanner`` is what looked further, if anything did."""
    looked = f", and {scanner} found no packages" if scanner else ""
    more = "" if scanner else " To have Syft look further, install it with: curl -fsSL https://sbombox.com/install.sh | sh"
    return (
        f"Cannot tell what {project_path} uses: it has no manifest or lockfile that SBOMBox knows{looked}. "
        "List C and C++ libraries in vcpkg.json or conanfile.txt. "
        f"If it uses no third-party code, put no_dependencies: true in .sbombox.yml.{more}"
    )


def _empty_sbom() -> Sbom:
    return Sbom(format=SbomFormat.CYCLONEDX, spec_version="1.6")


def _state_no_dependencies(sbom: Sbom) -> None:
    """Have the SBOM say that there are none, rather than just list none."""
    root = sbom.metadata.component
    if root is None:
        return
    root.bom_ref = root.bom_ref or "root"
    sbom.dependencies = [Dependency(ref=root.bom_ref)]
    sbom.states_no_dependencies = True


def _unversioned_manifest(sbom: Sbom, project_path: Path, ecosystems: list[str]) -> str | None:
    """``package.json`` when the SBOM's root has no version because that file declares none."""
    root = sbom.metadata.component
    manifest = project_path / "package.json"
    if "npm" not in ecosystems or (root is not None and root.version) or not manifest.is_file():
        return None
    return manifest.name if declared_version(manifest) is None else None


#: purl types as the ecosystem names used here.
_PURL_ECOSYSTEMS = {"pypi": "pypi", "npm": "npm", "cargo": "cargo", "golang": "golang", "gem": "gem",
                    "maven": "maven", "composer": "composer", "nuget": "nuget", "pub": "pub",
                    "swift": "swift", "cocoapods": "cocoapods", "hex": "hex", "conan": "conan",
                    "hackage": "haskell"}


def _purl_types(sbom: Sbom) -> list[str]:
    """Ecosystems of the packages a universal generator found."""
    from sbombox_core.util.purl import parse_purl

    found: list[str] = []
    for component in sbom.components:
        parsed = parse_purl(component.purl) if component.purl else None
        eco = _PURL_ECOSYSTEMS.get(parsed.type) if parsed is not None else None
        if eco and eco not in found:
            found.append(eco)
    return found


def detect_ecosystem(path: str | Path = ".") -> list[str]:
    """Detect project ecosystems from lock files and manifests.

    Args:
        path: Path to the project root.

    Returns:
        A list of ecosystem names (e.g. ``["npm", "pypi"]``).
    """
    project_path = Path(path).resolve()
    ecosystems = _root_ecosystems(project_path)
    # A repository with, say, a Rust service below a Node one is both: a tool for one language sees only its own part.
    return [*ecosystems, *(e for e in _nested_ecosystems(project_path) if e not in ecosystems)] or ["generic"]


def _nested_ecosystems(root: Path) -> list[str]:
    """The ecosystems of lockfiles and of Java and .NET projects in directories below ``root``, leaving out tests, examples and documentation."""
    names = {name: eco for eco, locks in LOCKFILES.items() for name in locks if name != "requirements.txt"}
    found: dict[str, None] = {}
    for directory, folders, files in os.walk(root):
        below = Path(directory)
        if len(below.parts) - len(root.parts) >= NESTED_DEPTH:
            folders.clear()
        folders[:] = sorted(f for f in folders if not NOT_THE_PRODUCT.fullmatch(f))
        if below != root:
            found.update(dict.fromkeys(names[f] for f in sorted(files) if f in names))
            if any(f.endswith((".csproj", ".fsproj", ".vbproj")) for f in files):  # they need no lockfile
                found["nuget"] = None
            if any(f in JAVA_BUILDS for f in files):
                found["maven"] = None
    return list(found)


def _root_ecosystems(project_path: Path) -> list[str]:
    """The ecosystems of the lockfiles and manifests in ``project_path`` itself."""
    ecosystems: list[str] = []

    # Lockfiles and manifests both count: a manifest-only project is still that
    # ecosystem (see :func:`missing_lockfiles` for the accuracy caveat).
    indicators = {
        "package-lock.json": "npm",
        "npm-shrinkwrap.json": "npm",
        "package.json": "npm",
        "yarn.lock": "npm",
        "pnpm-lock.yaml": "npm",
        "bun.lock": "npm",
        "requirements.txt": "pypi",
        "Pipfile.lock": "pypi",
        "poetry.lock": "pypi",
        "uv.lock": "pypi",
        "pdm.lock": "pypi",
        "pyproject.toml": "pypi",
        "setup.py": "pypi",
        "Cargo.lock": "cargo",
        "Cargo.toml": "cargo",
        "go.sum": "golang",
        "go.mod": "golang",
        "Gemfile.lock": "gem",
        "pom.xml": "maven",
        "build.gradle": "maven",
        "build.gradle.kts": "maven",
        "gradle.lockfile": "maven",
        "composer.lock": "composer",
        "composer.json": "composer",
        "pubspec.lock": "pub",
        "pubspec.yaml": "pub",
        "Package.resolved": "swift",
        "Package.swift": "swift",
        "Podfile.lock": "cocoapods",
        "Podfile": "cocoapods",
        "mix.lock": "hex",
        "mix.exs": "hex",
        "rebar.lock": "hex",
        "rebar.config": "hex",
        "conan.lock": "conan",
        "conanfile.txt": "conan",
        "conanfile.py": "conan",
        "stack.yaml.lock": "haskell",
        "cabal.project.freeze": "haskell",
        "stack.yaml": "haskell",
    }

    for filename, eco in indicators.items():
        if (project_path / filename).is_file():
            if eco not in ecosystems:
                ecosystems.append(eco)

    if _dotnet_files(project_path) or any(
        (project_path / name).is_file()
        for name in ("packages.lock.json", "Directory.Packages.props", "packages.config")
    ):
        ecosystems.append("nuget")

    return ecosystems


def _dotnet_files(project_path: Path) -> list[Path]:
    """Solution files at the root or in ``src``, else project files at the root, sorted by name."""
    for folder, patterns in (
        (project_path, DOTNET_SOLUTIONS),
        (project_path / "src", DOTNET_SOLUTIONS),
        (project_path, DOTNET_PROJECTS),
    ):
        found = sorted(f for pattern in patterns for f in folder.glob(pattern) if f.is_file())
        if found:
            return found
    return []


def _dotnet_args(project_path: Path, output_file: Path) -> list[str]:
    """dotnet-CycloneDX arguments: the root solution (or project), else the directory.

    Given a solution, the tool aggregates every project in it. Test projects
    are left out, as they never ship.

    Unless told otherwise the tool runs ``dotnet restore``, which evaluates the
    repository's MSBuild files (and so can run code they define) and fetches
    packages from the sources its ``NuGet.config`` names. When every project
    already has restore output (``obj/project.assets.json``, e.g. after the
    build step in CI), the restore is skipped. Generate SBOMs for repositories
    you do not trust in a sandbox, or restore them there first.
    """
    files = _dotnet_files(project_path)
    target = str(files[0]) if files else str(project_path)
    args = [
        target, "-o", str(output_file.parent), "-fn", output_file.name,
        "-F", "Json", "-t", "-spv", "{version}",
    ]
    if _dotnet_restored(project_path):
        args.append("--disable-package-restore")
    return args


def _dotnet_restored(project_path: Path) -> bool:
    """True when every .NET project below ``project_path`` already has ``obj/project.assets.json``."""
    projects = []
    for dirpath, dirs, files in os.walk(project_path):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
        projects += [Path(dirpath) for name in files if name.endswith((".csproj", ".fsproj", ".vbproj"))]
    return bool(projects) and all((d / "obj" / "project.assets.json").is_file() for d in projects)


# --------------------------------------------------------- internals


def _excluded_dirs(project_path: Path | None) -> set[Path]:
    """Directories a generator binary must never come from: the current directory and the repository root."""
    dirs = set()
    for directory in (Path.cwd(), project_path):
        if directory is None:
            continue
        try:
            dirs.add(directory.resolve())
        except OSError:
            continue
    return dirs


def _resolve_command(command: str, project_path: Path | None = None) -> str | None:
    """Absolute path of ``command`` from an absolute ``PATH`` entry, or ``None``.

    Never from the current directory or the repository root: Windows searches
    the current directory before ``PATH``, and that is usually the repository
    being scanned, so a ``syft.exe`` committed there would otherwise run. A
    ``PATH`` entry that is one of those directories is skipped, and so are
    relative entries (``.``, empty). Subdirectories such as
    ``node_modules/.bin`` are still searched: those tools are the point of
    putting them on ``PATH``.
    """
    if os.sep in command or (os.altsep and os.altsep in command):
        return None
    exts = [""]
    if os.name == "nt":
        pathext = [e for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if e]
        exts = [""] if any(command.lower().endswith(e.lower()) for e in pathext) else pathext
    excluded = _excluded_dirs(project_path)
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        try:
            if Path(entry).resolve() in excluded:
                continue
        except OSError:
            continue
        for ext in exts:
            candidate = os.path.join(entry, command + ext)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
    return None


def _is_available(command: str, project_path: Path | None = None) -> bool:
    """Check if a command is available on PATH (see :func:`_resolve_command`)."""
    return _resolve_command(command, project_path) is not None


def _run_tool(command: str, args: list[str], *, project_path: Path | None = None, **kwargs: Any) -> Any:
    """``subprocess.run`` for ``command`` resolved to an absolute path (see :func:`_resolve_command`)."""
    exe = _resolve_command(command, project_path)
    if exe is None:
        raise FileNotFoundError(f"{command} is not installed")
    return _exec(command, exe, args, **kwargs)


def _exec(command: str, exe: str, args: list[str], **kwargs: Any) -> Any:
    if command == "syft":  # it would ask its maker for a newer version at every run
        kwargs["env"] = {"SYFT_CHECK_FOR_APP_UPDATE": "false", **(kwargs.get("env") or os.environ)}
    if os.name == "nt":
        # A .cmd/.bat shim has to be named in the command line, not as the executable.
        return subprocess.run([exe, *args], **kwargs)
    return subprocess.run([command, *args], executable=exe, **kwargs)


def _tool_version(command: str, project_path: Path | None = None) -> tuple[int, ...] | None:
    """``command --version`` as a tuple of ints, or ``None`` if unknown.

    Resolved with the same rule as :func:`_run_tool`, and cached per resolved
    binary and project, so a change of directory, repository or ``PATH`` is
    never answered from another binary's cache entry. Asked in the project,
    where the tool will run: pnpm and Corepack switch to the version that the
    project's ``package.json`` pins, downloading it first. When that takes too
    long, the pin itself is the answer: a slow network must not change which
    generator runs, and so which packages the SBOM lists.
    """
    exe = _resolve_command(command, project_path)
    version = None if exe is None else _version_of(command, exe, project_path)
    if version != _TIMED_OUT:
        return version
    pin = _pinned_package_manager(project_path) if project_path is not None else None
    return tuple(int(part) for part in pin[1].split(".")) if pin is not None and pin[0] == command else None


#: What :func:`_version_of` returns when the tool did not answer in time.
_TIMED_OUT: tuple[int, ...] = ()


@cache
def _version_of(command: str, exe: str, cwd: Path | None = None) -> tuple[int, ...] | None:
    try:
        proc = _exec(command, exe, ["--version"], capture_output=True, timeout=30, check=True, cwd=cwd)
        out = proc.stdout.decode(errors="replace") if isinstance(proc.stdout, bytes) else ""
    except subprocess.TimeoutExpired:
        return _TIMED_OUT
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", out[:1000])
    return tuple(int(part) for part in match.groups()) if match else None


def _new_enough(generator: dict[str, Any], project_path: Path | None = None) -> bool:
    """True when the generator has no minimum version, or the tool meets it.

    ``version_gap`` is a ``(first, end)`` range above the minimum, ``end`` not
    included, whose releases lack the command: npm backported ``npm sbom`` to
    9.9, so 10.0 and 10.1 do not have it.

    An unknown version counts as too old: the next generator in the plan is a
    safer bet than a command that may not exist in this tool's release.
    """
    minimum = generator.get("min_version")
    if minimum is None:
        return True
    version = _tool_version(generator["command"], project_path)
    if version is None or version < minimum:
        return False
    gap = generator.get("version_gap")
    return gap is None or not gap[0] <= version < gap[1]


def _why_unusable(generator: dict[str, Any], project_path: Path) -> str:
    """Why a built-in command could not be tried, as a sentence for the user."""
    command, label = generator["command"], generator["label"].split(" --")[0]
    if not _is_available(command, project_path):
        return f"{label} was not used: {command} is not installed."
    needs = f"it needs {command} {_dotted(generator['min_version'])} or later"
    version = _tool_version(command, project_path)
    if version is None:
        return f"{label} was not used: {needs}, and the installed version could not be read."
    found = ".".join(map(str, version))
    if _pinned_package_manager(project_path) == (command, found):
        return f"{label} was not used: {needs}, and package.json pins {command} {found}."
    return f"{label} was not used: {needs}, and {command} {found} is installed."


def _why_failed(generator: dict[str, Any], error: str) -> str:
    """The first line of a built-in command's error that says something, as a sentence for the user."""
    label = generator["label"]
    shown = label.split(" --")[0]
    if error.startswith(f"Generator {label} produced "):  # no output, or no components
        return f"{shown} was not used because it {error.removeprefix(f'Generator {label} ')}"
    lines = error.removeprefix(f"Generator {label} failed: ").splitlines()
    # npm starts every line with "npm error", and the first line has only a code.
    lines = [re.sub(r"^npm (error|ERR!)( code \S+$)?", "", line).strip() for line in lines]
    reason = "".join(c for c in next(filter(None, lines), "") if c.isprintable())[:200].rstrip(". ")
    return f"{shown} was not used because it failed: {reason}." if reason else f"{shown} was not used: it failed."


def _dotted(version: tuple[int, ...]) -> str:
    """``(11, 1, 0)`` as ``11.1``."""
    parts = version[:-1] if len(version) > 2 and version[-1] == 0 else version
    return ".".join(map(str, parts))


def _pinned_package_manager(project_path: Path) -> tuple[str, str] | None:
    """Name and version from ``packageManager`` in ``package.json``, e.g. ``pnpm@10.33.4+sha512...``."""
    try:
        data = json.loads(_read_text(project_path / "package.json", MAX_MANIFEST_BYTES) or "null")
    except (ValueError, RecursionError):
        return None
    pin = data.get("packageManager") if isinstance(data, dict) else None
    match = re.match(r"([a-z]+)@(\d+\.\d+\.\d+)", pin) if isinstance(pin, str) else None
    return (match.group(1), match.group(2)) if match else None


def _explain_failure(command: str, stderr: str) -> str:
    """Turn a generator's raw error into one the user can act on."""
    if "ESBOMPROBLEMS" in stderr:
        return (
            "npm sbom found packages missing from, or invalid in, package-lock.json. "
            "Run `npm install`, commit package-lock.json, and try again."
        )
    if command == "uv" and ("--locked" in stderr or "needs to be updated" in stderr):
        return "uv.lock is out of date. Run `uv lock`, commit uv.lock, and try again."
    return stderr


def _remove_member_outputs(project_path: Path, name: str) -> None:
    """Delete copies of ``name`` that cargo-cyclonedx wrote next to workspace members."""
    skip = {".git", "target", "node_modules", ".venv"}
    for root, dirs, files in os.walk(project_path):
        dirs[:] = [d for d in dirs if d not in skip]
        if name in files:
            (Path(root) / name).unlink(missing_ok=True)


def _promote_distribution_hashes(sbom: Sbom) -> Sbom:
    """Copy each component's source-distribution hash onto the component.

    ``uv export --format cyclonedx1.5`` records SHA-256 digests only on the
    ``distribution`` external references (one per sdist and wheel), so the
    component itself looks unhashed. The sdist is the one artifact every
    platform shares, so its digest is promoted; failing that, a lone artifact's.
    """
    for component in sbom.components:
        if component.hashes:
            continue
        dists = [r for r in component.external_references if r.type == "distribution" and r.hashes]
        sdists = [r for r in dists if not r.url.endswith(".whl")]
        chosen = sdists[0] if sdists else (dists[0] if len(dists) == 1 else None)
        if chosen:
            component.hashes = list(chosen.hashes)
    return sbom


def _cyclonedx_version(fmt: str) -> str:
    """CycloneDX spec version to ask generators for.

    SPDX output is produced by converting the generated CycloneDX document, so
    ``spdx-2.3`` must not leak its "2.3" into a CycloneDX version flag.
    """
    if fmt.startswith("cyclonedx-"):
        return fmt.split("-", 1)[1]
    return "1.6"


def _python_args(project_path: Path, workdir: Path) -> list[str]:
    """Pick the cyclonedx-py subcommand for the Python project layout.

    Preference: Poetry lock, Pipenv lock, requirements.txt, uv.lock (exported to
    pinned requirements via ``uv export``), and finally the PEP 621
    ``[project].dependencies`` declared in pyproject.toml.
    """
    pyproject = project_path / "pyproject.toml"
    root = ["--pyproject", str(pyproject)] if pyproject.is_file() else []

    if (project_path / "poetry.lock").is_file():
        return ["poetry", "--no-dev", "--sv", "{version}", "-o", "{output}", str(project_path)]
    if (project_path / "Pipfile.lock").is_file():
        return ["pipenv", *root, "--sv", "{version}", "-o", "{output}", str(project_path)]

    requirements = project_path / "requirements.txt"
    if not requirements.is_file():
        requirements = workdir / "requirements.txt"
        uv = find_uv_project(project_path)
        lines = _uv_export(uv, requirements) if uv is not None else None
        if lines is None:
            if not pyproject.is_file():
                raise RuntimeError(
                    "Generator cyclonedx-py failed: no requirements.txt, poetry.lock, "
                    "Pipfile.lock, uv.lock or pyproject.toml found."
                )
            requirements.write_text("\n".join(_declared_dependencies(pyproject)) + "\n")

    return ["requirements", *root, "--sv", "{version}", "-o", "{output}", str(requirements)]


def _uv_export(uv: UvProject, target: Path) -> list[str] | None:
    """Export uv.lock to a pinned requirements file (with hashes); ``None`` if that fails."""
    if not _is_available("uv", uv.root):
        return None
    base = ["export", "--frozen", "--all-extras", "--no-header", "--format", "requirements-txt"]
    # --all-packages covers every member of a uv workspace (exporting only the
    # root of a workspace yields an empty list). Older uv lacks these flags, so
    # fall back to the single-project form. A workspace member is exported on
    # its own, with the members it depends on. ``--no-dev`` leaves out one group;
    # a project can name others that are installed by default.
    choices = [["--package", uv.package, "--no-emit-workspace"]] if uv.package else [
        ["--all-packages", "--no-emit-workspace"], ["--no-emit-project"],
    ]
    choices = [[*groups, *flags] for flags in choices for groups in (["--no-default-groups"], ["--no-dev"])]
    for flags in choices:
        try:
            _run_tool("uv", [*base, *flags, "-o", str(target)], project_path=uv.root, cwd=uv.root,
                      capture_output=True, check=True, timeout=120)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            continue
        if target.is_file():
            return target.read_text().splitlines()
    return None


def _declared_dependencies(pyproject: Path) -> list[str]:
    """Return PEP 508 strings from ``[project].dependencies``."""
    try:
        data = tomllib.loads(pyproject.read_text())
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise RuntimeError(f"Generator cyclonedx-py failed: cannot read {pyproject}: {exc}") from exc
    deps = data.get("project", {}).get("dependencies", [])
    return [d for d in deps if isinstance(d, str)]


#: Folders whose packages test or show the software and are not in it, as syft's patterns.
#: One pattern, as syft holds every path against each.
_TEST_FOLDERS = ("./{**/,}{" + ",".join(
    (
        "[Tt]est", "[Tt]ests", "*[-_.][Tt]est", "*[-_.][Tt]ests", "[Tt]estdata", "test-data", "test_data", "__tests__",
        "[Ff]ixtures", "__fixtures__", "e2e", "[Ee]xample", "[Ee]xamples", "*[-_][Ee]xamples", "[Ss]ample", "[Ss]amples",
        "[Dd]emo", "[Dd]emos", "spec", "specs", "[Bb]enchmark", "[Bb]enchmarks", "[Pp]layground", "[Pp]laygrounds", "fuzz",
        "s3tests", "[Uu]nit[Tt]est*", "[Aa]pi[Tt]ests", "[Ss]ystem[Tt]ests", "[Ii]ntegration[Tt]ests", "[Ff]unctional[Tt]ests",
    )
) + "}/**",)  # fmt: skip


#: The lockfile of the versions a project will move to, beside the ``Gemfile.lock`` it uses now.
_OF_THE_NEXT = ("./{**/,}Gemfile{.,_}next.lock",)


def _with_development(project_path: Path, fmt: str, include_tests: bool) -> list[Component]:
    """Every package of the lockfiles, development dependencies included, as syft lists them."""
    generator = GENERATORS["syft"]
    if not _is_available("syft", project_path):
        raise RuntimeError("Listing development dependencies needs syft. Install it with: curl -fsSL https://sbombox.com/install.sh | sh")
    found = _run_generator(generator, project_path, fmt, include_tests=include_tests, include_dev=True).components
    return [*found, *_composer_development(project_path, include_tests)]


def _composer_development(root: Path, include_tests: bool) -> list[Component]:
    """The ``packages-dev`` of each ``composer.lock``, which syft has no setting for."""
    from sbombox_core.generate.complete import _license_choices

    found = []
    for directory, folders, files in os.walk(root):
        depth = len(Path(directory).relative_to(root).parts)
        folders[:] = sorted(
            f for f in folders if not NOT_THE_PRODUCT.fullmatch(f) or include_tests and TEST_FOLDERS.fullmatch(f)
        ) if depth < NESTED_DEPTH else []  # fmt: skip
        if "composer.lock" not in files:
            continue
        for entry in _dict(_json(Path(directory, "composer.lock"))).get("packages-dev") or []:
            name, version = _str(_dict(entry).get("name")), _str(_dict(entry).get("version"))
            if name and version and "/" in name:
                vendor, _, short = name.partition("/")
                purl = PackageURL("composer", vendor, short, version).to_string()
                licenses = [v for v in entry.get("license") or [] if isinstance(v, str)]
                found.append(Component(type=ComponentType.LIBRARY, group=vendor, name=short, version=version, purl=purl, licenses=_license_choices(licenses)))
    return found


def _others_list(root: Path) -> bool:
    """Whether the product has packages in files that syft does not read."""
    from sbombox_core.generate.formats import read_formats

    return is_native(root) or any(listing.label != "CI" for listing in read_formats(root))


def _tests_have_locks(root: Path) -> bool:
    folder = re.compile(r"(?i)(?:.*[-_.])?(?:tests?|examples?)|test[-_]?data|__tests__|(?:__)?fixtures(?:__)?|e2e|samples?|demos?|benchmarks?|benches|playgrounds?|fuzz")
    names = {name for locks in LOCKFILES.values() for name in locks}
    for directory, folders, files in os.walk(root):
        parts = Path(directory).relative_to(root).parts
        folders[:] = [f for f in folders if f not in _SKIP_DIRS and not f.startswith(".")] if len(parts) < NESTED_DEPTH else []
        if any(f in names for f in files) and any(folder.fullmatch(p) for p in parts):
            return True
    return False


def _without_tests(
    generator: dict[str, Any], files: ProjectFiles, fmt: str, name: str, meanwhile: Callable[[], None] = lambda: None
) -> tuple[Sbom, bool]:
    """The generator's SBOM without what is only in test and example folders, and whether it is.

    A repository of nothing but examples is about those. ``meanwhile`` is called while syft runs.
    """
    root = files.root
    if generator["command"] != "syft":
        return _run_generator(generator, root, fmt, ecosystem=name, include_dev=files.include_dev), False
    if files.include_tests:
        return _syft(generator, files, fmt, name, meanwhile, include_tests=True), False
    sbom = _syft(generator, files, fmt, name, meanwhile, include_tests=False)
    tests = files.tests_have_locks if files.tests_have_locks is not None else _tests_have_locks(root)
    if any(c.purl and not c.purl.startswith("pkg:github/") for c in sbom.components) or _others_list(root):
        return sbom, tests
    if not tests:
        return sbom, False
    return _syft(generator, files, fmt, name, meanwhile, include_tests=True), False


def _syft(
    generator: dict[str, Any], files: ProjectFiles, fmt: str, name: str, meanwhile: Callable[[], None], *, include_tests: bool
) -> Sbom:
    """What syft lists, the same in every run.

    Of a Yarn or Bun project, syft leaves out other development packages each
    time, and of a pnpm project none. So it is asked for all of them, and those
    that no lockfile needs in production are taken out here.
    """
    locks = [
        lock for lock in files.locks_named(*NPM_LOCKS)
        if (include_tests or not any(map(TEST_FOLDERS.fullmatch, lock.path.relative_to(files.root).parts[:-1])))
    ]  # fmt: skip
    everything = bool(locks) and all(lock.shipped is not None for lock in locks)
    with ThreadPoolExecutor(1) as pool:
        running = pool.submit(_run_generator, generator, files.root, fmt, ecosystem=name, include_tests=include_tests, include_dev=everything)
        meanwhile()
        sbom = running.result()
    if everything:
        drop_development(sbom, files, lockfiles_of_packages(sbom), tuple({lock.path.name for lock in locks}))
    return sbom


def _run_generator(
    generator: dict[str, Any],
    project_path: Path,
    fmt: str,
    ecosystem: str | None = None,
    *,
    include_tests: bool = True,
    include_dev: bool = False,
) -> Sbom:
    """Run a generator command and parse the output.

    The output goes to a fresh private temporary directory, never into the
    repository: a file there (or a symlink planted in the checkout) would let
    the scanned repository choose what gets overwritten.
    """
    command = generator["command"]

    with tempfile.TemporaryDirectory(prefix="sbombox-") as tmp:
        workdir = Path(tmp)
        output_file = workdir / "sbom.json"
        # cargo-cyclonedx can only write next to each Cargo.toml; a random name
        # means nothing in the checkout can be waiting there for it.
        cargo_name = f".sbombox-{secrets.token_hex(8)}" if command == "cargo-cyclonedx" else ""
        if command == "cyclonedx-py":
            args_template = _python_args(project_path, workdir)
        elif command == "dotnet-CycloneDX":
            args_template = _dotnet_args(project_path, output_file)
        elif cargo_name:
            args_template = [a if a != CARGO_OUTPUT_NAME else cargo_name for a in generator.get("args", [])]
        else:
            args_template = generator.get("args", [])
            if command == "syft":
                left_out = (*_OF_THE_NEXT, *(() if include_tests else _TEST_FOLDERS))
                args_template = [*args_template, *(part for p in left_out for part in ("--exclude", p))]
        cwd = project_path
        if command == "uv" and (uv := find_uv_project(project_path)) is not None and uv.package:
            # A uv workspace member: export it (and the members it uses) from the workspace root.
            cwd = uv.root
            args_template = [
                part for a in args_template
                for part in (["--package", uv.package] if a == "--all-packages" else [a])
            ]

        subs = {
            "{version}": _cyclonedx_version(fmt),
            # pnpm writes CycloneDX 1.5-1.7; anything else is asked for as 1.6.
            "{pnpm_version}": v if (v := _cyclonedx_version(fmt)) in ("1.5", "1.6", "1.7") else "1.6",
            "{path}": str(project_path),
            "{output}": str(output_file),
        }
        args = []
        for a in args_template:
            for key, value in subs.items():
                a = a.replace(key, value)
            args.append(a)

        label = generator.get("label", command)
        settings: dict[str, str] = {}
        if command == "syft" and include_dev:
            settings["SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES"] = "true"
        elif command == "cdxgen" and not include_dev:
            settings["CDX_MAVEN_INCLUDE_TEST_SCOPE"] = "false"  # it lists them as optional, like others that ship
        if command == "cdxgen" and not _is_built(project_path):
            # Without a lockfile it would install the packages into the project, and run their install scripts.
            # The same option keeps it from running Maven, Gradle and others, which it needs to for their packages.
            args.insert(0, "--no-install-deps")
        try:
            try:
                stdout = _run_tool(command, args, project_path=project_path, cwd=cwd,
                                   **({"env": {**os.environ, **settings}} if settings else {}),
                                   capture_output=True, check=True, timeout=300).stdout
            except subprocess.CalledProcessError as exc:
                if command != "npm" or not needs_version((exc.stderr or b"").decode(errors="replace")):
                    raise
                stdout = _npm_sbom_without_version(args, project_path, workdir)
            if generator.get("stdout"):
                # Built-in commands such as `npm sbom` only print the document.
                output_file.write_bytes(stdout if isinstance(stdout, bytes) else b"")
            elif cargo_name:
                _copy_regular_file(project_path / f"{cargo_name}.json", output_file)
            if not output_file.is_file() or output_file.stat().st_size == 0:
                raise RuntimeError(f"Generator {label} produced no output.")
            from sbombox_core import load

            try:
                sbom = load(output_file)
            except ValueError as exc:
                # Some tools report an error on stdout and still exit 0.
                raise RuntimeError(f"Generator {label} did not produce a readable SBOM: {exc}") from exc
            if not sbom.components and generator.get("lockfiles"):
                # A lockfile with packages should never yield an empty SBOM;
                # let the next generator try instead of uploading nothing.
                raise RuntimeError(f"Generator {label} produced an SBOM with no components.")
            if command == "uv":
                sbom = _promote_distribution_hashes(sbom)
            return sbom
        except subprocess.CalledProcessError as exc:
            # Surface the generator's own diagnostics: without them a bare exit
            # code gives the caller nothing to act on.
            stderr = (exc.stderr or b"").decode(errors="replace").strip()[:4000]
            raise RuntimeError(f"Generator {label} failed: {_explain_failure(command, stderr) or exc}") from exc
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"Generator {label} failed: {exc}") from exc
        finally:
            if cargo_name:
                _remove_member_outputs(project_path, f"{cargo_name}.json")


def _npm_sbom_without_version(args: list[str], project_path: Path, workdir: Path) -> bytes:
    """``npm sbom`` output for a project npm rejects for lack of a version (see :mod:`~sbombox_core.generate.npm`)."""
    manifests = ["package.json"]
    try:
        copy = copy_with_versions(project_path, workdir)
        manifests = copy.manifests or manifests
        proc = _run_tool("npm", args, project_path=project_path, cwd=copy.path,
                         capture_output=True, check=True, timeout=300)
        return copy.restore(proc.stdout)
    except (subprocess.CalledProcessError, ValueError) as exc:
        reason = str(exc)
        if isinstance(exc, subprocess.CalledProcessError):
            reason = _explain_failure("npm", (exc.stderr or b"").decode(errors="replace").strip()[:4000]) or reason
        shown = ", ".join(manifests[:5]) + (f" and {len(manifests) - 5} more" if len(manifests) > 5 else "")
        raise RuntimeError(
            f"Generator npm sbom failed: npm needs a version for every local package, and these have none "
            f"or an invalid one: {shown}. Add a \"version\" such as \"1.0.0\" to each, run `npm install`, "
            f"and try again.\nRunning without one also failed: {reason}"
        ) from exc


def _copy_regular_file(source: Path, target: Path) -> None:
    """Copy ``source`` to ``target`` only if it is a regular file (never through a symlink)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(source, flags)
    except FileNotFoundError:
        return
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise RuntimeError(f"{source.name} is not a regular file.")
        target.write_bytes(handle.read())


def _gen_cyclonedx_py(project_path: Path, fmt: str) -> Sbom:
    """Generate via cyclonedx-py."""
    return _run_generator(GENERATORS["cyclonedx-py"], project_path, fmt)


#: cargo-cyclonedx writes ``<name>.json`` next to every Cargo.toml in the
#: workspace; the runner picks a random name per run, reads the root crate's
#: copy and removes the members' copies. It supports
#: CycloneDX up to 1.5 and defaults to 1.3.
CARGO_OUTPUT_NAME = "{cargo_output}"
CARGO_ARGS = ["cyclonedx", "--format", "json", "--spec-version", "1.5", "--override-filename", CARGO_OUTPUT_NAME]
#: ``mod`` covers every module the main module's packages require; ``-json``
#: because the default output is XML.
GOMOD_ARGS = ["mod", "-json", "-output", "{output}", "{path}"]

GENERATORS: dict[str, dict[str, Any]] = {
    # --- Built-in package-manager commands (see BUILTIN_GENERATORS) -------
    # Release SBOMs describe what ships, so dev dependencies are left out, and
    # the root is an application. The lockfile is read directly, so a fresh CI
    # checkout works without installing anything.
    "npm-sbom": {
        "command": "npm",
        "label": "npm sbom",
        "args": [
            "sbom", "--sbom-format", "cyclonedx", "--sbom-type", "application",
            "--omit", "dev", "--package-lock-only",
        ],
        "stdout": True,
        "lockfiles": ("package-lock.json", "npm-shrinkwrap.json"),
        "min_version": (9, 9, 0),
        "version_gap": ((10, 0, 0), (10, 2, 0)),
    },
    # pnpm reads licenses from its store; with an empty store it fails and the
    # lockfile-only variant below runs instead (no licenses, same packages).
    "pnpm-sbom": {
        "command": "pnpm",
        "label": "pnpm sbom",
        "args": [
            "sbom", "--sbom-format", "cyclonedx", "--sbom-spec-version", "{pnpm_version}",
            "--sbom-type", "application", "--prod", "--out", "{output}",
        ],
        "lockfiles": ("pnpm-lock.yaml",),
        "min_version": (11, 1, 0),
    },
    "pnpm-sbom-lockfile": {
        "command": "pnpm",
        "label": "pnpm sbom --lockfile-only",
        "args": [
            "sbom", "--sbom-format", "cyclonedx", "--sbom-spec-version", "{pnpm_version}",
            "--sbom-type", "application", "--prod", "--lockfile-only", "--out", "{output}",
        ],
        "lockfiles": ("pnpm-lock.yaml",),
        "min_version": (11, 1, 0),
    },
    # --all-packages: exporting only a workspace root yields an empty SBOM.
    "uv-cyclonedx": {
        "command": "uv",
        "label": "uv export",
        "args": [
            "export", "--format", "cyclonedx1.5", "--frozen", "--all-packages",
            "--no-dev", "--no-default-groups", "--all-extras", "--output-file", "{output}",
        ],
        "lockfiles": ("uv.lock",),
        "min_version": (0, 9, 11),
    },
    # --- Native and universal CycloneDX generators ----------------------
    "pypi": {
        "command": "cyclonedx-py",
        # Arguments are chosen per project layout by ``_python_args``.
        "args": [],
    },
    "cyclonedx-py": {
        "command": "cyclonedx-py",
        "args": [],
    },
    # --package-lock-only: read the lockfile, so a fresh CI checkout without
    # node_modules works (otherwise `npm ls` fails and the tool is skipped).
    "npm": {
        "command": "cyclonedx-npm",
        # Copies inside another package's folder would be components of that one, and go with it.
        "args": ["--package-lock-only", "--flatten-components", "--output-file", "{output}"],
    },
    "cyclonedx-npm": {
        "command": "cyclonedx-npm",
        # Copies inside another package's folder would be components of that one, and go with it.
        "args": ["--package-lock-only", "--flatten-components", "--output-file", "{output}"],
    },
    "cargo": {
        "command": "cargo-cyclonedx",
        "args": CARGO_ARGS,
    },
    "cargo-cyclonedx": {
        "command": "cargo-cyclonedx",
        "args": CARGO_ARGS,
    },
    "golang": {
        "command": "cyclonedx-gomod",
        "args": GOMOD_ARGS,
    },
    "cyclonedx-gomod": {
        "command": "cyclonedx-gomod",
        "args": GOMOD_ARGS,
    },
    # Arguments are chosen per project layout by ``_dotnet_args``.
    "nuget": {
        "command": "dotnet-CycloneDX",
        "label": "CycloneDX .NET",
        "args": [],
    },
    "cyclonedx-dotnet": {
        "command": "dotnet-CycloneDX",
        "label": "CycloneDX .NET",
        "args": [],
    },
    "cdxgen": {
        "command": "cdxgen",
        "args": ["-o", "{output}", "{path}"],
    },
    "syft": {
        "command": "syft",
        "args": ["dir:{path}", "-o", "cyclonedx-json@{version}", "--file", "{output}"],
    },
}
