"""SBOM generation - run native generators and fallback adapters.

Supports, in order of preference for a single-ecosystem project:
    - built-in package-manager commands, used when the project's lockfile and a
      new enough tool are present: ``npm sbom`` (npm 9.5+), ``pnpm sbom``
      (pnpm 11.1+) and ``uv export --format cyclonedx1.5`` (uv 0.9.11+)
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

import base64
import contextlib
import os
import re
import secrets
import stat
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

from sbombox_core.generate.complete import CompletionDetails, complete_sbom
from sbombox_core.generate.python import PythonDetails, UvProject, complete_python_sbom, find_uv_project
from sbombox_core.model.sbom import Sbom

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
#: (see ``lockfiles`` and ``min_version`` in :data:`GENERATORS`). They need
#: nothing extra installed and read the package manager's own resolution.
BUILTIN_GENERATORS: dict[str, tuple[str, ...]] = {
    "npm": ("npm-sbom", "pnpm-sbom", "pnpm-sbom-lockfile"),
    "pypi": ("uv-cyclonedx",),
}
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
    "npm": ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"),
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
#: Directories never searched for nested lockfiles.
_SKIP_DIRS = {".git", "node_modules", ".venv", "target", "bin", "obj"}


@dataclass
class GenerationResult:
    """An SBOM plus how it was made, so callers can tell the user."""

    sbom: Sbom
    generator: str
    ecosystems: list[str]
    missing_lockfiles: list[str] = field(default_factory=list)
    #: For Python projects: what the lockfile and package metadata added.
    python: PythonDetails | None = None
    #: For other ecosystems: what lockfiles, manifests and registries added.
    completion: CompletionDetails | None = None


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
    return [eco for eco in ecosystems if eco in LOCKFILES and not _has_lockfile(root, eco)]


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
) -> GenerationResult:
    """Like :func:`generate`, also saying which generator ran and which lockfiles are missing.

    The result is completed from the project's lockfiles and manifests (see
    :mod:`sbombox_core.generate.complete` and, for Python,
    :mod:`sbombox_core.generate.python`); ``enrich`` lets those steps ask
    public registries for what the local files do not say.

    A project whose ecosystem is not recognised (``["generic"]``) is scanned by
    the universal generators; finding no packages there is an error.
    """
    project_path = Path(path).resolve()

    if ecosystems == "auto":
        ecosystems = detect_ecosystem(project_path)
    if isinstance(ecosystems, str):
        ecosystems = [ecosystems]

    errors: list[str] = []
    tried: set[tuple[str, ...]] = set()
    for name in plan_generators(ecosystems, project_path):
        generator = GENERATORS[name]
        # Aliases (e.g. "npm" and "cyclonedx-npm") run the same command line once.
        key = (generator["command"], *generator.get("args", []))
        if key in tried or not _is_available(generator["command"], project_path):
            continue
        if not _new_enough(generator, project_path):
            continue
        tried.add(key)
        try:
            sbom = _run_generator(generator, project_path, fmt, ecosystem=name)
        except RuntimeError as exc:
            errors.append(str(exc))
            continue
        if ecosystems == ["generic"]:
            if not sbom.components:
                raise RuntimeError(
                    f"No packages found in {project_path}: no supported manifest or lockfile, "
                    f"and {generator.get('label', generator['command'])} found none."
                )
            found = _purl_types(sbom) or ecosystems
        else:
            found = ecosystems
        completion = complete_sbom(sbom, project_path, found, registry=enrich)
        python = complete_python_sbom(sbom, project_path, registry=enrich) if "pypi" in ecosystems else None
        return GenerationResult(
            sbom=sbom,
            generator=generator.get("label", generator["command"]),
            ecosystems=found,
            missing_lockfiles=missing_lockfiles(project_path, ecosystems),
            python=python,
            completion=completion,
        )

    if errors:
        raise RuntimeError("; ".join(errors))
    hint = "Install one with: curl -fsSL https://sbombox.com/install.sh | sh"
    if ecosystems == ["nuget"]:
        hint = "Install the CycloneDX .NET tool with: dotnet tool install --global CycloneDX"
    raise RuntimeError(f"No SBOM generator found for ecosystems {ecosystems}. {hint}")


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
    ecosystems: list[str] = []

    # Lockfiles and manifests both count: a manifest-only project is still that
    # ecosystem (see :func:`missing_lockfiles` for the accuracy caveat).
    indicators = {
        "package-lock.json": "npm",
        "npm-shrinkwrap.json": "npm",
        "package.json": "npm",
        "yarn.lock": "npm",
        "pnpm-lock.yaml": "npm",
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

    return ecosystems or ["generic"]


def _dotnet_files(project_path: Path) -> list[Path]:
    """Solution files at the root, else project files, sorted by name."""
    for patterns in (DOTNET_SOLUTIONS, DOTNET_PROJECTS):
        found = sorted(f for pattern in patterns for f in project_path.glob(pattern) if f.is_file())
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
    if os.name == "nt":
        # A .cmd/.bat shim has to be named in the command line, not as the executable.
        return subprocess.run([exe, *args], **kwargs)
    return subprocess.run([command, *args], executable=exe, **kwargs)


def _tool_version(command: str, project_path: Path | None = None) -> tuple[int, ...] | None:
    """``command --version`` as a tuple of ints, or ``None`` if unknown.

    Resolved with the same rule as :func:`_run_tool`, and cached per resolved
    binary, so a change of directory, repository or ``PATH`` is never answered
    from another binary's cache entry.
    """
    exe = _resolve_command(command, project_path)
    return None if exe is None else _version_of(command, exe)


@cache
def _version_of(command: str, exe: str) -> tuple[int, ...] | None:
    try:
        proc = _exec(command, exe, ["--version"], capture_output=True, timeout=30, check=True)
        out = proc.stdout.decode(errors="replace") if isinstance(proc.stdout, bytes) else ""
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", out[:1000])
    return tuple(int(part) for part in match.groups()) if match else None


def _new_enough(generator: dict[str, Any], project_path: Path | None = None) -> bool:
    """True when the generator has no minimum version, or the tool meets it.

    An unknown version counts as too old: the next generator in the plan is a
    safer bet than a command that may not exist in this tool's release.
    """
    minimum = generator.get("min_version")
    if minimum is None:
        return True
    version = _tool_version(generator["command"], project_path)
    return version is not None and version >= minimum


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


def _backfill_pnpm_hashes(sbom: Sbom, project_path: Path) -> Sbom:
    """Add SHA-512 hashes from ``pnpm-lock.yaml`` to components that lack one.

    ``pnpm sbom`` leaves hashes out even though the lockfile pins each
    tarball's integrity. That integrity is the same digest ``npm sbom``
    reports, so copying it over loses nothing and fixes the integrity score.
    """
    lockfile = project_path / "pnpm-lock.yaml"
    if not lockfile.is_file():
        return sbom
    from urllib.parse import unquote

    from sbombox_core.model.common import Hash

    integrity: dict[str, str] = {}
    current: str | None = None
    for line in lockfile.read_text(errors="replace").splitlines():
        key = re.match(r"^  '?(@?[^\s'@]+(?:/[^\s'@]+)?@[^\s'(:]+)'?:\s*$", line)
        if key:
            current = key.group(1)
            continue
        found = re.search(r"integrity:\s*sha512-([A-Za-z0-9+/=]+)", line)
        if found and current:
            with contextlib.suppress(ValueError):
                integrity[current] = base64.b64decode(found.group(1)).hex()
            current = None

    for component in sbom.components:
        if component.hashes or not component.purl or not component.purl.startswith("pkg:npm/"):
            continue
        coordinate = unquote(component.purl[len("pkg:npm/"):].split("?", 1)[0].split("#", 1)[0])
        digest = integrity.get(coordinate)
        if digest:
            component.hashes = [Hash(alg="SHA-512", content=digest)]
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
        return ["poetry", "--sv", "{version}", "-o", "{output}", str(project_path)]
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
    base = ["export", "--frozen", "--no-dev", "--no-header", "--format", "requirements-txt"]
    # --all-packages covers every member of a uv workspace (exporting only the
    # root of a workspace yields an empty list). Older uv lacks these flags, so
    # fall back to the single-project form. A workspace member is exported on
    # its own, with the members it depends on.
    choices = [["--package", uv.package, "--no-emit-workspace"]] if uv.package else [
        ["--all-packages", "--no-emit-workspace"], ["--no-emit-project"],
    ]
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


def _run_generator(
    generator: dict[str, Any],
    project_path: Path,
    fmt: str,
    ecosystem: str | None = None,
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
        try:
            proc = _run_tool(command, args, project_path=project_path, cwd=cwd,
                             capture_output=True, check=True, timeout=300)
            if generator.get("stdout"):
                # Built-in commands such as `npm sbom` only print the document.
                output_file.write_bytes(proc.stdout if isinstance(proc.stdout, bytes) else b"")
            elif cargo_name:
                _copy_regular_file(project_path / f"{cargo_name}.json", output_file)
            if not output_file.is_file() or output_file.stat().st_size == 0:
                raise RuntimeError(f"Generator {label} produced no output.")
            from sbombox_core import load

            sbom = load(output_file)
            if not sbom.components and generator.get("lockfiles"):
                # A lockfile with packages should never yield an empty SBOM;
                # let the next generator try instead of uploading nothing.
                raise RuntimeError(f"Generator {label} produced an SBOM with no components.")
            if command == "pnpm":
                sbom = _backfill_pnpm_hashes(sbom, project_path)
            elif command == "uv":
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
        "min_version": (9, 5, 0),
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
            "--no-dev", "--output-file", "{output}",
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
        "args": ["--package-lock-only", "--output-file", "{output}"],
    },
    "cyclonedx-npm": {
        "command": "cyclonedx-npm",
        "args": ["--package-lock-only", "--output-file", "{output}"],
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
