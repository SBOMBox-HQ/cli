"""Decide which packages may be looked up in public registries.

A lookup sends a package's name and version to a third party. For a private
package that discloses something, and the answer, if there is one, is about
another package of the same name. So a package is only looked up if nothing in
the project or in the user's package manager settings says it comes from
somewhere else. In order:

0. **What the user lists as private** is never looked up, whatever else says it is public.
1. **The project's own packages** (workspace members and modules) are not looked up.
2. **What a lockfile records.** A package fetched from another registry, a Git
   repository or a directory is not looked up; one from the public registry is.
3. **What is configured**, for packages whose lockfile does not say:
   ``.npmrc``, ``.yarnrc``, ``.yarnrc.yml``, ``bunfig.toml``,
   ``pnpm-workspace.yaml``, ``NuGet.config``, Maven and Gradle repositories,
   pip, uv, Poetry, PDM and Pipenv indexes, Conan remotes and ``GOPRIVATE``;
   in the project, in the directories above it up to the top of its Git
   repository, in the user's home directory and in the environment. If any
   registry the package may come from is not public, it is not looked up.
   Settings of a project below or beside the package's own (a test fixture,
   say) do not count; those of Maven and Gradle always do, as builds refer to
   each other in ways that would take running them to follow. A private Gradle
   repository that comes after Maven Central is the one exception: Gradle has
   asked Maven Central about every package first, so we ask there too, and
   nowhere else unless it has the package (see :mod:`sbombox_core.generate.gradle`).
   A Java package everyone knows of, such as Guava, is looked up as well, if the
   build asks Maven Central besides those other repositories: its name gives nothing
   away. The names are in ``data/maven-public.txt.gz``. The same goes for what
   a POM on Maven Central names.
4. A package in no lockfile that could be read is not looked up if there is one
   that could not.

Many companies install public packages through a registry of their own, which
looks the same from outside. ``SBOMBOX_PUBLIC_MIRRORS`` names the hosts that
serve public packages only, so that those packages are looked up. An entry is
a host, or a host and path where one host serves several registries. An npm
scope with a registry of its own stays private whatever is named. It can name
a Git host too, for a project whose Git dependencies are all public.

What cannot be known: a private GitHub repository used as a Go module looks
like a public one unless ``GOPRIVATE`` covers it.

Files are only parsed, never executed, and symlinks are not followed.
"""

from __future__ import annotations

import fnmatch
import gzip
import os
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from functools import cache, cached_property, partial
from importlib import resources
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit

from sbombox_core.enrich.language_registries import GENERIC_HOSTS
from sbombox_core.generate.gradle import GradleRepository, gradle_repositories, without_comments
from sbombox_core.generate.lockfiles import (
    ELSEWHERE,
    LOCKFILES,
    MAX_MANIFEST_BYTES,
    TEST_FOLDERS,
    Lockfile,
    _dict,
    _json,
    _str,
    _toml,
    _yaml,
    package_key,
    read_lockfile,
)
from sbombox_core.generate.python import LockedRelease, _read_text, canonical_name, read_uv_lock
from sbombox_core.generate.scala import CLOJARS, JVM_BUILDS
from sbombox_core.generate.scala import repositories as jvm_repositories
from sbombox_core.util.purl import parse_purl
from sbombox_core.util.substitute import substitute

if TYPE_CHECKING:
    from sbombox_core.generate.eclipse import EclipseProject
    from sbombox_core.generate.formats.listing import Listing
    from sbombox_core.model.component import Component

__all__ = ["MIRRORS_ENV", "PackageSources", "ProjectFiles", "purl_origins"]

#: Comma-separated hosts of registries that serve public packages only.
MIRRORS_ENV = "SBOMBOX_PUBLIC_MIRRORS"

#: Why a package is not looked up, when it is not the registry's host name.
OWN = "this project"
NOT_A_REGISTRY = "Git, a file or a directory"
UNREADABLE = "a lockfile that could not be read"
PRIVATE_SETTING = "GOPRIVATE"
LISTED = "your private_packages list"

#: Most files of interest read in one project; a lockfile beyond it counts as unreadable.
MAX_FILES = 20_000
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
_MANIFESTS = {
    "package.json", ".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", "pnpm-workspace.yaml",
    "nuget.config", "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
    "pyproject.toml", "uv.toml", "uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "Pipfile.lock",
    "Pipfile", "packages.lock.json", *JVM_BUILDS, "Gemfile", "gems.rb", "composer.json", "Podfile", "cabal.project",
    "cabal.project.local", ".bowerrc",
}
#: .NET projects, whose file name is the package's unless they say otherwise.
_DOTNET_PROJECTS = (".csproj", ".fsproj", ".vbproj")  # fmt: skip

#: Maven Central and Google's copies of it.
_CENTRAL = (
    "https://repo1.maven.org/", "https://repo.maven.apache.org/", "https://maven-central.storage-download.googleapis.com/",
    "https://maven-central.storage.googleapis.com/", "https://maven-central-eu.storage-download.googleapis.com/",
    "https://maven-central-asia.storage-download.googleapis.com/",
)  # fmt: skip

#: Owners on GitHub that publish for everyone: a Git repository is otherwise private as far as anyone can tell
#: from its address, and its name is not sent, not even to GitHub.
_PUBLIC_OWNERS = tuple(
    f"github.com/{owner}"
    for owner in (
        # Swift's own, and publishers of actions
        "apple swiftlang swift-server actions docker aws-actions google-github-actions astral-sh pypa codecov gradle "
        "golangci goreleaser sigstore slsa-framework ossf zizmorcore pre-commit reviewdog conda-incubator prefix-dev "
        "julia-actions r-lib ruby haskell-actions erlef foundry-rs "
        # Languages and foundations
        "rust-lang ocaml leanprover leanprover-community nim-lang crystal-lang dlang dlang-community elm "
        "elm-community elm-explorations purescript purescript-contrib gleam-lang ziglang haskell julialang apache eclipse "
        "kubernetes kubernetes-sigs helm cncf nixos nix-community bazelbuild bazel-contrib tree-sitter openzeppelin"
    ).split()
)
#: Microsoft's feeds for the build of .NET and Visual Studio, open to everyone.
_MICROSOFT = ("pkgs.dev.azure.com/dnceng/public", "pkgs.dev.azure.com/azure-public/vside")
#: Registries whose packages anyone can see, as host or host and path, by purl type.
_PUBLIC: dict[str, tuple[str, ...]] = {
    "npm": ("registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com", "npm.jsr.io", *_MICROSOFT),
    "cargo": ("github.com/rust-lang/crates.io-index", "index.crates.io"),
    "gem": ("rubygems.org", "index.rubygems.org"),
    "nuget": ("api.nuget.org", "nuget.org", "www.nuget.org", "dotnet.myget.org", *_MICROSOFT),
    "pub": ("pub.dev", "pub.dartlang.org"),
    "cocoapods": ("trunk", "cdn.cocoapods.org", "github.com/cocoapods/specs", "github.com/cocoapods/specs.git"),
    "conda": ("conda.anaconda.org", "repo.anaconda.com", "repo.prefix.dev", "prefix.dev/conda-forge", "prefix.dev/bioconda"),
    "cran": ("cran.r-project.org", "cloud.r-project.org", "cran.rstudio.com", "packagemanager.posit.co",
             "packagemanager.rstudio.com", "p3m.dev", "bioconductor.org"),
    **dict.fromkeys(("swift", "github"), _PUBLIC_OWNERS),
    "generic": (*_PUBLIC_OWNERS, *GENERIC_HOSTS),
    "composer": ("packagist.org", "repo.packagist.org", "packages.drupal.org", "wpackagist.org", "repo.wp-packages.org",
                 "asset-packagist.org"),
    "p2": ("download.eclipse.org", "archive.eclipse.org", "download.jboss.org", "repo.eclipse.org"),
    "bower": ("registry.bower.io",),
    "hackage": ("hackage.haskell.org",),
    "hex": ("hexpm", "repo.hex.pm", "hex.pm"),
    "conan": ("center.conan.io", "center2.conan.io"),
    "golang": ("proxy.golang.org", "goproxy.io", "goproxy.cn", "direct", "off"),
    "pypi": ("pypi.org", "pypi.python.org", "files.pythonhosted.org", "download.pytorch.org"),
    "maven": (
        *(url.removeprefix("https://").rstrip("/") for url in _CENTRAL), "central.sonatype.com", "oss.sonatype.org",
        "s01.oss.sonatype.org", "maven.google.com", "dl.google.com", "plugins.gradle.org", "repo.spring.io",
        "jcenter.bintray.com", "repository.apache.org", "repo.eclipse.org", "packages.confluent.io",
        "repo.jenkins-ci.org/public", "repo.jenkins-ci.org/releases", "repository.jboss.org",
        "maven.repository.redhat.com/ga", "repo.typesafe.com/typesafe/releases", "repo.clojars.org",
        "artifacts.elastic.co/maven", "repo.osgeo.org/repository/release", "maven.aliyun.com/repository/public",
        # Publishers that let anyone download from theirs
        "artifacts-no-kpi.elastic.co/maven", "snapshots.elastic.co/maven", "artifacts-snapshot.elastic.co",
        "packages.jetbrains.team/maven/p/cmp", "packages.jetbrains.team/maven/p/ui", "redirector.kotlinlang.org/maven",
        "cache-redirector.jetbrains.com/maven-central", "cache-redirector.jetbrains.com/dl.google.com",
        "repo.gradle.org/gradle", "maven.mozilla.org/maven2", "api.mapbox.com/downloads/v2/releases/maven",
        "build.shibboleth.net", "build-artifacts.signal.org/libraries/maven", "repo.thingsboard.io/artifactory/libs-release-public",
        "repo.akka.io/maven", "packages.atlassian.com/maven-public", "maven.artifacts.atlassian.com", "maven.atlassian.com/repository/public", "repo.papermc.io/repository",
        "maven.fabricmc.net", "maven.minecraftforge.net", "maven.neoforged.net/releases", "libraries.minecraft.net",
        "splunk.jfrog.io/splunk/ext-releases-local", "openhab.jfrog.io/openhab", "packages.atlassian.com/maven-external",
        "packages.atlassian.com/artifactory/maven-atlassian-all", "ci.opensearch.org", "download.jetbrains.com/teamcity-repository",
        "redshift-maven-repository.s3-website-us-east-1.amazonaws.com", "repo.gradle.org/artifactory",
        "builds.gradle.org/app/dsl-plugins-repository",
        "developer.huawei.com/repo", "repo.boundlessgeo.com", "repository.mulesoft.org/nexus/content/repositories/public",
    ),
}  # fmt: skip


class ProjectFiles:
    """The lockfiles, manifests and package manager settings of a project, found in one walk."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._found: dict[str, list[Path]] = {}
        #: purls of packages from a registry that has only public ones, whatever their address looks like.
        self.from_registry: set[str | None] = set()
        #: Keys of the packages the project is, from manifests of other formats.
        self.own_formats: set[str] = set()
        #: What the files of other formats list and which packages the project is, if they were read already.
        self.formats_read: tuple[list[Listing], set[str]] | None = None
        #: Whether folders of tests and examples have lockfiles, if that was looked for already.
        self.tests_have_locks: bool | None = None
        #: Keys of the gems the project has the code of.
        self.own_gems: set[str] = set()
        #: Purl type and name -> the extras or features that manifests without a lockfile ask for.
        self.extras: dict[tuple[str, str], set[str]] = {}
        #: NuGet package in lower case -> the folders of the projects without a lockfile that use it.
        self.nuget_users: dict[str, set[Path]] = {}
        self._locks: list[Lockfile] | None = None
        self._read: dict[Path, list[Lockfile]] = {}
        #: purl -> the files the generator found the package in, as ``/path/from/root``, where it says.
        self.located: dict[str, set[str]] = {}
        self.unreadable: set[str] = set()
        self.truncated = False
        #: Whether tests and examples are wanted too.
        self.include_tests = False
        self.include_dev = False
        #: Whether a Maven or Gradle build may be run to ask for its packages, and what those asked said, or why they did not.
        self.use_build = False
        self.built: dict[Path, Any] = {}
        #: Every pip requirements file, and per lockfile and requirements file what in it only development needs.
        self.requirements_files: list[Path] = []
        self.only_development: dict[Path, set[tuple[str, str | None]]] = {}
        #: Keys of the packages that only manifests without a lockfile have, for development.
        self.declared_development: set[str] = set()
        #: What builds that have no lockfile need for tests only: group, name and version.
        self.development: set[tuple[str, str, str]] = set()
        #: What each of those needs, where that is known.
        self.development_needs: dict[tuple[str, str, str], set[tuple[str, str, str]]] = {}
        #: The modules of a Java build, by name, with their groups.
        self.java_modules: dict[str, set[str]] = {}
        count = 0
        # Settings above the project, the farthest first, as nearer ones refine them.
        for parent in reversed(_above(root)):
            for path in sorted(parent.iterdir()):
                key = path.name.lower() if path.name.lower() == "nuget.config" else path.name
                if key in _MANIFESTS and key not in _PYTHON_LOCKS:
                    self._found.setdefault(key, []).append(path)
        for directory, names, files in os.walk(root):
            names[:] = sorted(n for n in names if n not in _SKIP_DIRS)
            for name in sorted(files):
                key = name.lower() if name.lower() == "nuget.config" else name
                requirements = name.startswith("requirements") and name.endswith((".txt", ".in"))
                if name.endswith((".txt", ".in")) and ("requirements" in name or os.path.basename(directory) == "requirements"):
                    self.requirements_files.append(Path(directory, name))
                if name.endswith(_DOTNET_PROJECTS):
                    key = "dotnet project"
                elif name in ("config.toml", "config") and os.path.basename(directory) == ".cargo":
                    key = ".cargo"
                elif not (key in _MANIFESTS or key in LOCKFILES or requirements):
                    continue
                if count >= MAX_FILES:
                    self.truncated = True
                    return
                count += 1
                self._found.setdefault("requirements" if requirements else key, []).append(Path(directory, name))

    @cached_property
    def eclipse(self) -> EclipseProject | None:
        """The Eclipse plug-ins, features and products in the project."""
        from sbombox_core.generate.eclipse import read_eclipse

        return read_eclipse(self.root)

    def named(self, *names: str) -> list[Path]:
        return [p for name in names for p in self._found.get(name, [])]

    def directories_of(self, purl: str | None) -> frozenset[Path]:
        """The directories of the projects a package is in: the project's own when the generator does not say."""
        paths = self.located.get(purl or "", ())
        return frozenset((self.root / p.lstrip("/")).parent for p in paths) or frozenset({self.root})

    def governing(self, purl_type: str, directories: frozenset[Path], *names: str) -> list[Path]:
        """The settings files called ``names`` that apply to packages of the projects in ``directories``.

        Those are the ones in a project's directory or above it, and those below
        it that are not in a project with a lockfile of its own.
        """
        locks = _PYTHON_LOCKS if purl_type == "pypi" else [n for n, t in _LOCK_TYPES.items() if t == purl_type]
        projects = {p.parent for p in self.named(*locks)}

        def applies(setting: Path, project: Path) -> bool:
            if project.is_relative_to(setting):
                return True
            while setting != project and setting.is_relative_to(project):
                if setting in projects:
                    return False
                setting = setting.parent
            return setting == project

        return [p for p in self.named(*names) if any(applies(p.parent, d) for d in directories)]

    @property
    def locks(self) -> list[Lockfile]:
        """Every lockfile in the project, read once. ``uv.lock`` and other Python ones are not among them."""
        if self._locks is None:
            self._locks = self.locks_named(*LOCKFILES)
        return self._locks

    def locks_named(self, *names: str) -> list[Lockfile]:
        """Those of :attr:`locks` in files with these names."""
        locks: list[Lockfile] = []
        for path in self.named(*names):
            if path not in self._read:
                self._read[path] = read_lockfile(path)
            locks += self._read[path]
            if not self._read[path]:
                self.unreadable.add(_LOCK_TYPES[path.name])
        return locks


_PYTHON_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "Pipfile.lock", "requirements")
NPM_LOCKS = ("npm-shrinkwrap.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock")
_LOCK_TYPES = {
    **dict.fromkeys(NPM_LOCKS, "npm"),
    "Cargo.lock": "cargo", "composer.lock": "composer", "Gemfile.lock": "gem", "go.mod": "golang",
    "pubspec.lock": "pub", "Podfile.lock": "cocoapods", "mix.lock": "hex", "rebar.lock": "hex",
    "Package.resolved": "swift", "conan.lock": "conan", "gradle.lockfile": "maven",
}  # fmt: skip


class PackageSources:
    """Answers :meth:`withheld` for the packages of one project."""

    def __init__(self, files: ProjectFiles, private: Iterable[str] = ()) -> None:
        """``private`` holds name patterns such as ``@acme/*``, ``acme-*`` or ``com.acme:*``."""
        self._files = files
        self._listed = [p for p in (_pattern(value) for value in private) if p]
        #: Git repositories known to be public: they are in a list of public packages.
        self.public_repositories: frozenset[str] = frozenset()
        #: The UUIDs in Julia's public registry; ``None`` when that has not been read.
        self.julia: frozenset[str] | None = None
        self._mirrors = tuple(
            "".join(_host_path(m)) for m in re.split(r"[,\s]+", os.environ.get(MIRRORS_ENV, "")) if m
        )
        #: Package key -> version (``None`` for any) -> where it came from.
        self._stated: dict[str, dict[str | None, list[str]]] = {}
        self._own: dict[str, set[str | None]] = {}
        for lock in files.locks:
            for package in lock.packages:
                self._state(package.key, package.version, package.origins, own=package.local)
        self._read_python_locks()
        self._read_own_packages()
        #: Version of a NuGet package -> the feed it was found in; how many each feed had; what none has.
        self._nuget_feed_of: dict[str, str] = {}
        self._nuget_hits: Counter[str] = Counter()
        self._nuget_nowhere: set[tuple[str, str]] = set()
        self._npm = cache(self._npm_registries)
        self._nuget = cache(self._nuget_sources)
        self._python = cache(self._python_indexes)
        self._maven = cache(self._maven_repositories)
        self._maven_later = cache(self._private_maven_repository_after_central)
        self._gradle = cache(self._gradle_repositories)
        self._asks_central = cache(self._central_is_asked)
        #: ``group:artifact`` and ``group:artifact:version`` of what POMs from Maven Central name.
        self._in_public_poms: set[str] = set()
        self._go = cache(_go_settings)

    def withheld(
        self,
        purl_type: str,
        namespace: str | None,
        name: str,
        version: str | None,
        *,
        purl: str | None = None,
        origins: Iterable[str] = (),
    ) -> str | None:
        """Where the package comes from if it must not be looked up, else ``None``.

        ``purl`` finds the projects the package is in; ``origins`` is what the
        caller already knows about where it came from.
        """
        if purl_type == "pypi":
            namespace, name = None, canonical_name(name)
        if self.is_listed(purl_type, namespace, name):
            return LISTED
        if purl_type == "julia" and self.julia is not None:
            m = re.search(r"[?&]uuid=([\da-fA-F-]{36})", purl or "")
            if m is None or m[1].lower() not in self.julia:
                return NOT_A_REGISTRY
        if purl in self._files.from_registry:
            return None
        key = package_key(purl_type, namespace, name)
        version = _version(version)
        directories = self._files.directories_of(purl)
        if purl_type == "npm" and namespace:
            # npm writes registry.npmjs.org for "the registry in use", so a scope's own registry decides.
            for registry in self._npm(directories).get(namespace.lower(), []):
                if not self._is_public(purl_type, registry, mirrors=False):
                    return self._describe(registry)
        if key in self._files.own_formats or key in self._files.own_gems:
            return OWN
        own = self._own.get(key, set())
        if version in own and version is not None:
            return OWN
        stated = self._stated.get(key, {})
        # A version no lockfile has: judged by the others of that name.
        exact = stated.get(version, []) + stated.get(None, []) if version in stated or None in stated else None
        origins = [*origins, *(exact if exact is not None else (o for found in stated.values() for o in found))]
        if not origins:
            if own and (None in own or version is None):
                return OWN
            if purl_type == "maven" and self._asks_central() and (
                is_known_java_package(namespace, name, version) or self._is_named_in_public(namespace, name, version)
            ):
                return None
            if not stated and (purl_type in self._files.unreadable or self._files.truncated):
                return UNREADABLE
            if (beside := self._beside.get(key)) and (version is None or None in beside or version in beside):
                return OWN
            origins = self._configured(purl_type, namespace, name, directories)
        return next((self._describe(o) for o in origins if not self._is_public(purl_type, o)), None)

    def named_in_public(self, group: str, name: str, version: str | None) -> None:
        """Note a Java package that a POM on Maven Central names, for all to read."""
        self._in_public_poms.add(f"{group}:{name}")
        if version:
            self._in_public_poms.add(f"{group}:{name}:{_version(version)}")

    def _is_named_in_public(self, group: str | None, name: str, version: str | None) -> bool:
        """The version can be the project's own choice, so it has to be a plain one or one that such a POM names."""
        if f"{group}:{name}:{version}" in self._in_public_poms:
            return True
        return f"{group}:{name}" in self._in_public_poms and (not version or _PLAIN_VERSION.fullmatch(version) is not None)

    def withheld_component(self, component: Component) -> str | None:
        """:meth:`withheld` for a component of an SBOM."""
        parsed = parse_purl(component.purl) if component.purl else None
        if parsed is None:
            return None
        return self.withheld(parsed.type, parsed.namespace, parsed.name, component.version or parsed.version,
                             purl=component.purl, origins=purl_origins(component))  # fmt: skip

    def is_public_address(self, purl_type: str, address: str) -> bool:
        """Whether anyone can see the packages of the registry at ``address``."""
        return self._is_public(purl_type, address)

    def repository(self, purl_type: str, namespace: str | None, name: str, version: str | None) -> str | None:
        """The address of the Git repository a lockfile says the package came from."""
        origins = self._stated.get(package_key(purl_type, namespace, name), {}).get(_version(version), [])
        return next((o[4:] for o in origins if o.startswith("git+")), None)

    def is_stated(self, purl_type: str, namespace: str | None, name: str, version: str | None) -> bool:
        """Whether a lockfile says where the package came from."""
        return bool(self._stated.get(package_key(purl_type, namespace, name), {}).get(_version(version)))

    @staticmethod
    def is_registry(source: str) -> bool:
        """Whether what :meth:`withheld` gives is the host of a registry, not a reason of another kind."""
        return re.fullmatch(r"[\w-]+(?:\.[\w-]+)+(?::\d+)?", source) is not None

    def is_listed(self, purl_type: str, namespace: str | None, name: str) -> bool:
        full = (f"{namespace}/{name}" if namespace else name).lower()
        names = {full, f"{namespace}:{name}".lower()} if purl_type == "maven" else {full}
        for pattern in self._listed:
            if purl_type == "pypi":  # PyPI treats "-", "_" and "." in a name as the same
                pattern = re.sub(r"[-_.]+", "-", pattern)
            if any(fnmatch.fnmatchcase(n, pattern) for n in names):
                return True
        return False

    # -------------------------------------------------------------- judging a registry

    def _is_public(self, purl_type: str, origin: str, *, mirrors: bool = True) -> bool:
        if origin in (ELSEWHERE, PRIVATE_SETTING):
            return False
        if purl_type == "hex":  # names, not URLs: "hexpm:acme" is an organisation's private repository
            return origin in _PUBLIC["hex"]
        if variable := _unset(origin):
            return mirrors and variable.lower() in self._mirrors
        address = "".join(_host_path(origin.removeprefix("git+"))) + "/"
        if purl_type in ("docker", "helm"):  # nobody is asked
            return True
        if address.lower().rstrip("/").removesuffix(".git") in self.public_repositories:
            return True
        known = () if origin.startswith("git+") and purl_type != "generic" else _PUBLIC.get(purl_type, ())
        return any(address.startswith(f"{public}/") for public in (*known, *(self._mirrors if mirrors else ())))

    @staticmethod
    def _describe(origin: str) -> str:
        """The host alone: a registry's URL can hold a token."""
        if origin == PRIVATE_SETTING or origin.startswith("hexpm:"):
            return "".join(c for c in origin if c.isprintable())[:120]
        if variable := _unset(origin):
            return variable
        host = "" if origin == ELSEWHERE else _host_path(origin.removeprefix("git+"))[0]
        return host if re.fullmatch(r"[a-z0-9.:_-]{1,253}", host) else NOT_A_REGISTRY

    def _configured(
        self, purl_type: str, namespace: str | None, name: str, directories: frozenset[Path]
    ) -> list[str]:
        """The registries a package may come from, as configured; empty for the public default."""
        if purl_type == "npm":
            registries = self._npm(directories)
            return registries.get((namespace or "").lower()) or registries.get("", [])
        if purl_type == "nuget":
            every: list[str] = []
            exact, chains = self._nuget(self._nuget_folders(name, directories))
            for sources, mapping in chains:
                chosen = _mapped(name, mapping)
                found = [sources.get(k, k) for k in chosen] if chosen else list(sources.values())
                found = [f for f in found if not f.startswith(_FOLDER) or _in_folder(Path(f.removeprefix(_FOLDER)), name)]
                # What a project gets that can reach public feeds only is public, whatever others can reach.
                if exact and all(self._is_public("nuget", f) for f in found):
                    return found
                every += found
            return every
        if purl_type == "pypi":
            return self._python(directories)
        if purl_type == "maven":
            gradle = [r for r in self._gradle() if not r.after_central and r.may_hold(namespace or "", name)]
            return [*self._maven(), *(r.url or ELSEWHERE for r in gradle)]
        if purl_type == "conan":
            return _conan_remotes()
        if purl_type == "swift":  # the name is the repository's address
            return [f"{namespace}/{name}" if namespace else ELSEWHERE]
        if purl_type in ("github", "bitbucket"):
            host = "github.com" if purl_type == "github" else "bitbucket.org"
            return [f"{host}/{namespace}/{name}"]
        if purl_type == "golang":
            module = f"{namespace}/{name}" if namespace else name
            host = module.split("/")[0].lower()
            internal = ("." not in host and module != "stdlib") or host.endswith((".local", ".internal", ".lan", ".corp", ".home", ".intranet"))  # noqa: E501
            private, proxies = self._go()
            if internal or any(_go_match(p, module) for p in private):
                return [PRIVATE_SETTING if not internal else host]
            return proxies
        return self._declared(purl_type, f"{namespace}/{name}" if namespace else name)

    @cached_property
    def _composer_repositories(self) -> list[tuple[str, dict[str, Any]]]:
        """Composer's other repositories: the address, and which packages are taken from it."""
        found = []
        for path in self._files.named("composer.json"):
            listed = _dict(_json(path)).get("repositories")
            entries = list(listed.values()) if isinstance(listed, dict) else listed if isinstance(listed, list) else []
            for entry in map(_dict, entries):
                kind = entry.get("type")
                if kind == "package":  # written out here, name and all
                    given = entry.get("package")
                    names = [_str(_dict(p).get("name")) for p in (given if isinstance(given, list) else [given])]
                    found.append((ELSEWHERE, {"only": [n for n in names if n]}))
                elif kind and kind != "path":  # a folder has its own composer.json
                    found.append((_str(entry.get("url")) or ELSEWHERE, entry))
        return found

    def _declared(self, purl_type: str, name: str) -> list[str]:
        """The registries named in the manifests of the ecosystems that have no other settings."""
        if purl_type == "composer":

            def among(patterns: Any) -> bool:
                return any(fnmatch.fnmatchcase(name.lower(), str(p).lower()) for p in patterns if isinstance(patterns, list))

            return [
                url if kind.get("type") == "composer" or url == ELSEWHERE else f"git+{url}" for url, kind in self._composer_repositories
                if ("only" not in kind or among(kind["only"])) and not among(kind.get("exclude", []))
            ]
        if purl_type == "pub":
            return [u] if (u := os.environ.get("PUB_HOSTED_URL", "")) else []
        if purl_type == "cargo":
            found = []
            for path in [*self._files.named(".cargo"), *(_home() / ".cargo" / n for n in ("config.toml", "config"))]:
                sources = _dict(_toml(path).get("source")) if path.is_file() else {}
                other = _str(_dict(sources.get("crates-io")).get("replace-with"))
                given = _dict(sources.get(other)) if other else {}
                if other and not given.get("directory"):  # copies kept in the project are of public packages too
                    found.append(re.sub(r"^sparse\+", "", _str(given.get("registry")) or ELSEWHERE))
            return found
        patterns = {
            "gem": (("Gemfile", "gems.rb"), r"^source\s*\(?\s*[\"']([^\"']+)[\"']\s*\)?\s*$"),
            "cocoapods": (("Podfile",), r"^\s*source\s+[\"']([^\"']+)[\"']"),
            "bower": ((".bowerrc",), r"\"(?:registry|search|register)\"\s*:\s*\"([^\"]+)\""),
            "hackage": (("cabal.project", "cabal.project.local"), r"^repository\s[^\n]*\n(?:\s+[^\n]*\n)*?\s+url:\s*(\S+)"),
        }
        if purl_type not in patterns:
            return []
        files, pattern = patterns[purl_type]
        return [u for p in self._files.named(*files) for u in re.findall(pattern, _read_text(p, MAX_MANIFEST_BYTES) or "", re.M)]

    # -------------------------------------------------------------- lockfiles and own packages

    @cached_property
    def _beside(self) -> dict[str, set[str | None]]:
        """The packages elsewhere in the same Git repository, by key, with their versions.

        Someone who scans one folder of it may not have published the others.
        """
        found: dict[str, set[str | None]] = {}
        manifests: dict[Path, dict[str, Any]] = {}
        pnpm: list[Path] = []
        above = _above(self._files.root)
        count = 0
        for directory, names, files in os.walk(above[-1]) if above else ():
            folder = Path(directory)
            names[:] = [] if folder == self._files.root else sorted(n for n in names if n not in _SKIP_DIRS and not _FIXTURES.fullmatch(n))
            for path in (folder / name for name in files if _NAMES_A_PACKAGE.fullmatch(name)):
                count += 1
                if count > MAX_FILES:
                    self._files.truncated = True
                    return found
                if path.name == "pnpm-workspace.yaml":
                    pnpm.append(path)
                elif path.name == "package.json":
                    manifests[folder] = _dict(_json(path))
                else:
                    for key, version in _packages_of(path):
                        found.setdefault(key, set()).add(_version(version))
        members = _workspace_members(manifests, pnpm)
        for folder, data in manifests.items():
            if isinstance(data.get("name"), str) and (data.get("version") or data.get("private") is True or folder in members):
                namespace, _, name = data["name"].rpartition("/")
                found.setdefault(package_key("npm", namespace, name), set()).add(_version(_str(data.get("version"))))
        return found

    def _state(self, key: str, version: str | None, origins: Iterable[str], *, own: bool = False) -> None:
        if own:
            self._own.setdefault(key, set()).add(_version(version))
        else:
            self._stated.setdefault(key, {}).setdefault(_version(version), []).extend(origins)

    def _read_python_locks(self) -> None:
        def state(name: Any, version: Any, origins: list[str], own: bool = False) -> None:
            if isinstance(name, str):
                self._state(package_key("pypi", None, canonical_name(name)), _str(version), origins, own=own)

        for path in self._files.named("uv.lock"):
            releases = [r for found in read_uv_lock(path).values() for r in found]
            self._readable(path, releases)
            for release in releases:
                state(release.name, release.version, release_origins(release), own=release.local_path is not None)
        for path in self._files.named("poetry.lock", "pdm.lock", "pylock.toml"):
            data = _toml(path)
            packages = data.get("packages" if path.name == "pylock.toml" else "package")
            self._readable(path, data)
            for entry in packages if isinstance(packages, list) else []:
                if not isinstance(entry, dict):
                    continue
                source = _dict(entry.get("source"))
                direct = any(entry.get(k) for k in ("vcs", "git", "path", "directory", "archive", "url"))
                if direct or source.get("type") in ("git", "directory", "file", "url"):
                    origins = [ELSEWHERE]
                elif url := _str(source.get("url")) or _str(entry.get("index")):
                    origins = [url]
                else:  # Poetry leaves the source out for PyPI only; the others do not say
                    origins = ["https://pypi.org/simple"] if path.name == "poetry.lock" else []
                state(entry.get("name"), entry.get("version"), origins)
        for path in self._files.named("Pipfile.lock"):
            data = _json(path)
            self._readable(path, data)
            sources = _dict(_dict(data).get("_meta")).get("sources")
            urls = {
                s.get("name"): s["url"] for s in sources or [] if isinstance(s, dict) and isinstance(s.get("url"), str)
            } if isinstance(sources, list) else {}  # fmt: skip
            for section in ("default", "develop"):
                for name, entry in _dict(_dict(data).get(section)).items():
                    entry = _dict(entry)
                    direct = any(k in entry for k in ("git", "path", "file"))
                    index = urls.get(entry.get("index"))
                    origins = [ELSEWHERE] if direct else [index] if index else list(urls.values())
                    state(name, str(entry.get("version") or "").lstrip("=") or None, origins)
        for path in self._files.named("pyproject.toml"):
            uv = _dict(_dict(_toml(path).get("tool")).get("uv"))
            indexes = {i.get("name"): i.get("url") for i in _tables(uv.get("index"))}
            for name, source in _dict(uv.get("sources")).items():
                for entry in _tables(source if isinstance(source, list) else [source]):
                    index = _str(indexes.get(entry.get("index")))
                    if index or not entry.get("workspace"):
                        state(name, None, [index or ELSEWHERE])
                    else:  # in the same workspace, which may be above the folder
                        state(name, None, [], own=True)
            project = _dict(_toml(path).get("project"))
            for needs in (project.get("dependencies"), *_dict(project.get("optional-dependencies")).values()):
                for need in needs if isinstance(needs, list) else ():
                    if m := re.match(r"\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*@\s*\S+", str(need)):
                        state(m.group(1), None, [ELSEWHERE])
        for path in _with_included(self._files.named("requirements"), self._files.root):
            for line in (_read_text(path, MAX_MANIFEST_BYTES) or "").splitlines():
                if m := re.match(r"^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*@\s*\S+", line):
                    state(m.group(1), None, [ELSEWHERE])

    def _readable(self, path: Path, content: Any) -> None:
        if not content and path.stat().st_size:
            self._files.unreadable.add("pypi")

    def _read_own_packages(self) -> None:
        manifests = {path.parent: _dict(_json(path)) for path in self._files.named("package.json")}
        members = _workspace_members(manifests, self._files.named("pnpm-workspace.yaml"))
        for directory, data in manifests.items():
            # One without a version that nothing makes the project's own may be a test fixture's.
            ours = data.get("version") or data.get("private") is True or directory in members
            if ours and isinstance(data.get("name"), str):
                namespace, _, name = data["name"].rpartition("/")
                self._state(package_key("npm", namespace, name), _str(data.get("version")), [], own=True)
        for path in self._files.named("pyproject.toml"):
            data = _toml(path)
            for table in (_dict(data.get("project")), _dict(_dict(data.get("tool")).get("poetry"))):
                if isinstance(table.get("name"), str):
                    key = package_key("pypi", None, canonical_name(table["name"]))
                    self._state(key, _str(table.get("version")), [], own=True)
        for path in self._files.named("dotnet project"):
            self._state(package_key("nuget", None, path.stem), None, [], own=True)
        for path in self._files.named("packages.lock.json"):
            for packages in _dict(_dict(_json(path)).get("dependencies")).values():
                for name, entry in _dict(packages).items():
                    if _dict(entry).get("type") == "Project":
                        self._state(package_key("nuget", None, name), None, [], own=True)
        for path in self._files.named("go.mod"):
            if m := re.search(r"^module\s+\"?([^\s\"]+)", _read_text(path, MAX_MANIFEST_BYTES) or "", re.M):
                namespace, _, name = m.group(1).rpartition("/")
                self._state(package_key("golang", namespace, name), None, [], own=True)
        for path in self._files.named("pom.xml"):
            pom = _xml(path)
            if pom is None:
                continue
            group = _child(pom, "groupId") or _child(pom.find("{*}parent"), "groupId")
            artifact = _child(pom, "artifactId")
            if group and artifact:
                self._state(package_key("maven", group, artifact), None, [], own=True)

    # -------------------------------------------------------------- settings

    def _npm_registries(self, directories: frozenset[Path]) -> dict[str, list[str]]:
        """Scope (``""`` for none) -> registries, from npm, pnpm, Yarn and Bun settings."""
        home = _home()
        governing = partial(self._files.governing, "npm", directories)
        settings: dict[str, list[str]] = {}
        # npm's own order: each file overrides those before it.
        effective: dict[str, str] = {}
        user = os.environ.get("NPM_CONFIG_USERCONFIG") or os.environ.get("npm_config_userconfig")
        pnpm = [home / ".config" / "pnpm" / "rc", home / "Library" / "Preferences" / "pnpm" / "rc"]
        machine = [Path("/etc/npmrc"), Path("/usr/local/etc/npmrc"), Path("/opt/homebrew/etc/npmrc")]
        own = [d / ".npmrc" for d in directories] if len(directories) == 1 else []
        for path in [*machine, *pnpm, Path(user) if user else home / ".npmrc", *own]:
            effective.update(_npmrc(path))
        for name in ("npm_config_registry", "NPM_CONFIG_REGISTRY"):
            if os.environ.get(name):
                effective[""] = os.environ[name]
        for scope, url in effective.items():
            settings[scope] = [url]

        def add(scope: str, url: Any) -> None:
            url = url.get("url") if isinstance(url, dict) else url
            if isinstance(url, str) and url:
                scope = scope.lower().strip()
                scope = scope if not scope or scope.startswith("@") else f"@{scope}"
                settings.setdefault(scope, []).append(_expand(url))

        for path in governing(".npmrc"):
            if path not in own:
                for scope, url in _npmrc(path).items():
                    add(scope, url)
        for path in [home / ".yarnrc", *governing(".yarnrc")]:
            for m in re.finditer(
                r'^"?(?:(@[^:"\s]+):)?registry"?\s+"?([^"\s]+)', _read_text(path, MAX_MANIFEST_BYTES) or "", re.M
            ):
                add(m.group(1) or "", m.group(2))
        for path in [home / ".yarnrc.yml", *governing(".yarnrc.yml")]:
            data = _dict(_yaml(path))
            add("", data.get("npmRegistryServer"))
            for scope, entry in _dict(data.get("npmScopes")).items():
                add(str(scope), _dict(entry).get("npmRegistryServer"))
        for path in governing("pnpm-workspace.yaml"):
            data = _dict(_yaml(path))
            add("", data.get("registry"))
            for name, value in _dict(data.get("registries")).items():
                if "://" in str(name):  # by URL, with the scopes it serves
                    scopes = _dict(value).get("scopes")
                    for scope in scopes if isinstance(scopes, list) and scopes else [""]:
                        add(str(scope), str(name))
                else:
                    add("" if name == "default" else str(name), value)
        for path in [home / ".bunfig.toml", *governing("bunfig.toml")]:
            install = _dict(_toml(path).get("install"))
            add("", install.get("registry"))
            for scope, url in _dict(install.get("scopes")).items():
                add(str(scope), url)
        return settings

    def _nuget_folders(self, name: str, directories: frozenset[Path]) -> frozenset[Path]:
        """The folders of the projects that use the package, where that is known."""
        users = self._files.nuget_users.get(name.lower())
        return frozenset(tuple(users)) if users and directories == {self._files.root} else directories

    def _nuget_sources(
        self, directories: frozenset[Path]
    ) -> tuple[bool, list[tuple[dict[str, str], dict[str, list[str]]]]]:
        """Source name -> URL, and package pattern -> source names, for each set of ``NuGet.config`` files that applies.

        A project has those in its own folder and above it. For a folder that is
        not a project's, those of everything below it apply too, and the first
        value is ``False``.
        """
        configs = self._files.governing("nuget", directories, "nuget.config")
        projects = {p.parent for p in self._files.named("dotnet project", "packages.lock.json")}
        exact = directories <= projects
        folders = directories if exact else {*directories, *(p.parent for p in configs)}
        chains = {tuple(c for c in configs if folder.is_relative_to(c.parent)) for folder in folders}
        return exact, [self._nuget_chain(c) for c in sorted(chains)]

    def _nuget_chain(self, configs: tuple[Path, ...]) -> tuple[dict[str, str], dict[str, list[str]]]:
        home = _home()
        paths = [home / ".nuget" / "NuGet" / "NuGet.Config", home / ".config" / "NuGet" / "NuGet.Config"]
        if os.environ.get("APPDATA"):
            paths.append(Path(os.environ["APPDATA"], "NuGet", "NuGet.Config"))
        sources: dict[str, str] = {}
        mapping: dict[str, list[str]] = {}
        for path in [*paths, *sorted(configs, key=lambda p: len(p.parts))]:
            config = _xml(path)
            for section in config.iterfind("{*}packageSources/*") if config is not None else ():
                tag, value = _local(section), section.get("value") or ""
                if tag == "clear":
                    sources.clear()
                elif tag == "add" and "Microsoft SDKs" not in value:  # Visual Studio's own offline folder
                    address = _expand(value)
                    folder = path.parent / address.replace("\\", "/")
                    # A folder in the project shows which packages are in it.
                    if "://" not in address and folder.is_dir() and folder.resolve().is_relative_to(self._files.root.resolve()):
                        address = f"{_FOLDER}{folder}"
                    sources[(section.get("key") or value).lower()] = address
            for source in config.iterfind("{*}packageSourceMapping/{*}packageSource") if config is not None else ():
                for package in source.iterfind("{*}package"):
                    if package.get("pattern"):
                        mapping.setdefault(package.get("pattern").lower(), []).append((source.get("key") or "").lower())
        return sources, mapping

    def nuget_found(self, name: str, version: str, feed: str | None) -> None:
        """Note which feed had a package, or that none did."""
        if feed is None:
            self._nuget_nowhere.add((name.lower(), version.lower()))
        else:
            self._nuget_feed_of[version.lower()] = feed
            self._nuget_hits[feed] += 1

    def nuget_feeds(self, name: str, purl: str | None, version: str | None = None) -> list[str]:
        """The public feeds besides nuget.org that a package may come from, the likeliest first."""
        found: dict[str, None] = {}
        for sources, mapping in self._nuget(self._nuget_folders(name, self._files.directories_of(purl)))[1]:
            found |= dict.fromkeys(sources[s] for s in _mapped(name, mapping) or list(sources) if s in sources)
        version = version or ((purl or "").partition("@")[2].partition("?")[0])
        if (name.lower(), version.lower()) in self._nuget_nowhere:
            return []
        same, line = self._nuget_feed_of.get(version.lower()), f"/dotnet{version.partition('.')[0]}"
        # What has the same version was built together and is in the same feed.
        return sorted((u for u in found if u.startswith("https://") and self._is_public("nuget", u, mirrors=False)
                       and not _host_path(u)[0].endswith("nuget.org")),
                      key=lambda u: (u != same, -self._nuget_hits[u], f"{line}/" not in u, line not in u, "public/nuget" not in u))  # fmt: skip

    def _maven_repositories(self, *, after_central: bool | None = False) -> list[str]:
        """The repositories Maven asks before Maven Central, those it asks after it, or both (``None``).

        A POM's repositories come before Maven Central unless it lists that one first.
        """
        home = _home()
        found: list[str] = []
        for path in [home / ".m2" / "settings.xml", *self._built_poms]:
            document = _xml(path)
            for tag in ("{*}repositories/{*}repository", "{*}mirrors/{*}mirror") if document is not None else ():
                for node in document.iterfind(f".//{tag}"):
                    if _child(node, "layout") == "p2":  # Eclipse's own kind, which has no Maven packages
                        continue
                    # Where a project publishes to is not where it installs from.
                    if _local(node.getparent().getparent()) != "distributionManagement" and (url := _child(node, "url")):  # noqa: E501
                        url = _filled_url(url, node, path)
                        if _NOWHERE.search(url):
                            continue
                        earlier = [_child(n, "url") or "" for n in node.itersiblings(preceding=True)]
                        after = tag.endswith("repository") and any(e.startswith(_CENTRAL) for e in earlier)
                        if after_central is None or after == after_central:
                            found.append(url)
        return found

    @cached_property
    def _built_poms(self) -> list[Path]:
        """The project's POMs, without those of whole projects its tests have as examples: no build of it reads them."""
        poms = self._files.named("pom.xml")
        root = self._files.root

        def in_tests(path: Path) -> bool:
            return path.is_relative_to(root) and any(map(TEST_FOLDERS.fullmatch, path.relative_to(root).parts[:-1]))

        if self._files.include_tests or not any(map(in_tests, poms)):
            return poms
        known = {p.resolve(): p for p in poms}
        built = {p.resolve() for p in poms if not in_tests(p)}
        waiting = list(built)
        while waiting:
            path = waiting.pop()
            document = _xml(path)
            for node in document.iterfind(".//{*}modules/{*}module") if document is not None else ():
                target = path.parent / (node.text or "").strip()
                target = (target if target.suffix == ".xml" else target / "pom.xml").resolve()
                if target in known and target not in built:
                    built.add(target)
                    waiting.append(target)
        return [p for p in poms if p.resolve() in built]

    def public_maven_repositories(self) -> list[str]:
        """The public repositories the project names besides Maven Central, for what that does not have."""
        scripts = self._files.named("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
        gradle = [r.url for p in scripts for r in gradle_repositories(_read_text(p, MAX_MANIFEST_BYTES) or "")]
        others = self._jvm_repositories()
        if self._files.named("project.clj", "deps.edn"):  # asked without being named
            others.append(CLOJARS)
        found = [u for u in (*self._maven_repositories(after_central=None), *gradle, *others) if u.startswith("https://")]
        return [u for u in dict.fromkeys(found) if self.is_another_public_repository(u)]

    def is_another_public_repository(self, url: str) -> bool:
        """Whether a repository is a public one that would not be asked anyway."""
        asked = (*_CENTRAL, "https://dl.google.com/", "https://maven.google.com")
        return url.startswith("https://") and self._is_public("maven", url, mirrors=False) and not url.startswith(asked)

    def _jvm_repositories(self) -> list[str]:
        """The other repositories sbt, Mill and Clojure builds name. All of them ask Maven Central first."""
        builds = self._files.named(*JVM_BUILDS)
        scala = [p for b in builds if b.name == "build.sbt" for p in sorted(b.parent.glob("project/**/*.scala"))[:200]]
        return [url for path in (*builds, *scala) for url in jvm_repositories(path)]

    def _private_maven_repository_after_central(self) -> bool:
        return any(not self._is_public("maven", u) for u in self._maven_repositories(after_central=True))

    def _central_is_asked(self) -> bool:
        """Whether a build of this project asks Maven Central, besides whatever other repositories it has.

        It does not when a mirror or a company's own repository takes that one's place.
        """
        for path in [_home() / ".m2" / "settings.xml", *self._built_poms]:
            document = _xml(path)
            if document is None:
                continue
            for mirror in document.iterfind(".//{*}mirrors/{*}mirror"):
                of = {part.strip() for part in (_child(mirror, "mirrorOf") or "").split(",")}
                if of & {"*", "external:*", "external:http:*", "central"} and not self._is_public(
                    "maven", _filled_url(_child(mirror, "url") or ELSEWHERE, mirror, path)
                ):
                    return False
            for node in document.iterfind(".//{*}repositories/{*}repository"):
                url = _filled_url(_child(node, "url") or ELSEWHERE, node, path)
                if _child(node, "id") == "central" and not self._is_public("maven", url):
                    return False
        if not self._gradle():
            return True
        user = [_home() / ".gradle" / n for n in ("init.gradle", "init.gradle.kts")]
        if any(_read_text(p, MAX_MANIFEST_BYTES) and gradle_repositories(_read_text(p, MAX_MANIFEST_BYTES) or "") for p in user):
            return False
        scripts = self._files.named("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
        if not scripts or self._files.named("pom.xml", *JVM_BUILDS):
            return True
        return any(re.search(r"\bmavenCentral\s*[({]", without_comments(_read_text(p, MAX_MANIFEST_BYTES) or "")) for p in scripts)

    def _gradle_repositories(self) -> list[GradleRepository]:
        """The other repositories Gradle takes packages from, in the project and the user's own settings."""
        user = [_home() / ".gradle" / n for n in ("init.gradle", "init.gradle.kts")]
        scripts = self._files.named("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
        found = [r for p in [*user, *scripts] for r in gradle_repositories(_read_text(p, MAX_MANIFEST_BYTES) or "")]
        found += [GradleRepository(url, after_central=True) for url in self._jvm_repositories()]
        # A folder in node_modules came with an npm package, as in every React Native app: it says nothing of the rest.
        found = [r for r in found if "://" in r.url or "/node_modules/" not in r.url]
        return [r for r in found if not r.url or not self._is_public("maven", r.url)]

    def central_first(self, purl_type: str, namespace: str | None, name: str) -> bool:
        """Whether only Maven Central may be asked, and others once it has the package.

        That is so for a package that may come from a private repository Maven or
        Gradle turns to after Maven Central: Maven Central has already been asked about
        it, and if it has the package, that is the one in use.
        """
        if purl_type != "maven":
            return False
        return self._maven_later() or any(r.may_hold(namespace or "", name) for r in self._gradle())

    def _python_indexes(self, directories: frozenset[Path]) -> list[str]:
        home = _home()
        governing = partial(self._files.governing, "pypi", directories)
        found: list[str] = []
        for name in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL",
                     "UV_DEFAULT_INDEX", "UV_INDEX"):  # fmt: skip
            found += [re.sub(r"^[\w-]+=", "", url) for url in os.environ.get(name, "").split()]
        options = re.compile(r"^\s*(?:-i|--index-url|--extra-index-url|(?:extra-)?index-url\s*=)[\s=]*(\S.*)$", re.M)
        pip = [home / ".config" / "pip" / "pip.conf", home / ".pip" / "pip.conf", Path("/etc/pip.conf"),
               home / "Library" / "Application Support" / "pip" / "pip.conf"]  # fmt: skip
        for name, tail in (("PIP_CONFIG_FILE", ()), ("APPDATA", ("pip", "pip.ini"))):
            if os.environ.get(name):
                pip.append(Path(os.environ[name], *tail))
        for path in [*pip, *_with_included(governing("requirements"), self._files.root)]:
            for m in options.finditer(_read_text(path, MAX_MANIFEST_BYTES) or ""):
                found += m.group(1).split("#")[0].split()
        for path in [home / ".config" / "uv" / "uv.toml", *governing("uv.toml", "pyproject.toml")]:
            data = _toml(path)
            tool = _dict(data.get("tool"))
            uv = data if path.name == "uv.toml" else _dict(tool.get("uv"))
            tables = [uv.get("index"), _dict(tool.get("poetry")).get("source"), _dict(tool.get("pdm")).get("source")]
            # An explicit index only serves the packages assigned to it, which are read with the lockfiles.
            for table in tables:
                found += [t["url"] for t in _tables(table) if _str(t.get("url")) and not t.get("explicit")]
            extra = uv.get("extra-index-url")
            single = [uv.get("index-url"), *(extra if isinstance(extra, list) else [])]
            found += [u for u in single if isinstance(u, str)]
        for path in governing("Pipfile"):
            found += [t["url"] for t in _tables(_toml(path).get("source")) if _str(t.get("url"))]
        return [_expand(url) for url in found]


#: What the address of a NuGet source that is a folder in the project starts with.
_FOLDER = "folder:"


def _in_folder(folder: Path, name: str) -> bool:
    """Whether a folder of NuGet packages has ``name``, whichever way it is laid out."""
    try:
        names = [n.lower() for n in os.listdir(folder)]
    except OSError:
        return True
    return any(n == name.lower() or (n.startswith(f"{name.lower()}.") and n[len(name) + 1 : len(name) + 2].isdigit()) for n in names)


def _mapped(name: str, mapping: dict[str, list[str]]) -> list[str]:
    """The NuGet sources a ``packageSourceMapping`` gives a package: those of the longest pattern."""
    matching = [p for p in mapping if fnmatch.fnmatchcase(name.lower(), p)]
    return mapping[max(matching, key=len)] if matching else []


def _pattern(value: str) -> str:
    """A name pattern as it is matched; an npm scope alone means every package in it."""
    value = value.strip().lower()
    return f"{value}/*" if value.startswith("@") and "/" not in value else value


def release_origins(release: LockedRelease) -> list[str]:
    """Where ``uv.lock`` says a release came from."""
    return [ELSEWHERE] if release.elsewhere else [release.registry] if release.registry else []


#: purl qualifiers that say where a package came from; without one, a purl means the public registry or nothing.
_SOURCE_QUALIFIERS = ("repository_url", "download_url", "hosted_url", "vcs_url", "location")


def purl_origins(component: Component) -> list[str]:
    """Where the SBOM itself says a package came from."""
    parsed = parse_purl(component.purl) if component.purl else None
    if parsed is None:
        return []
    qualifiers = parsed.qualifiers or {}
    origins = [v if k != "vcs_url" or v.startswith("git+") else f"git+{v}"
               for k, v in qualifiers.items() if k in _SOURCE_QUALIFIERS]  # fmt: skip
    if parsed.type == "conan" and qualifiers.get("user"):
        origins.append(ELSEWHERE)
    if parsed.type == "npm":  # npm and pnpm write the address the package was fetched from
        origins += [r.url for r in component.external_references if r.type == "distribution" and "://" in r.url]
    return origins


# ------------------------------------------------------------------ settings files


def _above(root: Path) -> list[Path]:
    """The directories above ``root`` in its Git repository, the nearest first; none outside one."""
    if (root / ".git").exists():
        return []
    for depth, parent in enumerate(root.parents):
        if (parent / ".git").exists():
            return list(root.parents[: depth + 1])
    return []


#: Files that name the package their folder is.
_NAMES_A_PACKAGE = re.compile(
    r"package\.json|pnpm-workspace\.yaml|pyproject\.toml|setup\.(?:py|cfg)|composer\.json|pubspec\.yaml|pom\.xml|Cargo\.toml|go\.mod|mix\.exs|.+\.gemspec|"
    r".+\.(?:cs|fs|vb)proj"
)
#: Folders of made-up packages, which can have the names of public ones.
_FIXTURES = re.compile(r"(?i)_*(?:test[-_]?)?(?:fixtures?|snapshots?|mocks?)_*|test[-_]?data")


def _packages_of(path: Path) -> Iterator[tuple[str, str | None]]:
    """Key and version of the package whose manifest ``path`` is. npm's are told apart by their workspace too, so not here."""
    name = path.name
    if name == "pyproject.toml":
        data = _toml(path)
        for table in (_dict(data.get("project")), _dict(_dict(data.get("tool")).get("poetry"))):
            if isinstance(table.get("name"), str):
                yield package_key("pypi", None, canonical_name(table["name"])), _str(table.get("version"))
    elif name in ("setup.py", "setup.cfg"):
        if m := re.search(r"^\s*name\s*=\s*[\"']?([A-Za-z0-9][\w.-]*)[\"']?\s*,?\s*$", _read_text(path, MAX_MANIFEST_BYTES) or "", re.M):
            yield package_key("pypi", None, canonical_name(m[1])), None
    elif name == "composer.json":
        namespace, _, short = str(_dict(_json(path)).get("name") or "").rpartition("/")
        if short:
            yield package_key("composer", namespace, short), None
    elif name == "pubspec.yaml":
        data = _dict(_yaml(path))
        if isinstance(data.get("name"), str):
            yield package_key("pub", None, data["name"]), _str(data.get("version"))
    elif name == "Cargo.toml":
        if isinstance(crate := _dict(_toml(path).get("package")).get("name"), str):
            yield package_key("cargo", None, crate), None
    elif name == "go.mod":
        if m := re.search(r"^module\s+\"?([^\s\"]+)", _read_text(path, MAX_MANIFEST_BYTES) or "", re.M):
            namespace, _, short = m[1].rpartition("/")
            yield package_key("golang", namespace, short), None
    elif name == "mix.exs":
        if m := re.search(r"\bapp:\s*:(\w+)", _read_text(path, MAX_MANIFEST_BYTES) or ""):
            yield package_key("hex", None, m[1]), None
    elif name == "pom.xml":
        if (pom := _xml(path)) is not None:
            group, artifact = _child(pom, "groupId") or _child(pom.find("{*}parent"), "groupId"), _child(pom, "artifactId")
            if group and artifact:
                yield package_key("maven", group, artifact), None
    else:
        yield package_key("gem" if name.endswith(".gemspec") else "nuget", None, path.stem), None


def _with_included(paths: list[Path], root: Path) -> list[Path]:
    """Requirements files and those they include with ``-r`` or ``-c``, inside the project only."""
    found = dict.fromkeys(paths)
    queue = list(paths)
    while queue and len(found) < MAX_FILES:
        path = queue.pop()
        for m in re.finditer(
            r"^\s*(?:-r|-c|--requirement|--constraint)[\s=]*([^\s#]+)", _read_text(path, MAX_MANIFEST_BYTES) or "", re.M
        ):
            included = Path(os.path.normpath(path.parent / m.group(1).strip("\"'")))
            if included not in found and included.is_relative_to(root) and included.is_file():
                found[included] = None
                queue.append(included)
    return list(found)


def _workspace_members(manifests: dict[Path, dict[str, Any]], pnpm: list[Path]) -> set[Path]:
    """The directories npm, Yarn, Bun or pnpm workspaces cover."""
    workspaces: list[tuple[Path, Any]] = [(path.parent, _dict(_yaml(path)).get("packages")) for path in pnpm]
    for directory, data in manifests.items():
        declared = data.get("workspaces")
        workspaces.append((directory, declared.get("packages") if isinstance(declared, dict) else declared))
    members: set[Path] = set()
    for root, globs in workspaces:
        if not isinstance(globs, list):
            continue
        members.add(root)
        wanted: list[re.Pattern[str]] = []
        unwanted: list[re.Pattern[str]] = []
        for glob in (str(g) for g in globs):
            parts = glob.lstrip("!").removeprefix("./").strip("/").split("/")
            pattern = "/".join(".*" if p == "**" else re.escape(p).replace(r"\*", "[^/]*") for p in parts)
            (unwanted if glob.startswith("!") else wanted).append(re.compile(pattern))
        for directory in manifests:
            if directory != root and directory.is_relative_to(root):
                name = directory.relative_to(root).as_posix()
                if any(p.fullmatch(name) for p in wanted) and not any(p.fullmatch(name) for p in unwanted):
                    members.add(directory)
    return members


def _tables(value: Any) -> list[dict[str, Any]]:
    return [t for t in value if isinstance(t, dict)] if isinstance(value, list) else []


def _home() -> Path:
    return Path(os.path.expanduser("~"))


def _expand(value: str) -> str:
    """``${NAME}`` from the environment. One that is not set stays, and is then no known registry."""
    return re.sub(r"\$\{(\w+)\??(?::?-[^}]*)?\}", lambda m: os.environ.get(m.group(1), m.group(0)), value)


def _npmrc(path: Path) -> dict[str, str]:
    found = {}
    for line in (_read_text(path, MAX_MANIFEST_BYTES) or "").splitlines():
        if m := re.match(r"^\s*(?:(@[^:\s]+):)?registry\s*=\s*(.+?)\s*$", line):
            found[(m.group(1) or "").lower()] = _expand(m.group(2).strip("\"'"))
    return found


def _go_settings() -> tuple[list[str], list[str]]:
    """``GOPRIVATE`` patterns and ``GOPROXY`` URLs, from the environment or ``go env -w``."""
    home = _home()
    stored: dict[str, str] = {}
    goenv = os.environ.get("GOENV", "")
    default = (home / ".config" / "go" / "env", home / "Library" / "Application Support" / "go" / "env")
    for path in (Path(goenv),) if goenv else default:
        for line in (_read_text(path, MAX_MANIFEST_BYTES) or "").splitlines():
            name, _, value = line.partition("=")
            stored[name.strip()] = value.strip()

    def values(name: str) -> Iterator[str]:
        return (v for v in re.split(r"[,|\s]+", os.environ.get(name) or stored.get(name, "")) if v)

    private = [p for name in ("GOPRIVATE", "GONOPROXY", "GONOSUMDB") for p in values(name)]
    return [p for p in private if p != "none"], list(values("GOPROXY"))


def _go_match(pattern: str, module: str) -> bool:
    """Go's own rule: each path element of the pattern matches that of the module; the rest may follow."""
    wanted, parts = pattern.strip("/").split("/"), module.split("/")
    return len(parts) >= len(wanted) and all(
        fnmatch.fnmatchcase(p.lower(), w.lower()) for p, w in zip(parts, wanted, strict=False)
    )


def _conan_remotes() -> list[str]:
    home = Path(os.environ.get("CONAN_HOME") or _home() / ".conan2")
    remotes = _dict(_json(home / "remotes.json")).get("remotes")
    entries = [r for r in remotes if isinstance(r, dict)] if isinstance(remotes, list) else []
    return [r["url"] for r in entries if isinstance(r.get("url"), str) and not r.get("disabled")]


# ------------------------------------------------------------------ helpers


def _version(value: str | None) -> str | None:
    return value.lstrip("vV") if value else None


def _unset(url: str) -> str | None:
    """The variable of ``${env.MAVEN_MIRROR}/releases`` when nothing here says what it is, so that it can be named as a mirror."""
    m = re.match(r"\$\{(?:env\.)?([\w.-]{1,120})\}", url)
    return m[1] if m else None


def _host_path(url: str) -> tuple[str, str]:
    """Lower-case host and path of a registry, without the scheme or credentials. A port of its own is kept."""
    url = unquote(url.strip())
    if "://" not in url:
        url = f"https:{url}" if url.startswith("//") else f"https://{url}"
    try:
        parts = urlsplit(url)
        host, path = (parts.hostname or "").lower(), parts.path.rstrip("/").lower()
    except ValueError:
        return "", ""
    try:
        return host if parts.port in (None, 80, 443) else f"{host}:{parts.port}", path
    except ValueError:  # "git@github.com:acme/x", which is a path
        return host, path


def _xml(path: Path) -> Any:
    text = _read_text(path, MAX_MANIFEST_BYTES)
    if text is None:
        return None
    from lxml import etree

    parser = etree.XMLParser(
        resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False, remove_comments=True, remove_pis=True
    )
    try:
        return etree.fromstring(text.encode(), parser)
    except (etree.XMLSyntaxError, ValueError):
        return None


@cache
def _known_java_packages() -> frozenset[str]:
    """Names of Java packages that are on Maven Central or in Google's repository.

    ``scripts/public_maven_names.py`` writes the list. It has only names a public repository lists.
    """
    data = resources.files("sbombox_core").joinpath("data/maven-public.txt.gz").read_bytes()
    lines = (line.split(" ") for line in gzip.decompress(data).decode().splitlines())
    return frozenset(f"{group}:{name}" for group, *names in lines for name in names)


#: A version as publishers write them. ``1.2.3-acme`` can say who patched a package, so it is not sent.
_PLAIN_VERSION = re.compile(
    r"(?i)[vr]?\d+(?:[.+_-]?\d+)*(?:(?:[.+_-]|(?<=\d))(?:final|release|ga|jre|jdk|java|android|alpha|beta|rc|cr|m|sp|b|build|ea|preview|pre|"
    r"dev|incubating|redhat|public|empty-to-avoid-conflict-with-guava|scala|spark|hadoop|kotlin|ksp|jakarta|jakartaee|native|mt|stable|"
    r"hotfix|patch|update|milestone|lts|legacy|rev|security|ce|osgi|eap|snapshot|[a-z])(?![a-z])(?:[.+_-]?\d+)*)*"
)


def is_known_java_package(group: str | None, name: str, version: str | None) -> bool:
    """Whether everyone knows of the package, so that asking Maven Central about it gives nothing away."""
    return f"{group}:{name}" in _known_java_packages() and (not version or _PLAIN_VERSION.fullmatch(version) is not None)


#: Hosts that exist for examples only (RFC 2606): nothing can be installed from there.
_NOWHERE = re.compile(r"(?i)^\w+://(?:[\w.-]+\.)?(?:example\.(?:com|net|org)|example|invalid)(?=[:/]|$)")


def _filled_url(url: str, node: Any, path: Path) -> str:
    """``url`` with the properties of its profile, its POM and the POMs above that one filled in."""
    for _ in range(5):
        if "${" not in url:
            break
        given = {name: _property(name, node, path) for name in set(re.findall(r"\$\{([^${}]+)\}", url))}
        url = substitute(r"\$\{([^${}]+)\}", lambda m, given=given: m[0] if given[m[1]] is None else given[m[1]], url)  # type: ignore[misc]
    return url


def _property(name: str, node: Any, path: Path) -> str | None:
    if name.startswith("env."):
        return os.environ.get(name[4:])
    for _ in range(8):
        while node is not None:
            for item in node.iterfind(f"{{*}}properties/{{*}}{name}") if re.fullmatch(r"[\w.-]+", name) else ():
                return (item.text or "").strip()
            root, node = node, node.getparent()
        parent = root.find("{*}parent")
        if parent is None:
            return None
        relative = _child(parent, "relativePath") or "../pom.xml"
        path = path.parent / relative
        path = path / "pom.xml" if path.is_dir() else path
        if (node := _xml(path) if path.is_file() else None) is None:
            return None
    return None


def _local(node: Any) -> str:
    return "" if node is None else str(node.tag).rpartition("}")[2]


def _child(node: Any, tag: str) -> str | None:
    text = node.findtext(f"{{*}}{tag}") if node is not None else None
    return text.strip() if text and text.strip() else None
