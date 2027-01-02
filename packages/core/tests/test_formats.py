"""One small sample of every format in ``FORMATS``, and what must be read from it."""

from __future__ import annotations

import json
import time
from collections.abc import Iterable
from pathlib import Path

import pytest
from sbombox_core.generate.formats import FORMATS, read_formats, read_project
from sbombox_core.util.cpes import known_cpe
from sbombox_core.generate.formats.cms import wordpress
from sbombox_core.generate.formats.copied import vendored

A = "a" * 40
D = "d" * 64
DIGEST = f"sha256:{D}"
GH = "pkg:github/acme/tool"

#: Pattern in FORMATS -> (file to write, its text, the purls that must be found, other files beside it).
SAMPLES: dict[str, tuple[str, str, set[str], dict[str, str]]] = {}


def sample(pattern: str, text: str, *listed: str, purls: Iterable[str] = (), name: str | None = None, **beside: str) -> None:
    others = {key.replace("__", "."): value for key, value in beside.items()}
    SAMPLES[pattern] = (name or pattern.replace("*", "x"), text, {*listed, *purls}, others)


def same(patterns: str, text: str, *purls: str, **beside: str) -> None:
    for pattern in patterns.split():
        sample(pattern, text, *purls, **beside)


# Languages
same("Manifest.toml Manifest-v*.toml JuliaManifest*.toml",
     'julia_version = "1.11.0"\nmanifest_format = "2.0"\n[[deps.HTTP]]\nuuid = "u-1"\nversion = "1.10.0"\n',
     "pkg:julia/HTTP@1.10.0?uuid=u-1")  # fmt: skip
sample("renv.lock", json.dumps({"R": {"Version": "4.4.0"}, "Packages": {"cli": {
    "Package": "cli", "Version": "3.6.1", "Source": "Repository", "Repository": "CRAN"}}}), "pkg:cran/cli@3.6.1")  # fmt: skip
sample("packrat.lock", "PackratFormat: 1.4\nRVersion: 4.0.0\n\nPackage: cli\nSource: CRAN\nVersion: 3.6.1\n", "pkg:cran/cli@3.6.1")
sample("DESCRIPTION", "Package: mine\nVersion: 1.0\nImports: cli (>= 3.0), rlang\n", "pkg:cran/cli", "pkg:cran/rlang")
sample("cpanfile.snapshot", "# carton snapshot format: version 1.0\nDISTRIBUTIONS\n  Moose-2.2011\n    pathname: E/ET/ETHER/Moose-2.2011.tar.gz\n"
       "    provides:\n      Moose 2.2011\n    requirements:\n      perl 5.008\n", "pkg:cpan/ETHER/Moose@2.2011")  # fmt: skip
sample("luarocks.lock", 'return {\n   dependencies = {\n      ["lua-cjson"] = "2.1.0-1",\n   }\n}\n', "pkg:luarocks/lua-cjson@2.1.0-1")
sample("*.rockspec", 'package = "mine"\nversion = "1-1"\ndependencies = {\n  "lua >= 5.1",\n  "lpeg == 1.0.2",\n}\n', "pkg:luarocks/lpeg@1.0.2")
sample("stack.yaml.lock", f"packages:\n- completed:\n    hackage: aeson-2.1.0.0@{DIGEST},123\n    pantry-tree:\n      sha256: {D}\n      size: 1\n"
       "  original:\n    hackage: aeson-2.1.0.0\nsnapshots: []\n", "pkg:hackage/aeson@2.1.0.0")  # fmt: skip
sample("cabal.project.freeze", "active-repositories: hackage.haskell.org:merge\nconstraints: any.aeson ==2.1.0.0,\n             any.text ==2.0\n",
       "pkg:hackage/aeson@2.1.0.0", "pkg:hackage/text@2.0")  # fmt: skip
sample("*.cabal", "name: mine\nversion: 1\nlibrary\n  build-depends: base >=4, aeson ^>=2.1\n", "pkg:hackage/aeson")
same("*.opam.locked *.opam.*.locked", 'opam-version: "2.0"\ndepends: [\n  "cohttp" {= "5.0.0"}\n]\n', "pkg:opam/cohttp@5.0.0")
sample("*.opam", 'opam-version: "2.0"\ndepends: [\n  "ocaml" {>= "4.08"}\n  "cohttp" {>= "5.0.0"}\n]\n', "pkg:opam/cohttp")
sample("shard.lock", "version: 2.0\nshards:\n  kemal:\n    git: https://github.com/kemalcr/kemal.git\n    version: 1.4.0\n", "pkg:github/kemalcr/kemal@v1.4.0")
sample("nimble.lock", json.dumps({"version": 2, "packages": {"chronos": {"version": "4.0.0", "vcsRevision": A, "downloadMethod": "git",
       "url": "https://github.com/status-im/nim-chronos", "dependencies": []}}}), f"pkg:github/status-im/nim-chronos@{A}")  # fmt: skip
sample("hmm.json", json.dumps({"dependencies": [{"name": "lime", "type": "haxelib", "version": "8.0.0"}]}), "pkg:generic/lime@8.0.0")
sample("haxelib.json", json.dumps({"name": "mine", "version": "1.0.0", "dependencies": {"lime": "8.0.0"}}), "pkg:generic/lime@8.0.0")
sample("lake-manifest.json", json.dumps({"version": "1.1.0", "packages": [{"type": "git", "name": "batteries", "rev": A,
       "url": "https://github.com/leanprover-community/batteries"}]}), f"pkg:github/leanprover-community/batteries@{A}")  # fmt: skip
sample("fpm.toml", 'name = "mine"\n[dependencies]\ntool = { git = "https://github.com/acme/tool", tag = "v1.2.0" }\n', f"{GH}@v1.2.0")
sample("alire.toml", 'name = "mine"\nversion = "1.0.0"\n[[depends-on]]\ngnatcoll = "=25.0.0"\n', "pkg:generic/gnatcoll@25.0.0")
sample("v.mod", "Module {\n\tname: 'mine'\n\tversion: '0.1'\n\tdependencies: ['acme.tool']\n}\n", "pkg:generic/acme/tool")
sample("META6.json", json.dumps({"name": "Mine", "version": "1", "depends": ["JSON::Fast:ver<0.19>"]}), "pkg:generic/JSON::Fast@0.19")
sample("manifest.toml", 'packages = [\n  { name = "gleam_json", version = "1.0.0", build_tools = ["gleam"], requirements = [], source = "hex" },\n]\n[requirements]\ngleam_json = { version = "1" }\n',
       "pkg:hex/gleam_json@1.0.0")  # fmt: skip
sample("elm.json", json.dumps({"type": "application", "dependencies": {"direct": {"elm/core": "1.0.5"}, "indirect": {}}}), "pkg:github/elm/core@1.0.5")
sample("build.zig.zon", f'.{{\n  .name = "mine",\n  .dependencies = .{{\n    .tool = .{{\n      .url = "https://github.com/acme/tool/archive/{A}.tar.gz",\n'
       '      .hash = "1220ab",\n    },\n  },\n}\n', f"{GH}@{A}")  # fmt: skip
sample("deno.lock", json.dumps({"version": "4", "npm": {"chalk@5.3.0": {"integrity": ""}}}), "pkg:npm/chalk@5.3.0")
sample("bower.json", json.dumps({"name": "mine", "dependencies": {"jquery": "3.4.0"}}), "pkg:bower/jquery@3.4.0")
same("pylock.toml pylock.*.toml", 'lock-version = "1.0"\n[[packages]]\nname = "attrs"\nversion = "25.1.0"\n', "pkg:pypi/attrs@25.1.0")
CONDA = "https://conda.anaconda.org/conda-forge/linux-64/zlib-1.3.1-h4ab18f5_1.conda"
same("conda-lock.yml *.conda-lock.yml", "version: 1\npackage:\n- name: zlib\n  version: 1.3.1\n  manager: conda\n  platform: linux-64\n"
     f"  url: {CONDA}\n  hash:\n    sha256: {D}\n", "pkg:conda/zlib@1.3.1?build=h4ab18f5_1&channel=conda-forge&subdir=linux-64")  # fmt: skip
sample("pixi.lock", "version: 6\nenvironments:\n  default:\n    channels:\n    - url: https://conda.anaconda.org/conda-forge/\n    packages:\n"
       f"      linux-64:\n      - conda: {CONDA}\npackages:\n- conda: {CONDA}\n  sha256: {D}\n",
       "pkg:conda/zlib@1.3.1?build=h4ab18f5_1&channel=conda-forge&subdir=linux-64")  # fmt: skip
same("*conda*.lock conda-*.txt *linux-64*.lock", f"# platform: linux-64\n@EXPLICIT\n{CONDA}#abc\n",
     "pkg:conda/zlib@1.3.1?build=h4ab18f5_1&channel=conda-forge&subdir=linux-64")  # fmt: skip
same("environment.yml environment.yaml", "name: mine\nchannels: [conda-forge]\ndependencies:\n- zlib=1.3.1\n- pip:\n  - attrs==25.1.0\n",
     "pkg:conda/zlib@1.3.1?channel=conda-forge", "pkg:pypi/attrs@25.1.0")  # fmt: skip
sample("paket.lock", "NUGET\n  remote: https://api.nuget.org/v3/index.json\n    Newtonsoft.Json (13.0.3)\n", "pkg:nuget/Newtonsoft.Json@13.0.3")
sample("Cartfile.resolved", 'github "acme/tool" "v1.2.0"\n', f"{GH}@v1.2.0")
sample("wally.lock", 'registry = "test"\n[[package]]\nname = "roblox/roact"\nversion = "1.4.0"\ndependencies = []\n',
       "pkg:generic/roblox/roact@1.4.0?download_url=https://api.wally.run/v1/package-contents/roblox/roact/1.4.0")  # fmt: skip
sample("buf.lock", f"version: v2\ndeps:\n- name: buf.build/googleapis/googleapis\n  commit: {'b' * 32}\n",
       f"pkg:generic/buf.build/googleapis/googleapis@{'b' * 32}?download_url=https://buf.build/googleapis/googleapis/archive/{'b' * 32}.zip")  # fmt: skip
sample("soldeer.lock", '[[dependencies]]\nname = "tool"\nversion = "1.2.0"\nurl = "https://soldeer.example/tool-1.2.0.zip"\n'
       f'checksum = "{D}"\n', "pkg:generic/tool@1.2.0?download_url=https://soldeer.example/tool-1.2.0.zip")  # fmt: skip
sample("packages-lock.json", json.dumps({"dependencies": {"com.unity.mathematics": {"version": "1.3.1", "depth": 0, "source": "registry",
       "url": "https://packages.unity.com"}}}), "pkg:generic/com.unity.mathematics@1.3.1")  # fmt: skip
same("*Cargo.Bazel*.lock *.Cargo.lock", '[[package]]\nname = "serde"\nversion = "1.0.1"\n'
     f'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{D}"\n', "pkg:cargo/serde@1.0.1")  # fmt: skip
sample("Scarb.lock", '[[package]]\nname = "mine"\nversion = "1.0.0"\ndependencies = ["snforge_std"]\n[[package]]\nname = "snforge_std"\nversion = "0.64.0"\n'
       f'source = "registry+https://scarbs.xyz/"\nchecksum = "{DIGEST}"\n',
       "pkg:generic/snforge_std@0.64.0?download_url=https://scarbs.xyz/api/v1/dl/snforge_std/0.64.0")  # fmt: skip
sample("Scarb.toml", f'[package]\nname = "mine"\n[dependencies]\nstarknet = "2.4"\ntool = {{ git = "https://github.com/acme/tool", rev = "{A}" }}\n', f"{GH}@{A}")
same("Move.toml Move.lock", f'[dependencies]\nTool = {{ git = "https://github.com/acme/tool.git", subdir = "x", rev = "{A}" }}\n', f"{GH}@{A}")
sample(".meteor/versions", "accounts-base@3.5.0\n", "pkg:generic/accounts-base@3.5.0?repository_url=https://packages.meteor.com")

# Builds
sample("MODULE.bazel", 'module(name = "mine")\nbazel_dep(name = "abseil-cpp", version = "20250814.1")\n', "pkg:bazel/abseil-cpp@20250814.1")
same("WORKSPACE WORKSPACE.bazel deps.bzl *_deps.bzl *repositories.bzl *_dependencies.bzl",
     'http_archive(\n    name = "tool",\n    urls = ["https://github.com/acme/tool/archive/v1.2.0.tar.gz"],\n)\n', f"{GH}@v1.2.0")  # fmt: skip
sample("*_install.json", json.dumps({"version": "2", "artifacts": {"com.google.guava:guava": {"version": "33.0.0-jre", "shasums": {"jar": D}}}}),
       "pkg:maven/com.google.guava/guava@33.0.0-jre")  # fmt: skip
same("flake.lock devenv.lock", json.dumps({"root": "root", "version": 7, "nodes": {"root": {"inputs": {"tool": "tool"}}, "tool": {
     "locked": {"type": "github", "owner": "acme", "repo": "tool", "rev": A}}}}), f"{GH}@{A}")  # fmt: skip
sample("sources.json", json.dumps({"tool": {"owner": "acme", "repo": "tool", "rev": A}}), f"{GH}@{A}")
sample("*.wrap", name="subprojects/tool.wrap", text="[wrap-file]\ndirectory = tool-1.2.0\nsource_url = https://github.com/acme/tool/archive/v1.2.0.tar.gz\nsource_filename = tool.tar.gz\n"
       f"source_hash = {D}\n", purls=[f"{GH}@v1.2.0"])  # fmt: skip
sample("meson.build", "project('mine', 'c')\nz = dependency('zlib', version: '>=1.2')\n", "pkg:generic/zlib")
sample("configure.ac", "AC_INIT([mine],[1])\nPKG_CHECK_MODULES([Z], [zlib >= 1.2])\n", "pkg:generic/zlib")
sample("xmake.lua", 'add_requires("zlib 1.3.1")\n', "pkg:generic/zlib@1.3.1")
sample("platformio.ini", "[env:x]\nplatform = espressif32@6.4.0\nlib_deps =\n  https://github.com/acme/tool#v1.2.0\n", f"{GH}@v1.2.0")
sample("dependencies.lock", f"dependencies:\n  espressif/mdns:\n    component_hash: {D}\n    source:\n      type: service\n    version: 1.2.0\nversion: 1.0.0\n",
       "pkg:generic/espressif/mdns@1.2.0")  # fmt: skip
sample("west.yml", f"manifest:\n  remotes:\n  - name: acme\n    url-base: https://github.com/acme\n  projects:\n  - name: tool\n    remote: acme\n    revision: {A}\n",
       f"{GH}@{A}")  # fmt: skip
sample("spack.lock", json.dumps({"_meta": {"lockfile-version": 5}, "roots": [], "concrete_specs": {"h1": {"name": "zlib", "version": "1.3.1"}}}),
       "pkg:generic/zlib@1.3.1")  # fmt: skip
sample("DEPS", f"vars = {{'g': 'https://github.com/acme', 'on': False}}\ndeps = {{\n  'src/tool': Var('g') + '/tool.git@' + '{A}',\n"
       f"  'src/off': {{'url': Var('g') + '/off.git@{A}', 'condition': 'on'}},\n}}\n", f"{GH}@{A}")  # fmt: skip
FLATPAK = {"id": "org.acme.Tool", "modules": [{"name": "zlib", "sources": [
    {"type": "archive", "url": "https://zlib.net/zlib-1.3.1.tar.gz", "sha256": D}]}]}  # fmt: skip
for pattern, name in (("*.*.*.json", "org.acme.Tool.json"), ("*.*.*.yml", "org.acme.Tool.yml"), ("*.*.*.yaml", "org.acme.Tool.yaml")):
    sample(pattern, json.dumps(FLATPAK), "pkg:generic/zlib@1.3.1?download_url=https://zlib.net/zlib-1.3.1.tar.gz", name=name)
sample("snapcraft.yaml", "name: mine\nparts:\n  tool:\n    plugin: nil\n    source: https://github.com/acme/tool.git\n    source-tag: v1.2.0\n", f"{GH}@v1.2.0")
sample("jsonnetfile.lock.json", json.dumps({"version": 1, "dependencies": [{"source": {"git": {"remote": "https://github.com/acme/tool.git",
       "subdir": ""}}, "version": A}]}), f"{GH}@{A}")  # fmt: skip
sample("module.cue", name="cue.mod/module.cue", text='module: "acme.com/mine@v0"\nlanguage: version: "v0.9.0"\ndeps: {\n\t"acme.com/tool@v1": {\n\t\tv: "v1.2.0"\n\t}\n}\n', purls=["pkg:generic/acme.com/tool@1.2.0"])

# Delivery
same("Dockerfile Containerfile Dockerfile.* *.Dockerfile", "FROM golang:1.22 AS build\nFROM ghcr.io/acme/base:1.2\nCOPY --from=build /x /x\n",
     "pkg:docker/golang@1.22", "pkg:docker/acme/base@1.2?repository_url=ghcr.io")  # fmt: skip
same("docker-compose*.yml docker-compose*.yaml compose*.yml compose*.yaml", "services:\n  db:\n    image: postgres:16\n", "pkg:docker/postgres@16")
same("kustomization.yaml kustomization.yml Kustomization", "images:\n- name: app\n  newName: acme/app\n  newTag: v1\nresources:\n"
     "- https://github.com/acme/tool//deploy?ref=v1.2.0\nhelmCharts:\n- name: redis\n  version: 19.0.0\n  repo: https://charts.example/r\n",
     "pkg:docker/acme/app@v1", f"{GH}@v1.2.0", "pkg:helm/redis@19.0.0?repository_url=https://charts.example/r")  # fmt: skip
sample("Chart.yaml", "name: mine\nversion: 1.0.0\ndependencies:\n- name: redis\n  version: 19.x\n  repository: https://charts.example/r\n",
       "pkg:helm/redis@19.0.1?repository_url=https://charts.example/r",
       Chart__lock="dependencies:\n- name: redis\n  repository: https://charts.example/r\n  version: 19.0.1\n")  # fmt: skip
sample("requirements.yaml", "dependencies:\n- name: redis\n  version: 19.0.0\n  repository: https://charts.example/r\n",
       "pkg:helm/redis@19.0.0?repository_url=https://charts.example/r")  # fmt: skip
sample("helmfile.lock", "version: v0\ndependencies:\n- name: redis\n  repository: https://charts.example/r\n  version: 19.0.0\n",
       "pkg:helm/redis@19.0.0?repository_url=https://charts.example/r")  # fmt: skip
same("helmfile.yaml helmfile.yml", "repositories:\n- name: r\n  url: https://charts.example/r\nreleases:\n- name: cache\n  chart: r/redis\n  version: 19.0.0\n"
     "- name: own\n  chart: ./own\n", "pkg:helm/redis@19.0.0?repository_url=https://charts.example/r")  # fmt: skip
sample(".terraform.lock.hcl", 'provider "registry.terraform.io/hashicorp/aws" {\n  version = "5.1.0"\n}\n',
       "pkg:terraform/registry.terraform.io/hashicorp/aws@5.1.0")  # fmt: skip
sample("*.tf", 'module "net" {\n  source  = "acme/net/aws"\n  version = "1.2.0"\n}\n', "pkg:terraform/registry.terraform.io/acme/net/aws@1.2.0")
sample("*.tofu", 'module "net" {\n  source  = "acme/net/aws"\n  version = "1.2.0"\n}\n', "pkg:terraform/registry.opentofu.org/acme/net/aws@1.2.0")
sample("requirements.yml", "collections:\n- name: community.general\n  version: 8.0.0\n", "pkg:generic/community.general@8.0.0")
sample("galaxy.yml", "namespace: acme\nname: mine\nversion: 1.0.0\ndependencies:\n  community.general: 8.0.0\n", "pkg:generic/community.general@8.0.0")
sample("Puppetfile", "forge 'https://forgeapi.puppet.com'\nmod 'puppetlabs/stdlib', '9.0.0'\n", "pkg:generic/puppetlabs-stdlib@9.0.0")
sample("metadata.json", json.dumps({"name": "acme-mine", "version": "1.0.0", "dependencies": [{"name": "puppetlabs/stdlib", "version_requirement": "9.0.0"}],
       "operatingsystem_support": []}), "pkg:generic/puppetlabs-stdlib@9.0.0")  # fmt: skip
sample("Berksfile.lock", "DEPENDENCIES\n  nginx\n\nGRAPH\n  nginx (12.0.0)\n", "pkg:generic/nginx@12.0.0")
sample("Policyfile.lock.json", json.dumps({"revision_id": "r", "cookbook_locks": {"nginx": {"version": "12.0.0", "origin":
       "https://supermarket.chef.io/api/v1/cookbooks/nginx/versions/12.0.0/download"}}}), "pkg:generic/nginx@12.0.0")  # fmt: skip
sample("plugins.txt", "git:5.2.0\n", "pkg:maven/org.jenkins-ci.plugins/git@5.2.0?type=hpi")
sample("plugins.yaml", "plugins:\n- artifactId: git\n  source:\n    version: 5.2.0\n", "pkg:maven/org.jenkins-ci.plugins/git@5.2.0?type=hpi")
same(".gitlab-ci.yml azure-pipelines.yml bitbucket-pipelines.yml .drone.yml .woodpecker.yml .circleci/config.yml",
     "image: node:20.1.0\n", "pkg:docker/node@20.1.0")  # fmt: skip
STEPS = "    steps:\n    - name: blocked/need-repro:x\n      uses: acme/tool/sub@v1.2.0\n"
sample(".github/workflows/*", f"jobs:\n  a:\n    container: node:20.1.0\n{STEPS}", f"{GH}@v1.2.0", "pkg:docker/node@20.1.0", name=".github/workflows/ci.yml")
same("action.yml action.yaml", f"runs:\n  using: composite\n{STEPS}", f"{GH}@v1.2.0")
sample(".github/actions/*", f"runs:\n  using: composite\n{STEPS}", f"{GH}@v1.2.0", name=".github/actions/a/action.yml")
sample(".github/workflows/actions.lock", f"dependencies:\n  'acme/tool@v1.2.0':\n    ref: v1.2.0\n    commit: 'sha1-{A}'\n", f"{GH}@v1.2.0")
sample(".github/aw/actions-lock.json", json.dumps({"entries": {"x": {"repo": "acme/tool/setup", "version": "v1.2.0", "sha": A}},
       "containers": {"c": {"image": "ghcr.io/acme/app:1", "pinned_image": f"ghcr.io/acme/app:1@{DIGEST}"}}}),
       f"{GH}@v1.2.0", f"pkg:docker/acme/app@{DIGEST}?repository_url=ghcr.io&tag=1")  # fmt: skip

# Development environments
for file, tool in {".nvmrc": "node", ".node-version": "node", ".python-version": "python", ".ruby-version": "ruby", ".java-version": "java",
                   ".go-version": "go", ".swift-version": "swift", ".crystal-version": "crystal", ".php-version": "php",
                   ".bun-version": "bun", ".dvmrc": "deno", ".deno-version": "deno", ".bazelversion": "bazel",
                   ".terraform-version": "terraform", ".opentofu-version": "opentofu"}.items():  # fmt: skip
    sample(file, "v20.1.0\n", f"pkg:generic/{tool}@20.1.0")
sample(".tool-versions", "nodejs 20.1.0 # why\npython system\n", "pkg:generic/node@20.1.0")
MISE = '[tools]\nnode = "20"\n"npm:prettier" = "3.0.0"\n"github:acme/tool" = { version = "v1.2.0" }\n'
same("mise.toml .mise.toml", MISE, "pkg:generic/node@20.1.0", "pkg:npm/prettier@3.0.0", f"{GH}@v1.2.0",
     mise__lock='[[tools.node]]\nversion = "20.1.0"\n')  # fmt: skip
sample(".config/mise.toml", MISE, "pkg:generic/node@20", "pkg:npm/prettier@3.0.0", f"{GH}@v1.2.0")
sample(".sdkmanrc", "java=21.0.2-tem\n", "pkg:generic/java@21.0.2")
sample("rust-toolchain.toml", '[toolchain]\nchannel = "1.80.1"\n', "pkg:generic/rust@1.80.1")
sample("rust-toolchain", "1.80.1\n", "pkg:generic/rust@1.80.1")
sample("global.json", '{\n  // why\n  "sdk": {"version": "8.0.100"},\n  "msbuild-sdks": {"Microsoft.Build.Traversal": "4.1.0"},\n}\n',
       "pkg:generic/dotnet-sdk@8.0.100", "pkg:nuget/Microsoft.Build.Traversal@4.1.0")  # fmt: skip
same("dotnet-tools.json .config/dotnet-tools.json", json.dumps({"version": 1, "tools": {"csharpier": {"version": "0.28.0"}}}), "pkg:nuget/csharpier@0.28.0")
sample(".pre-commit-config.yaml", "repos:\n- repo: local\n  hooks: []\n- repo: https://github.com/acme/tool\n  rev: v1.2.0\n", f"{GH}@v1.2.0")
same(".devcontainer.json .devcontainer/devcontainer.json .devcontainer/*/devcontainer.json",
     '{\n  // why\n  "image": "mcr.microsoft.com/devcontainers/base:1.0",\n  "features": {"ghcr.io/acme/f:1": {}},\n}\n',
     "pkg:docker/devcontainers/base@1.0?repository_url=mcr.microsoft.com", "pkg:docker/acme/f@1?repository_url=ghcr.io")  # fmt: skip
sample("cgmanifest.json", json.dumps({"Registrations": [
    {"Component": {"Type": "git", "git": {"repositoryUrl": "https://github.com/acme/tool", "commitHash": A}}, "license": "MIT"},
    {"component": {"type": "nuget", "nuget": {"name": "Newtonsoft.Json", "version": "13.0.3"}}},
    {"component": {"type": "linux", "linux": {"name": "libc6", "version": "2.36", "distribution": "Debian", "release": "12"}}}]}),
    f"{GH}@{A}", "pkg:nuget/Newtonsoft.Json@13.0.3", "pkg:deb/debian/libc6@2.36?distro=debian-12")  # fmt: skip
sample("spago.lock", json.dumps({"packages": {"prelude": {"type": "registry", "version": "6.0.1", "dependencies": []},
    "tool": {"type": "git", "url": "https://github.com/acme/tool.git", "rev": A, "dependencies": ["prelude"]}}}),
    "pkg:generic/prelude@6.0.1", f"{GH}@{A}")  # fmt: skip
sample("PklProject.deps.json", json.dumps({"schemaVersion": 1, "resolvedDependencies": {"package://pkg.pkl-lang.org/pkl-pantry/pkl.toml@1": {
    "type": "remote", "uri": "projectpackage://pkg.pkl-lang.org/pkl-pantry/pkl.toml@1.0.0", "checksums": {"sha256": D}}}}),
    "pkg:generic/pkl.toml@1.0.0")  # fmt: skip
sample("lock.dune", "(lang package 0.1)\n", "pkg:opam/fmt@0.9.0", name="dune.lock/lock.dune", fmt__pkg="(version 0.9.0)\n(depends ocaml)\n")

# Firmware and C projects, WordPress and Drupal
same("CMakeLists.txt *.cmake", "cmake_minimum_required(VERSION 3.20)\nproject(mine)\nset(NEED 1.2)\nfind_package(CURL 8.0 REQUIRED)\n"
     "pkg_check_modules(DEPS REQUIRED IMPORTED_TARGET libdrm>=${NEED})\nfind_package(Threads)\n", "pkg:generic/curl", "pkg:generic/libdrm")  # fmt: skip
sample("*.mk", "package=expat\n$(package)_version=2.7.3\n$(package)_download_path=https://example.org/R_$(subst .,_,$($(package)_version))/\n"
       f"$(package)_file_name=$(package)-$($(package)_version).tar.gz\n$(package)_sha256_hash={D}\n",
       "pkg:generic/expat@2.7.3?download_url=https://example.org/R_2_7_3/expat-2.7.3.tar.gz")  # fmt: skip
sample("Makefile", "include $(TOPDIR)/rules.mk\nPKG_NAME:=tool\nPKG_VERSION:=1.2.0\nPKG_SOURCE_URL:=https://example.org/tool\n"
       f"PKG_HASH:={D}\nPKG_LICENSE:=MIT\n", "pkg:generic/tool@1.2.0?download_url=https://example.org/tool")  # fmt: skip
sample("*.bb", name="tool_1.2.0.bb", text='LICENSE = "MIT"\nSRC_URI = "git://github.com/acme/tool.git;protocol=https;branch=main"\n'
       f'SRCREV = "{A}"\n', purls=[f"{GH}@{A}"])  # fmt: skip
same("*kas*.yml *kas*.yaml", "header:\n  version: 14\nrepos:\n  mine:\n  tool:\n    url: https://github.com/acme/tool\n"
     f"    commit: {A}\n", f"{GH}@{A}")  # fmt: skip
same("default.xml *manifest*.xml", '<manifest>\n<remote name="gh" fetch="https://github.com/acme"/>\n<default remote="gh" revision="v1.2.0"/>\n'
     '<project name="tool" path="src/tool"/>\n</manifest>\n', f"{GH}@v1.2.0")  # fmt: skip
same("*.info.yml *.info", "name: Token\ntype: module\n# added by drupal.org\nversion: '8.x-1.13'\nproject: 'token'\n", "pkg:composer/drupal/token@1.13")
sample("*.libraries.yml", name="a.libraries.yml", text='jquery:\n  remote: https://github.com/jquery/jquery\n  version: "4.1.0"\n',
       purls=["pkg:npm/jquery@4.1.0"])

# Manifests
sample("package.json", json.dumps({"name": "mine", "dependencies": {"chalk": "5.3.0"}}), "pkg:npm/chalk@5.3.0")
same("deno.json deno.jsonc", '{"imports": {"chalk": "npm:chalk@5.3.0"}}', "pkg:npm/chalk@5.3.0")
same("*requirements*.txt *requirements*.in requirements.lock", "attrs==25.1.0\nsix>=1\n", "pkg:pypi/attrs@25.1.0", "pkg:pypi/six")
sample("pyproject.toml", '[project]\nname = "mine"\ndependencies = ["attrs==25.1.0"]\n', "pkg:pypi/attrs@25.1.0")
sample("Pipfile", '[packages]\nattrs = "==25.1.0"\n', "pkg:pypi/attrs@25.1.0")
sample("setup.py", 'from setuptools import setup\nsetup(name="mine", install_requires=["attrs==25.1.0"])\n', "pkg:pypi/attrs@25.1.0")
sample("setup.cfg", "[metadata]\nname = mine\n[options]\ninstall_requires =\n  attrs==25.1.0\n", "pkg:pypi/attrs@25.1.0")
sample("composer.json", json.dumps({"name": "acme/mine", "require": {"php": ">=8", "twig/twig": "3.8.0"}}), "pkg:composer/twig/twig@3.8.0")
same("Gemfile gems.rb", "source 'https://rubygems.org'\ngem 'rack', '3.0.8'\n", "pkg:gem/rack@3.0.8")
sample("*.gemspec", "Gem::Specification.new do |s|\n  s.name = 'mine'\n  s.add_dependency 'rack', '3.0.8'\nend\n", "pkg:gem/rack@3.0.8")
sample("Cargo.toml", '[package]\nname = "mine"\nversion = "1.0.0"\n[dependencies]\nserde = "=1.0.1"\n', "pkg:cargo/serde@1.0.1")
sample("pubspec.yaml", "name: mine\ndependencies:\n  http: 1.2.0\n", "pkg:pub/http@1.2.0")
sample("mix.exs", 'defmodule Mine do\n  defp deps do\n    [{:plug, "1.15.0"}]\n  end\nend\n', "pkg:hex/plug@1.15.0")
sample("rebar.config", '{deps, [{cowboy, "2.10.0"}]}.\n', "pkg:hex/cowboy@2.10.0")
sample("Package.swift", 'let package = Package(name: "Mine", dependencies: [\n  .package(url: "https://github.com/acme/tool", exact: "1.2.0"),\n])\n',
       "pkg:swift/github.com/acme/tool@1.2.0")  # fmt: skip
sample("Podfile", "target 'Mine' do\n  pod 'AFNetworking', '4.0.1'\nend\n", "pkg:cocoapods/AFNetworking@4.0.1")
sample("*.podspec", "Pod::Spec.new do |s|\n  s.name = 'Mine'\n  s.dependency 'AFNetworking', '4.0.1'\nend\n", "pkg:cocoapods/AFNetworking@4.0.1")
sample("Cartfile", 'github "acme/tool" == 1.2.0\n', f"{GH}@1.2.0")
sample("Project.toml", 'name = "Mine"\n[deps]\nHTTP = "u-1"\n[compat]\nHTTP = "1"\n', "pkg:julia/HTTP?uuid=u-1")
sample("cpanfile", "requires 'Moose', '== 2.2011';\n", "pkg:cpan/Moose@2.2011")
sample("shard.yml", "name: mine\ndependencies:\n  tool:\n    github: acme/tool\n    version: 1.2.0\n", f"{GH}@1.2.0")
sample("*.nimble", 'version = "1"\nrequires "chronos >= 4.0.0"\n', "pkg:generic/chronos")
sample("dub.json", json.dumps({"name": "mine", "dependencies": {"vibe-d": "0.9.7"}}), "pkg:generic/vibe-d@0.9.7")
sample("dub.sdl", 'name "mine"\ndependency "vibe-d" version="0.9.7"\n', "pkg:generic/vibe-d@0.9.7")
sample("dub.selections.json", json.dumps({"fileVersion": 1, "versions": {"vibe-d": "0.9.7"}}), "pkg:generic/vibe-d@0.9.7")
sample("gleam.toml", 'name = "mine"\n[dependencies]\ngleam_json = "1.0.0"\n', "pkg:hex/gleam_json@1.0.0")
sample("wally.toml", '[package]\nname = "acme/mine"\n[dependencies]\nRoact = "roblox/roact@=1.4.0"\n', "pkg:generic/roblox/roact@1.4.0")
sample("package.yaml", "name: mine\ndependencies:\n- aeson == 2.1.0.0\n", "pkg:hackage/aeson@2.1.0.0")
sample("paket.dependencies", "source https://api.nuget.org/v3/index.json\nnuget Newtonsoft.Json 13.0.3\n", "pkg:nuget/Newtonsoft.Json@13.0.3")

# Beside the lockfiles generators read
sample("*.lockfile", "# This is a Gradle generated file for dependency locking.\norg.acme:tool:1.2.0=classpath\norg.acme:off:1.0=testRuntimeClasspath\nempty=\n",
       "pkg:maven/org.acme/tool@1.2.0", name="buildscript-gradle.lockfile")  # fmt: skip
sample("packages.config", '<?xml version="1.0"?>\n<packages><package id="Acme.Tool" version="1.2" targetFramework="native" /></packages>\n', "pkg:nuget/Acme.Tool@1.2.0")
same("Gemfile.lock gems.locked", "GEM\n  remote: https://rubygems.org/\n  specs:\n\nBUNDLED WITH\n   2.5.6\n", "pkg:gem/bundler@2.5.6")
sample("*.whl", "", "pkg:pypi/acme-tool@1.2.0", name="acme_tool-1.2.0-py3-none-any.whl")
sample("*.nupkg", "", "pkg:nuget/Acme.Tool@1.2.0", name="Acme.Tool.1.2.0.nupkg")
sample("*.gem", "", "pkg:gem/acme-tool@1.2.0", name="acme-tool-1.2.0-x86_64-linux.gem")

# Homebrew, and what projects made up for themselves
same("Brewfile *.Brewfile", 'tap "acme/tap"\nbrew "jq"\nbrew "acme/tap/tool"\ncask "firefox"\n', "pkg:brew/jq")
sample("Brewfile.lock.json", json.dumps({"entries": {"brew": {"jq": {"version": "1.7.1"}}}}), "pkg:brew/jq@1.7.1")
sample("deps.yaml", f"puppetlabs-stdlib:\n  version: 8.6.0\n  sha256sum: {D}\n", "pkg:puppet/puppetlabs/stdlib@8.6.0")
OBS = {"dependencies": {"prebuilt": {"version": "2026-10-23", "baseUrl": "https://github.com/obsproject/obs-deps/releases/download", "label": "Pre-Built obs-deps"}},
       "tools": {}}  # fmt: skip
sample("CMakePresets.json", json.dumps({"configurePresets": [{"name": "deps", "vendor": {"obsproject.com/obs-studio": OBS}}]}),
       "pkg:github/obsproject/obs-deps@2026-10-23")  # fmt: skip
sample("buildspec.json", json.dumps(OBS), "pkg:github/obsproject/obs-deps@2026-10-23")
sample("*.ts", f'const TOOL_COMMIT = "{A}"; // 1.2.0\nexport const tool = {{\n  name: "tool",\n  source: () => ({{ kind: "github-archive", repo: "acme/tool", commit: TOOL_COMMIT }}),\n}};\n',
       f"{GH}@{A}", name="scripts/build/deps/tool.ts")  # fmt: skip
sample("*.nuspec", '<package><metadata><id>Mine</id><dependencies><group><dependency id="Newtonsoft.Json" version="[13.0.1,)" /></group></dependencies>'
       "</metadata></package>", "pkg:nuget/Newtonsoft.Json@13.0.1")  # fmt: skip
sample(".gitrepo", f"[subrepo]\n\tremote = https://github.com/acme/tool.git\n\tbranch = main\n\tcommit = {A}\n", f"{GH}@{A}")
sample("stack.yaml", f"resolver: lts-22.0\nextra-deps:\n- aeson-2.1.0.0\n- git: https://github.com/acme/tool\n  commit: {A}\n",
       "pkg:hackage/aeson@2.1.0.0", f"{GH}@{A}")  # fmt: skip
NOTICES = "Notices\n\n---------------------\n\ntool 1.2.0 - MIT\n\nCopyright\n"
sample("*[Tt]hird[Pp]arty[Nn]otice*", NOTICES, "pkg:generic/tool@1.2.0", name="ThirdPartyNotices.txt")
sample("THIRD[-_]PARTY[-_]NOTICE*", NOTICES, "pkg:generic/tool@1.2.0", name="THIRD-PARTY-NOTICES.txt")
sample("third[-_]party[-_]notice*", NOTICES, "pkg:generic/tool@1.2.0", name="third_party_notices.md")

sample("deps.txt", "#name;address;digest\nabseil_cpp;https://github.com/abseil/abseil-cpp/archive/refs/tags/20250814.0.zip;" + "a" * 40 + "\n",
       "pkg:github/abseil/abseil-cpp@20250814.0")
sample("versions.txt", """ARROW_ZSTD_BUILD_VERSION=v1.5.7
ARROW_ZSTD_BUILD_SHA256_CHECKSUM=""" + "b" * 64 + """
DEPENDENCIES=(
  "ARROW_ZSTD_URL zstd-${ARROW_ZSTD_BUILD_VERSION}.tar.gz https://github.com/facebook/zstd/archive/${ARROW_ZSTD_BUILD_VERSION}.tar.gz"
)
""", "pkg:github/facebook/zstd@v1.5.7")
sample("*.version", "## source build\nCURL_VER := 8.15.0\n", "pkg:generic/curl@8.15.0", name="curl.version")
sample("foreign-resources.yaml", """jquery:
  type: file
  version: 3.7.1
  src: https://code.jquery.com/jquery-3.7.1.js
  license: MIT
vue:
  version: 3.5.13
  src: https://registry.npmjs.org/vue/-/vue-3.5.13.tgz
""", "pkg:npm/jquery@3.7.1", "pkg:npm/vue@3.5.13")


def bare(purl: str, expected: set[str]) -> str:
    """The purl, without its qualifiers where the sample does not name them."""
    from urllib.parse import unquote

    return unquote(purl) if any("?" in e for e in expected) else unquote(purl).partition("?")[0]


@pytest.mark.parametrize("pattern", sorted(FORMATS))
def test_a_sample_of_every_format_is_read(pattern: str, tmp_path: Path) -> None:
    assert pattern in SAMPLES, "add a sample of this format"
    name, text, expected, beside = SAMPLES[pattern]
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    for other, content in beside.items():
        (path.parent / other).write_text(content)
    listings = read_formats(tmp_path)
    found = {bare(c.purl or "", expected) for listing in listings for c in listing.components}
    assert expected <= found, found
    assert not [p for p in found if "/mine" in p.lower() or "off" in p.split("/")[-1].split("@")[0] or "need-repro" in p]


def test_libraries_copied_into_a_c_project_are_read_from_their_headers(tmp_path: Path) -> None:
    files = {
        "third_party/zlib/zlib.h": '#define ZLIB_VERSION "1.3.1"\n',
        "third_party/mbedtls/include/mbedtls/build_info.h": '#define MBEDTLS_VERSION_STRING         "3.6.0"\n',
        "src/leveldb/include/leveldb/db.h": "static const int kMajorVersion = 1;\nstatic const int kMinorVersion = 23;\n",
        "deps/boringssl/include/openssl/opensslv.h": '#define OPENSSL_VERSION_TEXT "OpenSSL 1.1.1 (compatible; BoringSSL)"\n',
        "src/stb_image.h": "/* stb_image - v2.28 - public domain image loader\n",
        "vendor/fmt/include/fmt/core.h": "#define FMT_VERSION 100201\n",
        "tests/lz4/lz4.h": "#define LZ4_VERSION_MAJOR 1\n#define LZ4_VERSION_MINOR 9\n#define LZ4_VERSION_RELEASE 4\n",
        "third_party/README.md": f"## tool\n\n- Upstream: https://github.com/acme/tool\n- Version: 1.2 ({A}, 2026)\n- License: MIT\n",
        "third_party/absl/README.chromium": f"Name: Abseil\nURL: https://github.com/abseil/abseil-cpp\nVersion: N/A\nRevision: {A}\nLicense: Apache-2.0\n",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    listing = vendored(tmp_path)
    assert listing is not None
    assert {c.purl for c in listing.components} == {
        "pkg:generic/zlib@1.3.1", "pkg:generic/mbedtls@3.6.0", "pkg:generic/leveldb@1.23", "pkg:generic/stb_image@2.28",
        "pkg:generic/fmt@10.2.1", f"{GH}@{A}", f"pkg:github/abseil/abseil-cpp@{A}",
    }  # fmt: skip
    assert next(c for c in listing.components if c.name == "zlib").cpe == "cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*"


def test_a_librarys_own_repository_does_not_list_the_library(tmp_path: Path) -> None:
    root = tmp_path / "zlib"
    (root / "include" / "curl").mkdir(parents=True)
    (root / "zlib.h").write_text('#define ZLIB_VERSION "1.3.1"\n')
    (root / "include" / "curl" / "curlver.h").write_text('#define LIBCURL_VERSION "8.5.0"\n')
    assert vendored(root) is None


def test_wordpress_plugins_and_themes_are_read_from_their_headers(tmp_path: Path) -> None:
    content = tmp_path / "wp-content"
    for name, text in {
        "plugins/akismet/akismet.php": "<?php\n/*\nPlugin Name: Akismet\nVersion: 5.3\nLicense: GPLv2 or later\n*/\n",
        "plugins/akismet/readme.txt": "Stable tag: 5.3\n",
        "plugins/in-house/in-house.php": "<?php\n/*\n * Plugin Name: In house\n * Version: 2.0\n */\n",
        "themes/shop/style.css": "/*\nTheme Name: Shop\nVersion: 1.1\n*/\n",
    }.items():
        (content / name).parent.mkdir(parents=True, exist_ok=True)
        (content / name).write_text(text)
    listing = wordpress(tmp_path)
    assert listing is not None
    assert {c.purl for c in listing.components} == {
        "pkg:generic/wordpress-plugin/akismet@5.3?download_url=https://downloads.wordpress.org/plugin/akismet.5.3.zip",
        "pkg:generic/wordpress-plugin/in-house@2.0",  # nothing says it is on wordpress.org
        "pkg:generic/wordpress-theme/shop@1.1",
    }


def listed(root: Path, **options: bool) -> dict[str, str | None]:
    return {c.purl or "": c.scope for listing in read_project(root, **options)[0] for c in listing.components}


def test_what_a_dockerfile_installs_at_a_fixed_version(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "ARG HELM=3.16.1\nFROM golang:1.22 AS build\nRUN go install github.com/acme/tool/cmd/tool@v1.2.0\n"
        "FROM python:3.12\nENV NODE_VERSION=20.9.0\n"
        "RUN apt-get update && apt-get install -y curl=8.5.0-2 git \\\n  && pip install --no-cache-dir 'uv==0.5.1' requests\n"
        "RUN npm install -g pnpm@9.1.0 typescript && npm i --registry=https://npm.acme.example/ private-thing@1.0.0\n"
        "RUN curl -L https://nodejs.org/dist/v${NODE_VERSION}/node.tar.gz | tar x\n"
        "RUN V=1.2.0; curl -LO https://github.com/acme/other/releases/download/v$V/other.tar.gz\n"
        "RUN <<EOF\npip install ruff==0.8.0\nEOF\n"
    )
    found = {p: s for p, s in listed(tmp_path).items() if not p.startswith("pkg:docker/")}
    assert found == {
        "pkg:golang/github.com/acme/tool@v1.2.0": "optional",  # only the stage that is thrown away has it
        "pkg:deb/debian/curl@8.5.0-2": "required",
        "pkg:pypi/uv@0.5.1": "required",
        "pkg:pypi/ruff@0.8.0": "required",
        "pkg:npm/pnpm@9.1.0": "required",
        "pkg:npm/private-thing@1.0.0?repository_url=https://npm.acme.example/": "required",
        "pkg:generic/node@20.9.0": "required",
        "pkg:github/acme/other@v1.2.0": "required",
    }


def test_software_definitions_of_omnibus(tmp_path: Path) -> None:
    folder = tmp_path / "config" / "software"
    folder.mkdir(parents=True)
    (folder / "zlib.rb").write_text(
        'name "zlib"\ndefault_version "1.3.1"\nlicense "Zlib"\nsource url: "https://zlib.net/#{name}-#{version}.tar.gz"\n'
    )
    (folder / "own-scripts.rb").write_text('name "own-scripts"\ndefault_version "0.0.1"\n')
    assert list(listed(tmp_path)) == ["pkg:generic/zlib@1.3.1?download_url=https://zlib.net/zlib-1.3.1.tar.gz"]


def test_folders_of_other_peoples_c_code_are_listed_with_or_without_a_version(tmp_path: Path) -> None:
    for name, text in {
        "CMakeLists.txt": "project(mine)\n",
        "third_party/tre/LICENSE": "BSD 2-Clause",
        "third_party/tre/tre.h": "",
        "third_party/fpconv-1.4/LICENSE": "x",
        "third_party/fpconv-1.4/fpconv.c": "",
        "third_party/notes/readme.txt": "no code, no licence",
    }.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    assert set(listed(tmp_path)) == {"pkg:generic/tre", "pkg:generic/fpconv@1.4"}


def test_tests_and_examples_are_read_only_when_asked_for(tmp_path: Path) -> None:
    for folder in ("app", "tests", "examples", "docs"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "requirements.txt").write_text(f"{folder}-tool==1.0\n")
    assert set(listed(tmp_path)) == {"pkg:pypi/app-tool@1.0"}
    assert set(listed(tmp_path, include_tests=True)) == {
        "pkg:pypi/app-tool@1.0", "pkg:pypi/tests-tool@1.0", "pkg:pypi/examples-tool@1.0",
    }  # fmt: skip


def test_programs_get_a_cpe_only_where_programs_are_listed(tmp_path: Path) -> None:
    (tmp_path / ".tool-versions").write_text("nodejs 20.9.0\npython 3.11\n")
    (tmp_path / "Berksfile.lock").write_text("DEPENDENCIES\n  postgresql\n\nGRAPH\n  postgresql (4.0.4)\n")
    components = {c.name: c for listing in read_project(tmp_path)[0] for c in listing.components}
    assert components["node"].cpe == "cpe:2.3:a:nodejs:node.js:20.9.0:*:*:*:*:*:*:*"
    assert components["python"].cpe is None  # "3.11" is the newest of 3.11, not its first release
    assert components["postgresql"].cpe is None  # the cookbook, not the database
    assert known_cpe("vault", "1.2.0") is None  # a repository of this name may be anyone's


def test_bazel_files_are_read_with_their_variables_loops_and_settings(tmp_path: Path) -> None:
    (tmp_path / "WORKSPACE").write_text("")
    (tmp_path / ".requirements").write_text(f"TOOL=1.2.0\nWEB={A} # 0.4.0\n")
    build = tmp_path / "build" / "tool"
    build.mkdir(parents=True)
    (build / "repositories.bzl").write_text(f"""
load("@kong_bindings//:variables.bzl", "KONG_VAR")
PLATFORMS = {{"linux-amd64": "{D}"}}

def tool_repositories():
    version = KONG_VAR["TOOL"]
    maybe(
        http_archive,
        name = "cross_deps_zlib",
        url = "https://zlib.net/zlib-" + "1.2.13" + ".tar.gz",
        sha256 = "{D}",
    )
    http_archive(name = "tool", url = "https://github.com/acme/tool/archive/v" + version + ".tar.gz")
    maybe(git_repository, name = "web", remote = "https://github.com/acme/web", commit = KONG_VAR["WEB"])
    git_or_local_repository(name = "manager", remote = "https://github.com/acme/manager", branch = "nightly")
    for platform, digest in PLATFORMS.items():
        http_file(name = "cli_%s" % platform, url = "https://github.com/acme/cli/releases/download/v2.0.0/cli-%s" % platform, sha256 = digest)
""")
    listings, _ = read_project(tmp_path)
    found = {c.purl: c.version for x in listings for c in x.components}
    assert found["pkg:generic/zlib@1.2.13?download_url=https://zlib.net/zlib-1.2.13.tar.gz"] == "1.2.13"
    assert found[f"{GH}@v1.2.0"] == "1.2.0"
    assert found[f"pkg:github/acme/web@{A}"] == "0.4.0"
    assert found["pkg:github/acme/manager"] is None
    assert found["pkg:github/acme/cli@v2.0.0"] == "2.0.0"


def test_a_list_of_what_bazel_modules_are_for_gives_scope_and_licence(tmp_path: Path) -> None:
    (tmp_path / "MODULE.bazel").write_text('bazel_dep(name = "zlib", version = "1.3.1")\nbazel_dep(name = "testdata", version = "1.0")\n')
    (tmp_path / "bazel").mkdir()
    (tmp_path / "bazel" / "deps.yaml").write_text(
        "zlib:\n  use_category: [dataplane_core]\n  license: Zlib\ntestdata:\n  use_category: [test_only]\n  license: MIT\n")  # fmt: skip
    listings, _ = read_project(tmp_path)
    found = {c.name: (c.scope, c.licenses[0].license.id if c.licenses and c.licenses[0].license else None) for x in listings for c in x.components}
    assert {k: v[0] for k, v in found.items()} == {"zlib": "required", "testdata": "optional"}


def test_what_a_copied_librarys_own_files_say_of_its_version(tmp_path: Path) -> None:
    (tmp_path / "CMakeLists.txt").write_text("project(mine C)\n")
    said = {
        "macro": {"macro.h": '#define MACRO_VERSION "1.2.3"\n'},
        "numbers": {"include/other.h": "#define OTHER_VERSION_MAJOR 2\n#define OTHER_VERSION_MINOR 1\n#define OTHER_VERSION_PATCH 0\n"},
        "readme": {"README.md": "# readme\n\nVersion: v0.8\n", "a.c": ""},
        "changes": {"ChangeLog": "2024-01-02  Someone\n\n\tchanges 4.7.2 release\n", "a.c": ""},
        "commit": {"README": f"Original URL: https://github.com/acme/tool\n\ncommit {A}\n", "a.c": ""},
        "nothing": {"README.md": "Needs zlib, version 1.1.3 or up. Apache License\nVersion 2.0, January 2004\n", "a.c": ""},
    }
    for name, files in said.items():
        for file, text in {"LICENSE": "MIT License", **files}.items():
            path = tmp_path / "deps" / name / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
    listing = vendored(tmp_path)
    assert listing is not None
    found = {c.name: c.version for c in listing.components}
    assert found == {"macro": "1.2.3", "numbers": "2.1.0", "readme": "0.8", "changes": "4.7.2", "commit": A, "nothing": None}


def test_a_part_of_the_project_with_its_own_build_is_not_a_copy(tmp_path: Path) -> None:
    (tmp_path / "CMakeLists.txt").write_text("project(mine C)\n")
    part = tmp_path / "third_party" / "part"
    part.mkdir(parents=True)
    (part / "LICENSE").write_text("MIT License")
    (part / "part.c").write_text("")
    (part / "CMakeLists.txt").write_text("project(part VERSION ${mine_VERSION})\n")
    assert vendored(tmp_path) is None


def test_notices_are_used_only_where_nothing_else_lists_what_is_in_them(tmp_path: Path) -> None:
    (tmp_path / "ThirdPartyNotices.txt").write_text(NOTICES)
    listings, _ = read_project(tmp_path)
    assert [x.fallback for x in listings] == [True]


def test_a_version_the_file_states_goes_before_the_commit_in_the_address(tmp_path: Path) -> None:
    folder = tmp_path / "subprojects"
    folder.mkdir()
    (folder / "scdoc.wrap").write_text("[wrap-file]\ndirectory = scdoc-1.11.4\nsource_url = https://git.example.org/scdoc/archive/1.11.4.tar.gz\n")
    (folder / "lcms2.wrap").write_text("[wrap-file]\nsource_url = https://github.com/mm2/Little-CMS/releases/download/lcms2.20/lcms2-2.20.tar.gz\n")
    (tmp_path / "build.zig.zon").write_text(
        f'.{{ .dependencies = .{{ .z2d = .{{ .url = "https://files.example.org/z2d-{A}.tar.gz", .hash = "z2d-0.13.2-{"x" * 40}" }} }} }}')  # fmt: skip
    listings, _ = read_project(tmp_path)
    assert {c.name: c.version for x in listings for c in x.components} == {"scdoc": "1.11.4", "lcms2": "2.20", "z2d": "0.13.2"}


def test_a_path_that_grows_in_a_dockerfile_does_not_fill_the_memory(tmp_path: Path) -> None:
    lines = "".join(f'ENV PATH="$PATH:/opt/tool{n}:${{PATH}}"\nENV V{n}="$V{n - 1}$V{n - 1}"\n' for n in range(60))
    (tmp_path / "Dockerfile").write_text(f"FROM alpine:3.20\n{lines}RUN echo $PATH $V59\n")
    started = time.monotonic()
    assert [c.name for listing in read_formats(tmp_path) for c in listing.components] == ["alpine"]
    assert time.monotonic() - started < 2
