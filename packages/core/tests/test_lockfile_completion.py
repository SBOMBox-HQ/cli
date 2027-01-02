"""Completing non-Python SBOMs from lockfiles, manifests and registries."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest
from sbombox_core import load
from sbombox_core.generate import detect_ecosystem, generate_with_report, missing_lockfiles
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.lockfiles import manifest_root, read_lockfiles
from sbombox_core.serialize import serialize_sbom

A = "1dbb4f5e5e039a434faf52cc0960255bf9f3ea3c430f76580e2a558720388cfc"
B = "f4f9a87fee23c22eefaf172b939a1dea0651e743561c1ef9bb1ab4805e6f790f"
SHA512 = bytes(range(64))
SHA512_B64 = base64.b64encode(SHA512).decode()
H1_UUID = "ywSCbqSQHnduLWywHgjXP0S74PhY8QLCIuyOGPVub/0="
H1_GOMOD = "TFVYx0SV4dTdh2P1p0uEHjrxOwwaM3ZWtoQ0uzA+Nqw="
#: A mix.lock entry with an optional dependency (entries are one line each).
JASON = (
    f'  "jason": {{:hex, :jason, "1.4.1", "{B}", [:mix], '
    '[{:decimal, "~> 1.0 or ~> 2.0", [hex: :decimal, repo: "hexpm", optional: true]}], '
    f'"hexpm", "{B}"}},'
)


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _sbom(root_name: str, components: list[dict[str, Any]], dependencies: list[dict[str, Any]] | None = None) -> Any:
    """An SBOM shaped like syft's: a path as root, lockfiles as file components."""
    return load(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "metadata": {"component": {"type": "file", "name": root_name, "bom-ref": "root-ref"}},
                "components": components,
                "dependencies": dependencies or [],
            }
        )
    )


def _lib(name: str, version: str, purl: str | None, ref: str | None = None) -> dict[str, Any]:
    item = {"type": "library", "name": name, "version": version, "bom-ref": ref or purl or name}
    if purl:
        item["purl"] = purl
    return item


def _by_name(sbom: Any) -> dict[str, Any]:
    return {c.name: c for c in sbom.components}


def _graph(sbom: Any) -> dict[str, list[str]]:
    return {d.ref: sorted(d.depends_on) for d in sbom.dependencies}


# ------------------------------------------------------------------ detection


@pytest.mark.parametrize(
    ("filename", "ecosystem"),
    [
        ("Package.resolved", "swift"),
        ("Package.swift", "swift"),
        ("pubspec.lock", "pub"),
        ("pubspec.yaml", "pub"),
        ("Podfile.lock", "cocoapods"),
        ("Podfile", "cocoapods"),
        ("mix.lock", "hex"),
        ("mix.exs", "hex"),
        ("rebar.lock", "hex"),
        ("rebar.config", "hex"),
        ("conan.lock", "conan"),
        ("conanfile.txt", "conan"),
        ("conanfile.py", "conan"),
        ("stack.yaml.lock", "haskell"),
        ("cabal.project.freeze", "haskell"),
        ("gradle.lockfile", "maven"),
    ],
)
def test_more_ecosystems_are_detected(tmp_path: Path, filename: str, ecosystem: str) -> None:
    (tmp_path / filename).write_text("")
    assert detect_ecosystem(tmp_path) == [ecosystem]


def test_manifest_without_lockfile_is_reported(tmp_path: Path) -> None:
    _write(tmp_path, {"mix.exs": "", "pubspec.yaml": "name: x\n", "pubspec.lock": "packages: {}\n"})
    assert missing_lockfiles(tmp_path, ["hex", "pub"]) == ["hex"]


# ------------------------------------------------------------------ lockfile readers


def test_cargo_lock_hashes_graph_and_direct(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\n',
            "Cargo.lock": f"""version = 3
[[package]]
name = "demo"
version = "0.1.0"
dependencies = ["serde", "syn 2.0.1"]

[[package]]
name = "serde"
version = "1.0.203"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{A}"
dependencies = ["syn 1.0.9"]

[[package]]
name = "syn"
version = "1.0.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{B}"

[[package]]
name = "syn"
version = "2.0.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "not-a-digest"
""",
        },
    )
    [lock] = read_lockfiles(tmp_path, ["cargo"])
    assert lock.graph and lock.direct == [("serde", None), ("syn", "2.0.1")]
    serde = lock.resolve("serde")
    assert serde is not None and [h.content for h in serde.hashes] == [A]
    assert lock.resolve("syn") is None  # two versions: ambiguous without one
    assert lock.resolve("syn", "1.0.9").hashes[0].content == B
    assert lock.resolve("syn", "2.0.1").hashes == []
    assert lock.resolve("demo").local


def test_nuget_lock_sha512_direct_and_edges(tmp_path: Path) -> None:
    lock_json = {
        "version": 1,
        "dependencies": {
            "net8.0": {
                "Serilog.Sinks.File": {
                    "type": "Direct",
                    "requested": "[5.0.0, )",
                    "resolved": "5.0.0",
                    "contentHash": SHA512_B64,
                    "dependencies": {"Serilog": "2.10.0"},
                },
                "Serilog": {"type": "Transitive", "resolved": "4.0.0", "contentHash": "short=="},
                "MyLib": {"type": "Project"},
            }
        },
    }
    _write(tmp_path, {"src/App/packages.lock.json": json.dumps(lock_json)})
    [lock] = read_lockfiles(tmp_path, ["nuget"])
    sink = lock.resolve("serilog.sinks.file")
    assert sink.hashes[0].alg == "SHA-512" and sink.hashes[0].content == SHA512.hex()
    assert sink.requires == [("Serilog", "4.0.0")]
    assert lock.resolve("Serilog").hashes == []
    assert lock.direct == [("Serilog.Sinks.File", "5.0.0")]
    assert lock.resolve("MyLib") is None


def test_composer_lock_licences_authors_and_platform_requirements(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "composer.json": json.dumps(
                {"name": "acme/demo", "version": "2.0.0", "require": {"php": ">=8.1", "monolog/monolog": "^3"}}
            ),
            "composer.lock": json.dumps(
                {
                    "packages": [
                        {
                            "name": "monolog/monolog",
                            "version": "3.6.0",
                            "dist": {"shasum": "a" * 40},
                            "license": ["MIT"],
                            "authors": [{"name": "Jordi Boggiano"}],
                            "require": {"php": ">=8.1", "ext-json": "*", "psr/log": "^3"},
                        },
                        {"name": "psr/log", "version": "3.0.0", "dist": {"shasum": ""}, "license": ["MIT"]},
                    ]
                }
            ),
        },
    )
    [lock] = read_lockfiles(tmp_path, ["composer"])
    monolog = lock.resolve("monolog/monolog")
    assert (monolog.namespace, monolog.name) == ("monolog", "monolog")
    assert monolog.hashes[0].alg == "SHA-1" and monolog.licenses == ["MIT"] and monolog.authors == ["Jordi Boggiano"]
    assert monolog.requires == [("psr/log", None)]
    assert lock.resolve("psr/log").hashes == []
    assert lock.direct == [("monolog/monolog", None)]
    assert manifest_root(tmp_path, ["composer"]).name == "acme/demo"


def test_gemfile_lock_specs_dependencies_and_checksums(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Gemfile.lock": f"""GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.16.0-x86_64-linux)
      racc (~> 1.4)
    racc (1.8.0)
    sinatra (4.0.0)
      rack (>= 3.0.0)
      racc
    rack (3.0.11)

PLATFORMS
  ruby

DEPENDENCIES
  nokogiri
  sinatra!

CHECKSUMS
  rack (3.0.11) sha256={A}
  nokogiri (1.16.0-x86_64-linux) sha256={B}

BUNDLED WITH
   2.6.2
"""
        },
    )
    [lock] = read_lockfiles(tmp_path, ["gem"])
    assert lock.resolve("nokogiri").version == "1.16.0"
    assert lock.resolve("nokogiri").hashes[0].content == B
    assert lock.resolve("sinatra").requires == [("rack", None), ("racc", None)]
    assert lock.resolve("rack").hashes[0].content == A
    assert lock.direct == [("nokogiri", None), ("sinatra", None)]


def test_go_mod_direct_requirements_and_go_sum_dirhashes(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "go.mod": "module example.com/demo\n\ngo 1.22\n\nrequire github.com/a/b v1.0.0\n"
            "require (\n\tgithub.com/google/uuid v1.6.0\n\tgolang.org/x/text v0.16.0 // indirect\n)\n",
            "go.sum": (
                # Only the go.mod line for a/b: no module hash to take.
                f"github.com/a/b v1.0.0/go.mod h1:{H1_GOMOD}\n"
                f"github.com/google/uuid v1.6.0 h1:{H1_UUID}\n"
                f"github.com/google/uuid v1.6.0/go.mod h1:{H1_GOMOD}\n"
                f"golang.org/x/text v0.15.0 h1:{H1_GOMOD}\n"  # another version
                "golang.org/x/text v0.16.0 h1:not-base64!\n"
            ),
        },
    )
    [lock] = read_lockfiles(tmp_path, ["golang"])
    assert [(p.namespace, p.name) for p in lock.packages] == [
        ("github.com/a", "b"),
        ("github.com/google", "uuid"),
        ("golang.org/x", "text"),
    ]
    a, uuid, text = lock.packages
    # The module's own h1: (Go's dirhash), base64 decoded to hex; never the /go.mod line.
    assert [(h.alg, h.content) for h in uuid.hashes] == [("SHA-256", base64.b64decode(H1_UUID).hex())]
    assert uuid.properties == {"sbombox:hash:source": "go.sum h1 (dirhash)"}
    assert a.hashes == [] and a.properties == {}
    assert text.hashes == []
    assert lock.direct == [("github.com/a/b", "v1.0.0"), ("github.com/google/uuid", "v1.6.0")]
    assert manifest_root(tmp_path, ["golang"]).name == "example.com/demo"


def test_pubspec_lock_hashes_and_direct(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "pubspec.yaml": "name: demo\nversion: 1.0.0\n",
            "pubspec.lock": f"""packages:
  http:
    dependency: "direct main"
    description: {{name: http, sha256: "{A}", url: "https://pub.dev"}}
    source: hosted
    version: "1.2.1"
  lints:
    dependency: "direct dev"
    description: {{name: lints, sha256: "{B}", url: "https://pub.dev"}}
    source: hosted
    version: "4.0.0"
""",
        },
    )
    [lock] = read_lockfiles(tmp_path, ["pub"])
    assert lock.resolve("http").hashes[0].content == A
    assert lock.direct == [("http", "1.2.1")]
    root = manifest_root(tmp_path, ["pub"])
    assert (root.name, root.version) == ("demo", "1.0.0")


def test_podfile_lock_subspecs_and_dependencies(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Podfile.lock": """PODS:
  - Alamofire (5.9.1)
  - Firebase/Core (10.0.0):
    - FirebaseAnalytics (= 10.0.0)
  - Firebase/Crash (10.0.0)
  - FirebaseAnalytics (10.0.0)

DEPENDENCIES:
  - Alamofire (~> 5.9)
  - Firebase/Core

SPEC CHECKSUMS:
  Alamofire: b8f5d267b9f96439d06c8e316fd1c92dc9677d27
"""
        },
    )
    [lock] = read_lockfiles(tmp_path, ["cocoapods"])
    assert [p.name for p in lock.packages] == ["Alamofire", "Firebase", "FirebaseAnalytics"]
    assert lock.resolve("Firebase").requires == [("FirebaseAnalytics", None)]
    # The checksum is the podspec's, not the pod's sources.
    assert all(not p.hashes for p in lock.packages)
    assert lock.direct == [("Alamofire", None), ("Firebase", None)]


def test_mix_lock_outer_checksum_and_dependencies(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "mix.exs": 'def project, do: [app: :demo, version: "1.0.0", deps: deps()]\n',
            "mix.lock": f"""%{{
  "decimal": {{:hex, :decimal, "2.1.1", "{B}", [:mix], [], "hexpm", "{A}"}},
{JASON}
  "local": {{:git, "https://example.test/local.git", "abc", []}},
}}
""",
        },
    )
    [lock] = read_lockfiles(tmp_path, ["hex"])
    assert [(p.name, p.origins) for p in lock.packages] == [
        ("decimal", ["hexpm"]),
        ("jason", ["hexpm"]),
        ("local", ["elsewhere"]),
    ]
    assert lock.resolve("decimal").hashes[0].content == A
    assert lock.resolve("jason").requires == [("decimal", None)]
    assert manifest_root(tmp_path, ["hex"]).name == "demo"


def test_rebar_lock_levels_and_outer_hash(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "rebar.lock": f"""{{"1.2.0",
[{{<<"cowboy">>,{{pkg,<<"cowboy">>,<<"2.12.0">>}},0}},
 {{<<"cowlib">>,{{pkg,<<"cowlib">>,<<"2.13.0">>}},1}}]}}.
[
{{pkg_hash,[
 {{<<"cowboy">>, <<"{B.upper()}">>}}]}},
{{pkg_hash_ext,[
 {{<<"cowboy">>, <<"{A.upper()}">>}}]}}
].
"""
        },
    )
    [lock] = read_lockfiles(tmp_path, ["hex"])
    assert lock.resolve("cowboy").hashes[0].content == A
    assert lock.resolve("cowlib").hashes == []
    assert lock.direct == [("cowboy", "2.12.0")]


@pytest.mark.parametrize(
    "resolved",
    [
        {
            "pins": [
                {
                    "identity": "swift-nio",
                    "location": "git@github.com:apple/swift-nio.git",
                    "state": {"revision": "a" * 40, "version": "2.65.0"},
                }
            ],
            "version": 2,
        },
        {
            "object": {
                "pins": [
                    {
                        "package": "swift-nio",
                        "repositoryURL": "https://github.com/apple/swift-nio.git",
                        "state": {"revision": "a" * 40, "version": "2.65.0"},
                    }
                ]
            },
            "version": 1,
        },
    ],
)
def test_package_resolved_both_formats(tmp_path: Path, resolved: dict) -> None:
    _write(
        tmp_path,
        {
            "Package.resolved": json.dumps(resolved),
            "Package.swift": 'let package = Package(name: "Demo", dependencies: '
            '[.package(url: "https://github.com/apple/swift-nio.git", from: "2.0.0")])\n',
        },
    )
    [lock] = read_lockfiles(tmp_path, ["swift"])
    [nio] = lock.packages
    assert (nio.namespace, nio.name, nio.version, nio.hashes) == ("github.com/apple", "swift-nio", "2.65.0", [])
    assert lock.direct == [("github.com/apple/swift-nio", None)]
    assert manifest_root(tmp_path, ["swift"]).name == "Demo"


def test_conan_lock_and_conanfile_requires(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "conan.lock": json.dumps(
                {
                    "version": "0.5",
                    "requires": [
                        "zlib/1.3.1#594e519ae499312b29433b7dd8a97ff0%1715000000.0",
                        "fmt/10.2.1@acme/stable#abc",
                    ],
                }
            ),
            "conanfile.txt": "[requires]\nfmt/10.2.1  # formatting\n\n[generators]\nCMakeDeps\n",
        },
    )
    [lock] = read_lockfiles(tmp_path, ["conan"])
    assert [(p.name, p.version, p.hashes) for p in lock.packages] == [("zlib", "1.3.1", []), ("fmt", "10.2.1", [])]
    assert lock.direct == [("fmt", "10.2.1")]


def test_gradle_lockfile_and_verification_metadata(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "gradle.lockfile": "# comment\ncom.google.guava:guava:33.2.1-jre=compileClasspath,runtimeClasspath\n"
            "com.google.guava:failureaccess:1.0.2=runtimeClasspath\nempty=annotationProcessor\n",
            "build.gradle": "dependencies { implementation 'com.google.guava:guava:33.2.1-jre' }\n",
            "settings.gradle": "rootProject.name = 'demo'\n",
            "gradle.properties": "version=2.1.0\ngroup=com.acme\n",
            "gradle/verification-metadata.xml": f"""<?xml version="1.0"?>
<verification-metadata xmlns="https://schema.gradle.org/dependency-verification">
  <components>
    <component group="com.google.guava" name="guava" version="33.2.1-jre">
      <artifact name="guava-33.2.1-jre.pom"><sha256 value="{B}"/></artifact>
      <artifact name="guava-33.2.1-jre.jar"><sha256 value="{A}"/></artifact>
    </component>
  </components>
</verification-metadata>
""",
        },
    )
    [lock] = read_lockfiles(tmp_path, ["maven"])
    guava = lock.resolve("com.google.guava:guava")
    assert guava.hashes[0].alg == "SHA-256" and guava.hashes[0].content == A
    assert lock.resolve("com.google.guava:failureaccess").hashes == []
    assert lock.direct == [("com.google.guava:guava", "33.2.1-jre")]
    root = manifest_root(tmp_path, ["maven"])
    assert (root.name, root.version, root.group) == ("demo", "2.1.0", "com.acme")


def test_entities_in_xml_are_not_expanded(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "pom.xml": '<?xml version="1.0"?><!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
            "<project><artifactId>&x;</artifactId><version>1.0</version></project>"
        },
    )
    root = manifest_root(tmp_path, ["maven"])
    assert root is None or "root:" not in root.name


def test_symlinked_lockfile_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "real.lock").write_text(
        f'[[package]]\nname = "x"\nversion = "1.0.0"\nchecksum = "{A}"\nsource = "registry+x"\n'
    )
    (tmp_path / "Cargo.lock").symlink_to(tmp_path / "real.lock")
    assert read_lockfiles(tmp_path, ["cargo"]) == []


# ------------------------------------------------------------------ completion


def _cargo_project(tmp_path: Path) -> Path:
    return _write(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\nlicense = "MIT"\n',
            "Cargo.lock": f"""version = 3
[[package]]
name = "demo"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "itoa"
version = "1.0.11"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{A}"

[[package]]
name = "serde"
version = "1.0.203"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{B}"
dependencies = ["itoa"]
""",
        },
    )


def _cargo_syft_sbom(tmp_path: Path) -> Any:
    return _sbom(
        str(tmp_path),
        [
            _lib("demo", "0.1.0", None, "demo-ref"),
            _lib("itoa", "1.0.11", "pkg:cargo/itoa@1.0.11"),
            _lib("serde", "1.0.203", "pkg:cargo/serde@1.0.203"),
            {
                "type": "file",
                "name": "/Cargo.lock",
                "bom-ref": "lock-ref",
                "hashes": [{"alg": "SHA-256", "content": A}],
            },
        ],
        [{"ref": "demo-ref", "dependsOn": ["pkg:cargo/itoa@1.0.11", "pkg:cargo/serde@1.0.203"]}],
    )


def test_syft_cargo_sbom_gets_a_named_root_hashes_and_graph(tmp_path: Path) -> None:
    root = _cargo_project(tmp_path)
    sbom = _cargo_syft_sbom(tmp_path)
    details = complete_sbom(sbom, root, ["cargo"])

    meta = sbom.metadata.component
    assert (meta.name, meta.version, meta.type.value, meta.bom_ref) == ("demo", "0.1.0", "application", "root-ref")
    assert str(tmp_path) not in serialize_sbom(sbom, "cyclonedx-1.6")
    assert set(_by_name(sbom)) == {"itoa", "serde"}
    assert details.dropped_files == 1 and details.root == "demo 0.1.0 (from Cargo.toml)"
    assert _by_name(sbom)["serde"].hashes[0].content == B
    graph = _graph(sbom)
    assert graph["root-ref"] == ["pkg:cargo/itoa@1.0.11", "pkg:cargo/serde@1.0.203"]
    assert graph["pkg:cargo/serde@1.0.203"] == ["pkg:cargo/itoa@1.0.11"]
    assert graph["pkg:cargo/itoa@1.0.11"] == []  # a leaf is declared
    assert "lock-ref" not in graph and "demo-ref" not in graph
    assert (details.packages, details.with_hash, details.from_lockfile) == (2, 2, 2)


def test_root_without_a_manifest_is_the_directory_name(tmp_path: Path) -> None:
    project = tmp_path / "my-service"
    project.mkdir()
    sbom = _sbom(str(project), [_lib("x", "1.0.0", "pkg:cargo/x@1.0.0")])
    complete_sbom(sbom, project, ["generic"])
    assert sbom.metadata.component.name == "my-service"
    assert str(tmp_path) not in serialize_sbom(sbom, "cyclonedx-1.6")


def test_named_root_is_kept_and_its_version_completed(tmp_path: Path) -> None:
    _write(tmp_path, {"pubspec.yaml": "name: demo\nversion: 1.2.0\n"})
    sbom = load(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "metadata": {"component": {"type": "application", "name": "demo", "bom-ref": "r"}},
                "components": [],
            }
        )
    )
    complete_sbom(sbom, tmp_path, ["pub"])
    assert (sbom.metadata.component.name, sbom.metadata.component.version) == ("demo", "1.2.0")


def test_a_dependency_named_like_the_project_in_another_ecosystem_is_kept(tmp_path: Path) -> None:
    _write(tmp_path, {"pubspec.yaml": "name: http\nversion: 1.0.0\n"})
    sbom = _sbom(str(tmp_path), [_lib("http", "1.0.0", "pkg:npm/http@1.0.0")])
    complete_sbom(sbom, tmp_path, ["pub"])
    assert [c.name for c in sbom.components] == ["http"]


def test_duplicate_purls_are_merged_and_the_graph_follows(tmp_path: Path) -> None:
    sbom = _sbom(
        str(tmp_path),
        [
            _lib("fmt", "10.2.1", "pkg:conan/fmt@10.2.1", "a"),
            _lib("fmt", "10.2.1", "pkg:conan/fmt@10.2.1", "b"),
        ],
        [{"ref": "root-ref", "dependsOn": ["b"]}, {"ref": "b", "dependsOn": []}],
    )
    details = complete_sbom(sbom, tmp_path, ["conan"])
    assert [c.bom_ref for c in sbom.components] == ["a"] and details.merged_duplicates == 1
    assert _graph(sbom) == {"root-ref": ["a"], "a": []}


def test_a_package_names_every_file_it_was_found_in(tmp_path: Path) -> None:
    def found(ref: str, path: str) -> dict:
        purl = "pkg:github/actions/checkout@v4"
        return _lib("actions/checkout", "v4", purl, ref) | {"properties": [{"name": "syft:location:0:path", "value": path}]}

    sbom = _sbom(str(tmp_path), [found("a", "/.github/workflows/ci.yml"), found("b", "/action.yml")])
    complete_sbom(sbom, tmp_path, ["github"])
    (component,) = sbom.components
    assert component.scope is None
    assert [v for k, v in sorted(component.properties.items()) if k.startswith("syft:location")] == ["/.github/workflows/ci.yml", "/action.yml"]


def test_lockfile_never_fills_a_different_version(tmp_path: Path) -> None:
    root = _cargo_project(tmp_path)
    sbom = _sbom(str(tmp_path), [_lib("serde", "1.0.999", "pkg:cargo/serde@1.0.999")])
    complete_sbom(sbom, root, ["cargo"])
    assert sbom.components[0].hashes == []


def test_composer_licences_and_authors_from_the_lockfile(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "composer.json": json.dumps({"name": "acme/demo", "require": {"monolog/monolog": "^3"}}),
            "composer.lock": json.dumps(
                {
                    "packages": [
                        {
                            "name": "monolog/monolog",
                            "version": "3.6.0",
                            "license": ["MIT", "Apache-2.0"],
                            "authors": [{"name": "Jordi Boggiano"}],
                            "require": {"psr/log": "^3"},
                        },
                        {"name": "psr/log", "version": "3.0.0", "license": ["proprietary"]},
                    ]
                }
            ),
        },
    )
    sbom = _sbom(
        str(tmp_path),
        [
            _lib("monolog/monolog", "3.6.0", "pkg:composer/monolog/monolog@3.6.0"),
            _lib("psr/log", "3.0.0", "pkg:composer/psr/log@3.0.0"),
        ],
    )
    complete_sbom(sbom, tmp_path, ["composer"])
    doc = json.loads(serialize_sbom(sbom, "cyclonedx-1.6"))
    monolog, psr = doc["components"]
    assert monolog["licenses"] == [{"expression": "MIT AND Apache-2.0"}]
    assert monolog["supplier"] == {"name": "Jordi Boggiano"} and monolog["author"] == "Jordi Boggiano"
    assert {"name": "sbombox:supplier:source", "value": "lockfile"} in monolog["properties"]
    assert psr["licenses"] == [{"license": {"name": "proprietary"}}]
    assert doc["metadata"]["component"]["name"] == "acme/demo"
    graph = {d["ref"]: d.get("dependsOn", []) for d in doc["dependencies"]}
    assert graph["root-ref"] == ["pkg:composer/monolog/monolog@3.6.0"]
    assert graph["pkg:composer/monolog/monolog@3.6.0"] == ["pkg:composer/psr/log@3.0.0"]


def test_root_edges_without_direct_list_are_what_nothing_else_requires(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "mix.lock": f"""%{{
  "decimal": {{:hex, :decimal, "2.1.1", "{B}", [:mix], [], "hexpm", "{A}"}},
  "jason": {{:hex, :jason, "1.4.1", "{B}", [:mix], [{{:decimal, "~> 2.0", [hex: :decimal]}}], "hexpm", "{B}"}},
}}
"""
        },
    )
    sbom = _sbom(
        str(tmp_path),
        [_lib("decimal", "2.1.1", "pkg:hex/decimal@2.1.1"), _lib("jason", "1.4.1", "pkg:hex/jason@1.4.1")],
    )
    complete_sbom(sbom, tmp_path, ["hex"])
    assert _graph(sbom)["root-ref"] == ["pkg:hex/jason@1.4.1"]
    assert _graph(sbom)["pkg:hex/jason@1.4.1"] == ["pkg:hex/decimal@2.1.1"]


def test_lockfile_without_a_graph_adds_only_root_edges(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "go.mod": "module example.com/demo\nrequire (\n\tgithub.com/a/b v1.0.0\n"
            "\tgithub.com/c/d v1.0.0 // indirect\n)\n"
        },
    )
    sbom = _sbom(
        str(tmp_path),
        [
            _lib("github.com/a/b", "v1.0.0", "pkg:golang/github.com/a/b@v1.0.0"),
            _lib("github.com/c/d", "v1.0.0", "pkg:golang/github.com/c/d@v1.0.0"),
        ],
    )
    complete_sbom(sbom, tmp_path, ["golang"])
    # Unknown edges are not declared as leaves.
    assert _graph(sbom) == {"root-ref": ["pkg:golang/github.com/a/b@v1.0.0"]}


# ------------------------------------------------------------------ registries


def _registry(routes: dict[str, Any], seen: list[str] | None = None) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if seen is not None:
            seen.append(url)
        for prefix, body in routes.items():
            if url.startswith(prefix):
                if isinstance(body, int):
                    return httpx.Response(body)
                if isinstance(body, str):
                    return httpx.Response(200, text=body)
                return httpx.Response(200, json=body)
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_registries_fill_licence_supplier_author_and_hash(tmp_path: Path) -> None:
    sbom = _sbom(
        str(tmp_path),
        [
            _lib("rack", "3.0.11", "pkg:gem/rack@3.0.11"),
            _lib("serde", "1.0.203", "pkg:cargo/serde@1.0.203"),
            _lib("guava", "33.2.1-jre", "pkg:maven/com.google.guava/guava@33.2.1-jre"),
            _lib("Serilog", "4.0.0", "pkg:nuget/Serilog@4.0.0"),
            _lib("http", "1.2.1", "pkg:pub/http@1.2.1?hosted_url=pub.dev"),
            _lib("github.com/google/uuid", "v1.6.0", "pkg:golang/github.com/google/uuid@v1.6.0"),
        ],
    )
    client = _registry(
        {
            "https://api.deps.dev/v3/systems/rubygems/packages/rack/": {"licenses": ["MIT"]},
            "https://rubygems.org/api/v2/rubygems/rack/versions/3.0.11.json": {"authors": "Leah Neukirchen", "sha": A},
            "https://api.deps.dev/v3/systems/cargo/packages/serde/": {
                "licenses": ["Apache-2.0 OR MIT"],
                "links": [{"label": "SOURCE_REPO", "url": "https://github.com/serde-rs/serde"}],
            },
            "https://api.deps.dev/v3/systems/maven/packages/com.google.guava%3Aguava/": {
                "licenses": ["Apache-2.0"],
                "links": [{"label": "SOURCE_REPO", "url": "https://github.com/google/guava"}],
            },
            "https://repo1.maven.org/maven2/com/google/guava/guava/33.2.1-jre/guava-33.2.1-jre.pom": "<project/>",
            "https://repo1.maven.org/maven2/com/google/guava/guava/33.2.1-jre/guava-33.2.1-jre.jar.sha1": "b" * 40
            + "  guava.jar\n",
            "https://api.deps.dev/v3/systems/nuget/packages/Serilog/": {"licenses": ["Apache-2.0"]},
            "https://api.nuget.org/v3-flatcontainer/serilog/4.0.0/serilog.nuspec": '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata>'
            "<authors>Serilog Contributors</authors></metadata></package>",
            "https://pub.dev/api/packages/http/score": {"tags": ["publisher:dart.dev", "license:bsd-3-clause"]},
            "https://api.deps.dev/v3/systems/go/packages/github.com%2Fgoogle%2Fuuid/": {"licenses": ["BSD-3-Clause"]},
        }
    )
    details = complete_sbom(sbom, tmp_path, ["generic"], registry=True, client=client)
    c = _by_name(sbom)
    assert (c["rack"].licenses[0].expression, c["rack"].supplier.name, c["rack"].hashes[0].content) == (
        "MIT",
        "Leah Neukirchen",
        A,
    )
    assert c["serde"].licenses[0].expression == "Apache-2.0 OR MIT"
    assert (c["serde"].supplier.name, c["serde"].supplier.url) == ("serde-rs", ["https://github.com/serde-rs"])
    assert c["guava"].supplier.name == "google" and c["guava"].hashes[0].alg == "SHA-1"
    assert c["Serilog"].supplier.name == "Serilog Contributors" and c["Serilog"].author == "Serilog Contributors"
    assert c["http"].licenses[0].expression == "BSD-3-Clause" and c["http"].publisher == "dart.dev"
    assert c["github.com/google/uuid"].supplier.name == "google"
    assert details.from_registry == 6 and details.registry_error is None
    assert {name: c[name].properties["sbombox:supplier:source"] for name in c} == {
        "rack": "registry",
        "serde": "repository-owner",
        "guava": "repository-owner",
        "Serilog": "registry",
        "http": "registry",
        "github.com/google/uuid": "repository-owner",
    }
    assert (details.with_supplier, details.inferred_supplier) == (6, 3)


def test_module_path_and_home_page_suppliers_are_marked_as_inferred(tmp_path: Path) -> None:
    sbom = _sbom(
        str(tmp_path),
        [
            _lib("k8s.io/api", "v0.31.0", "pkg:golang/k8s.io/api@v0.31.0"),
            _lib("zlib", "1.3.1", "pkg:conan/zlib@1.3.1"),
        ],
    )
    recipes = "https://raw.githubusercontent.com/conan-io/conan-center-index/master/recipes/zlib/"
    client = _registry(
        {
            recipes + "config.yml": 'versions:\n  "1.3.1":\n    folder: all\n',
            recipes + "all/conanfile.py": 'class Zlib:\n    license = "Zlib"\n    homepage = "https://zlib.net"\n',
        }
    )
    details = complete_sbom(sbom, tmp_path, ["golang", "conan"], registry=True, client=client)
    c = _by_name(sbom)
    assert (c["k8s.io/api"].supplier.name, c["zlib"].supplier.name) == ("k8s.io", "zlib.net")
    assert c["k8s.io/api"].properties["sbombox:supplier:source"] == "module-path"
    assert c["zlib"].properties["sbombox:supplier:source"] == "homepage"
    assert (details.with_supplier, details.inferred_supplier) == (2, 2)


def test_npm_author_and_maintainer_usernames_are_told_apart(tmp_path: Path) -> None:
    sbom = _sbom(
        str(tmp_path),
        [_lib("lodash", "4.17.21", "pkg:npm/lodash@4.17.21"), _lib("ms", "2.1.3", "pkg:npm/ms@2.1.3")],
    )
    client = _registry(
        {
            "https://registry.npmjs.org/lodash/": {
                "author": {"name": "John-David Dalton"},
                "maintainers": [{"name": "jdalton"}],
            },
            "https://registry.npmjs.org/ms/": {"maintainers": [{"name": "leo"}, {"name": "rauchg"}]},
        }
    )
    details = complete_sbom(sbom, tmp_path, ["npm"], registry=True, client=client)
    c = _by_name(sbom)
    assert (c["lodash"].supplier.name, c["ms"].supplier.name) == ("John-David Dalton", "leo, rauchg")
    assert c["lodash"].properties["sbombox:supplier:source"] == "registry"
    assert c["ms"].properties["sbombox:supplier:source"] == "registry-maintainers"
    assert details.inferred_supplier == 0  # the registry does name these accounts


def test_a_supplier_already_in_the_sbom_is_neither_changed_nor_labelled(tmp_path: Path) -> None:
    lib = {**_lib("serde", "1.0.203", "pkg:cargo/serde@1.0.203"), "supplier": {"name": "Acme"}}
    client = _registry(
        {
            "https://api.deps.dev/v3/systems/cargo/": {
                "licenses": ["MIT"],
                "links": [{"label": "SOURCE_REPO", "url": "https://github.com/serde-rs/serde"}],
            }
        }
    )
    sbom = _sbom(str(tmp_path), [lib])
    details = complete_sbom(sbom, tmp_path, ["cargo"], registry=True, client=client)
    [serde] = sbom.components
    assert serde.licenses and serde.supplier.name == "Acme" and serde.supplier.url == []
    assert "sbombox:supplier:source" not in serde.properties and details.inferred_supplier == 0


def test_inferred_suppliers_are_marked_in_both_output_formats(tmp_path: Path) -> None:
    sbom = _sbom(str(tmp_path), [_lib("k8s.io/api", "v0.31.0", "pkg:golang/k8s.io/api@v0.31.0")])
    complete_sbom(sbom, tmp_path, ["golang"], registry=True, client=_registry({}))
    [cdx] = json.loads(serialize_sbom(sbom, "cyclonedx-1.6"))["components"]
    assert {"name": "sbombox:supplier:source", "value": "module-path"} in cdx["properties"]
    packages = json.loads(serialize_sbom(sbom, "spdx-2.3"))["packages"]
    [spdx] = [p for p in packages if p["name"] == "k8s.io/api"]
    assert spdx["supplier"] == "Organization: k8s.io"
    assert spdx["comment"] == "Supplier inferred from the host in the module path."
    sbom.components[0].properties["sbombox:supplier:source"] = "registry"
    assert "comment" not in json.dumps(json.loads(serialize_sbom(sbom, "spdx-2.3"))["packages"])


def test_registry_names_are_escaped(tmp_path: Path) -> None:
    seen: list[str] = []
    sbom = _sbom(str(tmp_path), [_lib("evil", "1.0.0", "pkg:npm/%40acme/a%2F..%3Fx@1.0.0")])
    complete_sbom(sbom, tmp_path, ["npm"], registry=True, client=_registry({}, seen))
    assert seen and all("/../" not in u and "?x" not in u for u in seen)


def test_private_and_unversioned_packages_are_not_looked_up(tmp_path: Path) -> None:
    seen: list[str] = []
    sbom = _sbom(
        str(tmp_path),
        [
            _lib("a", "1.0.0", "pkg:maven/acme/a@1.0.0?repository_url=https://repo.acme.test"),
            _lib("b", "1.0.0", "pkg:pub/b@1.0.0?hosted_url=https://pub.acme.test"),
            {"type": "library", "name": "c", "purl": "pkg:cargo/c", "bom-ref": "c"},
        ],
    )
    complete_sbom(sbom, tmp_path, ["maven"], registry=True, client=_registry({}, seen))
    assert seen == []


def test_without_a_network_each_host_is_tried_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sbombox_core.enrich.client.HOST_LIMITS", {"hex.pm": 1, "api.deps.dev": 1})
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        raise httpx.ConnectError("offline")

    sbom = _sbom(str(tmp_path), [_lib(f"g{i}", "1.0.0", f"pkg:gem/g{i}@1.0.0") for i in range(5)])
    details = complete_sbom(
        sbom, tmp_path, ["gem"], registry=True, client=httpx.Client(transport=httpx.MockTransport(handler))
    )
    assert len(calls) == 2 and details.registry_error and "offline" in details.registry_error
    assert details.unreachable == []


def test_one_silent_registry_does_not_cost_the_others_their_answers(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "hex.pm":
            raise httpx.ConnectTimeout("slow")
        if request.url.host == "rubygems.org":
            return httpx.Response(200, json={"licenses": ["MIT"], "authors": "Someone"})
        return httpx.Response(404)

    sbom = _sbom(str(tmp_path), [_lib("p", "1.0.0", "pkg:hex/p@1.0.0"), _lib("g", "1.0.0", "pkg:gem/g@1.0.0")])
    details = complete_sbom(
        sbom, tmp_path, ["hex", "gem"], registry=True, client=httpx.Client(transport=httpx.MockTransport(handler))
    )
    assert [bool(c.licenses) for c in sbom.components] == [False, True]
    assert (details.registry_error, details.unreachable) == (None, ["hex.pm"])


def test_a_host_that_keeps_refusing_is_left_and_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sbombox_core.enrich.client.HOST_LIMITS", {"hex.pm": 1})
    monkeypatch.setattr("sbombox_core.enrich.client.BACKOFF", 0.001)
    seen: list[str] = []
    sbom = _sbom(str(tmp_path), [_lib(f"p{i}", "1.0.0", f"pkg:hex/p{i}@1.0.0") for i in range(4)])
    details = complete_sbom(sbom, tmp_path, ["hex"], registry=True, client=_registry({"https://hex.pm/": 429}, seen))
    assert len(seen) == 3 and details.throttled == ["hex.pm"] and details.slowed == []


def test_facts_from_one_host_survive_another_refusing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sbombox_core.enrich.client.BACKOFF", 0.001)
    sbom = _sbom(str(tmp_path), [_lib("rack", "3.0.11", "pkg:gem/rack@3.0.11")])
    client = _registry(
        {"https://api.deps.dev/v3/systems/rubygems/packages/rack/": {"licenses": ["MIT"]}, "https://rubygems.org/": 429}
    )
    details = complete_sbom(sbom, tmp_path, ["gem"], registry=True, client=client)
    assert sbom.components[0].licenses[0].expression == "MIT" and details.throttled == ["rubygems.org"]


@pytest.mark.parametrize(
    ("npm", "deps_dev", "licence", "asked"),
    [
        ({"license": "MIT"}, ["ISC"], "MIT", 1),
        ({"license": "(MIT OR CC0-1.0)"}, ["ISC"], "MIT OR CC0-1.0", 1),
        ({"license": {"type": "MIT"}}, ["ISC"], "MIT", 1),
        ({"licenses": [{"type": "MIT", "url": "x"}]}, ["non-standard"], "MIT", 1),
        ({"license": "Apache 2.0"}, ["Apache-2.0"], "Apache-2.0", 2),
        ({"licenses": [{"type": "MIT"}, {"type": "Apache2"}]}, ["MIT"], "MIT", 2),
        ({"licenses": [{"type": "MIT"}, {"type": "ISC"}]}, ["MIT"], "MIT OR ISC", 1),
        ({"license": "NONE"}, ["MIT"], "MIT", 2),
        ({}, ["MIT"], "MIT", 2),
        ({"license": "SEE LICENSE IN x"}, ["non-standard"], "SEE LICENSE IN x", 2),
        (404, ["MIT"], "MIT", 2),
    ],
)
def test_npm_is_asked_first_and_deps_dev_only_for_what_is_missing(
    tmp_path: Path, npm: Any, deps_dev: list[str], licence: str, asked: int
) -> None:
    seen: list[str] = []
    lib = {**_lib("a", "1.0.0", "pkg:npm/a@1.0.0"), "supplier": {"name": "Acme"}}
    sbom = _sbom(str(tmp_path), [lib])
    client = _registry(
        {"https://registry.npmjs.org/a/1.0.0": npm, "https://api.deps.dev/v3/systems/npm/": {"licenses": deps_dev}},
        seen,
    )
    complete_sbom(sbom, tmp_path, ["npm"], registry=True, client=client)
    [choice] = sbom.components[0].licenses
    assert (choice.expression or choice.license.name) == licence
    assert len(seen) == asked and seen[0].startswith("https://registry.npmjs.org/")


def test_npm_without_author_or_maintainers_takes_the_repository_owner(tmp_path: Path) -> None:
    sbom = _sbom(str(tmp_path), [_lib("a", "1.0.0", "pkg:npm/a@1.0.0")])
    link = {"label": "SOURCE_REPO", "url": "https://github.com/acme/a"}
    client = _registry(
        {
            "https://registry.npmjs.org/a/1.0.0": {"license": "MIT"},
            "https://api.deps.dev/v3/systems/npm/": {"licenses": ["ISC"], "links": [link]},
        }
    )
    complete_sbom(sbom, tmp_path, ["npm"], registry=True, client=client)
    [a] = sbom.components
    assert (a.supplier.name, a.licenses[0].expression) == ("acme", "MIT")
    assert a.properties["sbombox:supplier:source"] == "repository-owner"


def test_without_registry_nothing_is_fetched(tmp_path: Path) -> None:
    sbom = _sbom(str(tmp_path), [_lib("rack", "3.0.11", "pkg:gem/rack@3.0.11")])
    with patch("httpx.Client", side_effect=AssertionError("no client")):
        complete_sbom(sbom, tmp_path, ["gem"])


# ------------------------------------------------------------------ generate


def _run_syft(body: dict[str, Any]) -> Any:
    def run(cmd, **kwargs):
        Path(cmd[cmd.index("--file") + 1]).write_text(json.dumps(body))
        return MagicMock(returncode=0, stdout=b"")

    return run


def test_unrecognised_project_is_scanned_by_a_universal_generator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SBOMBOX_GENERATOR", raising=False)
    body = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "file", "name": str(tmp_path)}},
        "components": [_lib("rack", "3.0.11", "pkg:gem/rack@3.0.11")],
    }
    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=_run_syft(body)),
        patch(
            "sbombox_core.generate._resolve_command", side_effect=lambda c, *_: "/usr/bin/syft" if c == "syft" else None
        ),
    ):
        result = generate_with_report(tmp_path, "auto")
    assert result.generator == "syft" and result.ecosystems == ["gem"] and result.missing_lockfiles == []
    assert result.sbom.metadata.component.name == tmp_path.name


def test_unrecognised_project_without_packages_fails_clearly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SBOMBOX_GENERATOR", raising=False)
    body = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": []}
    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=_run_syft(body)),
        patch(
            "sbombox_core.generate._resolve_command", side_effect=lambda c, *_: "/usr/bin/syft" if c == "syft" else None
        ),
        pytest.raises(RuntimeError, match=r"Cannot tell what .* syft found no packages.*no_dependencies: true"),
    ):
        generate_with_report(tmp_path, "auto")


def test_python_packages_are_left_to_the_python_step(tmp_path: Path) -> None:
    sbom = _sbom(
        str(tmp_path),
        [
            _lib("httpx", "0.28.1", "pkg:pypi/httpx@0.28.1"),
            _lib("sbombox-core", "0.1.3", None),
            _lib("left-pad", "1.3.0", "pkg:npm/left-pad@1.3.0"),
        ],
    )
    assert complete_sbom(sbom, tmp_path, ["pypi", "npm"]).packages == 1


def test_go_sum_dirhash_reaches_the_component_with_its_source(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "go.mod": "module example.com/demo\nrequire github.com/google/uuid v1.6.0\n",
            "go.sum": f"github.com/google/uuid v1.6.0 h1:{H1_UUID}\n"
            f"github.com/google/uuid v1.6.0/go.mod h1:{H1_GOMOD}\n",
        },
    )
    sbom = _sbom(str(tmp_path), [_lib("github.com/google/uuid", "v1.6.0", "pkg:golang/github.com/google/uuid@v1.6.0")])
    complete_sbom(sbom, tmp_path, ["golang"])
    doc = json.loads(serialize_sbom(sbom, "cyclonedx-1.6"))
    [uuid] = doc["components"]
    digest = uuid["hashes"][0]["content"]
    assert uuid["hashes"] == [{"alg": "SHA-256", "content": digest}] and len(digest) == 64
    assert digest == "cb04826ea4901e776e2d6cb01e08d73f44bbe0f858f102c222ec8e18f56e6ffd"
    assert {"name": "sbombox:hash:source", "value": "go.sum h1 (dirhash)"} in uuid["properties"]
