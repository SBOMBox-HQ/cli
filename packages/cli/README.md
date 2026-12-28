# SBOMBox CLI

Generate, score, check and upload software bills of materials (SBOMs) from the command line. Generating completes the SBOM from public registries unless you pass `--no-enrich`, and `scan` asks OSV; scoring, checking and fixing work offline.

## Install

```sh
curl -fsSL https://sbombox.com/install.sh | sh
```

The installer sets up the CLI and an SBOM generator (syft). If you already have a generator, install the CLI on its own:

```sh
uv tool install sbombox
```

Requires Python 3.12 or newer.

## Quick start

```sh
sbombox generate --dir . --output sbom.json     # make an SBOM for this project
sbombox scan                                    # known vulnerabilities and unsupported versions
sbombox score sbom.json                         # quality score from 0 to 10
sbombox compliance sbom.json --profile ntia     # check against a ruleset
sbombox fix sbom.json                           # repair common defects, into sbom.fixed.json
```

To upload to SBOMBox:

```sh
sbombox login
sbombox push sbom.json
```

To fail a build on the policies and gates you set in SBOMBox (minimum score, banned licenses, known exploited vulnerabilities, compliance), wait for the server's verdict:

```sh
sbombox push sbom.json --fail-on-gate   # exit 1 on fail, 3 if no answer within --wait-timeout (300 s)
```

`--wait` prints the verdict without failing. `SBOMBOX_FAIL_ON_GATE=true` turns it on without changing the command.

In CI, use the [GitHub Action](https://github.com/sbombox-hq/action) or run `sbombox ci` to let pipelines upload with their OIDC identity instead of a stored token. `sbombox check --fail-under 7` makes a quick local or pre-commit gate.

## Commands

| | |
|---|---|
| Set up | `login`, `logout`, `whoami`, `init`, `projects`, `ci` |
| Create and assess | `generate`, `scan`, `check`, `score`, `compliance`, `list`, `fix`, `share` |
| Publish | `push`, `sign`, `verify`, `status` |
| Configure | `mcp`, `upgrade`, `config` |

Run `sbombox <command> --help` for options.

Compliance rulesets: NTIA minimum elements (`ntia-2021`), CISA (`cisa-2025`, `cisa-2026`), EU CRA readiness (`cra-readiness`), BSI TR-03183-2 (`bsi-tr-03183-2@2.1.0` and earlier), FSCT v3 (`fsct-v3`), FDA premarket 2025 (`fda-2025`) and OpenChain Telco (`openchain-telco`).

## What `generate` covers

Everything below, in one repository or several folders of it, and container images.

| | |
|---|---|
| Languages | Python, JavaScript and TypeScript, Go, Rust, Java, Kotlin, Scala, Clojure, Eclipse plug-ins, .NET, Ruby, PHP, Swift, Objective-C, Dart, Elixir, Erlang, Gleam, C and C++, R, Julia, Perl, Lua, Haskell, OCaml, Elm, PureScript, Nim, Crystal, D, Zig, Haxe, V, Ada, Fortran, Raku, Lean, Solidity, Cairo, Move |
| C and C++ | Conan, vcpkg, CMake, Meson, xmake, Autotools, Git submodules, and libraries copied into the repository |
| Devices | Yocto, Buildroot, OpenWrt, kas, `repo` manifests, Zephyr, ESP-IDF, PlatformIO and Arduino libraries |
| Build and delivery | Dockerfiles (base images and what they install at an exact version), Compose, Kubernetes, Helm, Kustomize, Terraform, Ansible, Puppet, Chef, Nix, Bazel, Conda, Homebrew `Brewfile`s, Spack, Flatpak, Snap |
| Workflows and tools | GitHub Actions, GitLab CI, CircleCI, pre-commit, Dev Containers, asdf and mise |
| Sites and games | WordPress, Drupal and the libraries its modules bring, scripts loaded from a CDN or copied in, npm packages inside a committed bundle, Unity |

What a project is only built with has the scope `optional`. Development dependencies, and packages that only tests, examples and benchmarks have, are not part of the software and are left out; add them with `--include-dev` and `--include-tests`. The command says how many development packages its lockfiles have. For Yarn and Bun, whose lockfiles do not mark them, SBOMBox follows the requirements from `package.json`, so the same commit gives the same packages in every run.

- **With a lockfile**, versions, hashes and links between packages come from it.
- **Maven, Gradle and .NET projects without one** are followed through the public registries as the build tool would, without running your build. With `--include-dev`, that covers what test packages bring with them too. The summary counts what could not be read.
- **Eclipse plug-ins and products** get their bundles from the p2 repositories their POM or target definition names. If it names none, they come from the newest Eclipse release.
- **Other projects without one** get the newest release their manifest allows, with the range kept beside it, for Python, npm, Cargo, RubyGems, Go, Composer, Hex, pub.dev, CocoaPods, Swift, Julia, R, Perl, Haskell, OCaml, LuaRocks, Elm, Bower, Terraform, Homebrew and well-known Helm repositories. A build next month may take a newer one, so commit a lockfile if you can.
- **C and C++** libraries come from Conan files, `vcpkg.json`, Git submodules, the downloads named in build files, and copies in the repository: their headers, licence and folder say what they are. A copy that states no version is compared with the releases of the library it is, for about 200 well-known ones, and the SBOM says how alike they are (`sbombox:version:compared`). Only the library's own public repository is read; your files are not sent. A library your build looks for on the machine, as CMake's `find_package` does, has no version in the source and is listed without one.

`--format` writes CycloneDX 1.5, 1.6 (the default) or 1.7, or SPDX 2.3 or 3.0.

## Scanning for vulnerabilities

```sh
sbombox scan                                    # this project
sbombox scan sbom.json                          # an SBOM from any tool
sbombox scan --image ghcr.io/acme/api:1.4.0     # a container image
sbombox scan --fail-on high --only-fixed        # exit 1 on high or critical ones that have a fix
sbombox scan --format sarif -o scan.sarif       # for GitHub code scanning
```

No account is needed and nothing is uploaded to SBOMBox. Names and versions of public packages are sent to `api.osv.dev`; private ones are not, and are counted in the result. The lists of exploited vulnerabilities (CISA) and end-of-support dates (endoflife.date) are downloaded whole. A local scan has no NVD data, so it can find less than SBOMBox does for an uploaded SBOM, mainly for C and C++.

To leave a vulnerability out for the whole team, list it in `.sbombox.yml`:

```yaml
ignore_vulnerabilities:
  - CVE-2024-21907
```

## Configuration and credentials

| Setting | Where it can be set |
|---|---|
| API URL (self-hosted SBOMBox) | `SBOMBOX_API_URL`, or `api_url:` in `~/.sbombox/config.yml` |
| Token | `SBOMBOX_TOKEN`, or `sbombox login` |
| Project, default format, usage data | `SBOMBOX_PROJECT`, or `project_id`, `default_format` and `telemetry` in the repository's `.sbombox.yml` |
| Who makes the SBOM, who supplies the software, the SBOM's own licence | `SBOMBOX_AUTHOR`, `SBOMBOX_SUPPLIER`, `SBOMBOX_SBOM_LICENSE`, or `author`, `supplier` and `sbom_license` in the repository's `.sbombox.yml` |
| Private packages | `SBOMBOX_PRIVATE_PACKAGES`, or `private_packages` in the repository's `.sbombox.yml`; both count |

A repository's `.sbombox.yml` cannot set the API URL or a token: anyone who can open a pull request controls that file, so it must not decide where credentials are sent. A token there is ignored, with a warning. An `api_url` there that matches the URL in effect is accepted silently (older templates wrote the default); one that differs is ignored with a warning, and commands that would send a credential (`push`, `login`, `mcp`, and anything that calls the API with a token) stop with exit code 2 before sending it. Set `SBOMBOX_API_URL` or `api_url` in `~/.sbombox/config.yml` instead, and remove `api_url` from `.sbombox.yml`. The API URL must use `https://`; plain `http://` is accepted only for `localhost`.

`sbombox login` stores tokens per API host, in the OS keyring or in `~/.sbombox/credentials.json` (mode 0600), and only sends a token back to the host that issued it. Tokens saved by sbombox 0.1.2 and earlier did not record their host and are no longer used: run `sbombox login` again.

### Proxies and custom CAs

Every network call (uploads, API calls, login, CI authentication, enrichment, update checks) honours the standard variables:

| Variable | Effect |
|---|---|
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` | Send requests through this proxy, for example `http://proxy.corp.example:3128` |
| `NO_PROXY` | Comma-separated hosts that bypass the proxy, for example `sbom.internal.example,localhost` |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | Trust this CA bundle (or directory) instead of the built-in one, for a TLS-inspecting proxy or a self-hosted API with a private CA |

## Registry lookups and their cache

`sbombox generate` asks public registries for licences, suppliers and hashes your lockfiles do not give. It limits requests per host, waits when a registry asks it to (20 seconds in total per host), and names any registry that limited it in the summary. The answers are kept for up to 7 days (1 day when something was missing), so a repeat run asks for little or nothing. Failed lookups are never kept.

| Variable | Effect |
|---|---|
| `SBOMBOX_CACHE_DIR` | Keep the answers in this folder. Default: `$XDG_CACHE_HOME/sbombox`, else `~/Library/Caches/sbombox` (macOS), `%LOCALAPPDATA%\sbombox\Cache` (Windows) or `~/.cache/sbombox` |
| `SBOMBOX_NO_CACHE=1` | Ask the registries every time |
| `SBOMBOX_PRIVATE_PACKAGES` | Names of packages never to look up, comma-separated, e.g. `@acme/*,acme-*` |
| `SBOMBOX_PUBLIC_MIRRORS` | Hosts of registries that serve public packages only, comma-separated, as `host` or `host/path`: their packages are looked up. Do not list one that also holds private packages |
| `SBOMBOX_NO_ENRICH=1` | Make no lookups at all, as `--no-enrich` does |

**Private packages are not looked up.** That covers your own packages, and any that your lockfile or package manager settings (`.npmrc`, `.yarnrc.yml`, `NuGet.config`, `pom.xml`, `build.gradle`, `pip.conf`, `Gemfile`, `composer.json`, `Podfile`, Cargo's configuration, `GOPRIVATE` and others) place in another registry, a Git repository or a folder. The summary says how many were left out and where they come from. A package that neither marks as private is treated as public, so run `generate` after any step that writes those settings, set `GOPRIVATE` for private Go modules, list your private packages, or use `--no-enrich`.

**Some packages are Git repositories**: Swift packages, GitHub Actions, Git submodules and others. A private one looks like any other, so only those of these owners on GitHub are looked up: `actions`, `apache`, `apple`, `astral-sh`, `aws-actions`, `bazel-contrib`, `bazelbuild`, `cncf`, `codecov`, `conda-incubator`, `crystal-lang`, `dlang`, `dlang-community`, `docker`, `eclipse`, `elm`, `elm-community`, `elm-explorations`, `erlef`, `foundry-rs`, `gleam-lang`, `golangci`, `google-github-actions`, `goreleaser`, `gradle`, `haskell`, `haskell-actions`, `helm`, `julia-actions`, `julialang`, `kubernetes`, `kubernetes-sigs`, `leanprover`, `leanprover-community`, `nim-lang`, `nix-community`, `nixos`, `ocaml`, `openzeppelin`, `ossf`, `pre-commit`, `prefix-dev`, `purescript`, `purescript-contrib`, `pypa`, `r-lib`, `reviewdog`, `ruby`, `rust-lang`, `sigstore`, `slsa-framework`, `swift-server`, `swiftlang`, `tree-sitter`, `ziglang`, `zizmorcore`. The repositories of the [Swift Package Index](https://swiftpackageindex.com), of Julia's General registry and of well-known C and C++ libraries are looked up too. To add an owner whose repositories are all public, name it in `SBOMBOX_PUBLIC_MIRRORS`, for example `github.com/vapor`.

**A package of the same name is not mistaken for yours.** If the archive in npm or PyPI differs from the one in your lockfile, the answer is not used and the summary names the package.

**List private packages** in the repository's `.sbombox.yml` when your lockfile does not show they are private:

```yaml
private_packages:
  - "@acme/*"             # an npm scope
  - "acme-*"              # a name prefix, in any language
  - "com.acme:*"          # a Maven group
  - "gitlab.com/acme/*"   # Go modules
```

`*` matches anything and case is ignored. Put names that start with `@` or `*` in quotes. The list is always obeyed, even for a package your lockfile shows as public. If it cannot be read, `generate` stops with exit code 2 before anything is sent.

**Installed copies fill the gaps.** `generate` reads licences and suppliers from packages already installed: `node_modules` (npm, pnpm and Bun), `.venv` (Python), and the NuGet, Maven and Gradle caches in your home folder. This needs no network or credentials. In CI, install your packages before running `generate`.

**In CI the cache is off unless you set `SBOMBOX_CACHE_DIR`.** Anyone who can write the cache can put false licences, suppliers and hashes in later SBOMs, and the CLI cannot detect it. Hosted runners start empty, so nothing is lost; on a self-hosted runner, jobs that should not trust each other often share a home folder. If you set it, use a folder that only trusted jobs can write, and never restore one saved by a job that builds pull requests from forks. The CLI refuses a cache folder that belongs to another user or that others can write, and the summary says how many lookups the cache answered.

## Verifying signatures

`sbombox verify` needs the signer you expect, because anyone can make a valid signature with their own CI identity:

```sh
sbombox verify sbom.json --identity https://github.com/OWNER/REPO/.github/workflows/sbom.yml@refs/heads/main
```

Without `--identity` it shows who the bundle claims signed it and exits 2. The OIDC issuer is taken from the bundle when it is GitHub Actions or GitLab.com; pass `--issuer` for any other.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | A policy, gate, score threshold or `--fail-on` check failed |
| 2 | Usage or configuration error |
| 3 | Network error, or an unexpected API error |
| 4 | SBOM generation or parsing failed |
| 5 | Authentication failed (HTTP 401/403), or no CI identity |
| 6 | This CLI version is no longer supported: run `sbombox upgrade` |
| 7 | The signature does not verify |
| 8 | Your plan does not allow this (HTTP 402) |
| 9 | SBOMBox rejected the SBOM or a field (HTTP 422) |

## Generating SBOMs for code you do not trust

Generators read the repository, and some run its build tooling: the CycloneDX .NET tool runs `dotnet restore`, which evaluates the project's MSBuild files and fetches packages from the sources its `NuGet.config` names. The CLI skips that restore when every project already has `obj/project.assets.json`, never runs a generator found in the repository's root or the current directory (tools in `node_modules/.bin` are allowed), and writes its output outside it. For repositories you do not trust, generate SBOMs in a disposable sandbox.

## Usage data

To learn which commands are used and where they fail, the CLI sends anonymous usage data to SBOMBox: the command name, whether it succeeded, its exit code and duration, the CLI version, the OS, the CI provider if any, and a random installation ID. It never sends file names or paths, project or repository names, account details, tokens, or anything from an SBOM. Events are sent in small batches at most once an hour and never slow a command down.

The first time you run `sbombox` in a terminal it asks whether to share this. You can change your answer at any time:

| To | Do this |
|---|---|
| Turn it off for your user | `sbombox config --telemetry off` |
| Turn it back on | `sbombox config --telemetry on` |
| See whether it is on, and why | `sbombox config --telemetry status` |
| Skip it for one run | `sbombox --no-telemetry <command>` |
| Turn it off in CI or a container | `SBOMBOX_NO_TELEMETRY=1` or `DO_NOT_TRACK=1` |
| Turn it off for a repository | `telemetry: false` in `.sbombox.yml` |

In CI nothing asks: each run prints one line on stderr saying usage data is sent, and how to turn it off. Set one of the environment variables to opt out. Self-hosted installs send it to their own API (`SBOMBOX_API_URL`). Details: [sbombox.com/privacy](https://sbombox.com/privacy#tools).

## Links

- Docs: [sbombox.com/docs/cli](https://sbombox.com/docs/cli)
- Source and issues: [github.com/sbombox-hq/cli](https://github.com/sbombox-hq/cli)
- Security reports: see [SECURITY.md](https://github.com/sbombox-hq/cli/blob/main/SECURITY.md)

Licensed under Apache-2.0.
