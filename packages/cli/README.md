# SBOMBox CLI

Generate, score, check and upload software bills of materials (SBOMs) from the command line. Works offline for everything except signing in and uploading.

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
sbombox score sbom.json                         # quality score from 0 to 10
sbombox compliance sbom.json --profile ntia     # check against a ruleset
sbombox fix sbom.json --output sbom.fixed.json  # repair common defects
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
| Create and assess | `generate`, `check`, `score`, `compliance`, `list`, `fix`, `share` |
| Publish | `push`, `sign`, `verify`, `status` |
| Configure | `mcp`, `upgrade`, `config` |

Run `sbombox <command> --help` for options.

Compliance rulesets: NTIA minimum elements (`ntia-2021`), CISA (`cisa-2025`, `cisa-2026`), EU CRA readiness (`cra-readiness`), BSI TR-03183-2 (`bsi-tr-03183-2@2.1.0` and earlier), FSCT v3 (`fsct-v3`), FDA premarket 2025 (`fda-2025`) and OpenChain Telco (`openchain-telco`).

## Configuration and credentials

| Setting | Where it can be set |
|---|---|
| API URL (self-hosted SBOMBox) | `SBOMBOX_API_URL`, or `api_url:` in `~/.sbombox/config.yml` |
| Token | `SBOMBOX_TOKEN`, or `sbombox login` |
| Project, default format, usage data | `SBOMBOX_PROJECT`, or `project_id`, `default_format` and `telemetry` in the repository's `.sbombox.yml` |

A repository's `.sbombox.yml` cannot set the API URL or a token: anyone who can open a pull request controls that file, so it must not decide where credentials are sent. A token there is ignored, with a warning. An `api_url` there that matches the URL in effect is accepted silently (older templates wrote the default); one that differs is ignored with a warning, and commands that would send a credential (`push`, `login`, `mcp`, and anything that calls the API with a token) stop with exit code 2 before sending it. Set `SBOMBOX_API_URL` or `api_url` in `~/.sbombox/config.yml` instead, and remove `api_url` from `.sbombox.yml`. The API URL must use `https://`; plain `http://` is accepted only for `localhost`.

`sbombox login` stores tokens per API host, in the OS keyring or in `~/.sbombox/credentials.json` (mode 0600), and only sends a token back to the host that issued it. Tokens saved by sbombox 0.1.2 and earlier did not record their host and are no longer used: run `sbombox login` again.

### Proxies and custom CAs

Every network call (uploads, API calls, login, CI authentication, enrichment, update checks) honours the standard variables:

| Variable | Effect |
|---|---|
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` | Send requests through this proxy, for example `http://proxy.corp.example:3128` |
| `NO_PROXY` | Comma-separated hosts that bypass the proxy, for example `sbom.internal.example,localhost` |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | Trust this CA bundle (or directory) instead of the built-in one, for a TLS-inspecting proxy or a self-hosted API with a private CA |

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
