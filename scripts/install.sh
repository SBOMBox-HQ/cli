#!/bin/sh
# SBOMBox installer: the `sbombox` CLI plus an SBOM generator, in one step.
#
#   curl -fsSL https://sbombox.com/install.sh | sh
#
# By default this installs:
#   * the sbombox CLI, as an isolated tool managed by uv (uv is installed first
#     if missing, and fetches Python 3.12+ itself, so no system Python is needed).
#     uv is a pinned release, checked against a SHA-256 written in this file;
#   * SBOM generators, all pinned to tested versions:
#       - syft: one binary that reads every supported ecosystem, checked
#         against a SHA-256 written in this file;
#       - cyclonedx-py: the native Python generator (installed through uv);
#       - cyclonedx-npm: the native npm generator, only if Node.js 20+ is
#         present and its npm is older than 9.5. npm 9.5+, pnpm 11.1+ and
#         uv 0.9.11+ make SBOMs themselves, so nothing is installed for them.
#       - cyclonedx-dotnet: the native .NET generator, only if the dotnet
#         SDK is present (installed as a .NET global tool).
#     Tools already installed are left alone. sbombox picks the most accurate
#     one for each project: the package manager's own `sbom` command when the
#     lockfile is present, then the native tool for a single-language project,
#     and a universal tool (cdxgen if installed, else syft) for multi-language
#     ones. To force a choice at run time: SBOMBOX_GENERATOR=npm-sbom,syft
#
# Nothing needs root. Running it again upgrades in place.
#
# Advanced: set any of these in front of `sh`, e.g.
#   curl -fsSL https://sbombox.com/install.sh | SBOMBOX_GENERATORS=all sh
#
#   SBOMBOX_VERSION=0.2.0          Pin a CLI version (e.g. for reproducible CI).
#                                  Default: the current version published by
#                                  SBOMBox. Versions below the server's minimum
#                                  are refused (the API would reject them).
#   SBOMBOX_GENERATORS=auto        Generators to install, comma-separated:
#                                  syft, cyclonedx-py, cyclonedx-npm,
#                                  cyclonedx-dotnet, cdxgen, auto, all or none. Default: auto (see above).
#                                  cdxgen (Node.js 24+) is the most thorough
#                                  for Java/Gradle projects but much slower.
#   SBOMBOX_SYFT_VERSION=v1.57.1   syft version to install. Other versions than
#                                  the default are checked against
#                                  SBOMBOX_SYFT_SHA256 when set, otherwise
#                                  against the checksums file of that release.
#   SBOMBOX_SYFT_SHA256=HEX        Expected SHA-256 of the syft archive for this
#                                  OS and architecture (non-default versions).
#   SBOMBOX_CLI_LOCK=FILE          Install the CLI from a requirements file that
#                                  pins every package with its SHA-256 (as the
#                                  GitHub Action and GitLab component do), into
#                                  its own virtual environment. Only wheels are
#                                  installed, so no package build script runs.
#                                  SBOMBOX_VERSION and SBOMBOX_EXTRAS are then
#                                  ignored: the file decides.
#   SBOMBOX_HOME=DIR               With SBOMBOX_CLI_LOCK: where the virtual
#                                  environment goes. Default:
#                                  ~/.local/share/sbombox
#   SBOMBOX_BIN_DIR=DIR            Where to put syft. Default: uv's tool bin
#                                  directory (usually ~/.local/bin).
#   SBOMBOX_UV_DIR=DIR             Where to put uv when it has to be installed.
#                                  Default: ~/.local/bin
#   SBOMBOX_SKIP_CLI=1             Only install generators (CLI already present).
#   SBOMBOX_EXTRAS=sigstore        Optional CLI extras, comma-separated (sigstore: `sbombox sign`).
#   SBOMBOX_NO_MODIFY_PATH=1       Do not edit shell profiles to update PATH.
#   SBOMBOX_API_URL=URL            Self-hosted SBOMBox: where to read the CLI
#                                  version policy. Default: https://api.sbombox.com
set -eu

PACKAGE="sbombox"
MIN_PYTHON="3.12"

# uv, installed only when it is not already on PATH. SHA-256 of each release
# archive, from https://github.com/astral-sh/uv/releases (*.tar.gz.sha256).
# Linux uses the static musl build, which runs on glibc and musl alike.
UV_VERSION="0.14.0"
UV_SHA256_x86_64_unknown_linux_musl="faea6f7a44be208b108a0356a889cad02491e558920276c8622cf8c9d2caca08"
UV_SHA256_aarch64_unknown_linux_musl="b2e6fd5c9810c7a510850c23d53b673c46c38cbdf88c20c20a4e2f2fcc6c699c"
UV_SHA256_x86_64_apple_darwin="07fdb9ee2c47f75a690aa112499a47795d16f4d4c6003e1fb039d129a7f75f45"
UV_SHA256_aarch64_apple_darwin="9f29a3f22aff771cb5695eb5e3f77e359177e6d09ea0278b0aa3928ec6b63fb1"

# syft. SHA-256 of each archive of DEFAULT_SYFT_VERSION, from that release's
# syft_<version>_checksums.txt. Update both together.
DEFAULT_SYFT_VERSION="v1.57.1"
SYFT_SHA256_linux_amd64="bf52519eb57f675d47c07d43213cb6dff6449f3d6d1147ff6701ed91f44eef0c"
SYFT_SHA256_linux_arm64="aa3d3e07344f590bcce8d31043b752daa76c8a56c2aa34ceeee63c6168152582"
SYFT_SHA256_darwin_amd64="2355758c1142982a67b309604c5d75effdbe638a57c771979ea8fd1a16656abc"
SYFT_SHA256_darwin_arm64="e0a74a5d2688d1254b4e17b71f068a83215e3625f846265bf6614c7ba06f3a96"
CYCLONEDX_PY_VERSION="8.0.1"      # PyPI: cyclonedx-bom
CYCLONEDX_NPM_VERSION="7.0.1"     # npm: @cyclonedx/cyclonedx-npm (Node.js 20+)
CYCLONEDX_DOTNET_VERSION="6.3.2"  # NuGet: CycloneDX (dotnet-CycloneDX)
CDXGEN_VERSION="13.8.0"           # npm: @cdxgen/cdxgen (Node.js 24+; was @cyclonedx/cdxgen before v13)

say() { printf '%s\n' "sbombox-install: $*"; }
warn() { printf '%s\n' "sbombox-install: warning: $*" >&2; }
err() { printf '%s\n' "sbombox-install: error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1; }

fetch() { # fetch URL FILE
  if need curl; then
    curl -fsSL --retry 3 -o "$2" "$1"
  elif need wget; then
    wget -q -O "$2" "$1"
  elif need python3; then
    # Slim container images (e.g. python:3.12-slim) have neither curl nor wget.
    python3 -I -c 'import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=60) as r, open(sys.argv[2], "wb") as f:
    f.write(r.read())' "$1" "$2"
  else
    err "curl, wget or python3 is required"
  fi
}

json_field() { # json_field FILE KEY -> string value, or empty for null/missing
  sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$1" | head -n 1
}

version_lt() { # version_lt A B: true if A < B (numeric x.y.z)
  awk -v a="${1#v}" -v b="${2#v}" 'BEGIN {
    split(a, x, "."); split(b, y, ".")
    for (i = 1; i <= 3; i++) { if ((x[i] + 0) < (y[i] + 0)) exit 0; if ((x[i] + 0) > (y[i] + 0)) exit 1 }
    exit 1 }'
}

verify_sha256() { # verify_sha256 FILE EXPECTED LABEL
  [ "$(sha256_of "$1")" = "$2" ] || err "checksum mismatch for $3; not installing"
}

sha256_of() {
  if need sha256sum; then
    sha256sum "$1" | cut -d' ' -f1
  elif need shasum; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    err "sha256sum or shasum is required to verify downloads"
  fi
}

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  MINGW* | MSYS* | CYGWIN*)
    err "on Windows, use the PowerShell installer instead:
  powershell -ExecutionPolicy ByPass -c \"irm https://sbombox.com/install.ps1 | iex\"" ;;
  *) err "unsupported operating system: $(uname -s)" ;;
esac

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64; uv_arch=x86_64 ;;
  aarch64 | arm64) arch=arm64; uv_arch=aarch64 ;;
  *) arch=""; uv_arch="" ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. uv ----------------------------------------------------------------------
if ! need uv; then
  # uv may already be installed in its default location but not on PATH yet.
  for d in "$HOME/.local/bin" "$HOME/.cargo/bin"; do
    if [ -x "$d/uv" ]; then PATH="$d:$PATH"; export PATH; break; fi
  done
fi
if ! need uv; then
  # A pinned release, checked against the SHA-256 above. Nothing is run
  # before it is verified (no remote install script).
  [ -n "$uv_arch" ] || err "no uv build for $(uname -m); install uv yourself (https://docs.astral.sh/uv/) and run this again"
  case "$os" in
    linux) uv_target="${uv_arch}-unknown-linux-musl" ;;
    darwin) uv_target="${uv_arch}-apple-darwin" ;;
  esac
  case "$uv_target" in
    x86_64-unknown-linux-musl) uv_sha="$UV_SHA256_x86_64_unknown_linux_musl" ;;
    aarch64-unknown-linux-musl) uv_sha="$UV_SHA256_aarch64_unknown_linux_musl" ;;
    x86_64-apple-darwin) uv_sha="$UV_SHA256_x86_64_apple_darwin" ;;
    aarch64-apple-darwin) uv_sha="$UV_SHA256_aarch64_apple_darwin" ;;
  esac
  say "installing uv $UV_VERSION (Python tool manager from Astral)"
  fetch "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-$uv_target.tar.gz" "$tmp/uv.tar.gz" \
    || err "could not download uv $UV_VERSION"
  verify_sha256 "$tmp/uv.tar.gz" "$uv_sha" "uv-$uv_target.tar.gz"
  tar -xzf "$tmp/uv.tar.gz" -C "$tmp"
  uv_dir="${SBOMBOX_UV_DIR:-$HOME/.local/bin}"
  mkdir -p "$uv_dir"
  mv "$tmp/uv-$uv_target/uv" "$tmp/uv-$uv_target/uvx" "$uv_dir/"
  chmod 755 "$uv_dir/uv" "$uv_dir/uvx"
  PATH="$uv_dir:$PATH"
  export PATH
  need uv || err "uv was installed in $uv_dir but cannot be run"
fi
bin_dir="${SBOMBOX_BIN_DIR:-$(uv tool dir --bin 2>/dev/null || printf '%s' "$HOME/.local/bin")}"
mkdir -p "$bin_dir"
case ":$PATH:" in *":$bin_dir:"*) ;; *) PATH="$bin_dir:$PATH"; export PATH ;; esac

# 2. The CLI -----------------------------------------------------------------
install_cli_from_lock() { # install_cli_from_lock FILE
  lock="$1"
  [ -f "$lock" ] || err "SBOMBOX_CLI_LOCK: $lock not found"
  home="${SBOMBOX_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/sbombox}"
  venv="$home/cli"
  if [ -e "$venv" ]; then
    # Only ever remove a directory this installer created.
    [ -f "$venv/pyvenv.cfg" ] || err "$venv exists and is not a virtual environment; remove it or set SBOMBOX_HOME"
    rm -rf "$venv"
  fi
  mkdir -p "$home"
  say "installing $(sed -n 's/^\(sbombox==[^ ;]*\).*/\1/p' "$lock") from $(basename "$lock") (hash-checked)"
  uv venv --quiet --python ">=$MIN_PYTHON" "$venv" || err "uv could not create $venv"
  # --require-hashes: every file must match its pinned SHA-256.
  # --only-binary: wheels only, so no package build script runs.
  # --no-deps: nothing beyond the pinned list is installed.
  uv pip install --quiet --python "$venv/bin/python" \
    --require-hashes --only-binary :all: --no-deps -r "$lock" \
    || err "the pinned CLI could not be installed from $lock"
  ln -sf "$venv/bin/sbombox" "$bin_dir/sbombox"
}

if [ -z "${SBOMBOX_SKIP_CLI:-}" ]; then
  # The server decides which version is current and which are still allowed.
  api_url="${SBOMBOX_API_URL:-https://api.sbombox.com}"
  latest=""; minimum=""
  if fetch "${api_url%/}/v1/meta/cli" "$tmp/policy.json" 2>/dev/null; then
    latest="$(json_field "$tmp/policy.json" latest_version)"
    minimum="$(json_field "$tmp/policy.json" min_supported_version)"
  else
    warn "could not reach $api_url for the current version; installing the newest release"
  fi
  if [ -n "${SBOMBOX_CLI_LOCK:-}" ]; then
    version="$(sed -n 's/^sbombox==\([0-9][0-9.]*\).*/\1/p' "$SBOMBOX_CLI_LOCK" 2>/dev/null | head -n 1)"
  else
    version="${SBOMBOX_VERSION:-$latest}"
    version="${version#v}"
  fi
  if [ -n "$version" ] && [ -n "$minimum" ] && version_lt "$version" "$minimum"; then
    err "sbombox $version is below the minimum supported version $minimum and would be refused by the API; use $minimum or newer"
  fi
  if [ -n "${SBOMBOX_CLI_LOCK:-}" ]; then
    install_cli_from_lock "$SBOMBOX_CLI_LOCK"
  else
    spec="$PACKAGE"
    [ -n "${SBOMBOX_EXTRAS:-}" ] && spec="${PACKAGE}[${SBOMBOX_EXTRAS}]"
    [ -n "$version" ] && spec="$spec==$version"
    say "installing $spec"
    uv tool install --quiet --force --python ">=$MIN_PYTHON" "$spec" || err "uv could not install $spec"
  fi
  if [ -z "${SBOMBOX_NO_MODIFY_PATH:-}" ]; then
    uv tool update-shell >/dev/null 2>&1 || true
  fi
  need sbombox || err "install finished but sbombox was not found in $bin_dir"
fi

# 3. SBOM generators ---------------------------------------------------------
install_syft() {
  version="${SBOMBOX_SYFT_VERSION:-$DEFAULT_SYFT_VERSION}"
  version="v${version#v}"
  [ -n "$arch" ] || { warn "no syft build for $(uname -m); install a generator yourself"; return 0; }
  if need syft; then
    if [ -z "${SBOMBOX_SYFT_VERSION:-}" ]; then
      say "syft already installed"; return 0
    fi
    if syft version 2>/dev/null | grep -q "${version#v}"; then
      say "syft $version already installed"; return 0
    fi
  fi
  archive="syft_${version#v}_${os}_${arch}.tar.gz"
  base="https://github.com/anchore/syft/releases/download/$version"
  say "installing syft $version"
  fetch "$base/$archive" "$tmp/$archive" || err "could not download $archive"
  if [ "$version" = "$DEFAULT_SYFT_VERSION" ]; then
    case "${os}_${arch}" in
      linux_amd64) expected="$SYFT_SHA256_linux_amd64" ;;
      linux_arm64) expected="$SYFT_SHA256_linux_arm64" ;;
      darwin_amd64) expected="$SYFT_SHA256_darwin_amd64" ;;
      darwin_arm64) expected="$SYFT_SHA256_darwin_arm64" ;;
    esac
  elif [ -n "${SBOMBOX_SYFT_SHA256:-}" ]; then
    expected="$SBOMBOX_SYFT_SHA256"
  else
    # Same origin as the archive, so this only catches a corrupt download.
    warn "syft $version is not the tested $DEFAULT_SYFT_VERSION; checking it against the release's own checksums file (set SBOMBOX_SYFT_SHA256 to pin it)"
    fetch "$base/syft_${version#v}_checksums.txt" "$tmp/checksums.txt" || err "could not download syft checksums"
    expected="$(grep " $archive\$" "$tmp/checksums.txt" | cut -d' ' -f1)"
  fi
  [ -n "$expected" ] || err "no checksum for $archive"
  verify_sha256 "$tmp/$archive" "$expected" "$archive"
  tar -xzf "$tmp/$archive" -C "$tmp" syft
  mv "$tmp/syft" "$bin_dir/syft"
  chmod 755 "$bin_dir/syft"
}

node_ok() { # node_ok MIN_MAJOR: Node.js of at least that major version, with npm
  need npm && need node || return 1
  major="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
  [ "$major" -ge "$1" ] 2>/dev/null
}

install_npm_tool() { # install_npm_tool COMMAND PACKAGE@VERSION REQUIRED(0|1) MIN_NODE_MAJOR
  if need "$1"; then say "$1 already installed"; return 0; fi
  if ! node_ok "$4"; then
    [ "$3" = 1 ] && warn "skipping $1: needs Node.js $4 or newer with npm"
    return 0
  fi
  say "installing $1"
  # --ignore-scripts: no package's install script runs on this machine.
  npm install -g --silent --ignore-scripts "$2" >/dev/null 2>&1 || warn "npm could not install $2 (try with a user-writable npm prefix)"
}

npm_has_sbom() { # npm 9.5+ ships `npm sbom`, which sbombox prefers anyway
  need npm || return 1
  v="$(npm --version 2>/dev/null || echo 0.0.0)"
  major="${v%%.*}"; rest="${v#*.}"; minor="${rest%%.*}"
  [ "$major" -gt 9 ] 2>/dev/null || { [ "$major" -eq 9 ] && [ "$minor" -ge 5 ]; } 2>/dev/null
}

install_cyclonedx_py() {
  if need cyclonedx-py; then say "cyclonedx-py already installed"; return 0; fi
  say "installing cyclonedx-py"
  # --force: uv may already hold it from an earlier install with another
  # UV_TOOL_BIN_DIR (a second use of the Action in one job), and without
  # --force it would not link it into this bin directory.
  uv tool install --quiet --force "cyclonedx-bom==$CYCLONEDX_PY_VERSION" || warn "could not install cyclonedx-py"
}

install_cyclonedx_dotnet() { # install_cyclonedx_dotnet REQUIRED(0|1)
  if need dotnet-CycloneDX; then say "dotnet-CycloneDX already installed"; return 0; fi
  if ! need dotnet; then
    [ "$1" = 1 ] && warn "skipping cyclonedx-dotnet: needs the .NET SDK (dotnet)"
    return 0
  fi
  say "installing dotnet-CycloneDX"
  dotnet tool install --global CycloneDX --version "$CYCLONEDX_DOTNET_VERSION" >/dev/null 2>&1 \
    || { warn "dotnet could not install CycloneDX $CYCLONEDX_DOTNET_VERSION"; return 0; }
  need dotnet-CycloneDX || warn "dotnet-CycloneDX installed in $HOME/.dotnet/tools; add it to your PATH"
}

generators="${SBOMBOX_GENERATORS:-auto}"
case "$generators" in
  all) generators="syft,cyclonedx-py,cyclonedx-npm,cyclonedx-dotnet,cdxgen" ;;
  auto) generators="syft,cyclonedx-py,cyclonedx-npm-if-node,cyclonedx-dotnet-if-sdk" ;;
esac

for g in $(printf '%s' "$generators" | tr ',' ' '); do
  case "$g" in
    none) ;;
    syft) install_syft ;;
    cyclonedx-py) install_cyclonedx_py ;;
    cyclonedx-npm) install_npm_tool cyclonedx-npm "@cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION" 1 20 ;;
    cyclonedx-npm-if-node)
      if npm_has_sbom; then say "npm $(npm --version) has npm sbom; cyclonedx-npm not needed"
      else install_npm_tool cyclonedx-npm "@cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION" 0 20; fi ;;
    cyclonedx-dotnet) install_cyclonedx_dotnet 1 ;;
    cyclonedx-dotnet-if-sdk) install_cyclonedx_dotnet 0 ;;
    cdxgen) install_npm_tool cdxgen "@cdxgen/cdxgen@$CDXGEN_VERSION" 1 24 ;;
    *) warn "unknown generator '$g' (use syft, cyclonedx-py, cyclonedx-npm, cyclonedx-dotnet, cdxgen, auto, all or none)" ;;
  esac
done

# 4. Summary -----------------------------------------------------------------
say "done"
if need sbombox; then printf '  %-14s %s\n' "sbombox" "$(sbombox --version 2>/dev/null | sed 's/^sbombox //')"; fi
for t in syft cyclonedx-py cdxgen cyclonedx-npm dotnet-CycloneDX; do
  need "$t" && printf '  %-14s %s\n' "$t" "$(command -v "$t")"
done

if [ -z "${SBOMBOX_SKIP_CLI:-}" ]; then
  cat <<EOF

Next steps, from the root of a repository:
  sbombox login     # sign in through your browser
  sbombox init      # choose a project, allow CI, write the workflow

If 'sbombox' is not found, open a new shell or add $bin_dir to your PATH.
Docs: https://sbombox.com/docs/install
EOF
fi
