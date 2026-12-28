"""What the commands of a Dockerfile install at a fixed version: packages, and files downloaded from a release."""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator

from sbombox_core.generate.formats.listing import Listing, exact_version

__all__ = ["installs"]

_PUBLIC_INDEX = re.compile(r"https?://(?:pypi\.org|pypi\.python\.org|download\.pytorch\.org|registry\.(?:npmjs\.org|yarnpkg\.com)|(?:index\.)?rubygems\.org)(?:/|$)")
#: A command that installs -> the purl type of what it does.
_COMMANDS = (
    (re.compile(r"(?:python[\d.]* -m )?pip[\d.]* install|uv (?:pip|tool) install|pipx install"), "pypi"),
    (re.compile(r"npm (?:i|install|add)|(?:pnpm|yarn|bun)(?: global)? (?:add|i|install)|npx|bunx|corepack (?:prepare|install)"), "npm"),
    (re.compile(r"gem install"), "gem"),
    (re.compile(r"go (?:install|get)"), "golang"),
    (re.compile(r"cargo (?:install|binstall)"), "cargo"),
    (re.compile(r"dotnet tool (?:install|update)"), "nuget"),
    (re.compile(r"(?:apt|apt-get|aptitude) install"), "deb"),
    (re.compile(r"apk add"), "apk"),
)
#: Options that take the next word, in any of these.
_TAKES = {
    "-r", "-c", "-t", "-e", "-f", "-i", "--requirement", "--constraint", "--target", "--index-url", "--extra-index-url", "--find-links",
    "--python", "--prefix", "--root", "--registry", "--version", "-v", "--source", "-s", "--git", "--tag", "--branch", "--rev", "--features",
    "-F", "--bindir", "--install-dir", "-n", "-X", "--repository", "--virtual", "--platform", "--tool-path", "--add-source", "--index",
    "--default-index", "--trusted-host", "--with", "--cache-dir", "--timeout", "--retries", "--loglevel", "--cache", "--profile", "--jobs", "-j",
}  # fmt: skip
#: Downloads whose address says what they are, besides releases on GitHub.
_DOWNLOADS = tuple((re.compile(p), name) for p, name in (
    (r"(?:go\.dev|golang\.org|dl\.google\.com)/(?:dl|go)/go(\d+\.\d+(?:\.\d+)?)\.", "go"),
    (r"nodejs\.org/(?:dist|download/release)/v(\d+\.\d+\.\d+)/", "node"),
    (r"(?:dl\.k8s\.io|storage\.googleapis\.com/kubernetes-release)/release/v(\d+\.\d+\.\d+)/\S*?kubectl", "kubectl"),
    (r"get\.helm\.sh/helm-v(\d+\.\d+\.\d+)-", "helm"),
    (r"www\.python\.org/ftp/python/(\d+\.\d+\.\d+)/", "python"),
    (r"static\.rust-lang\.org/rustup/archive/(\d+\.\d+\.\d+)/", "rustup"),
    (r"download\.docker\.com/linux/static/stable/[^/]+/docker-(\d+\.\d+\.\d+)\.", "docker"),
    (r"archive\.apache\.org/dist/maven/maven-3/(\d+\.\d+\.\d+)/", "maven"),
    (r"services\.gradle\.org/distributions/gradle-(\d+(?:\.\d+)+)-", "gradle"),
    (r"(?:www\.)?openssl\.org/source/(?:old/[^/]+/)?openssl-([\d.]+[a-z]?)\.tar", "openssl"),
    (r"(?:www\.)?zlib\.net/(?:fossils/)?zlib-([\d.]+)\.tar", "zlib"),
    (r"curl\.(?:se|haxx\.se)/download/curl-([\d.]+)\.", "curl"),
    (r"nginx\.org/download/nginx-([\d.]+)\.tar", "nginx"),
    (r"www\.sqlite\.org/\d{4}/sqlite-autoconf-(\d{7})\.", "sqlite"),
))  # fmt: skip


def installs(found: Listing, commands: str, image: str, *, settings: dict[str, str], optional: bool) -> None:
    """Add what ``commands``, the text of one build stage on ``image``, installs. Values are already filled in."""
    indexes = {
        "pypi": [v for k, v in settings.items() if k.upper() in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "UV_EXTRA_INDEX_URL")],
        "npm": [v for k, v in settings.items() if k.lower() == "npm_config_registry"],
    }  # fmt: skip
    indexes["pypi"] += re.findall(r"pip[\d.]* config [^\n;&|]*index-url[ =]+[\"']?(\S+?)[\"']?(?=\s|$)", commands)
    indexes["npm"] += re.findall(r"(?:npm|yarn|pnpm) config [^\n;&|]*registry[ =]+[\"']?(\S+?)[\"']?(?=\s|$)", commands)
    for words in _statements(commands):
        start = " ".join(words[:5])
        for pattern, kind in _COMMANDS:
            if m := re.match(rf"(?:{pattern.pattern})(?= |$)", start):
                _install(found, kind, m[0], words[len(m[0].split()):], image, indexes, optional)
                break
            if kind in ("npm", "deb", "apk") and (m := re.match(r"(npm|pnpm|yarn|apt|apt-get|apk)((?: -\S+)+) (\w+)", start)):  # options first
                line = f"{m[1]} {m[3]}"
                if re.fullmatch(pattern.pattern, line):
                    _install(found, kind, line, m[2].split() + words[len(m[0].split()):], image, indexes, optional)
                    break
        else:
            if words[:2] == ["git", "clone"]:
                _clone(found, words[2:], optional)
    for url in dict.fromkeys(re.findall(r"https?://[^\s\"'\\;|)>]+", commands)):
        if "$" in url or "*" in url or "SNAPSHOT" in url:
            continue
        if re.match(r"https://github\.com/[\w.-]+/[\w.-]+/(?:releases/download/[^/]*\d|archive/(?:refs/tags/)?[^/]*\d)", url):
            found.archive(url, optional=optional, direct=True)
            continue
        for pattern, name in _DOWNLOADS:
            if m := pattern.search(url):
                version = m[1]
                if name == "sqlite":  # 3490100 is 3.49.1
                    version = ".".join(str(int(n)) for n in (version[0], version[1:3], version[3:5]))
                found.package("generic", name, version, optional=optional, direct=True, source=url)


def _statements(commands: str) -> Iterator[list[str]]:
    for line in re.split(r"&&|\|\|?|;|\n|\$\(|(?<!\S)(?:then|do|else)(?=\s)", commands):
        try:
            words = shlex.split(line, comments=True)
        except ValueError:
            words = re.sub(r"[\"'()]", " ", line).split()
        while words and (re.match(r"(?:\w+=|--(?:mount|network|security|link|chmod|chown|checksum)\b)", words[0]) or words[0] in ("sudo", "exec", "{", "(", "env", "-E", "if", "!", "set", "time")):
            words.pop(0)
        if words:
            yield [re.sub(r"^.*/(?=(?:pip|npm|go|uv|gem|cargo|python)[\d.]*$)", "", words[0]), *words[1:]]


def _install(found: Listing, kind: str, command: str, words: list[str], image: str, indexes: dict[str, list[str]], optional: bool) -> None:
    names: list[str] = []
    given: dict[str, str] = {}
    waiting = iter(words)
    index = list(indexes.get(kind, ()))
    for word in waiting:
        option, equals, value = word.partition("=")
        if not word.startswith("-"):
            names.append(word)
            if command in ("npx", "bunx"):
                break
        elif equals:
            given[option] = value
        elif word in ("-p", "--package") and command == "npx":
            names.append(next(waiting, ""))
        elif option in _TAKES and not (kind == "npm" and word in ("-s", "-f", "-n", "-t", "-c", "-r")) and not (kind in ("deb", "apk") and len(word) == 2 and word not in ("-t", "-X")):
            given[option] = next(waiting, "")
    index += [v for k, v in given.items() if k in ("--index-url", "-i", "--extra-index-url", "--index", "--default-index", "--registry", "--source", "-s", "--add-source")]
    private = next((v for v in index if "://" in v and not _PUBLIC_INDEX.match(v) and "api.nuget.org" not in v), None)
    origin = {"repository_url": re.sub(r"//[^/@]*@", "//", private)} if private else None
    if kind == "cargo" and "--git" in given:
        found.repository(given["--git"], given.get("--tag") or given.get("--rev"), optional=optional, direct=True)
        return
    for word in names:
        if "$" in word or "://" in word or word.startswith((".", "/", "@/")):
            continue
        name, version = word, None
        if kind == "pypi":
            m = re.fullmatch(r"([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*===?\s*([\w.+!-]+)", word)
            name, version = (m[1], m[2]) if m else ("", None)
        elif kind == "npm":
            m = re.fullmatch(r"((?:@[\w.-]+/)?[\w.-]+)@v?(\d+\.\d+\.\d+[\w.+-]*)", word)
            name, version = (m[1], m[2]) if m else ("", None)
        elif kind == "golang":
            name, _, wanted = word.partition("@")
            name, version = _module(name), wanted if re.match(r"v\d+\.\d+\.\d+", wanted) else None
        elif kind in ("deb", "apk"):
            m = re.fullmatch(r"([a-z0-9][a-z0-9+._-]*)(?::\w+)?=([\w.+:~-]+)", word)
            name, version = (m[1], m[2]) if m and not (kind == "apk" and m[2].startswith("~")) else ("", None)
        else:
            name, _, wanted = word.partition("@" if kind == "cargo" else ":")
            version = exact_version(wanted) or exact_version(given.get("--version") or (given.get("-v") if kind == "gem" else None) or given.get("--vers"))
        if not name or not version:
            continue
        if kind in ("deb", "apk"):
            system = "alpine" if kind == "apk" else "ubuntu" if "ubuntu" in image.lower() else "debian"
            found.package(kind, f"{system}/{name}", version, optional=optional, direct=True)
        else:
            found.package(kind, name, version, qualifiers=origin, optional=optional, direct=True)


def _module(package: str) -> str:
    """The Go module a command is in, as far as its path tells."""
    parts = package.split("/")
    if parts[0] in ("github.com", "gitlab.com", "bitbucket.org"):
        end = 4 if len(parts) > 3 and re.fullmatch(r"v\d+", parts[3]) else 3
        return "/".join(parts[:end]) if len(parts) >= 3 else ""
    if parts[:2] == ["golang.org", "x"]:
        return "/".join(parts[:4] if parts[2:4] == ["tools", "gopls"] else parts[:3])
    if parts[0] == "google.golang.org" and len(parts) > 2:
        return "/".join(parts[:4] if parts[1:3] == ["grpc", "cmd"] else parts[:2])
    return package.partition("/cmd/")[0] if "." in parts[0] else ""


def _clone(found: Listing, words: list[str], optional: bool) -> None:
    ref = next((words[i + 1] for i, w in enumerate(words[:-1]) if w in ("-b", "--branch")), None) or next(
        (w.partition("=")[2] for w in words if w.startswith("--branch=")), None)  # fmt: skip
    url = next((w for w in words if w.startswith("https://")), None)
    if url and ref and re.search(r"\d+\.\d+", ref) and "$" not in url + ref:
        found.repository(url, ref, optional=optional, direct=True)
