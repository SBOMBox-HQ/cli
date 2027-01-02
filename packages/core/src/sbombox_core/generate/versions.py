"""Which release a build takes for a package asked for by a range, such as ``^1.2`` or ``>= 0.3 && < 0.4``.

Without a lockfile a build takes the newest release that fits, so that is what
is listed, with the range beside it (:data:`~sbombox_core.generate.ranges.RANGE`).
Each ecosystem writes ranges its own way; :func:`requirements` reads them all.
Only the registry that has the package is asked, and only about packages that
come from a public one.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

if TYPE_CHECKING:
    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import RegistryClient
    from sbombox_core.model import Component

__all__ = ["ASKED", "Release", "choose", "fits", "releases", "requirements"]

#: One test a version has to pass: an operator and what it is compared with.
Test = tuple[str, str]
_TEST = re.compile(
    r"\s*,?\s*(\^>=|~>|~=|===|==|!=|>=|<=|=>|=<|\^|~|>|<|=)?\s*\"?[vV]?(\d[\w.*+~-]*|[*xX](?:\.[*xX])*)\"?\s*(?:@\w+)?"
)
_ANY = {"", "*", "any", "latest", "x", "-any", "newest", "@stable", "latest.release"}
_BARE_IS_CARET = {"cargo", "julia"}
_BARE_IS_MINIMUM = {"cpan", "cran", "opam", "generic"}
_PARTIAL_IS_PREFIX = {"npm", "helm", "composer", "bower"}
_MAX_NAMES = 60_000


@dataclass(frozen=True)
class Release:
    """One published version."""

    version: str
    #: When it was published, if the registry says.
    when: datetime | None = None
    #: What the build tool takes only when asked for by name: deprecated, yanked or retired.
    withdrawn: bool = field(default=False)
    #: Whether the registry gives it to those who name no version, which npm then prefers to a newer one.
    latest: bool = field(default=False)


# ------------------------------------------------------------------ ranges


def requirements(purl_type: str, text: str | None) -> list[list[Test]] | None:
    """``text`` as alternatives, each of which is a list of tests; ``None`` when it cannot be read."""
    text = (text or "").strip()
    if text.lower() in _ANY:
        return [[]]
    if purl_type == "swift":
        text = _swift(text)
    if m := re.fullmatch(r"([\d.]+)\s*<=\s*v\s*<\s*([\d.]+)", text):  # Elm
        text = f">={m[1]} <{m[2]}"
    if purl_type == "julia":
        text = text.replace(",", "||")
    text = re.sub(r"[(){}\[\]]", " ", text) if purl_type in ("hackage", "opam") else text
    found = []
    for part in re.split(r"\s*\|\|?\s*", text):
        tests = _tests(purl_type, re.sub(r"\s*&&?\s*", " ", part).strip())
        if tests is None:
            return None
        found.append(tests)
    return found


def _swift(text: str) -> str:
    text = re.sub(r",\s*(?:traits|path|name)\s*:.*$", "", text)
    if m := re.fullmatch(r'"([^"]+)"\s*\.\.([.<])\s*"([^"]+)"', text):
        return f">={m[1]} {'<=' if m[2] == '.' else '<'}{m[3]}"
    if m := re.search(r'upToNextMinor\s*\(\s*from:\s*"([^"]+)"', text):
        return f"~{m[1]}"
    if m := re.search(r'from:\s*"([^"]+)"', text):
        return f">={m[1]} <{_next(m[1], 0)}"
    if m := re.search(r'exact(?:Version)?[:(]\s*"([^"]+)"', text):
        return f"={m[1]}"
    return text


def _tests(purl_type: str, text: str) -> list[Test] | None:
    if text.lower() in _ANY:
        return []
    if m := re.fullmatch(r"v?(\d[\w.+]*)\s+-\s+v?(\d[\w.+]*)", text):  # 1.2 - 1.4
        full = m[2].count(".") > 1
        return [(">=", m[1]), ("<=", m[2]) if full else ("<", _next(m[2], m[2].count(".")))]
    found: list[Test] = []
    place = 0
    while place < len(text):
        m = _TEST.match(text, place)
        if m is None or m.end() == place:
            return None
        place = m.end()
        found += _test(purl_type, m[1] or "", m[2])
    return found


def _test(purl_type: str, operator: str, version: str) -> list[Test]:
    parts = re.match(r"\d+(?:\.\d+)*", version)
    if parts is None:
        return []  # "*"
    numbers = parts[0]
    count = numbers.count(".") + 1
    if re.search(r"\.[*xX]", version):  # 1.2.*
        return [("!~", numbers)] if operator == "!=" else [("~=", numbers)]
    if not operator:
        if purl_type in _BARE_IS_CARET:
            operator = "^"
        elif purl_type in _BARE_IS_MINIMUM:
            operator = ">="
        elif purl_type in _PARTIAL_IS_PREFIX and count < 3 and version == numbers:
            return [("~=", numbers)]
    operator = {"": "=", "==": "=", "===": "=", "=>": ">=", "=<": "<="}.get(operator, operator)
    if operator in ("=", "!=", ">=", "<=", ">", "<"):
        return [(operator, version)]
    if operator == "^>=":  # Haskell: the first two numbers are the major version
        return [(">=", version), ("<", _next(numbers, 1))]
    if operator == "^":
        given = numbers.split(".")
        first = next((i for i, n in enumerate(given) if int(n)), len(given) - 1)
        return [(">=", version), ("<", _next(numbers, first))]
    if operator == "~" and purl_type != "composer":
        return [(">=", version), ("<", _next(numbers, min(count - 1, 1)))]
    return [(">=", version), ("<", _next(numbers, max(count - 2, 0)))]  # ~>, ~= and Composer's ~


def _next(version: str, place: int) -> str:
    """The version after ``version`` in its ``place``-th number: 1.2.3 in place 1 is 1.3."""
    numbers = [int(n) for n in re.findall(r"\d+", version.split("-")[0])]
    numbers += [0] * (place + 1 - len(numbers))
    return ".".join(str(n) for n in [*numbers[:place], numbers[place] + 1])


def _order(purl_type: str) -> Callable[[str], Any]:
    if purl_type == "pypi":
        from packaging.version import InvalidVersion, Version

        def python(version: str) -> Any:
            try:
                return Version(version)
            except InvalidVersion:
                return Version("0.dev0")

        return python
    if purl_type == "cpan":
        return _perl
    return _general


def _perl(version: str) -> Any:
    """1.09 is less than 1.1, which is less than v1.200.0."""
    if version.count(".") > 1:
        return tuple(int(n) for n in re.findall(r"\d+", version))
    whole, _, rest = version.replace("_", "").partition(".")
    rest = re.sub(r"\D.*", "", rest)
    return (int(re.sub(r"\D", "", whole) or 0), *(int(rest[i : i + 3].ljust(3, "0")) for i in range(0, len(rest), 3)))


def _general(version: str) -> Any:
    """By the numbers, and then a pre-release before the release."""
    text = version.lstrip("vV").split("+")[0]
    m = re.match(r"\d+(?:\.\d+)*", text)
    numbers = [int(n[:18]) for n in m[0].split(".")] if m else [0]
    while len(numbers) > 1 and not numbers[-1]:
        numbers.pop()
    rest = text[m.end() :] if m else text
    if re.fullmatch(r"-\d+(?:\.\d+)*", rest):  # 1.2-3 of R and LuaRocks
        return (*((2, n, "") for n in numbers), (1, 0, ""), *((2, int(n), "") for n in re.findall(r"\d+", rest)))
    tail = tuple((1, int(p[:18]), "") if p.isdigit() else (2, 0, p) for p in re.findall(r"\d+|[a-z]+", rest.lower()))
    return (*((2, n, "") for n in numbers), (0, 0, "") if tail else (1, 0, ""), *tail)


def _is_early(purl_type: str, version: str) -> bool:
    """Whether it is a pre-release, which builds take only when asked to."""
    if purl_type == "pypi":
        from packaging.version import InvalidVersion, Version

        try:
            return Version(version).is_prerelease
        except InvalidVersion:
            return True
    if purl_type == "cpan":
        return "_" in version or "TRIAL" in version
    if purl_type == "opam":
        return "~" in version
    if purl_type in ("cran", "luarocks", "hackage"):
        return re.search(r"[A-Za-z]", version) is not None
    return re.search(r"\d(?:[-.]?(?:alpha|beta|rc|dev|pre|preview|canary|nightly|snapshot|next|a|b|m)|-[A-Za-z])", version, re.I) is not None


def fits(purl_type: str, tests: Iterable[Test], version: str) -> bool:
    """Whether ``version`` passes every one of ``tests``."""
    order = _order(purl_type)
    here = order(version)
    bare = re.match(r"\d+(?:\.\d+)*", version.lstrip("vV"))
    for operator, wanted in tests:
        if operator in ("~=", "!~"):
            numbers, given = (bare[0].split(".") if bare else []), wanted.split(".")
            numbers += ["0"] * (len(given) - len(numbers))
            if ([int(n) for n in numbers[: len(given)]] == [int(n) for n in given]) != (operator == "~="):
                return False
            continue
        there = order(wanted)
        if operator == "<" and _is_early(purl_type, version) and not _is_early(purl_type, wanted) and bare and order(bare[0]) == there:
            return False  # 2.0-rc1 is not what "< 2.0" is after
        if not {"=": here == there, "!=": here != there, ">=": here >= there, "<=": here <= there,
                ">": here > there, "<": here < there}[operator]:  # fmt: skip
            return False
    return True


def choose(purl_type: str, wanted: str | None, published: Iterable[Release], as_of: datetime | None = None) -> str | None:
    """The newest of ``published`` that ``wanted`` admits, as a build on the day ``as_of`` takes."""
    alternatives = requirements(purl_type, wanted)
    if alternatives is None:
        return None
    fitting = [
        r for r in published
        if (as_of is None or (r.when is not None and r.when <= as_of)) and any(fits(purl_type, a, r.version) for a in alternatives)
    ]  # fmt: skip
    asked_early = any(_is_early(purl_type, v) for a in alternatives for _, v in a)
    for some in (
        [r for r in fitting if not r.withdrawn and (asked_early or not _is_early(purl_type, r.version))],
        [r for r in fitting if not r.withdrawn],
        fitting,
    ):
        if some:
            if as_of is None and purl_type == "npm" and (latest := next((r for r in some if r.latest), None)):
                return latest.version
            return max(some, key=lambda r: (_order(purl_type)(r.version), r.version)).version
    return None


# ------------------------------------------------------------------ what is published


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _seg(value: str) -> str:
    return quote(value, safe="@")


def _when(value: Any) -> datetime | None:
    text = str(value or "").strip().replace(" UTC", "+00:00").replace("Z", "+00:00")
    try:
        found = datetime.fromisoformat(text)
    except ValueError:
        return None
    return found if found.tzinfo else found.replace(tzinfo=UTC)


Ask = Callable[..., Any]


def _deps_dev(system: str) -> Callable[..., list[Release]]:
    def ask(namespace: str | None, name: str, http: Ask) -> list[Release]:
        full = f"{namespace}/{name}" if namespace else name
        data = _dict(http(f"https://api.deps.dev/v3alpha/systems/{system}/packages/{quote(full, safe='')}"))
        return [
            Release(str(_dict(v.get("versionKey")).get("version")), _when(v.get("publishedAt")), bool(v.get("isDeprecated")), bool(v.get("isDefault")))
            for v in map(_dict, _list(data.get("versions")))
        ]

    return ask


def _npm_registry(namespace: str | None, name: str, http: Ask) -> list[Release]:
    data = _dict(http(f"https://registry.npmjs.org/{quote(f'{namespace}/{name}' if namespace else name, safe='@')}"))
    times, latest = _dict(data.get("time")), _dict(data.get("dist-tags")).get("latest")
    return [Release(str(v), _when(times.get(v)), bool(_dict(m).get("deprecated")), v == latest) for v, m in _dict(data.get("versions")).items()]


def _pypi_registry(namespace: str | None, name: str, http: Ask) -> list[Release]:
    found = []
    for version, files in _dict(_dict(http(f"https://pypi.org/pypi/{_seg(name)}/json")).get("releases")).items():
        entries = [_dict(f) for f in _list(files)]
        if entries:
            found.append(Release(str(version), _when(entries[0].get("upload_time_iso_8601")), all(f.get("yanked") is True for f in entries)))
    return found


def crates_index(name: str) -> str:
    """The file of Cargo's own index that has every release of a crate, one to a line."""
    short = name.lower()
    folder = {1: "1", 2: "2", 3: f"3/{short[:1]}"}.get(len(short), f"{short[:2]}/{short[2:4]}")
    return f"https://index.crates.io/{folder}/{_seg(short)}"


def _crates(namespace: str | None, name: str, http: Ask) -> list[Release]:
    text = http(crates_index(name), accept_json=False)
    found = []
    for line in text.splitlines() if isinstance(text, str) else []:
        try:
            entry = _dict(json.loads(line))
        except ValueError:
            continue
        found.append(Release(str(entry.get("vers")), _when(entry.get("pubtime")), bool(entry.get("yanked"))))
    return found


def _rubygems(namespace: str | None, name: str, http: Ask) -> list[Release]:
    """From the index Bundler reads, where a release has a line for each system it is built for."""
    text = http(f"https://rubygems.org/info/{_seg(name)}", accept_json=False)
    found: dict[str, Release] = {}
    for line in text.splitlines() if isinstance(text, str) else []:
        version = re.match(r"\d[\w.]*", line)
        if version:
            when = re.search(r"\bcreated_at:([\dTZ:.+-]+)", line)
            found.setdefault(version[0], Release(version[0], _when(when[1]) if when else None))
    return list(found.values())


def _hackage(namespace: str | None, name: str, http: Ask) -> list[Release]:
    data = _dict(http(f"https://hackage.haskell.org/package/{_seg(name)}.json"))
    return [Release(str(v), None, state != "normal") for v, state in data.items()]


def _julia(namespace: str | None, name: str, http: Ask) -> list[Release]:
    if not re.fullmatch(r"[A-Za-z]\w*", name):
        return []
    text = http(f"https://raw.githubusercontent.com/JuliaRegistries/General/HEAD/{name[0].upper()}/{name}/Versions.toml", accept_json=False)
    blocks = re.findall(r'^\["([^"]+)"\]([^\[]*)', text if isinstance(text, str) else "", re.M)
    return [Release(v, None, "yanked = true" in body) for v, body in blocks]


def _cran(namespace: str | None, name: str, http: Ask) -> list[Release]:
    data = _dict(http(f"https://crandb.r-pkg.org/{_seg(name)}/all"))
    times = _dict(data.get("timeline"))
    return [Release(v, _when(times.get(v))) for v in _dict(data.get("versions"))]


def dart_requirements(name: str, version: str, http: RegistryClient, cache: LookupCache | None) -> list[str] | None:
    """The names of the packages a release on pub.dev needs; ``None`` when it did not say."""
    key = f"pubspec//{name}@{version}"
    kept = cache.get(key) if cache is not None else None
    if kept is not None and isinstance(kept.get("dependencies"), list):
        return [str(n) for n in kept["dependencies"]]
    data = _dict(http.fetch(f"https://pub.dev/api/packages/{_seg(name)}/versions/{quote(version, safe='')}").value)
    if not isinstance(data.get("pubspec"), dict):
        return None
    needs = [str(n) for n in _dict(data["pubspec"].get("dependencies"))]
    if cache is not None:
        cache.put(key, {"dependencies": needs})
    return needs


def _pub(namespace: str | None, name: str, http: Ask) -> list[Release]:
    data = _dict(http(f"https://pub.dev/api/packages/{_seg(name)}"))
    return [Release(str(v.get("version")), _when(v.get("published")), bool(v.get("retracted"))) for v in map(_dict, _list(data.get("versions")))]


def _composer(namespace: str | None, name: str, http: Ask) -> list[Release]:
    if not namespace:
        return []
    data = _dict(_dict(http(f"https://repo.packagist.org/p2/{_seg(namespace)}/{_seg(name)}.json")).get("packages"))
    return [Release(str(v.get("version")).removeprefix("v"), _when(v.get("time"))) for v in map(_dict, _list(data.get(f"{namespace}/{name}")))]


def _hex(namespace: str | None, name: str, http: Ask) -> list[Release]:
    data = _dict(http(f"https://hex.pm/api/packages/{_seg(name)}"))
    retired = _dict(data.get("retirements"))
    return [Release(str(v.get("version")), _when(v.get("inserted_at")), v.get("version") in retired) for v in map(_dict, _list(data.get("releases")))]


def _cocoapods(namespace: str | None, name: str, http: Ask) -> list[Release]:
    data = _dict(http(f"https://trunk.cocoapods.org/api/v1/pods/{_seg(name.split('/')[0])}"))
    return [Release(str(v.get("name")), _when(v.get("created_at"))) for v in map(_dict, _list(data.get("versions")))]


def _terraform(namespace: str | None, name: str, http: Ask) -> list[Release]:
    path = [*(namespace or "").split("/"), name]
    if "." in path[0]:  # OpenTofu's registry has the same packages as Terraform's; others are not asked
        if path.pop(0) not in ("registry.terraform.io", "registry.opentofu.org"):
            return []
    kind = "modules" if len(path) == 3 else "providers"
    if len(path) not in (2, 3) or not all(path):
        return []
    data = _dict(http(f"https://registry.terraform.io/v1/{kind}/{'/'.join(map(_seg, path))}/versions"))
    found = data.get("versions") if kind == "providers" else _dict(next(iter(_list(data.get("modules"))), None)).get("versions")
    return [Release(str(v.get("version"))) for v in map(_dict, _list(found))]


def _opam(namespace: str | None, name: str, http: Ask) -> list[Release]:
    page = http(f"https://opam.ocaml.org/packages/{_seg(name)}/", accept_json=False)
    text = page if isinstance(page, str) else ""
    newest = re.findall(r'class="package-version">([^<]+)<', text)[:1]  # its own page, and links to the others
    return [Release(v) for v in dict.fromkeys(newest + re.findall(rf"/{re.escape(name)}\.([^\"'/\s<>]+)/\"", text))]


def _luarocks(namespace: str | None, name: str, http: Ask) -> list[Release]:
    data = _dict(_dict(http("https://luarocks.org/manifest.json")).get("repository"))
    return [Release(str(v)) for v in _dict(data.get(name)) if not str(v).startswith(("scm", "dev", "cvs", "git"))]


def _elm(owner: str, name: str, http: Ask) -> list[Release]:
    data = _dict(http(f"https://package.elm-lang.org/packages/{_seg(owner)}/{_seg(name)}/releases.json"))
    return [Release(str(v), datetime.fromtimestamp(t, UTC) if isinstance(t, int) else None) for v, t in data.items()]


def _tags(host: str, path: str, http: Ask) -> list[Release]:
    """The tags of a Git repository, as Git itself asks for them."""
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", path):
        return []
    text = http(f"https://{host}/{path.removesuffix('.git')}/info/refs?service=git-upload-pack", accept_json=False)
    return [Release(v) for v in dict.fromkeys(re.findall(r"refs/tags/v?(\d+\.\d+[\w.+-]*)$", text if isinstance(text, str) else "", re.M))]


def repository_of(component: Component) -> str | None:
    """Address of the public forge a component with the purl of a repository is on."""
    purl = component.purl or ""
    if m := re.fullmatch(r"pkg:github/([\w.-]+)/([\w.-]+)", purl.partition("?")[0].partition("#")[0]):
        return f"github.com/{m[1]}/{m[2]}"
    address = next((r.url for r in component.external_references if r.type == "vcs"), "")
    m = re.fullmatch(r"https://((?:gitlab\.com|codeberg\.org)/[\w.-]+/[\w.-]+?)(?:\.git)?/?", address)
    return m[1] if m and purl.startswith("pkg:generic/") else None


def branch_head(repository: str, branch: str, client: RegistryClient) -> str | None:
    """The commit a branch ends at now, which is what a build that names the branch takes."""
    text = client.fetch(f"https://{repository}/info/refs?service=git-upload-pack", accept_json=False).value
    name = "HEAD" if branch == "HEAD" else rf"refs/(?:heads|tags)/{re.escape(branch.removeprefix('refs/heads/'))}"
    m = re.search(rf"([0-9a-f]{{40}}) {name}(?=[\x00\n]|$)", text if isinstance(text, str) else "")
    return m[1] if m else None


def _swift_tags(namespace: str | None, name: str, http: Ask) -> list[Release]:
    host, _, owner = (namespace or "").partition("/")
    return _tags("github.com", f"{owner}/{name}", http) if host == "github.com" else []


def _bower(namespace: str | None, name: str, http: Ask) -> list[Release]:
    url = str(_dict(http(f"https://registry.bower.io/packages/{_seg(name)}")).get("url") or "")
    m = re.fullmatch(r"(?:https?|git)://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?/?", url)
    return _tags("github.com", m[1], http) if m else []


def _brew(namespace: str | None, name: str, http: Ask) -> list[Release]:
    """Homebrew has one version of each, the current one."""
    from sbombox_core.enrich.language_registries import homebrew

    data = homebrew(namespace, name, http)
    version = _dict(data.get("versions")).get("stable") or data.get("version")
    return [Release(str(version).split(",")[0])] if version else []


#: purl type -> what lists the releases of a package.
ASKED: dict[str, Callable[..., list[Release]]] = {
    "pypi": _deps_dev("pypi"), "npm": _deps_dev("npm"), "cargo": _crates, "gem": _rubygems,
    "hackage": _hackage, "julia": _julia, "cran": _cran, "pub": _pub, "composer": _composer, "hex": _hex,
    "cocoapods": _cocoapods, "terraform": _terraform, "opam": _opam, "luarocks": _luarocks, "swift": _swift_tags,
    "bower": _bower, "brew": _brew, "golang": _deps_dev("go"),
}  # fmt: skip


#: Asked when the first source did not answer.
_INSTEAD: dict[str, Callable[..., list[Release]]] = {"npm": _npm_registry, "pypi": _pypi_registry}


def releases(
    purl_type: str, namespace: str | None, name: str, client: RegistryClient, cache: LookupCache | None = None
) -> list[Release]:
    """Every version of a package there is, newest or not."""
    from sbombox_core.enrich.cache import GAP_AGE

    key = f"versions/{purl_type}/{namespace or ''}/{name}"
    stored = cache.get(key) if cache is not None else None
    if stored is not None and isinstance(stored.get("versions"), list):
        return [Release(str(v[0]), _when(v[1]), bool(v[2]), len(v) == 4 and bool(v[3])) for v in stored["versions"] if isinstance(v, list) and len(v) in (3, 4)]
    final = True

    def http(url: str, *, accept_json: bool = True) -> Any:
        nonlocal final
        answer = client.fetch(url, accept_json=accept_json)
        final = final and answer.final
        return answer.value

    found = _elm(namespace or "", name, http) if purl_type == "github" else ASKED[purl_type](namespace, name, http)
    if not final and not found and purl_type in _INSTEAD:
        final = True
        found = _INSTEAD[purl_type](namespace, name, http)
    found = [r for r in found[:_MAX_NAMES] if re.fullmatch(r"[\w.+~:-]{1,100}", r.version) and re.search(r"\d", r.version)]
    if cache is not None and final and found:
        cache.put(key, {"versions": [[r.version, r.when.isoformat() if r.when else None, r.withdrawn, *([True] if r.latest else [])] for r in found]}, max_age=GAP_AGE)
    return found


#: Helm repositories anyone can read, by the start of their address. What they have is read from the repository's own index.
_CHARTS = tuple(f"https://{host}/" for host in (
    "grafana.github.io prometheus-community.github.io stefanprodan.github.io kubernetes-sigs.github.io kubernetes.github.io "
    "kubeflow.github.io ray-project.github.io open-telemetry.github.io fluxcd-community.github.io argoproj.github.io "
    "bitnami-labs.github.io strimzi.io istio-release.storage.googleapis.com charts.bitnami.com charts.jetstack.io charts.helm.sh "
    "helm.elastic.co helm.releases.hashicorp.com helm.min.io charts.min.io charts.chaos-mesh.org charts.external-secrets.io "
    "helm.cilium.io helm.traefik.io traefik.github.io helm.datadoghq.com helm.nginx.com kyverno.github.io aws.github.io "
    "charts.gitlab.io charts.longhorn.io charts.rook.io charts.crossplane.io dandydeveloper.github.io"
).split())  # fmt: skip
_MAX_INDEX = 40_000_000


def public_charts(repository: str | None) -> str | None:
    """The address of a Helm repository's index, if everyone can read it."""
    address = (repository or "").partition("?")[0].rstrip("/") + "/"
    return address + "index.yaml" if address.startswith(_CHARTS) else None


def charts(index: str, client: RegistryClient) -> dict[str, list[Release]]:
    """The releases of every chart in a Helm repository, whose index can have a hundred thousand lines."""
    text = client.fetch(index, raw=_MAX_INDEX).value
    found: dict[str, list[Release]] = {}
    name, when, listed = "", None, False
    for line in text.decode("utf-8", "replace").splitlines() if isinstance(text, bytes) else ():
        if not line.startswith(" "):
            listed = line.startswith("entries:")
        if not listed or line.startswith("     "):
            continue
        if m := re.match(r"  [\"']?([\w.-]+)[\"']?:\s*$", line):
            name = m[1]
        if line.startswith("  - "):  # the next release; its fields are in the order of the alphabet
            when = None
        m = re.match(r"  [- ] (version|created):\s*[\"']?([^\s\"']+)", line)
        if m and m[1] == "created":
            when = _when(m[2])
        elif m and name:
            found.setdefault(name, []).append(Release(m[2], when))
    return found


def perl_release(module: str, wanted: str | None, client: RegistryClient) -> tuple[str, str, datetime | None, str | None] | None:
    """The CPAN distribution a Perl module is in, the version that fits, when it was released, and by whom."""
    text = re.sub(r"\s", "", wanted or "")
    text = "" if text in ("*", "0") else text if re.match(r"[<>=!]", text) else f">={text}"
    query = f"?version={quote(text, safe='')}" if text else ""
    data = _dict(client.fetch(f"https://fastapi.metacpan.org/v1/download_url/{quote(module, safe=':')}{query}").value)
    name, version = data.get("distribution"), str(data.get("version") or "")
    if not isinstance(name, str) or not re.fullmatch(r"[\w.-]+", name) or not re.fullmatch(r"v?\d[\w.]*", version):
        return None
    author = re.search(r"/authors/id/\w/\w\w/([A-Z\d-]+)/", str(data.get("download_url") or ""))
    return name, version, _when(data.get("date")), author[1] if author else None
