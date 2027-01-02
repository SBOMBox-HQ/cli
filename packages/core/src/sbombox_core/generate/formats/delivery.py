"""What software is delivered and set up with: container images, Helm, Terraform, Ansible, Puppet, Chef and CI."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from packageurl import PackageURL

from sbombox_core.generate.formats.installs import installs
from sbombox_core.generate.formats.languages import _tables, _text, _yaml
from sbombox_core.generate.formats.listing import Listing, exact_version
from sbombox_core.generate.lockfiles import _dict, _json, _str, _yaml_documents
from sbombox_core.model.component import Component, ComponentType
from sbombox_core.util.substitute import substitute

# ------------------------------------------------------------------ container images


def add_image(found: Listing, reference: str, *, optional: bool = False, direct: bool = True) -> Component | None:
    """Add the image ``reference`` names, such as ``ghcr.io/org/app:1.2@sha256:…``."""
    text = reference.strip().strip("\"'").removeprefix("docker://").removeprefix("oci://")
    m = re.fullmatch(
        r"(?:((?:[\w-]+\.)+[\w-]+(?::\d+)?|localhost(?::\d+)?)/)?"
        r"([a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*)(?::([\w][\w.-]*))?(?:@(sha256:[0-9a-f]{64}))?",
        text,
    )
    if m is None or m[2] == "scratch" or m[1] in ("localhost",):
        return None
    registry, path, tag, digest = m.groups()
    if registry in ("docker.io", "index.docker.io", "registry-1.docker.io"):
        registry = None
    namespace, _, name = path.rpartition("/")
    if namespace == "library" and registry is None:
        namespace = ""
    qualifiers = {"repository_url": registry} if registry else {}
    if digest and tag:
        qualifiers["tag"] = tag
    purl = PackageURL("docker", namespace or None, name, digest or tag, qualifiers or None).to_string()
    component = Component(
        type=ComponentType.CONTAINER, name=name, group=namespace or None, version=tag or digest, purl=purl
    )
    return found.add(component, key=text, optional=optional, direct=direct, wanted=None if tag or digest else "latest")


def _fill(text: str, values: dict[str, str]) -> str:
    """Put in the values of ``$NAME``, ``${NAME}`` and ``${NAME:-default}``."""
    for _ in range(5):
        new = substitute(r"\$\{(\w+)(?::?-([^}]*))?\}|\$(\w+)", lambda m: values.get(m[1] or m[3]) or m[2] or m[0], text)
        if new == text:
            break
        text = new
    return text


def dockerfile(path: Path) -> Listing | None:
    """The images a Dockerfile builds on, and what it installs at a fixed version.

    Only the last stage is delivered, with the images files are copied from.
    """
    text = re.sub(r"\\\s*\n", " ", re.sub(r"^\s*#[^\n]*\n", "", _text(path), flags=re.M))
    text = re.sub(r"^([ \t]*RUN[^\n]*?)<<-?[\"']?(\w+)[\"']?([^\n]*)\n(.*?)\n\s*\2[ \t]*$",
                  lambda m: m[1] + ";" + ";".join(m[4].splitlines()), text, flags=re.M | re.S)  # fmt: skip
    values: dict[str, str] = {}
    stages: list[tuple[str, str]] = []
    copied: dict[int, set[str]] = {}
    inside: dict[str, str] = {}
    settings: dict[int, dict[str, str]] = {}
    commands: dict[int, list[str]] = {}
    for word, rest in re.findall(r"^[ \t]*(\w+)[ \t]+([^\n]*)", text, re.M):
        if word.upper() == "ARG" and not stages:
            for name, value in re.findall(r"(\w+)=(\"[^\"]*\"|'[^']*'|\S*)", rest):
                values[name] = _fill(value.strip("\"'"), values)
        elif word.upper() == "FROM":
            m = re.match(r"(?:--\S+\s+)*(\S+)(?:\s+[Aa][Ss]\s+(\S+))?", rest)
            if m:
                stages.append((_fill(m[1], values), (m[2] or "").lower()))
        elif word.upper() == "COPY" and stages and (m := re.search(r"--from=(\S+)", rest)):
            copied.setdefault(len(stages) - 1, set()).add(m[1].lower())
        elif word.upper() in ("ARG", "ENV") and stages:
            for name, value in re.findall(r"(\w+)=(\"[^\"]*\"|'[^']*'|\S*)", rest) or [tuple(rest.partition(" ")[::2])]:
                value = _fill(value.strip().strip("\"'"), {**values, **inside})
                inside[name] = re.sub(rf"\$\{{{re.escape(name)}\}}|\${re.escape(name)}(?!\w)", "", value)  # what the image had before
                settings.setdefault(len(stages) - 1, {})[name] = inside[name]
        elif word.upper() in ("RUN", "ADD") and stages:
            commands.setdefault(len(stages) - 1, []).append(_shell(rest, {**values, **inside}))
    if not stages:
        return None
    names = {name: i for i, (_, name) in enumerate(stages) if name}
    delivered: set[int] = set()
    index: int | None = len(stages) - 1
    while index is not None and index not in delivered:
        delivered.add(index)
        index = names.get(stages[index][0].lower())
    found = Listing("Docker", path)
    for i, (image, _) in enumerate(stages):
        if image.lower() not in names and "$" not in image:
            add_image(found, image, optional=i not in delivered)
    for i in delivered:
        for source in copied.get(i, ()):
            if source not in names and not source.isdigit() and re.search(r"[/:]", source):
                add_image(found, _fill(source, values))
    for i, lines in commands.items():
        base = i
        while (at := names.get(stages[base][0].lower())) is not None and at < base:
            base = at
        installs(found, "\n".join(lines), stages[base][0], settings=settings.get(i, {}), optional=i not in delivered)
    return found.finish() if found.components else None


def _shell(commands: str, values: dict[str, str]) -> str:
    """The commands with their variables filled in, those they set themselves too."""
    here = dict(values)
    for name, value in re.findall(r"(?:^|[;&]|\s)(?:export\s+)?([A-Za-z_]\w*)=(\"[^\"]*\"|'[^']*'|[^\s;&]+)", commands):
        value = _fill(value.strip("\"'"), here)
        if "$" not in value and "`" not in value:
            here[name] = value
    return _fill(commands, here)


def compose(path: Path) -> Listing | None:
    values = dict(re.findall(r"^\s*(\w+)=[\"']?([^\"'\n]*)", _text(path.with_name(".env")), re.M))
    found = Listing("Docker Compose", path)
    for service in _dict(_yaml(path, aliases=True).get("services")).values():
        service = _dict(service)
        image = _fill(str(service.get("image") or ""), values)
        if image and "$" not in image and not service.get("build"):
            add_image(found, image)
    return found.finish() if found.components else None


_WORKLOAD = re.compile(r"^kind:\s*[\"']?(?:Deployment|StatefulSet|DaemonSet|ReplicaSet|Pod|Job|CronJob|Rollout|Workflow\w*|"
                       r"\w*Task\w*|Pipeline\w*|Service|List|Kustomization)\b", re.M)  # fmt: skip


def kubernetes(path: Path) -> Listing | None:
    """The images of the workloads in a manifest, and those a kustomization puts in their place."""
    text = _text(path)
    if "apiVersion:" not in text and path.name not in KUSTOMIZATIONS:
        return None
    found = Listing("Kubernetes", path)
    if path.name in KUSTOMIZATIONS or "kind: Kustomization" in text:
        for entry in _tables(_yaml(path, aliases=True).get("images")):
            name, tag, digest = entry.get("newName") or entry.get("name"), entry.get("newTag"), entry.get("digest")
            if name and (tag or digest):
                add_image(found, f"{name}{f':{tag}' if tag else ''}{f'@{digest}' if digest else ''}")
        data = _yaml(path, aliases=True)
        for chart in _tables(data.get("helmCharts")):
            _chart(found, _str(chart.get("name")), str(chart.get("version") or ""), str(chart.get("repo") or ""))
        for entry in [*(data.get("resources") or []), *(data.get("bases") or []), *(data.get("components") or [])]:
            _remote_base(found, str(entry))
        return found.finish() if found.components else None
    if _GITOPS.search(text):
        _gitops(found, path)
    if _WORKLOAD.search(text):
        for image in re.findall(r"^\s*(?:-\s+)?image:[ \t]*[\"']?([^\s\"'{}$#]+)[\"']?[ \t]*(?:#.*)?$", text, re.M):
            add_image(found, image)
    return found.finish() if found.components else None


def _chart(found: Listing, name: str | None, version: str, repository: str) -> None:
    if not name or name.startswith((".", "/")) or "{{" in name + version:
        return
    qualifiers = {"repository_url": repository} if "://" in repository and "{{" not in repository else {}
    added = found.package("helm", name, exact_version(version), wanted=version or "*", qualifiers=qualifiers, direct=True)
    if added is not None:
        added.type = ComponentType.APPLICATION


def _remote_base(found: Listing, address: str) -> None:
    """A folder of another repository that a kustomization builds on: ``https://github.com/org/app//deploy?ref=v1``."""
    m = re.match(r"(?:git::)?(?:https://|git@)?((?:github|gitlab)\.com|bitbucket\.org)[/:]([\w.-]+)/([\w.-]+)(.*)", address)
    if m:
        ref = re.search(r"[?&](?:ref|version)=([\w./-]+)", m[4]) or re.match(r"/(?:releases/download|raw|blob|tree)/([\w.-]+)", m[4])
        found.repository(f"https://{m[1]}/{m[2]}/{m[3].removesuffix('.git')}", ref[1] if ref else None, direct=True)


_GITOPS = re.compile(r"^kind:\s*[\"']?(?:HelmRelease|HelmChart|OCIRepository|GitRepository|Application|ApplicationSet)\b", re.M)


def _gitops(found: Listing, path: Path) -> None:
    """The charts and repositories Flux, Argo CD and K3s are told to install."""
    beside = [path, *sorted(p for p in path.parent.glob("*.y*ml") if p != path and not p.is_symlink())[:50]]
    documents = [_dict(d) for p in beside for d in (_yaml_documents(p) if _FLUX_SOURCE.search(_text(p)) or p == path else ())]
    addresses = {
        (d.get("kind"), _dict(d.get("metadata")).get("name")): str(_dict(d.get("spec")).get("url") or "") for d in documents
    }
    for document in (_dict(d) for d in _yaml_documents(path)):
        kind, group, spec = document.get("kind"), str(document.get("apiVersion") or ""), _dict(document.get("spec"))
        if kind == "HelmRelease" and "fluxcd" in group:
            chart = _dict(_dict(spec.get("chart")).get("spec"))
            source = _dict(chart.get("sourceRef"))
            if source.get("kind", "HelmRepository") == "HelmRepository":
                _chart(found, _str(chart.get("chart")), str(chart.get("version") or ""),
                       addresses.get(("HelmRepository", source.get("name")), ""))  # fmt: skip
            for image in _chart_images(spec.get("values"), ""):
                add_image(found, image)
        elif kind == "OCIRepository" and "fluxcd" in group:
            ref = _dict(spec.get("ref"))
            repository, _, name = str(spec.get("url") or "").rpartition("/")
            _chart(found, name, str(ref.get("tag") or ref.get("semver") or ""), repository)
        elif kind == "GitRepository" and "fluxcd" in group:
            ref = _dict(spec.get("ref"))
            if revision := _str(ref.get("commit")) or _str(ref.get("tag")):
                found.repository(str(spec.get("url") or ""), revision, direct=True)
        elif kind == "HelmChart" and "cattle" in group:
            _chart(found, _str(spec.get("chart")), str(spec.get("version") or ""), str(spec.get("repo") or ""))
        elif kind in ("Application", "ApplicationSet") and "argoproj" in group:
            spec = _dict(_dict(spec.get("template")).get("spec")) if kind == "ApplicationSet" else spec
            for source in [_dict(spec.get("source")), *_tables(spec.get("sources"))]:
                address, revision = str(source.get("repoURL") or ""), str(source.get("targetRevision") or "")
                if source.get("chart"):
                    _chart(found, _str(source.get("chart")), revision, address)
                elif re.fullmatch(r"[0-9a-f]{40}|v?\d+\.\d[\w.-]*", revision) and "{{" not in address:
                    found.repository(address, revision, direct=True)


_FLUX_SOURCE = re.compile(r"^kind:\s*HelmRepository\b", re.M)


def helmfile(path: Path) -> Listing | None:
    found = Listing("Helm", path)
    addresses: dict[str, str] = {}
    for document in _yaml_documents(path):
        data = _dict(document)
        addresses |= {str(r.get("name")): str(r.get("url") or "") for r in _tables(data.get("repositories"))}
        for release in _tables(data.get("releases")):
            repository, _, name = str(release.get("chart") or "").rpartition("/")
            if repository in addresses or repository.startswith("oci://"):
                _chart(found, name, str(release.get("version") or ""), addresses.get(repository, repository))
    return found.finish() if found.components else None


KUSTOMIZATIONS = ("kustomization.yaml", "kustomization.yml", "Kustomization")


# ------------------------------------------------------------------ Helm


def helm(path: Path) -> Listing | None:
    """``Chart.yaml`` and older ``requirements.yaml``, in the versions of the lockfile beside it."""
    lock = path.with_name({"Chart.yaml": "Chart.lock", "requirements.yaml": "requirements.lock"}.get(path.name, ""))
    chosen = {
        (str(e.get("name")), str(e.get("repository") or "")): str(e.get("version"))
        for e in _tables(_yaml(lock).get("dependencies") if lock.is_file() else None)
    }
    found = Listing("Helm", path)
    for entry in _tables(_yaml(path).get("dependencies")):
        name, repository = _str(entry.get("name")), str(entry.get("repository") or "")
        if not name or repository.startswith("file:"):
            continue
        wanted = str(entry.get("version") or "")
        version = chosen.get((name, repository)) or exact_version(wanted)
        qualifiers = {"repository_url": repository} if "://" in repository else {}
        added = found.package("helm", name, version, wanted=wanted or "*", qualifiers=qualifiers, direct=True)
        if added is not None:
            added.type = ComponentType.APPLICATION
    if path.name == "Chart.yaml":
        data = _yaml(path)
        for image in _chart_images(_yaml(path.with_name("values.yaml")), str(data.get("appVersion") or "")):
            add_image(found, image)
    return found.finish() if found.components else None


def _chart_images(values: Any, own: str, depth: int = 0) -> Iterator[str]:
    """The images in a chart's values: ``repository`` and ``tag``, or ``image`` in one piece."""
    if isinstance(values, list):
        for value in values:
            yield from _chart_images(value, own, depth + 1)
    if not isinstance(values, dict) or depth > 12:
        return
    repository = values.get("repository")
    if isinstance(repository, str) and repository and ("tag" in values or "digest" in values or "pullPolicy" in values):
        registry, tag, digest = values.get("registry"), values.get("tag"), values.get("digest") or values.get("sha")
        tag = str(tag) if tag not in (None, "") else (own if depth == 1 else "")
        name = f"{registry}/{repository}" if isinstance(registry, str) and registry else repository
        digest = f"sha256:{str(digest).removeprefix('sha256:')}" if digest else ""
        yield f"{name}{f':{tag}' if tag else ''}{f'@{digest}' if digest else ''}"
    for key, value in values.items():
        if key == "image" and isinstance(value, str) and re.search(r"[\w/]:[\w.-]+$", value):
            yield value
        else:
            yield from _chart_images(value, own, depth + 1)


def helmfile_lock(path: Path) -> Listing | None:
    found = Listing("Helm", path)
    for entry in _tables(_yaml(path).get("dependencies")):
        name, version, repository = _str(entry.get("name")), _str(entry.get("version")), str(entry.get("repository") or "")
        if name and version:
            found.package("helm", name, version, qualifiers={"repository_url": repository} if "://" in repository else {})
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Terraform and OpenTofu


def terraform_lock(path: Path) -> Listing | None:
    found = Listing("Terraform", path)
    for name, body in re.findall(r'^provider\s+"([^"]+)"\s*\{(.*?)^\}', _text(path), re.S | re.M):
        version = re.search(r'^\s*version\s*=\s*"([^"]+)"', body, re.M)
        found.package("terraform", name, version[1] if version else None, direct=True)
    return found.finish() if found.components else None


def terraform(path: Path) -> Listing | None:
    """Providers and modules in ``.tf`` files; the lockfile beside them settles the providers' versions."""
    text = re.sub(r"^\s*(?:#|//)[^\n]*|/\*.*?\*/", "", _text(path), flags=re.M | re.S)
    host = "registry.opentofu.org" if path.suffix == ".tofu" else "registry.terraform.io"
    found = Listing("Terraform", path)
    locked = {c.purl and c.purl.partition("@")[0] for c in (terraform_lock(path.with_name(".terraform.lock.hcl")) or found).components}
    for block in _blocks(text, r"required_providers\s*"):
        for body in re.findall(r"[\w-]+\s*=\s*\{(.*?)\}", block, re.S):
            given = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', body))
            source = given.get("source", "")
            name = source if source.count("/") == 2 else f"{host}/{source}"
            if source.count("/") in (1, 2) and f"pkg:terraform/{name}" not in locked:
                wanted = given.get("version", "")
                found.package("terraform", name, exact_version(wanted), wanted=wanted or "*", direct=True)
    for block in _blocks(text, r'module\s+"[^"]*"\s*'):
        given = dict(re.findall(r'^\s*(source|version)\s*=\s*"([^"]*)"', block, re.M))
        _terraform_module(found, given.get("source", ""), given.get("version", ""), host)
    return found.finish() if found.components else None


def _blocks(text: str, start: str) -> Iterator[str]:
    """What is between the braces after each ``start``."""
    for m in re.finditer(rf"^\s*{start}\{{", text, re.M):
        depth, end = 1, m.end()
        while end < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[end], 0)
            end += 1
        yield text[m.end() : end - 1]


def _terraform_module(found: Listing, source: str, wanted: str, host: str) -> None:
    if not source or source.startswith((".", "/")) or "${" in source:
        return
    address, _, query = source.partition("?")
    ref = re.search(r"\bref=([^&]+)", query)
    if re.fullmatch(r"(?:[\w.-]+\.\w+/)?[\w-]+/[\w-]+/[\w-]+(?://.*)?", address) and not address.startswith("github.com/"):
        name = re.sub(r"(?<=\w)//.*", "", address)
        found.package("terraform", name if name.count("/") == 3 else f"{host}/{name}", exact_version(wanted),
                      wanted=wanted or "*", direct=True)  # fmt: skip
    elif m := re.match(r"(?:git::)?(?:https?://|ssh://)?(?:git@)?([\w.-]+)[/:]([\w./-]+?)(?:\.git)?(?://.*)?$", address):
        if "github" in m[1] or "gitlab" in m[1] or "bitbucket" in m[1] or address.startswith("git::"):
            found.repository(f"https://{m[1]}/{m[2]}", ref[1] if ref else None, direct=True)


# ------------------------------------------------------------------ Ansible, Puppet, Chef


def ansible(path: Path) -> Listing | None:
    documents = list(_yaml_documents(path))
    data = documents[0] if documents else None
    found = Listing("Ansible", path)
    if path.name == "galaxy.yml":
        for name, wanted in _dict(_dict(data).get("dependencies")).items():
            _collection(found, str(name), str(wanted))
        return found.finish() if found.components else None
    roles = data if isinstance(data, list) else _dict(data).get("roles")
    for entry in roles if isinstance(roles, list) else ():
        entry = {"name": entry} if isinstance(entry, str) else _dict(entry)
        source, version = str(entry.get("src") or entry.get("name") or entry.get("role") or ""), str(entry.get("version") or "")
        if "://" in source or source.startswith("git@"):
            found.repository(source.removeprefix("git+"), version or None, name=_str(entry.get("name")), direct=True)
        elif re.fullmatch(r"[\w-]+\.[\w-]+", source):
            found.package("generic", source, exact_version(version) and version, wanted=version or "*", direct=True)
    collections = _dict(data).get("collections") if isinstance(data, dict) else None
    for entry in collections if isinstance(collections, list) else ():
        entry = {"name": entry} if isinstance(entry, str) else _dict(entry)
        name, version = str(entry.get("name") or entry.get("source") or ""), str(entry.get("version") or "")
        if "://" in name or name.startswith("git@"):
            found.repository(name.removeprefix("git+").partition(",")[0], version or None, direct=True)
        else:
            _collection(found, name, version)
    return found.finish() if found.components else None


def _collection(found: Listing, name: str, wanted: str) -> None:
    if re.fullmatch(r"\w+\.\w+", name):
        version = exact_version(wanted)
        address = f"https://galaxy.ansible.com/download/{name.replace('.', '-')}-{version}.tar.gz"
        found.package("generic", name, version, wanted=wanted or "*", direct=True,
                      qualifiers={"download_url": address} if version else None)  # fmt: skip


def puppet(path: Path) -> Listing | None:
    found = Listing("Puppet", path)
    if path.name == "metadata.json":
        data = _dict(_json(path))
        if "operatingsystem_support" not in data and "requirements" not in data:
            return None
        for entry in _tables(data.get("dependencies")):
            _puppet_module(found, str(entry.get("name")), str(entry.get("version_requirement") or ""))
        return found.finish() if found.components else None
    text = re.sub(r"#[^\n]*", "", _text(path))
    forge = re.search(r"^\s*forge\s*\(?\s*['\"]([^'\"]+)", text, re.M)
    known = forge is None or re.match(r"https?://forge(?:api)?\.puppet(?:labs)?\.com", forge[1]) is not None
    for name, rest in re.findall(r"^\s*mod\s*\(?\s*['\"]([^'\"]+)['\"]((?:[^\n]*,\s*\n)*[^\n]*)", text, re.M):
        given = dict(re.findall(r":?(\w+)(?:\s*=>|:)\s*['\"]([^'\"]+)['\"]", rest))
        if url := given.get("git"):
            ref = given.get("ref") or given.get("tag") or given.get("commit") or given.get("branch")
            found.repository(url, ref, direct=True)
        else:
            wanted = re.search(r",\s*['\"]([^'\"]+)['\"]", rest)
            _puppet_module(found, name, wanted[1] if wanted else "", known)
    return found.finish() if found.components else None


def _puppet_module(found: Listing, name: str, wanted: str, known: bool = True) -> None:
    name = name.replace("/", "-")
    if re.fullmatch(r"\w+-\w+", name):
        version = exact_version(wanted)
        address = f"https://forgeapi.puppet.com/v3/files/{name}-{version}.tar.gz"
        found.package("generic", name, version, wanted=wanted or "*", direct=True,
                      qualifiers={"download_url": address} if version and known else None)  # fmt: skip


def chef(path: Path) -> Listing | None:
    """``Berksfile.lock`` and ``Policyfile.lock.json``."""
    found = Listing("Chef", path)
    sources_ = re.findall(r"^\s*(?:source|default_source)\s*\(?\s*['\"]([^'\"]+)", _text(path.with_name("Berksfile")), re.M)
    public = all("supermarket.chef.io" in s for s in sources_)

    def add(name: str, version: str, url: str | None, revision: str | None, direct: bool) -> None:
        if url:
            found.repository(url, revision, name=name, version=version, direct=direct)
        else:
            address = f"https://supermarket.chef.io/cookbooks/{name}/versions/{version}/download"
            found.package("generic", name, version, qualifiers={"download_url": address} if public else {}, direct=direct)

    if path.suffix == ".json":
        for name, entry in _dict(_dict(_json(path)).get("cookbook_locks")).items():
            options = _dict(_dict(entry).get("source_options"))
            if version := _str(_dict(entry).get("version")):
                if options.get("path") is None:
                    add(name, version, _str(options.get("git")), _str(options.get("revision")), False)
        return found.finish() if found.components else None
    text = _text(path)
    head, _, graph = text.partition("GRAPH\n")
    sources: dict[str, dict[str, str]] = {}
    current = ""
    for line in head.splitlines()[1:]:
        if m := re.fullmatch(r"  ([\w-]+)(?: \(.*\))?", line):
            current = m[1]
            sources[current] = {}
        elif m := re.fullmatch(r"    (\w+): (.+)", line):
            sources[current][m[1]] = m[2]
    for line in graph.splitlines():
        if m := re.fullmatch(r"  ([\w-]+) \(([\w.]+)\)", line):
            current = m[1]
            given = sources.get(current, {})
            if "path" not in given:
                add(current, m[2], given.get("git"), given.get("revision"), current in sources)
        elif m := re.fullmatch(r"    ([\w-]+) \(.*\)", line):
            found.link(current, m[1])
    return found.finish() if found.components else None


# ------------------------------------------------------------------ CI and Jenkins


def ci(path: Path) -> Listing | None:
    """The images and shared steps a pipeline runs in. They build the software and are not part of it."""
    text = re.sub(r"^\s*#[^\n]*", "", _text(path), flags=re.M)
    found = Listing("CI", path)
    # ``name`` is a step's or a label's on GitHub, and an image's elsewhere.
    keys = "image|container" if ".github" in path.parts or path.stem == "action" else "image|container|name"
    for image in re.findall(rf"^\s*(?:-\s+)?(?:{keys})\s*:[ \t]*[\"']?([^\s\"'{{}}$#]+[:/@][^\s\"'{{}}$#]+)", text, re.M):
        if not image.startswith((".", "/")) and "://" not in image.removeprefix("docker://"):
            add_image(found, image, optional=True)
    for name, version in re.findall(r"^\s*(?:-\s+)?\w+\s*:\s*[\"']?((?:circleci|[\w-]+)/[\w-]+)@([\d.]+)", text, re.M):
        if "circleci" in path.as_posix():
            found.package("generic", name, version, optional=True, direct=True)
    for step, comment in re.findall(r"^\s*(?:-\s+)?uses\s*:[ \t]*[\"']?([^\s\"'#]+)[\"']?[ \t]*(#[^\n]*)?", text, re.M):
        if step.startswith("docker://"):
            add_image(found, step, optional=True)
        elif m := re.fullmatch(r"([\w.-]+)/([\w.-]+)(/[^@]*)?@([\w./+-]+)", step):
            if m[1] not in (".", ".."):
                _action(found, *m.groups(), comment)
    for source, version in re.findall(r"^\s*-\s+component\s*:\s*[\"']?([\w./-]+)@([\w.~-]+)", text, re.M):
        host, _, rest = source.partition("/")
        found.repository(f"https://{host}/{rest.rpartition('/')[0]}", version, optional=True)
    return found.finish() if found.components else None


def actions_lock(path: Path) -> Listing | None:
    """The lockfile of ``gh actions-lock``: every action a workflow runs, with those they use in turn."""
    found = Listing("CI", path)
    data = _yaml(path)
    listed = _dict(data.get("dependencies"))
    for key, entry in listed.items():
        owner, _, rest = key.partition("/")
        name = rest.partition("@")[0].split("/")[0]
        ref = str(_dict(entry).get("ref") or rest.partition("@")[2])
        if owner and name and ref:
            purl = PackageURL("github", owner, name, ref).to_string()
            found.add(Component(name=name, group=owner, version=ref, purl=purl), key=key, optional=True)
    for key, entry in listed.items():
        for used in _dict(entry).get("uses") or []:
            found.link(key, str(used))
    for uses in _dict(data.get("workflows")).values():
        found.mark_direct(*(str(u) for u in uses or []))
    return found.finish() if found.components else None


def _action(found: Listing, owner: str, name: str, folder: str | None, version: str, comment: str = "") -> None:
    """A GitHub action or shared workflow. Two in one repository are one package.

    One pinned to a commit has its release in a comment, as in ``@3d3c42e # v7.0.1``.
    That is what advisories name, and what Syft writes: with the commit the action would be listed twice.
    """
    if re.fullmatch(r"[0-9a-f]{40}", version) and (stated := re.match(r"#\s*(?:pin@|tag=)?(v?\d+(?:\.[\w-]+)*)\s*$", comment)):
        version = stated[1]
    purl = PackageURL("github", owner, name, version).to_string()
    found.add(Component(name=name, group=owner, version=version, purl=purl), key=f"{owner}/{name}", optional=True, direct=True)


def jenkins_plugins(path: Path) -> Listing | None:
    found = Listing("Jenkins", path)
    if path.suffix == ".txt":
        listed = re.findall(r"^([a-z][\w-]+)(?::([\w.-]+))?(?::\S+)?\s*$", _text(path), re.M)
    else:
        listed = [
            (str(p.get("artifactId")), str(_dict(p.get("source")).get("version") or ""))
            for p in _tables(_yaml(path).get("plugins"))
        ]
    if len(listed) < 1 or not any(v for _, v in listed):
        return None
    for name, version in listed:
        version = version if version != "latest" else ""
        found.package("maven", f"org.jenkins-ci.plugins/{name}", version or None, wanted=None if version else "latest",
                      qualifiers={"type": "hpi"}, direct=True)  # fmt: skip
    return found.finish() if found.components else None
