"""WordPress and Drupal sites: the core, plugins, modules and themes that lie in the project as files."""

from __future__ import annotations

import os
import re
from pathlib import Path

from sbombox_core.generate.formats.copied import _names_of
from sbombox_core.generate.formats.languages import _dict, _text, _yaml
from sbombox_core.generate.formats.listing import Listing
from sbombox_core.generate.formats.scripts import on_cdn
from sbombox_core.generate.python import _read_text

__all__: list[str] = []

_MAX_HEADER = 8192
_LICENSE = {
    "gplv2": "GPL-2.0-only", "gpl2": "GPL-2.0-only", "gplv2 or later": "GPL-2.0-or-later", "gplv2+": "GPL-2.0-or-later",
    "gpl-2.0+": "GPL-2.0-or-later", "gnu general public license v2 or later": "GPL-2.0-or-later", "gpl v2 or later": "GPL-2.0-or-later",
    "gplv3": "GPL-3.0-only", "gplv3 or later": "GPL-3.0-or-later", "gpl-3.0+": "GPL-3.0-or-later", "gplv3+": "GPL-3.0-or-later",
    "sil open font license 1.1": "OFL-1.1", "zero-clause bsd": "0BSD",
    "gnu general public license v3 or later": "GPL-3.0-or-later", "gpl2+": "GPL-2.0-or-later", "gpl v3 or later": "GPL-3.0-or-later",
}  # fmt: skip


def wordpress(root: Path) -> Listing | None:
    """The WordPress core, plugins and themes in ``root``, by the header each begins with."""
    found = Listing("WordPress", root)
    itself = _names_of(root)
    for site in _sites(root):
        core = re.search(r"\$wp_version\s*=\s*'([^']+)'", _read_text(site / "wp-includes" / "version.php", 100_000) or "")
        if core and "wordpress" not in itself:
            found.package("generic", "wordpress", core[1], licenses=["GPL-2.0-or-later"], direct=True)
        content = site / "wp-content" if (site / "wp-content").is_dir() else site
        for kind, folder in (("plugin", "plugins"), ("plugin", "mu-plugins"), ("theme", "themes")):
            try:
                entries = sorted(os.scandir(content / folder), key=lambda e: e.name)[:2000]
            except OSError:
                continue
            for entry in entries:
                if entry.is_symlink() or entry.name == "index.php":
                    continue
                if entry.is_dir():
                    files = [Path(entry.path) / "style.css"] if kind == "theme" else _php(Path(entry.path))
                elif kind == "plugin" and entry.name.endswith(".php"):
                    files = [Path(entry.path)]
                else:
                    continue
                for file in files:
                    if given := _heading(file, "Theme" if kind == "theme" else "Plugin"):
                        _add(found, kind, entry.name.removesuffix(".php"), given, file, root)
                        break
    return found.finish() if found.components else None


def _sites(root: Path) -> list[Path]:
    """The folders that hold ``wp-content``, or plugins and themes as in Bedrock's ``web/app``."""
    found = []
    for directory, folders, _ in os.walk(root):
        here = Path(directory)
        if "wp-content" in folders or here.name == "app" and here.parent.name == "web" and "plugins" in folders:
            found.append(here)
        depth = len(here.relative_to(root).parts)
        folders[:] = [f for f in folders if not f.startswith(".") and f not in ("node_modules", "vendor", "wp-content", "wp-includes", "wp-admin")] if depth < 3 else []  # noqa: E501
    return found[:20]


def _php(folder: Path) -> list[Path]:
    main = folder / f"{folder.name}.php"
    return [*([main] if main.is_file() else []), *sorted(folder.glob("*.php"))[:30]]


def _heading(file: Path, kind: str) -> dict[str, str] | None:
    text = _read_text(file, 5_000_000) if file.is_file() else None
    given = {k.lower(): v.strip().removesuffix("*/").strip() for k, v in
             re.findall(rf"^[ \t/*#@]*({kind} Name|Version|License|{kind} URI)\s*:([^\n]*)$", (text or "")[:_MAX_HEADER], re.M | re.I)}  # fmt: skip
    return given if given.get(f"{kind.lower()} name") else None


def _add(found: Listing, kind: str, slug: str, given: dict[str, str], file: Path, root: Path) -> None:
    version = given.get("version", "")
    if not re.match(r"\d", version):
        return
    # wordpress.org asks for a readme.txt with a stable tag; what a company wrote for itself has none.
    published = "wordpress.org" in given.get(f"{kind} uri", "") or re.search(r"^Stable tag:", _read_text(file.with_name("readme.txt"), 1_000_000) or "", re.M | re.I)
    address = f"https://downloads.wordpress.org/{kind}/{slug}.{version}.zip"
    licence = _LICENSE.get(given.get("license", "").lower().strip(". "))
    component = found.package("generic", f"wordpress-{kind}/{slug}", version, licenses=[licence] if licence else None, direct=True,
                              qualifiers={"download_url": address} if published else None)  # fmt: skip
    if component is not None:
        component.properties.setdefault("sbombox:component:source", file.relative_to(root).as_posix())


def drupal(path: Path) -> Listing | None:
    """The ``.info.yml`` or ``.info`` of a module or theme from drupal.org, which adds the project and version to it."""
    text = _text(path)
    given = dict(re.findall(r"^(project|version)\s*[:=]\s*['\"]?([\w.+-]+)['\"]?\s*$", text, re.M))
    if not {"project", "version"} <= given.keys() or given["version"] == "VERSION" or given["project"] == "drupal":
        return None
    version = re.sub(r"^\d+\.x-", "", given["version"])
    found = Listing("Drupal", path)
    component = found.package("composer", f"drupal/{given['project']}", version, licenses=["GPL-2.0-or-later"], direct=True)
    if component is not None and version != given["version"]:
        component.properties["sbombox:drupal:version"] = given["version"]
    return found.finish() if found.components else None


#: Repository a Drupal library names -> its package on npm.
_LIBRARY_ON_NPM = {
    "bigskysoftware/htmx": "htmx.org", "ckeditor/ckeditor5": "ckeditor5", "floating-ui/floating-ui": "@floating-ui/dom",
    "focus-trap/tabbable": "tabbable", "jashkenas/backbone": "backbone", "jashkenas/underscore": "underscore",
    "jquery/jquery": "jquery", "jquery/jquery-ui": "jquery-ui", "jquery-form/form": "jquery-form", "js-cookie/js-cookie": "js-cookie",
    "kenwheeler/slick": "slick-carousel", "muicss/loadjs": "loadjs", "necolas/normalize.css": "normalize.css",
    "nolimits4web/swiper": "swiper", "popperjs/popper-core": "@popperjs/core", "project/once": "@drupal/once",
    "select2/select2": "select2", "shipshapecode/shepherd": "shepherd.js", "sortablejs/sortable": "sortablejs", "twbs/bootstrap": "bootstrap",
    "tuax/tua-body-scroll-lock": "tua-body-scroll-lock", "yf-hk/transliteration": "transliteration", "chartjs/chart.js": "chart.js",
}  # fmt: skip


def drupal_libraries(path: Path) -> Listing | None:
    """``*.libraries.yml``: the scripts and styles a module or theme brings, or loads from a CDN."""
    found = Listing("Drupal", path)
    for name, version in on_cdn(_text(path)):
        found.package("npm", name, version, direct=True)
    for given in _yaml(path).values():
        given = _dict(given)
        remote, version = str(given.get("remote") or ""), str(given.get("version") or "")
        place = re.match(r"https?://(github\.com|git\.drupalcode\.org)/([\w.-]+/[\w.-]+?)(?:\.git)?(?:/|$)", remote)
        if place is None or not re.match(r"v?\d+\.\d", version):
            continue
        stated = str(_dict(given.get("license")).get("name") or "")
        licence = _LICENSE.get(stated.lower()) or (stated if re.fullmatch(r"[\w.+-]+", stated) else None)
        licenses = [licence] if licence else None
        package = _LIBRARY_ON_NPM.get(place[2].lower())
        if package is not None:
            found.package("npm", package, version.removeprefix("v"), licenses=licenses, direct=True)
        elif place[1] == "github.com":
            found.package("github", place[2], version, licenses=licenses, direct=True)
    return found.finish() if found.components else None
