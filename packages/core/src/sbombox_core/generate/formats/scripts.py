"""JavaScript libraries no package manager knows of: loaded by a page from a CDN, or copied into the project."""

from __future__ import annotations

import os
import re
from pathlib import Path

from sbombox_core.generate.formats.languages import _text
from sbombox_core.generate.formats.listing import Listing
from sbombox_core.generate.lockfiles import NESTED_DEPTH

__all__ = ["PAGES", "bundled", "copied", "on_cdn", "page"]

_MAX_PAGE = 2_000_000

_V = r"v?(\d+(?:\.\d+){0,3}(?:-[\w.]+)?)"
_CDN = (
    (re.compile(rf"cdnjs\.cloudflare\.com/ajax/libs/([\w.@-]+)/{_V}/"), "npm"),
    (re.compile(rf"ajax\.googleapis\.com/ajax/libs/([\w.-]+)/{_V}/"), "npm"),
    (re.compile(rf"(?:cdn\.jsdelivr\.net/(?:combine/)?(?:npm|[^\s\"']*,npm)|unpkg\.com|esm\.sh|cdn\.skypack\.dev|ga\.jspm\.io/npm:?|esm\.run)/?((?:@[\w.-]+/)?[\w.-]+)@{_V}(?=[/\"'?,&\s+)]|$)"), "npm"),  # noqa: E501
    (re.compile(rf"cdn\.jsdelivr\.net/gh/([\w.-]+/[\w.-]+)@{_V}"), "github"),
    (re.compile(rf"(?:maxcdn|stackpath|netdna)\.bootstrapcdn\.com/(?:twitter-)?([a-z][\w-]*)/{_V}/"), "npm"),
    (re.compile(rf"code\.jquery\.com/(jquery(?:-migrate|\.mobile)?)-{_V}(?:\.slim)?(?:\.min)?\.js"), "npm"),
    (re.compile(rf"code\.jquery\.com/(ui|mobile)/{_V}/"), "npm"),
    (re.compile(rf"ajax\.aspnetcdn\.com/ajax/[\w.]+/([a-z][\w]*?)-{_V}(?:\.min)?\.js", re.I), "npm"),
    (re.compile(rf"ajax\.aspnetcdn\.com/ajax/([\w.-]+)/{_V}/"), "npm"),
    (re.compile(rf"(cdn\.tailwindcss)\.com/{_V}"), "npm"),
)
#: Names on a CDN that are others on npm.
_ON_NPM = {
    "chart.js": "chart.js", "moment.js": "moment", "twitter-bootstrap": "bootstrap", "lodash.js": "lodash", "ui": "jquery-ui",
    "underscore.js": "underscore", "backbone.js": "backbone", "angular.js": "angular", "angularjs": "angular",
    "socket.io": "socket.io-client", "three.js": "three", "handlebars.js": "handlebars", "jqueryui": "jquery-ui",
    "toastr.js": "toastr", "materialize": "materialize-css", "prism": "prismjs", "mustache.js": "mustache",
    "mobile": "jquery-mobile", "jquery.mobile": "jquery-mobile", "cdn.tailwindcss": "tailwindcss", "ace": "ace-builds",
    "require.js": "requirejs", "knockout": "knockout", "modernizr": "modernizr", "threejs": "three", "vue": "vue",
    "bootstrap-datetimepicker": "eonasdan-bootstrap-datetimepicker", "hammer.js": "hammerjs", "html5shiv": "html5shiv",
    "pdf.js": "pdfjs-dist", "respond.js": "respond.js", "sweetalert": "sweetalert", "animate.css": "animate.css",
    "polymer": "@polymer/polymer", "webfont": "webfontloader", "d3js": "d3", "leaflet.js": "leaflet", "babel-standalone": "@babel/standalone",
    "babel-core": "babel-core", "normalize": "normalize.css", "slick-carousel": "slick-carousel", "video.js": "video.js",
    "jquery.form": "jquery-form", "datatables": "datatables.net", "select2": "select2", "marked": "marked",
}  # fmt: skip


def page(path: Path) -> Listing | None:
    """The libraries a page loads from a public CDN. They run in it as much as the bundled ones do."""
    if path.stat().st_size > _MAX_PAGE:
        return None
    text = _text(path)
    if "//" not in text:
        return None
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    found = Listing("Scripts from a CDN", path)
    for kind, name, version in _loaded(text):
        exact = version if version.count(".") >= 2 else None
        found.package(kind, name, exact, wanted=version, direct=True)
    return found.finish() if found.components else None


def _loaded(text: str) -> list[tuple[str, str, str]]:
    """The packages in the CDN addresses in ``text``, as purl type, name and version."""
    found = []
    for pattern, kind in _CDN:
        for name, version in pattern.findall(text):
            if kind == "npm":
                name = name if name.startswith("@") else name.lower()
                name = _ON_NPM.get(name, name)
                if name == "font-awesome" and int(version.split(".")[0]) >= 5:
                    name = "@fortawesome/fontawesome-free"
            found.append((kind, name, version))
    return found


def on_cdn(text: str) -> list[tuple[str, str]]:
    """The npm packages in the CDN addresses in ``text`` with a full version."""
    return [(name, version) for kind, name, version in _loaded(text) if kind == "npm" and version.count(".") >= 2]


PAGES = ("html", "htm", "cshtml", "razor", "php", "phtml", "erb", "ejs", "hbs", "jsp", "twig", "j2", "liquid", "gohtml",
         "tmpl", "mustache", "ftl", "haml", "aspx", "master", "cfm", "eex", "heex")  # fmt: skip


# ------------------------------------------------------------------ copied into the project

#: Name as the library or its file writes it, in lower case -> its name on npm.
_COPIED = {
    **{n: n for n in (
        "jquery bootstrap moment underscore backbone angular react react-dom vue ember knockout handlebars mustache "
        "lodash d3 three leaflet highcharts plotly.js chart.js select2 dropzone sweetalert sweetalert2 codemirror ckeditor "
        "tinymce quill summernote dompurify marked showdown markdown-it highlight.js prismjs requirejs modernizr "
        "axios swiper owl.carousel slick-carousel fullcalendar datatables.net jstree popper.js socket.io-client sockjs-client "
        "hammerjs video.js mediaelement pdfjs-dist jszip toastr alertify.js nprogress clipboard sortablejs masonry-layout "
        "isotope-layout imagesloaded fancybox lightbox2 magnific-popup photoswipe flatpickr pikaday bootstrap-datepicker "
        "bootstrap-select bootstrap-table bootstrap-colorpicker jquery-ui jquery-migrate jquery-validation jquery-form jquery-mobile "
        "jquery-mousewheel jquery-browser-plugin bootstrap4-toggle bootbox typeahead.js chosen-js selectize spin.js raphael "
        "morris.js flot echarts c3 nvd3 dagre dagre-d3 cytoscape vis-network mermaid katex mathjax pace-js wow.js aos "
        "animejs gsap velocity-animate tether html5shiv respond.js es5-shim es6-shim core-js bluebird q async rxjs "
        "htmx.org alpinejs stimulus turbolinks polymer mithril preact svelte dojo prototype mootools yui "
        "swagger-ui redoc graphiql ace-builds monaco-editor xterm crypto-js sjcl jsencrypt forge uuid "
        "ejs dot pug nunjucks doT zepto headroom.js scrollreveal parallax-js particles.js lunr elasticlunr fuse.js mark.js "
        "intro.js shepherd.js tippy.js i18next numeral accounting big.js mathjs autosize inputmask cropper cropperjs "
        "plupload blueimp-file-upload resumablejs video-js videojs flowplayer jplayer howler openlayers cesium"
    ).split()},
    "jquery ui": "jquery-ui", "jquery.ui": "jquery-ui", "jquery migrate": "jquery-migrate", "jquery.migrate": "jquery-migrate",
    "jquery mobile": "jquery-mobile", "jquery.mobile": "jquery-mobile", "jquery validation plugin": "jquery-validation",
    "jquery.validate": "jquery-validation", "jquery form plugin": "jquery-form", "jquery.form": "jquery-form",
    "jquery browser plugin": "jquery-browser-plugin", "jquery.browser": "jquery-browser-plugin", "jquery mousewheel": "jquery-mousewheel",
    "datatables": "datatables.net", "jquery.datatables": "datatables.net", "moment.js": "moment", "underscore.js": "underscore",
    "backbone.js": "backbone", "angularjs": "angular", "vue.js": "vue", "handlebars.js": "handlebars", "mustache.js": "mustache",
    "lodash.js": "lodash", "d3.js": "d3", "three.js": "three", "chart": "chart.js", "plotly": "plotly.js", "highlight": "highlight.js",
    "prism": "prismjs", "require": "requirejs", "require.js": "requirejs", "popper": "popper.js", "hammer.js": "hammerjs",
    "hammer": "hammerjs", "socket.io": "socket.io-client", "sockjs": "sockjs-client", "pdf": "pdfjs-dist", "pdf.js": "pdfjs-dist",
    "video": "video.js", "clipboard.js": "clipboard", "sortable": "sortablejs", "masonry": "masonry-layout", "masonry packaged": "masonry-layout",
    "isotope": "isotope-layout", "isotope packaged": "isotope-layout", "lightbox": "lightbox2", "magnific popup": "magnific-popup",
    "typeahead": "typeahead.js", "typeahead.bundle": "typeahead.js", "chosen": "chosen-js", "chosen.jquery": "chosen-js",
    "spin": "spin.js", "raphaël": "raphael", "morris": "morris.js", "jquery.flot": "flot", "velocity": "velocity-animate",
    "velocityjs.org": "velocity-animate", "anime.js": "animejs", "anime": "animejs", "tweenmax": "gsap", "slick": "slick-carousel",
    "ember.js": "ember-source", "ember": "ember-source", "htmx": "htmx.org", "alpine": "alpinejs", "ace": "ace-builds",
    "respond": "respond.js", "html5 shiv": "html5shiv", "html5shiv": "html5shiv", "wow": "wow.js", "pace": "pace-js",
    "cryptojs": "crypto-js", "swagger-ui-bundle": "swagger-ui-dist", "swagger-ui": "swagger-ui-dist", "dompurify": "dompurify",
    "@license dompurify": "dompurify", "purify": "dompurify", "owl carousel": "owl.carousel", "fancybox": "@fancyapps/fancybox",
    "lunr.js": "lunr", "headroom": "headroom.js", "bootstrap toggle": "bootstrap-toggle", "bootstrap datepicker": "bootstrap-datepicker",
    "bootstrap-datepicker": "bootstrap-datepicker", "bootstrap colorpicker": "bootstrap-colorpicker", "sweet alert": "sweetalert",
    "font awesome": "font-awesome", "adminlte": "admin-lte", "jquery-textcomplete": "jquery-textcomplete", "jquery.textcomplete": "jquery-textcomplete",
    "turbo": "@hotwired/turbo", "polymer": "@polymer/polymer", "forge": "node-forge", "openlayers": "ol", "knockout javascript library": "knockout",
    "pym": "pym.js", "jquery.blockui": "block-ui", "jquery blockui plugin": "block-ui", "jquery.cookie": "jquery.cookie",
    "jquery cookie plugin": "jquery.cookie", "parsley": "parsleyjs", "parsley.js": "parsleyjs", "vis": "vis", "video-js": "video.js",
    "videojs": "video.js", "dot": "dot", "doT": "dot",
}  # fmt: skip
#: Too common a word to be the library whenever a file or folder has it.
_WORDS = {"async", "q", "dot", "forge", "ace", "chart", "anime", "turbo", "pace", "wow", "require", "video", "pdf", "vis", "c3",
          "highlight", "isotope", "velocity", "slick", "chosen", "respond", "spin", "sortable", "prototype"}  # fmt: skip
_NAMES = "|".join(re.escape(n) for n in sorted(_COPIED, key=len, reverse=True))
#: The first comment of a file: "jQuery v3.5.1", "Chart.js v2.9.4", "DataTables 1.10.20", "moment.js … version : 2.17.1".
_BANNER = re.compile(
    rf"(?:^|[*!|/\n])[ \t*!|/]*(?:@(?:preserve|license|overview|name)\s+)?(?:@\w+/)?({_NAMES})"
    r"(?:\.js)?(?:[ ,:-]+(?:javascript|js|library|core|compressed|minified|production|slim|build|for jquery|the|plugin|\(compiled\)))*"
    r"(?:[ ,:(-]+|\s*[*!|/]*\s*\n[ \t*!|/]*(?:@?version|release|v)\s*:?\s*)(?:version|release|ver)?\.?\s*:?\s*v?"
    r"(\d+\.\d+(?:\.\d+)?(?:-(?:alpha|beta|rc)[\w.]*)?)(?![\w.]*\d*\s*(?:kb|px|%))",
    re.I,
)
#: "@popperjs/core v2.11.8", of publishers whose packages are all public.
_SCOPED = re.compile(
    r"(@(?:popperjs|floating-ui|vimeo|hotwired|fortawesome|kurkle|tabler|ckeditor|fancyapps|splidejs|fullcalendar|material|babel|"
    r"tensorflow|googlemaps|stripe|sentry|microsoft|azure|algolia|docsearch|alpinejs|tiptap|lottiefiles|zxing|shoelace-style)/[\w.-]+)[ @]+v?(\d+\.\d+\.\d+(?:-[\w.]+)?)"
)
_D3 = re.compile(r"https?://(?:www\.)?(d3)js\.org/?(?: Version)? v?(\d+\.\d+\.\d+)")
_MOMENT = re.compile(r"//! (moment)\.js\s*\n//! version : ([\d.]+)")
_FILE = re.compile(rf"(?:.*/)?({_NAMES})[-_.@]v?(\d+\.\d+(?:\.\d+)?(?:-(?:alpha|beta|rc)[\w.]*)?)"
                   r"(?:[-_.](?:min|slim|pack|bundle|packed|custom|prod|umd|global|all|full))*(?:\.js|/.*\.js)$", re.I)  # fmt: skip
_OTHER_FOLDERS = re.compile(
    r"(?i)\..*|node_modules|venv|target|bin|obj|site-packages|docs?|documentation|(?:.*[_.-])?tests?(?:data)?|tests?[_-].*|"
    r"flow-typed|__tests__|specs?|e2e|(?:__)?fixtures?(?:__)?|snapshots?|(?:.*[_-])?examples?|samples?|demos?|benchmarks?|fuzz|pods|_freeze"
)
_MAX_SCRIPTS = 20_000
#: Most of a script read for the names of what it was bundled from, and of all scripts.
_MAX_BUNDLE = 16_000_000
_MAX_BUNDLES = 400_000_000
_PACKAGE = r"(?:@[\w.-]+/)?[\w-][\w.-]*"
#: "// node_modules/.pnpm/react@19.0.0/node_modules/react/index.js" of esbuild, "!*** ./node_modules/react/index.js" of webpack.
_FROM_MODULES = re.compile(rf"(?:^[ \t]*// |!\*\*\* )(?:\.{{0,2}}/)*(?:[\w.@+-]+/)*?((?:node_modules/[^\s:'\"()]*?)?)node_modules/({_PACKAGE})/[^\s'\"()]+"
                           r"\.(?:[cm]?[jt]sx?|css|scss|json|vue|svelte|wasm)(?=[ \t]*(?:\r?$|\*\*\*|\(|\|))", re.M)
_OF_PNPM = re.compile(r"node_modules/\.pnpm/(?:@[\w.-]+\+)?[\w.-]+@(\d[^_(/]*)")
#: "/*! tabbable 6.5.2", " * tua-body-scroll-lock v1.6.3", in a comment that minifiers keep.
_KEPT = re.compile(rf"(?:/\*[*!]?|^//!?|^[ \t]*\*)[ \t]*(?:@(?:license|preserve|module|name)[ \t]+)?({_PACKAGE})[ \t,:-]+(?:version[ \t:]*)?v?(\d+\.\d+\.\d+(?:-[\w.]+)?)(?=[ \t]*(?:[|(,*-]|\r?$))", re.M)


def bundled(root: Path, locked: dict[str, set[str]]) -> Listing | None:
    """Packages of the lockfiles whose code is in a script in the project, though only development asks for them.

    Projects that commit what their bundler makes often declare everything as
    a development dependency. Bundlers leave the path of each file or its
    licence comment. Only names and versions that a lockfile has are taken.
    """
    if not locked:
        return None
    found = Listing("Bundled JavaScript", root)
    seen = read = 0
    for directory, folders, names in os.walk(root):
        here = Path(directory)
        below = here.relative_to(root)
        folders[:] = sorted(f for f in folders if not _OTHER_FOLDERS.fullmatch(f)) if len(below.parts) < NESTED_DEPTH + 2 else []
        for name in sorted(names):
            if not name.endswith((".js", ".mjs", ".cjs", ".css")):
                continue
            path = here / name
            seen += 1
            if seen > _MAX_SCRIPTS or read > _MAX_BUNDLES:
                return found.finish() if found.components else None
            if path.is_symlink() or (size := path.stat().st_size) > _MAX_BUNDLE:
                continue
            read += size
            text = path.read_bytes().decode(errors="replace")
            for package, version in _bundled_in(text, locked):
                component = found.package("npm", package, version, direct=True)
                if component is not None:
                    component.properties.setdefault("sbombox:component:source", path.relative_to(root).as_posix())
    return found.finish() if found.components else None


def _bundled_in(text: str, locked: dict[str, set[str]]) -> dict[tuple[str, str], None]:
    found: dict[tuple[str, str], None] = {}
    if "node_modules/" in text:
        for before, package in _FROM_MODULES.findall(text):
            versions = locked.get(package, set())
            stated = _OF_PNPM.search(before)
            if stated and stated[1] in versions:
                found[package, stated[1]] = None
            elif len(versions) == 1:
                found[package, next(iter(versions))] = None
    if "/*" in text or "//!" in text:
        for package, version in _KEPT.findall(text):
            if version in locked.get(package, ()):
                found[package, version] = None
    return found


def copied(root: Path) -> Listing | None:
    """Well-known libraries whose file is in the project, by the version in its first lines or in its name."""
    found = Listing("Copied JavaScript", root)
    seen = 0
    for directory, folders, names in os.walk(root):
        here = Path(directory)
        below = here.relative_to(root)
        folders[:] = sorted(f for f in folders if not _OTHER_FOLDERS.fullmatch(f) and (below.parts or f not in ("dist", "build"))) if len(below.parts) < NESTED_DEPTH + 2 else []
        for name in sorted(names):
            if not name.endswith(".js"):
                continue
            seen += 1
            if seen > _MAX_SCRIPTS:
                return found.finish() if found.components else None
            path = here / name
            if path.is_symlink():
                continue
            library = _library(path, (Path(*below.parts[-2:]) / name).as_posix())
            if library is not None:
                component = found.package("npm", *library, direct=True)
                if component is not None:
                    component.properties.setdefault("sbombox:component:source", path.relative_to(root).as_posix())
    return found.finish() if found.components else None


def _library(path: Path, place: str) -> tuple[str, str] | None:
    try:
        with path.open("rb") as file:
            start = file.read(1200).decode(errors="replace")
    except OSError:
        return None
    if start.lstrip("\ufeff \r\n;").startswith(("/*", "//")):
        comment = start.split("*/")[0] if "/*" in start[:40] else "\n".join(start.splitlines()[:6])
        if m := _SCOPED.search(comment[:300]):
            return m[1], m[2]
        if m := _D3.search(comment[:200]) or _MOMENT.search(start) or _BANNER.search(comment[:600]):
            return _on_npm(m[1], m[2])
    m = _FILE.fullmatch(place)
    if m and m[1].lower() not in _WORDS:
        return _on_npm(m[1], m[2])
    return None


def _on_npm(name: str, version: str) -> tuple[str, str]:
    name = _COPIED[" ".join(name.lower().split())]
    return name, version
