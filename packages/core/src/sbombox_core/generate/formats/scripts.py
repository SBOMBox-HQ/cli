"""JavaScript libraries no package manager knows of: loaded by a page from a CDN, or copied into the project."""

from __future__ import annotations

import os
import re
from pathlib import Path

from sbombox_core.generate.formats.languages import _text
from sbombox_core.generate.formats.listing import Listing
from sbombox_core.generate.lockfiles import NESTED_DEPTH
from sbombox_core.model import Component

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
        "plupload blueimp-file-upload resumablejs video-js videojs flowplayer jplayer howler openlayers cesium "
        "ajv amplitudejs angular-translate antd apexcharts axe-core babylonjs baguettebox.js barba.js base64-js blueimp-file-upload "
        "bootstrap-multiselect bootstrap-notify bootstrap-slider bootstrap-switch bootstrap-tagsinput bootstrap-touchspin "
        "bootstrap-treeview chartist chartjs-adapter-date-fns chartjs-plugin-annotation chartjs-plugin-datalabels chartjs-plugin-zoom "
        "choices.js chroma-js ckeditor4 cldrjs compromise cookieconsent countup.js dashjs daterangepicker dayjs dexie docsearch.js "
        "dragula driver.js easymde elliptic fast-json-patch fflate file-saver filepond filepond-plugin-file-validate-size "
        "filepond-plugin-file-validate-type filepond-plugin-get-file frappe-charts froala-editor fullpage.js fzstd glightbox globalize "
        "grapesjs graphology gridstack handsontable hls.js html2canvas hyperformula idb-keyval inputmask interactjs "
        "intersection-observer ion-rangeslider izitoast jarallax jdenticon jodit jointjs jqtree jquery-color jquery-confirm "
        "jquery-datetimepicker jquery-i18next jquery-knob jquery-lazyload jquery-match-height jquery-minicolors jquery-slimscroll "
        "jquery-sparkline jquery-timepicker jquery-touchswipe jquery-ui-touch-punch jquery.easing jquery.fancytree jquery.nicescroll "
        "jquery.payment jquery.repeater jquery.scrollto jquery.terminal js-cookie js-yaml json-patch jsoneditor jspdf jsplumb "
        "jspreadsheet-ce jsqr jsrender jsrsasign jsuri konva lazysizes libsodium-wrappers lightgallery linkifyjs list.js localforage "
        "locomotive-scroll loglevel lottie-web luxon lz-string marked-highlight matter-js medium-editor metismenu micromodal mixitup "
        "mobx multiple-select muuri nanoid nestable2 nice-select2 noty notyf nouislider openpgp overlayscrollbars p5 packery pako "
        "papaparse perfect-scrollbar phaser picturefill pixi.js plyr pouchdb protobufjs pwstrength-bootstrap quill-delta rangy "
        "react-is redux rellax rsvp sceditor screenfull seedrandom shaka-player shufflejs signature_pad simplebar simplemde "
        "spectrum-colorpicker squire-rte sticky-kit stupid-table-plugin superagent swagger-client swfobject tablesort tablesorter "
        "tabulator-tables text-encoding tinycolor2 tom-select topbar trix turndown tweetnacl typed.js ua-parser-js unorm uplot "
        "vanilla-tilt venobox videojs-ogvjs viewerjs vis-data vis-timeline vivagraphjs vuetify wavesurfer.js waypoints "
        "web-streams-polyfill webcomponents.js whatwg-fetch x-editable xlsx zxcvbn"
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
    "jquery ui touch punch": "jquery-ui-touch-punch", "filepondpluginfilevalidatesize": "filepond-plugin-file-validate-size",
    "filepondpluginfilevalidatetype": "filepond-plugin-file-validate-type", "filepondplugingetfile": "filepond-plugin-get-file",
    "bootstrap touchspin": "bootstrap-touchspin", "globalize runtime": "globalize", "cldr javascript library": "cldrjs", "jquery color": "jquery-color",
    "chartjs-plugin-annotation.js": "chartjs-plugin-annotation", "tom select": "tom-select", "js.cookie": "js-cookie", "tinycolor": "tinycolor2",
    "uaparser.js": "ua-parser-js", "ua-parser": "ua-parser-js", "linkify": "linkifyjs", "jquery fancytree plugin": "jquery.fancytree", "fancytree": "jquery.fancytree",
    "touchswipe": "jquery-touchswipe", "pickr": "@simonwep/pickr", "jquery password strength plugin for twitter bootstrap": "pwstrength-bootstrap", "datepicker for bootstrap": "bootstrap-datepicker",
    "jquery file upload plugin": "blueimp-file-upload", "axe": "axe-core", "jquery.sparkline": "jquery-sparkline", "signature pad": "signature_pad",
    "anchorjs": "anchor-js", "docsearch": "docsearch.js", "vis-graph2d": "vis-timeline", "chartist.js": "chartist", "jquery.lazyload": "jquery-lazyload",
    "jquery confirm": "jquery-confirm", "jquery slimscroll": "jquery-slimscroll", "jquery.slimscroll": "jquery-slimscroll", "filesaver.js": "file-saver",
    "filesaver": "file-saver", "ion.rangeslider": "ion-rangeslider", "immutable.js": "immutable", "fabric.js": "fabric", "paper.js": "paper", "p5.js": "p5",
    "pixi": "pixi.js", "babylon.js": "babylonjs", "dash": "dashjs", "tabulator": "tabulator-tables", "sheetjs": "xlsx", "jsuri": "jsuri", "chroma.js": "chroma-js",
    "wavesurfer": "wavesurfer.js", "lottie": "lottie-web", "typed": "typed.js", "choices": "choices.js", "nestable": "nestable2", "popper": "popper.js",
    "jquery timepicker": "jquery-timepicker", "spectrum colorpicker": "spectrum-colorpicker", "trix": "trix", "readability": "@mozilla/readability",
}  # fmt: skip
#: Too common a word to be the library whenever a file or folder has it.
_WORDS = {"async", "q", "dot", "forge", "ace", "chart", "anime", "turbo", "pace", "wow", "require", "video", "pdf", "vis", "c3",
          "highlight", "isotope", "velocity", "slick", "chosen", "respond", "spin", "sortable", "prototype", "axe", "dash", "typed", "choices", "lottie",
          "linkify", "readability", "topbar", "globalize", "promise", "viewerjs", "notyf", "noty", "waypoints", "packery", "gridstack", "redux", "tinycolor"}  # fmt: skip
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
    r"tensorflow|xterm|googlemaps|stripe|sentry|microsoft|azure|algolia|docsearch|alpinejs|tiptap|lottiefiles|zxing|shoelace-style)/[\w.-]+)[ @]+v?(\d+\.\d+\.\d+(?:-[\w.]+)?)"
)
#: "bootstrap-table - An extended table … * @version v1.18.3": the version on a line of its own, below what the library is.
_BELOW = re.compile(rf"^[*!/\s]*(?:@(?:fileoverview|preserve|license|overview|name|file)\s+)?({_NAMES})(?:\.js)?(?=[ \t\r]*(?:$|\n|[,:|]|and\b)|[ \t]+-)"
                    r"(?:[^\n]*\n){1,16}?[ \t*]*@?version\s*:?\s*v?(\d+\.\d+(?:\.\d+)?(?:-(?:alpha|beta|rc)[\w.]*)?)(?![\w.]*\d)", re.I)  # fmt: skip
#: "Bootstrap: modal.js v3.4.1" above each plugin of Bootstrap.
_OF_BOOTSTRAP = re.compile(r"^[/*=\s]*(Bootstrap): [\w-]+\.js v(\d+\.\d+\.\d+)")
#: What esm.sh writes above the files it makes, and importmap-rails above those of jspm.io.
_OF_ESM = re.compile(r"\besm\.sh - (?:esbuild bundle\()?((?:@[\w.-]+/)?[\w.-]+)@(\d+\.\d+\.\d+(?:-[\w.]+)?)|^// ((?:@[\w.-]+/)?[\w.-]+)@(\d+\.\d+\.\d+(?:-[\w.]+)?) downloaded from https://")
#: "/*! @license DOMPurify 3.2.4 | (c) Cure53", "/** @license React v16.14.0" and "This file bundles the code of DOMPurify", anywhere in a script.
_INSIDE = re.compile(r"/\*[*!]*\s*(?:@license\s+|\*\s*This file bundles the code of\s*\*\s*)?(DOMPurify|Hammer\.JS|React|jQuery|Sizzle|Popper|core-js|Lodash|highlight\.js|Vue\.js|marked)"
                     r" v?(\d+\.\d+\.\d+)\b(?:\s*\*\s*(react-dom|react-is|scheduler|react-jsx-runtime|react-reconciler)\b)?(?!\s*(?:or|and|\+|to)\b)")  # fmt: skip
_LODASH = re.compile(rb"var VERSION = '(\d+\.\d+\.\d+)'")
#: "jsUri v1.1.1 | https://github.com/derek-watson/jsUri", "https://github.com/leeoniya/uPlot (v1.6.32)": a library not in the list, by where it is from.
_GITHUB = re.compile(r"https?://(?:www\.)?github\.com/([\w.-]+/[\w.-]*[\w-])")
#: Parts of a library that are numbered on their own.
_PART = re.compile(r"(?i)jquery (?:file upload|iframe transport)|\bmodule for\b")
_STATED = re.compile(r"(?:\bversion\s*:?\s*|[\w.)] v?|\bv|- |\()(\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)[\w.]*)?)(?![\w.]*\d|\s*(?:kb|px|%))", re.I)
#: What jsDelivr writes above the files it makes: "Original file: /npm/css-tree@3.2.1/dist/csstree.esm.js".
_OF_JSDELIVR = re.compile(r"Original files?:\s*(?:\*?\s*-\s*)?/(npm|gh)/((?:@?[\w.-]+/)?[\w.-]+?)@v?(\d[\w.+-]*)/")
#: "/*! https://mths.be/punycode v1.3.2 by @mathias */"
_MATHS = re.compile(r"https?://mths\.be/(punycode|he|cssesc|jsesc|base64|utf8js|regenerate) v(\d+\.\d+\.\d+)")
#: What a library that does not say so in its first lines calls its version: ``const VERSION = "3.4.4"``, ``exports.version = "1.43.3"``.
_CONSTANT = re.compile(rb'\b(?:VERSION|version|pdfjsVersion)\s*=\s*["\']?(\d+\.\d+\.\d+)["\']?(?=[\s;,)])')
#: Libraries that say so and are made of nothing else, the version of which could be the one found.
_ON_THEIR_OWN = frozenset(
    "ace alpine angular axios backbone bootstrap clipboard codemirror d3 datatables dayjs echarts ember hammer handlebars highlight htmx jquery "
    "jquery.datatables knockout leaflet lodash lunr luxon marked moment pdf preact purify react select2 showdown underscore vue".split()
)
_ENDINGS = re.compile(r"(?i)(?:[-_.](?:min|slim|pack|bundle|packed|prod|umd|global|all|full|esm|module|noconflict|legacy))+$")
_CODEMIRROR = re.compile(rb'CodeMirror\.version ?= ?"(\d+\.\d+\.\d+)"')
#: Folders of libraries. A README beside a script in one says where that is from.
_LIBRARIES = re.compile(r"(?i)libs?|libraries|vendor(?:ed|s)?|third[_-]?party|3rd[_-]?party?|external|contrib")
_README = re.compile(r"(?i)readme(?:\.\w+)?")
_AT_COMMIT = re.compile(r"https://github\.com/([\w.-]+/[\w.-]+)/(?:blob|raw|tree)/([0-9a-f]{40})/\S+\.js\b")
_D3 = re.compile(r"https?://(?:www\.)?(d3)js\.org/?(?: Version)? v?(\d+\.\d+\.\d+)")
_MOMENT = re.compile(r"//! (moment)\.js\s*\n//! version : ([\d.]+)")
_FILE = re.compile(rf"(?:.*/)?({_NAMES})[-_.@]v?(\d+\.\d+(?:\.\d+)?(?:-(?:alpha|beta|rc)[\w.]*)?)"
                   r"(?:[-_.](?:min|slim|pack|bundle|packed|custom|prod|umd|global|all|full))*(?:\.js|/.*\.js)$", re.I)  # fmt: skip
_OTHER_FOLDERS = re.compile(
    r"(?i)\..*|node_modules|venv|target|bin|obj|site-packages|docs?|documentation|(?:.*[_.-]|s3|unit|api|system|integration|functional|regression)?tests?(?:data)?|tests?[_-].*|"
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
            try:
                if path.is_symlink() or (size := path.stat().st_size) > _MAX_BUNDLE:
                    continue
                text = path.read_bytes().decode(errors="replace")
            except OSError:
                continue
            read += size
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
    noted: set[Path] = set()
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
            if (kind := _from_jsdelivr(path)) is not None:
                source = found.package(*kind, direct=True)
                if source is not None:
                    source.properties.setdefault("sbombox:component:source", path.relative_to(root).as_posix())
                continue
            inside = _inside(path)
            for other in inside:
                component = found.package("npm", *other, direct=True)
                if component is not None:
                    component.properties.setdefault("sbombox:component:source", path.relative_to(root).as_posix())
            library = _library(path, (Path(*below.parts[-2:]) / name).as_posix())
            if library is None and not inside and any(_LIBRARIES.fullmatch(p) for p in below.parts):
                stated = _by_its_address(path)
                if stated is not None and (component := found.repository(f"https://github.com/{stated[0]}", stated[1], direct=True)) is not None:
                    component.properties.setdefault("sbombox:component:source", path.relative_to(root).as_posix())
                    noted.add(here)
            if library is not None:
                component = found.package("npm", *library, direct=True)
                if component is not None:
                    component.properties.setdefault("sbombox:component:source", path.relative_to(root).as_posix())
                noted.add(here)
        if len(below.parts) >= 2 and here not in noted and _LIBRARIES.fullmatch(below.parts[-2]) and any(n.endswith(".js") for n in names):
            for component in _told_by_readme(found, here, names):
                component.properties.setdefault("sbombox:component:source", here.relative_to(root).as_posix())
    return found.finish() if found.components else None


def _start(path: Path, size: int = 1200) -> str:
    try:
        with path.open("rb") as file:
            return file.read(size).decode(errors="replace")
    except OSError:
        return ""


def _inside(path: Path) -> list[tuple[str, str]]:
    """Libraries that a script was made with, by the licence comments that its maker had to keep."""
    try:
        text = path.read_bytes().decode(errors="replace") if path.stat().st_size <= _MAX_BUNDLE else ""
    except OSError:
        return []
    found: dict[tuple[str, str], None] = {}
    for name, version, part in _INSIDE.findall(text) if "/*" in text else ():
        if name == "React":
            if version.startswith("0.") and part != "scheduler":
                continue
            found["react" if part == "react-jsx-runtime" else part or "react", version] = None
        elif name != "Sizzle":
            found[_on_npm(name, version)] = None
    return list(found)


def _by_its_address(path: Path) -> tuple[str, str] | None:
    """The one repository on GitHub that the first comment of a script names, and the version in it."""
    start = _start(path)
    if not start.lstrip("\ufeff \r\n;").startswith(("/*", "//")):
        return None
    comment = (start.split("*/")[0] if "/*" in start[:40] else "\n".join(start.splitlines()[:6]))[:500]
    if _PART.search(comment):
        return None
    repositories = {m.lower().removesuffix(".git") for m in _GITHUB.findall(comment)}
    versions = set(_STATED.findall(_GITHUB.sub("", comment)))
    return (repositories.pop(), versions.pop()) if len(repositories) == len(versions) == 1 else None


def _from_jsdelivr(path: Path) -> tuple[str, str, str] | None:
    if m := _OF_ESM.search(_start(path)):
        return "npm", m[1] or m[3], m[2] or m[4]
    m = _OF_JSDELIVR.search(_start(path))
    return ("npm" if m[1] == "npm" else "github", m[2], m[3]) if m else None


def _told_by_readme(found: Listing, folder: Path, names: list[str]) -> list[Component]:
    """The library in ``folder``, when its README has the one address the script was taken from."""
    text = "\n".join(_start(folder / n, 20_000) for n in names if _README.fullmatch(n) and not (folder / n).is_symlink())
    scripts = {n for n in names if n.endswith(".js")}
    packages = {(name, version) for line in text.splitlines() if any(s in line for s in scripts) for name, version in on_cdn(line)}
    if len(packages) == 1:
        component = found.package("npm", *packages.pop(), direct=True)
    elif len(commits := {m for line in text.splitlines() if any(s in line for s in scripts) for m in _AT_COMMIT.findall(line)}) == 1:
        repository, commit = commits.pop()
        component = found.repository(f"https://github.com/{repository}", commit, direct=True)
    else:
        return []
    return [component] if component is not None else []


def _library(path: Path, place: str) -> tuple[str, str] | None:
    start = _start(path)
    if start.startswith("// CodeMirror, copyright") and path.name == "codemirror.js":  # its version is near the end
        stated = _CODEMIRROR.search(path.read_bytes()[:4_000_000])
        return ("codemirror", stated[1].decode()) if stated else None
    if start.lstrip("\ufeff \r\n;").startswith(("/*", "//")):
        comment = start.split("*/")[0] if "/*" in start[:40] else "\n".join(start.splitlines()[:6])
        if m := _MATHS.search(comment[:300]):
            return {"base64": "base-64", "utf8js": "utf8"}.get(m[1], m[1]), m[2]
        if m := _SCOPED.search(comment[:300]):
            return m[1], m[2]
        if "Lodash <https://lodash.com/>" in comment and (stated := _LODASH.search(path.read_bytes()[:2_000_000])):
            return "lodash", stated[1].decode()
        if m := _OF_BOOTSTRAP.search(comment) or _D3.search(comment[:200]) or _MOMENT.search(start) or _BANNER.search(comment[:600]) or _BELOW.search(comment[:1100]):
            return _on_npm(m[1], m[2])
    m = _FILE.fullmatch(place)
    if m and m[1].lower() not in _WORDS:
        return _on_npm(m[1], m[2])
    return _by_constant(path)


def _by_constant(path: Path) -> tuple[str, str] | None:
    """A library named as its file is, which has one version in its code."""
    name = _ENDINGS.sub("", path.name.removesuffix(".js")).lower()
    if name not in _ON_THEIR_OWN or name in _WORDS and path.parent.name.lower() not in (name, f"{name}js") and path.parent.parent.name.lower() != f"{name}js":
        return None
    try:
        versions = set(_CONSTANT.findall(path.read_bytes())) if path.stat().st_size <= 6_000_000 else set()
    except OSError:
        return None
    return _on_npm(name, versions.pop().decode()) if len(versions) == 1 else None


def _on_npm(name: str, version: str) -> tuple[str, str]:
    name = _COPIED[" ".join(name.lower().split())]
    return name, version
