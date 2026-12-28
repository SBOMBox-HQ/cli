"""Which release of a public library a copied folder is, told by comparing its files with the library's own.

Many C and C++ libraries say nowhere which version they are, and what is
copied into a project has lost its history. Their repositories have every
release, though: the one whose files are most like the copy is taken, and the
component says how alike they are. Only libraries known to be public are asked
for, by the address of their repository; nothing of the project is sent.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import quote

from sbombox_core.generate.native import _number, _order

if TYPE_CHECKING:
    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import RegistryClient
    from sbombox_core.generate.sources import PackageSources

__all__ = ["COMPARED", "Match", "closest", "is_public", "plain", "public_library"]

#: Component property: how the version of a copied library was told.
COMPARED = "sbombox:version:compared"

_SOURCES = (".h", ".hpp", ".hh", ".hxx", ".c", ".cc", ".cpp", ".cxx", ".inc", ".ml", ".swift", ".json", ".in", ".pl", ".thrift")
_ENOUGH = 0.4
_MAX_BYTES = 1_500_000
_READERS = 12


def plain(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower().removeprefix("lib"))


#: Name of a library's folder, its repository, and the files in it that change from one release to the next.
_LIBRARIES = {
    (line.split()[0] if "_" in line.split()[0] else plain(line.split()[0])): (line.split()[1], tuple(line.split()[2:]))
    for line in """
parquet apache/parquet-format src/main/thrift/parquet.thrift
annoy spotify/annoy src/annoylib.h
argh adishavit/argh argh.h
argon2 P-H-C/phc-winner-argon2 src/argon2.c include/argon2.h
backwardcpp bombela/backward-cpp backward.hpp
base64 aklomp/base64 include/libbase64.h
bech32 sipa/bech32 ref/c++/bech32.cpp ref/c++/segwit_addr.cpp
bigstringaf inhabitedtype/bigstringaf lib/bigstringaf.ml lib/bigstringaf_stubs.c
blake2 BLAKE2/BLAKE2 ref/blake2.h ref/blake2b-ref.c sse/blake2.h
blake3 BLAKE3-team/BLAKE3 c/blake3.h c/blake3.c
breakpad google/breakpad src/client/linux/handler/exception_handler.cc
bsthreadpool bshoshany/thread-pool include/BS_thread_pool.hpp BS_thread_pool.hpp
ccronexpr staticlibs/ccronexpr ccronexpr.c
cctz google/cctz include/cctz/time_zone.h
cgltf jkuhlmann/cgltf cgltf.h
cityhash google/cityhash src/city.cc src/city.h
clara catchorg/Clara include/clara.hpp
clipper AngusJohnson/Clipper2 CPP/Clipper2Lib/include/clipper2/clipper.engine.h
clipper2 AngusJohnson/Clipper2 CPP/Clipper2Lib/include/clipper2/clipper.engine.h
clog pytorch/cpuinfo deps/clog/include/clog.h deps/clog/src/clog.c
concurrentqueue cameron314/concurrentqueue concurrentqueue.h
cppbase64 ReneNyffenegger/cpp-base64 base64.cpp
cpu_features google/cpu_features include/cpu_features_macros.h include/cpuinfo_x86.h
cpuinfo pytorch/cpuinfo include/cpuinfo.h
crashpad chromium/crashpad client/crashpad_client.h
crc32c google/crc32c src/crc32c.cc
croaring RoaringBitmap/CRoaring include/roaring/roaring.h
croncpp mariusbancila/croncpp include/croncpp.h
curve25519donna agl/curve25519-donna curve25519-donna.c
cxxopts jarro2783/cxxopts include/cxxopts.hpp
date HowardHinnant/date include/date/date.h
dbgmacro sharkdp/dbg-macro dbg.h
deferred bignerdranch/Deferred Sources/Deferred/Deferred.swift Deferred/Deferred.swift Deferred/ReadWriteLock.swift
hyperloglog redis/redis src/hyperloglog.c
delaunator delfrrr/delaunator-cpp include/delaunator.hpp
detours microsoft/Detours src/detours.h src/detours.cpp
dirent tronkko/dirent include/dirent.h
doubleconversion google/double-conversion double-conversion/double-conversion.h src/double-conversion.h
dragonbox jk-jeon/dragonbox include/dragonbox/dragonbox.h
dyad rxi/dyad src/dyad.c
earcut mapbox/earcut.hpp include/mapbox/earcut.hpp
easyloggingpp abumq/easyloggingpp src/easylogging++.h
ed25519 orlp/ed25519 src/ed25519.h src/sign.c src/ge.c
ed25519donna floodyberry/ed25519-donna ed25519.c ed25519-donna.h
expected TartanLlama/expected include/tl/expected.hpp
farmhash google/farmhash src/farmhash.cc src/farmhash.h
fastfloat fastfloat/fast_float include/fast_float/parse_number.h include/fast_float/ascii_number.h include/fast_float/decimal_to_binary.h
fastlz ariya/FastLZ fastlz.c
fastpfor fast-pack/FastPFor headers/fastpfor.h
fatfs abbrev/fatfs source/ff.c
flamegraph brendangregg/FlameGraph flamegraph.pl
flathashmap skarupke/flat_hash_map flat_hash_map.hpp
fontstash memononen/fontstash src/fontstash.h
fp16 Maratyszcza/FP16 include/fp16/fp16.h
fpconv night-shift/fpconv src/fpconv.c src/powers.h
frozen cesanta/frozen frozen.c
fsst cwida/fsst fsst.h libfsst.hpp
functionref TartanLlama/function_ref include/tl/function_ref.hpp
fxdiv Maratyszcza/FXdiv include/fxdiv.h
gifenc lecram/gifenc gifenc.c
gifh charlietangora/gif-h gif.h
gl3w skaslev/gl3w gl3w_gen.py
gsl microsoft/GSL include/gsl/span
heatshrink atomicobject/heatshrink heatshrink_encoder.c heatshrink_decoder.c
hidapi libusb/hidapi hidapi/hidapi.h
highwayhash google/highwayhash highwayhash/highwayhash.h
hopscotchmap Tessil/hopscotch-map include/tsl/hopscotch_map.h include/tsl/hopscotch_hash.h
imguifiledialog aiekick/ImGuiFileDialog ImGuiFileDialog.cpp
imguizmo CedricGuillemet/ImGuizmo ImGuizmo.cpp
imnodes Nelarius/imnodes imnodes.cpp
implot epezent/implot implot.h
indicators p-ranav/indicators include/indicators/progress_bar.hpp
inih benhoyt/inih ini.c ini.h
jarowinkler rapidfuzz/jarowinkler-cpp jaro_winkler/details/jaro_impl.hpp jaro_winkler/jaro_winkler.hpp
jsmn zserge/jsmn jsmn.h
json11 dropbox/json11 json11.cpp json11.hpp
kissfft mborgerding/kissfft kiss_fft.c kiss_fft.h _kiss_fft_guts.h
leveldb google/leveldb db/db_impl.cc include/leveldb/db.h
libb64 libb64/libb64 include/b64/cencode.h
libbacktrace ianlancetaylor/libbacktrace backtrace.h dwarf.c elf.c
libcaption szatmary/libcaption src/caption.c caption/caption.h
libdeflate ebiggers/libdeflate libdeflate.h
libmetrohash jandrewrogers/MetroHash src/metrohash64.cpp
libqrencode fukuchi/libqrencode qrencode.h qrencode.c
libtess2 memononen/libtess2 Source/tess.c Include/tesselator.h
libtomcrypt libtom/libtomcrypt src/headers/tomcrypt.h
libtommath libtom/libtommath tommath.h
libusb libusb/libusb libusb/core.c
linenoise antirez/linenoise linenoise.c
linenoiseng arangodb/linenoise-ng src/linenoise.cpp
littlefs littlefs-project/littlefs lfs.h
logc rxi/log.c src/log.c
luacjson openresty/lua-cjson lua_cjson.c
luacmsgpack antirez/lua-cmsgpack lua_cmsgpack.c
lwip lwip-tcpip/lwip src/include/lwip/opt.h
lzo nemequ/lzo include/lzo/lzoconf.h
magicenum Neargye/magic_enum include/magic_enum/magic_enum.hpp include/magic_enum.hpp
meshoptimizer zeux/meshoptimizer src/meshoptimizer.h
microecc kmackay/micro-ecc uECC.c uECC.h
mikktspace mmikk/MikkTSpace mikktspace.c
minhook TsudaKageyu/minhook include/MinHook.h src/hook.c
minimp3 lieff/minimp3 minimp3.h minimp3_ex.h
minimp4 lieff/minimp4 minimp4.h
miniz richgel999/miniz miniz.h
minmea kosma/minmea minmea.c minmea.h
moderncppkafka morganstanley/modern-cpp-kafka include/kafka/KafkaConsumer.h
msdfgen Chlumsky/msdfgen core/msdfgen.cpp
murmurhash aappleby/smhasher src/MurmurHash3.cpp
nanobench martinus/nanobench src/include/nanobench.h
nanoflann jlblancoc/nanoflann include/nanoflann.hpp
nanopb nanopb/nanopb pb.h
nanosvg memononen/nanosvg src/nanosvg.h
nanovg memononen/nanovg src/nanovg.c src/nanovg.h
ocamlinotify whitequark/ocaml-inotify lib/inotify.ml src/inotify.ml lib/inotify_stubs.c src/inotify_stubs.c
openlocationcode google/open-location-code c/src/olc.c
optick bombomby/optick src/optick.h
optional TartanLlama/optional include/tl/optional.hpp
orderedmap Tessil/ordered-map include/tsl/ordered_map.h include/tsl/ordered_hash.h
parallelhashmap greg7mdp/parallel-hashmap parallel_hashmap/phmap.h
parson kgabis/parson parson.c parson.h
pcg imneme/pcg-cpp include/pcg_random.hpp include/pcg_extras.hpp
pdqsort orlp/pdqsort pdqsort.h
pffft marton78/pffft src/pffft.c pffft.c
picosha2 okdshin/PicoSHA2 picosha2.h
plfcolony mattreecebentley/plf_colony plf_colony.h
plog SergiusTheBest/plog include/plog/Log.h
postject nodejs/postject postject-api.h
printf mpaland/printf printf.c printf.h
psimd Maratyszcza/psimd include/psimd.h
pthreadpool google/pthreadpool include/pthreadpool.h
qrcode ricmoo/QRCode src/qrcode.c
qrcodegen nayuki/QR-Code-generator c/qrcodegen.c c/qrcodegen.h cpp/qrcodegen.cpp
r128 fahickman/r128 r128.h
rang agauniyal/rang include/rang.hpp
rapidxml discord/rapidxml rapidxml.hpp
re2 google/re2 re2/re2.h re2/prog.h re2/regexp.h
readerwriterqueue cameron314/readerwriterqueue readerwriterqueue.h
recast recastnavigation/recastnavigation Recast/Include/Recast.h
recastnavigation recastnavigation/recastnavigation Recast/Include/Recast.h Detour/Include/DetourNavMesh.h
replxx AmokHuginnsson/replxx src/replxx.cxx
rnnoise xiph/rnnoise src/denoise.c include/rnnoise.h
robinhoodhashing martinus/robin-hood-hashing src/include/robin_hood.h
robinmap Tessil/robin-map include/tsl/robin_map.h include/tsl/robin_hash.h
ryu ulfjack/ryu ryu/d2s.c ryu/ryu.h
sds antirez/sds sds.c sds.h
secp256k1 bitcoin-core/secp256k1 include/secp256k1.h src/secp256k1.c
serial wjwwood/serial include/serial/serial.h
simdcomp lemire/simdcomp include/simdcomp.h
siphash veorq/SipHash siphash.c
skasort skarupke/ska_sort ska_sort.hpp
skiplist paulross/skiplist src/cpp/SkipList.h
sljit zherczeg/sljit sljit_src/sljitLir.h
smaz antirez/smaz smaz.c
smhasher aappleby/smhasher src/MurmurHash3.cpp
snappy google/snappy snappy.cc snappy.h
sparsemap Tessil/sparse-map include/tsl/sparse_map.h include/tsl/sparse_hash.h
sparsepp greg7mdp/sparsepp sparsepp/spp.h
speexdsp xiph/speexdsp libspeexdsp/preprocess.c
spiffs pellepl/spiffs src/spiffs_nucleus.c
spirvreflect KhronosGroup/SPIRV-Reflect spirv_reflect.c
stackwalker JochenKalmbach/StackWalker Main/StackWalker/StackWalker.cpp
streamvbyte fast-pack/streamvbyte include/streamvbyte.h
subprocessh sheredom/subprocess.h subprocess.h
tabulate p-ranav/tabulate include/tabulate/table.hpp
taskflow taskflow/taskflow taskflow/taskflow.hpp
tdigest derrickburns/tdigest t_digest.hpp TDigest.h
termcolor ikalnytskyi/termcolor include/termcolor/termcolor.hpp
threadpool progschj/ThreadPool ThreadPool.h
timsort timsort/cpp-TimSort include/gfx/timsort.hpp
tinyaesc kokke/tiny-AES-c aes.c aes.h
tinycrypt intel/tinycrypt lib/include/tinycrypt/constants.h lib/source/ecc.c
tinyexr syoyo/tinyexr tinyexr.h
tinygltf syoyo/tinygltf tiny_gltf.h
tinyobjloader tinyobjloader/tinyobjloader tiny_obj_loader.h
tinyprintf cjlano/tinyprintf tinyprintf.c
tinysoundfont schellingb/TinySoundFont tsf.h
tinyusb hathach/tinyusb src/tusb.h
tinyutf8 DuffsDevice/tiny-utf8 include/tinyutf8/tinyutf8.h
tinyxml leethomason/tinyxml2 tinyxml2.cpp
tlexpected TartanLlama/expected include/tl/expected.hpp
tracy wolfpld/tracy public/tracy/Tracy.hpp Tracy.hpp
tre laurikari/tre lib/tre-parse.c lib/tre-compile.c lib/regcomp.c
treesitter tree-sitter/tree-sitter lib/include/tree_sitter/api.h lib/src/parser.c lib/src/language.h
treesitterc tree-sitter/tree-sitter-c src/parser.c
udis86 vmt/udis86 libudis86/decode.c
ufbx ufbx/ufbx ufbx.h
unordereddense martinus/unordered_dense include/ankerl/unordered_dense.h
utf8cpp nemtrif/utfcpp source/utf8/core.h source/utf8/checked.h
utf8h sheredom/utf8.h utf8.h
utf8proc JuliaStrings/utf8proc utf8proc.h
utf8range protocolbuffers/utf8_range utf8_range.c utf8_range.h
utfcpp nemtrif/utfcpp source/utf8/core.h source/utf8/checked.h
uthash troydhanson/uthash src/uthash.h
vergesort Morwenn/vergesort include/vergesort/vergesort.h
vma GPUOpen-LibrariesAndSDKs/VulkanMemoryAllocator include/vk_mem_alloc.h
volk zeux/volk volk.h
vulkanmemoryallocator GPUOpen-LibrariesAndSDKs/VulkanMemoryAllocator include/vk_mem_alloc.h
wil microsoft/wil include/wil/resource.h
wiringpi WiringPi/WiringPi wiringPi/wiringPi.c
wjwwoodserial wjwwood/serial include/serial/serial.h
xatlas jpcy/xatlas source/xatlas/xatlas.cpp
xxhash Cyan4973/xxHash xxhash.h
xxtea xxtea/xxtea-c xxtea.c
zlibng zlib-ng/zlib-ng deflate.c inflate.c zlib-ng.h.in
zydis zyantific/zydis include/Zydis/Zydis.h
""".strip().splitlines()
}


#: Repositories that builds take at the end of a branch.
_ALSO = {"nvidia/nccl", "nvidia/nccl-extensions", "abseil/abseil-cpp", "open-source-parsers/jsoncpp", "ffmpeg/ffmpeg", "sass/libsass", "sass/sassc"}


@dataclass(frozen=True)
class Match:
    """The release a copy is most like."""

    version: str
    repository: str
    note: str


def public_library(name: str) -> tuple[str, tuple[str, ...]] | None:
    """The repository of a well-known library, and the files to compare."""
    if name.lower() in _LIBRARIES:
        return _LIBRARIES[name.lower()]
    return _LIBRARIES.get(plain(name)) or _LIBRARIES.get(plain(re.sub(r"[-_.]?\d+$", "", name)))


def is_public(repository: str, sources: PackageSources) -> bool:
    """Whether ``owner/name`` on GitHub is known to be open to all: one of these libraries, or of an owner known for its open source."""
    known = {r.lower() for r, _ in _LIBRARIES.values()} | _ALSO
    return repository.lower() in known or sources.is_public_address("generic", f"https://github.com/{repository}")


def _lines(text: str) -> set[str]:
    return {s for line in text.splitlines() if len(s := re.sub(r"\s+", " ", line.strip())) > 3}


class _Copy:
    """The files of the copied folder."""

    def __init__(self, folder: Path) -> None:
        self._files: dict[str, list[Path]] = {}
        for path in sorted(folder.rglob("*"))[:3000]:
            if path.suffix.lower() in _SOURCES and path.is_file() and not path.is_symlink():
                self._files.setdefault(path.name, []).append(path)
        self._folder = folder
        self._read: dict[str, set[str]] = {}

    def of(self, name: str) -> set[str] | None:
        """The lines of the file with that name; ``""`` stands for all files together."""
        if name not in self._read:
            files = self._files.get(name, []) if name else [f for listed in self._files.values() for f in listed]
            text, size = [], 0
            for file in files:
                size += file.stat().st_size
                if size > _MAX_BYTES * 3:
                    break
                text.append(file.read_bytes().decode(errors="replace"))
            self._read[name] = _lines("\n".join(text))
        return self._read[name] or None

    def main_files(self) -> tuple[str, ...]:
        """Where the files named after the library may be in its own repository."""
        wanted = plain(self._folder.name)
        named = [p for name, listed in self._files.items() if plain(name.partition(".")[0]) == wanted for p in listed]
        found: list[str] = []
        for path in (named or [p for listed in self._files.values() for p in listed])[:2]:
            below = path.relative_to(self._folder).as_posix()
            found += [below, f"src/{path.name}", f"include/{path.name}", path.name, f"include/{self._folder.name}/{path.name}", f"lib/{path.name}"]
        return tuple(dict.fromkeys(found))

    def digest(self, paths: tuple[str, ...]) -> str:
        names = [p.rpartition("/")[2] for p in paths]
        lines = [sorted(self.of(n) or ()) for n in names if n in self._files] or [sorted(self.of("") or ())]
        return hashlib.sha256(repr((paths, lines)).encode()).hexdigest()[:32]


def closest(
    folder: Path, repository: str, paths: tuple[str, ...], client: RegistryClient, cache: LookupCache | None = None
) -> Match | None:
    """The release of ``repository`` (``owner/name`` on GitHub) that the files in ``folder`` are most like."""
    from sbombox_core.enrich.cache import GAP_AGE

    copy = _Copy(folder)
    paths = paths or copy.main_files()
    if copy.of("") is None or not paths:
        return None
    key = f"compared/{repository}/{copy.digest(paths)}"
    if cache is not None and (stored := cache.get(key)) is not None:
        return Match(str(stored["version"]), repository, str(stored["note"])) if stored.get("version") else None
    refs = client.fetch(f"https://github.com/{repository}/info/refs?service=git-upload-pack", accept_json=False)
    text = refs.value if isinstance(refs.value, str) else ""
    if not text:
        return None
    tags = {t: n for t in re.findall(r"refs/tags/([^\s^]+)$", text, re.M) if (n := _number(t)) and re.fullmatch(r"\d+(?:\.\d+)*[a-z]?", n)}
    ordered = sorted(tags, key=lambda t: (_order(tags[t]), t))
    read: dict[str, set[str] | None] = {}
    final = True

    def upstream(ref: str, path: str) -> set[str] | None:
        nonlocal final
        url = f"https://raw.githubusercontent.com/{repository}/{quote(ref, safe='/')}/{quote(path)}"
        if url not in read:
            answer = client.fetch(url, raw=_MAX_BYTES)
            final = final and answer.final
            read[url] = _lines(answer.value.decode(errors="replace")) if isinstance(answer.value, bytes) else None
        return read[url]

    def alike(ref: str) -> float:
        scores = []
        for path in paths:
            theirs = upstream(ref, path)
            if not theirs:
                continue
            ours = copy.of(path.rpartition("/")[2])
            if ours is not None:
                scores.append(len(ours & theirs) / len(ours | theirs))
            else:  # put together into one file, or under another name
                scores.append(len((copy.of("") or set()) & theirs) / len(theirs))
        return round(sum(scores) / len(scores), 4) if scores else -1.0

    def shared(ref: str) -> float:
        """How much of the smaller of the two is in the other: a copy that was added to is still that library."""
        scores = []
        for path in paths:
            if theirs := upstream(ref, path):
                ours = copy.of(path.rpartition("/")[2])
                scores.append(len((ours or copy.of("") or set()) & theirs) / (min(len(ours), len(theirs)) if ours else len(theirs)))
        return sum(scores) / len(scores) if scores else 0.0

    with ThreadPoolExecutor(max_workers=_READERS) as pool:

        def ask(refs: list[str]) -> list[float]:
            return list(pool.map(alike, refs))

        first, last, best = _search(ordered, ask)
        found: Match | None = None
        if best > 0 and (part := shared(ordered[last])) >= _ENOUGH:
            newest, oldest = ordered[last], ordered[first]
            said = "has the same files" if best == 1 else f"{part:.0%} of its lines are the same"
            said += f" as in {newest}" if first == last else f" as in {oldest} to {newest}"
            found = Match(tags[newest], repository, f"{said}, https://github.com/{repository}")
        if best < 0.98 and (not ordered or best < 0.9 or last == len(ordered) - 1):  # between two releases, or there are none
            page = next((p for path in paths if (p := client.fetch(f"https://github.com/{repository}/commits/HEAD/{quote(path)}.atom", accept_json=False).value)), None)
            commits = list(dict.fromkeys(re.findall(r"Commit/([0-9a-f]{40})", page if isinstance(page, str) else "")))[:40]
            scores = ask(commits)
            top = max(scores, default=-1.0)
            commit = commits[scores.index(top)] if commits else ""
            if top > max(best, 0) and (part := shared(commit)) >= _ENOUGH:
                said = "has the same files" if top == 1 else f"{part:.0%} of its lines are the same"
                found = Match(commit, repository, f"{said} as in commit {commit[:12]}, https://github.com/{repository}")
    if cache is not None and final:
        cache.put(key, {"version": found.version if found else None, "note": found.note if found else None}, max_age=GAP_AGE)
    return found


def _search(ordered: list[str], ask: Callable[[list[str]], list[float]], step: int = 9) -> tuple[int, int, float]:
    """First and last of the best in a row that gets better and then worse, without asking for each."""
    if not ordered:
        return 0, 0, -1.0
    known: dict[int, float] = {}

    def look(low: int, high: int) -> None:
        places = sorted({low + round((high - low) * i / step) for i in range(step + 1)} - set(known))
        known.update(zip(places, ask([ordered[p] for p in places]), strict=True))

    look(0, len(ordered) - 1)
    for _ in range(6):
        best = max(known.values())
        tops = [i for i, score in sorted(known.items()) if score == best]
        before = max((i for i in known if i < tops[0]), default=tops[0])
        after = min((i for i in known if i > tops[-1]), default=tops[-1])
        if tops[0] - before <= 1 and after - tops[-1] <= 1:
            break
        if tops[0] - before > 1:
            look(before, tops[0])
        if after - tops[-1] > 1:
            look(tops[-1], after)
    best = max(known.values())
    tops = [i for i, score in sorted(known.items()) if score == best]
    return tops[0], tops[-1], best
