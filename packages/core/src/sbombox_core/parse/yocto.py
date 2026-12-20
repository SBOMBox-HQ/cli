"""Yocto / OpenEmbedded SPDX archives (``IMAGE.spdx.tar.zst`` and friends).

``create-spdx`` writes one SPDX JSON document per recipe and package and packs
them into a tarball next to the image. ``merge_archive`` reads every document
in the archive (in memory - nothing is extracted to disk), merges their
packages and relationships into one SBOM rooted at the image, and returns it.
Newer releases (Scarthgap+, SPDX 3) write a single ``IMAGE.spdx.json``; that
is a plain SPDX file and needs no merging.

Safety limits guard against archive bombs: member count, per-member size and
total uncompressed size are all capped.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import tarfile

from sbombox_core.errors import MalformedDocumentError
from sbombox_core.model.component import Component, ComponentType
from sbombox_core.model.dependency import Dependency
from sbombox_core.model.metadata import Metadata, Tool
from sbombox_core.model.sbom import Sbom, SbomFormat

__all__ = ["MAX_MEMBERS", "is_archive", "merge_archive"]

MAX_MEMBERS = 20_000
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
#: SPDX JSON actually parsed, summed over the archive. Parsed documents take
#: several times their size in memory, so this is far below MAX_TOTAL_BYTES
#: (which only bounds how much is decompressed and skipped over).
MAX_PARSED_BYTES = 128 * 1024 * 1024
#: Components kept in the merged SBOM.
MAX_COMPONENTS = 250_000

_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_GZIP_MAGIC = b"\x1f\x8b"
_XZ_MAGIC = b"\xfd7zXZ\x00"
_BZ2_MAGIC = b"BZh"


def _stream(data: bytes):
    """A decompressing file object over ``data`` (never decompresses it all at once)."""
    raw = io.BytesIO(data)
    if data.startswith(_ZSTD_MAGIC):
        try:
            import zstandard
        except ImportError as exc:
            raise MalformedDocumentError(
                "This is a zstd-compressed Yocto archive. Install the yocto extra "
                "(pip install 'sbombox-core[yocto]') or decompress it first: zstd -d IMAGE.spdx.tar.zst"
            ) from exc
        return zstandard.ZstdDecompressor().stream_reader(raw)
    if data.startswith(_GZIP_MAGIC):
        return gzip.GzipFile(fileobj=raw)
    if data.startswith(_XZ_MAGIC):
        return lzma.LZMAFile(raw)
    if data.startswith(_BZ2_MAGIC):
        return bz2.BZ2File(raw)
    return raw


def _is_tar(head: bytes) -> bool:
    return len(head) > 262 and head[257:262] == b"ustar"


def is_archive(data: bytes) -> bool:
    """True when ``data`` is a (possibly compressed) tar archive. Reads at most 1 KB of output."""
    if _is_tar(data[:512]):
        return True
    if not (data[:4] == _ZSTD_MAGIC or data[:2] == _GZIP_MAGIC or data[:6] == _XZ_MAGIC or data[:3] == _BZ2_MAGIC):
        return False
    try:
        return _is_tar(_stream(data).read(1024))
    except MalformedDocumentError:
        return data[:4] == _ZSTD_MAGIC  # zstd from Yocto is always a tarball
    except Exception:  # noqa: BLE001 - corrupt stream
        return False


class _Counting(io.RawIOBase):
    """Caps how many decompressed bytes the tar reader may pull."""

    def __init__(self, inner, limit: int) -> None:
        self.inner, self.limit, self.count = inner, limit, 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        chunk = self.inner.read(len(buffer))
        self.count += len(chunk)
        if self.count > self.limit:
            raise MalformedDocumentError("The archive expands beyond the 512 MB limit.")
        buffer[: len(chunk)] = chunk
        return len(chunk)


def _local_ref(ref: str) -> str:
    """Drop the ``DocumentRef-x:`` prefix from a cross-document reference.

    Documents in an archive point at each other's elements as
    ``DocumentRef-recipe-zlib:SPDXRef-Recipe-zlib``. Once merged, the target is
    in the same SBOM under its own ``SPDXRef-`` id.
    """
    prefix, sep, local = ref.partition(":")
    return local if sep and prefix.startswith("DocumentRef-") and local else ref


def _fold(doc: Sbom, components: dict[str, Component], edges: dict[str, set[str]]) -> None:
    """Add one archive document's packages and dependency edges to the merge."""
    # The package a document DESCRIBES is parsed as its subject
    # (``metadata.component``). In an archive that is the recipe or package
    # itself, so it belongs in the merged inventory.
    described = [doc.metadata.component] if doc.metadata and doc.metadata.component else []
    for component in (*described, *doc.components):
        key = component.bom_ref or f"{component.name}@{component.version or ''}"
        components.setdefault(key, component)
    for dep in doc.dependencies:
        targets = {_local_ref(target) for target in dep.depends_on}
        edges.setdefault(_local_ref(dep.ref), set()).update(targets)


def merge_archive(data: bytes, *, name: str = "image") -> Sbom:
    """Merge every SPDX JSON document in a Yocto archive into one SBOM (streamed)."""
    from sbombox_core.parse import parse_sbom

    stream = io.BufferedReader(_Counting(_stream(data), MAX_TOTAL_BYTES))
    # Each document is folded in as soon as it is parsed and then dropped, so
    # memory holds the merged inventory, not every parsed document at once.
    components: dict[str, Component] = {}
    edges: dict[str, set[str]] = {}
    documents = 0
    members = 0
    parsed_bytes = 0
    try:
        archive = tarfile.open(fileobj=stream, mode="r|")
    except tarfile.TarError as exc:
        raise MalformedDocumentError("Not a tar archive of SPDX documents.") from exc
    with archive:
        for member in archive:
            if not member.isfile():
                continue
            members += 1
            if members > MAX_MEMBERS:
                raise MalformedDocumentError(f"The archive has more than {MAX_MEMBERS} files.")
            if not member.name.endswith((".spdx.json", ".json")) or member.name.endswith("index.json"):
                continue
            if member.size > MAX_MEMBER_BYTES:
                raise MalformedDocumentError(f"{member.name} is larger than 64 MB.")
            parsed_bytes += member.size
            if parsed_bytes > MAX_PARSED_BYTES:
                raise MalformedDocumentError(
                    f"The archive's SPDX documents add up to more than {MAX_PARSED_BYTES // (1024 * 1024)} MB."
                )
            handle = archive.extractfile(member)
            if handle is None:
                continue
            try:
                doc = parse_sbom(handle.read().decode("utf-8"))
            except Exception:  # noqa: BLE001 - skip non-SPDX JSON (e.g. manifests)
                continue
            documents += 1
            _fold(doc, components, edges)
            if len(components) > MAX_COMPONENTS:
                raise MalformedDocumentError(f"The archive describes more than {MAX_COMPONENTS} components.")
    if not documents:
        raise MalformedDocumentError("The archive contains no SPDX JSON documents.")

    root = Component(name=name, type=ComponentType.FIRMWARE, bom_ref=f"SPDXRef-{name}")
    known = set(components)
    dependencies = [
        Dependency(ref=ref, depends_on=sorted(t for t in targets if t in known))
        for ref, targets in sorted(edges.items())
        if ref in known
    ]
    roots = known - {t for d in dependencies for t in d.depends_on}
    dependencies.insert(0, Dependency(ref=root.bom_ref, depends_on=sorted(roots)))
    return Sbom(
        format=SbomFormat.SPDX,
        spec_version="2.3",
        metadata=Metadata(
            component=root,
            tools=[Tool(vendor="SBOMBox", name="sbombox-core yocto merge")],
            properties={"sbombox:yocto:documents": str(documents)},
        ),
        components=list(components.values()),
        dependencies=dependencies,
    )
