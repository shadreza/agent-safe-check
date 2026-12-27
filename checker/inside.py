"""Look into archives and office documents, and know the old history of a version control tool.

The reader of the checker does not open archives, and Betterleaks finds only known key shapes in them.
The clean copy uses this file to look for the values that the checker already found.
All is in memory, with a limit. Nothing is written to the disk, and no name in an archive is used as a path.
"""
import bz2
import gzip
import io
import lzma
import re
import tarfile
import zipfile
import zlib

MOST = 300_000_000  # bytes for one file, with all its parts
PART = 50_000_000  # bytes for one part. A search needs several copies of it in memory, in each reader
DEPTH = 4
CLOSED = (b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x28\xb5\x2f\xfd")  # 7z, rar, zstd: our Python cannot open them
STREAMS = ((b"\x1f\x8b", gzip.GzipFile), (b"BZh", bz2.BZ2File), (b"\xfd7zXZ", lzma.LZMAFile), (b"\x5d\0\0", lzma.LZMAFile))
ZLIB = (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")
STORE_FOLDERS = {".git", ".hg", ".svn", ".bzr", ".jj", "_darcs"}
STORE_OBJECT = re.compile(r"(?:^|/)objects/(?:[0-9a-f]{2}/[0-9a-f]{38}(?:[0-9a-f]{24})?|pack/[^/]+)$")
BAD = (zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError, OSError, EOFError, ValueError, RuntimeError, NotImplementedError, LookupError, MemoryError)


class Closed(Exception):
    """The archive cannot be read fully: it has a password, it is damaged, too large, or of a type that we do not know."""


def is_store(name, data):
    """Is this a part of a version control store? It has old versions of files, and it is compressed, so no reader sees a secret in it."""
    if STORE_FOLDERS & set(name.lower().split("/")) or STORE_OBJECT.search(name):
        return True
    if data.startswith((b"# v2 git bundle", b"# v3 git bundle", b"PACK\0\0\0\2", b"PACK\0\0\0\3")):
        return True
    if data[:1] == b"\x78":
        try:
            return bool(re.match(rb"(?:blob|tree|commit|tag) \d+\0", zlib.decompressobj().decompress(data[:4096], 64)))
        except zlib.error:
            pass
    return False


def is_zip(data):
    return b"PK\5\6" in data[-66_000:] and (data[:2] == b"PK" or b"PK\3\4" in data)


def hidden_part(data):
    """Does this zip have a part that is not in its list? A program reads the last list only, so a zip before a second zip is invisible.
    The data is there, and a person or an agent can read it."""
    if not is_zip(data):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            seen = sorted((i.header_offset, i.header_offset + 30 + int.from_bytes(data[i.header_offset + 26:i.header_offset + 28], "little")
                           + int.from_bytes(data[i.header_offset + 28:i.header_offset + 30], "little") + i.compress_size) for i in z.infolist())
    except BAD:
        return True
    at = 0
    for begin, end in [*seen, (len(data), len(data))]:  # a zip inside a part is no problem: it is read with this part
        if data.find(b"PK\3\4", at, max(at, begin)) >= 0:
            return True
        at = max(at, end)
    return False


class Behind(Closed):
    """Different data stands behind an archive. A scanner stops before it."""


def unpack(kind, data, limit):
    """All streams of a gz, bz2, xz or lzma file. Python does not say if something stands behind the last one."""
    out, size, magic, count = [], 0, data[:3], 0
    while data:
        count += 1
        if count > 1000:
            raise Behind  # each stream copies the rest of the file, so thousands of empty ones take minutes
        one = bz2.BZ2Decompressor() if kind is bz2.BZ2File else zlib.decompressobj(31) if kind is gzip.GzipFile else lzma.LZMADecompressor()
        out.append(one.decompress(data, limit - size + 1))
        size += len(out[-1])
        if size > limit or not one.eof:
            raise Closed
        data = one.unused_data.lstrip(b"\0")
        if data and not data.startswith(magic):
            raise Behind
    return b"".join(out)


def not_read(data):
    """Does a scanner see one archive only, and a second one is hidden behind it?"""
    kind = next((k for magic, k in STREAMS if data.startswith(magic)), None)
    if kind and not is_zip(data):
        try:
            unpack(kind, data, PART)
        except Behind:
            return True
        except (Closed, *BAD):
            pass  # too large, or not an archive
    return hidden_part(data) or kind is not None and is_zip(data)


def parts(data, depth=0, room=None):
    """(name, content) of each part of an archive, also of an archive in it. Nothing for a normal file."""
    room = room if room is not None else [MOST]

    def take(stream):
        out = stream.read(min(PART, room[0]) + 1)
        room[0] -= len(out)
        if room[0] < 0 or len(out) > PART:
            raise Closed
        return out
    if data.startswith(CLOSED):
        raise Closed
    try:
        kind = next((k for magic, k in STREAMS if data.startswith(magic)), None)
        found = []
        if kind:
            if is_zip(data):
                raise Closed
            content = unpack(kind, data, min(PART, room[0]))
            found = [("", take(io.BytesIO(content)))]
        elif data.startswith(b"!<arch>\n"):  # a .deb package, or a library of a compiler
            at = 8
            while at + 60 <= len(data):
                size = int(data[at + 48:at + 58])
                yield from more(data[at:at + 16].decode("latin-1").strip(), take(io.BytesIO(data[at + 60:at + 60 + size])), depth, room)
                at += 60 + size + size % 2
        elif data.startswith(b"#!") and (at := data.find(b"\x1f\x8b\x08")) > 0:  # an installer: a script with an archive behind it
            found = [("", take(gzip.GzipFile(fileobj=io.BytesIO(data[at:]))))]
        elif data.startswith(ZLIB):
            try:
                found = [("", take(io.BytesIO(zlib.decompressobj().decompress(data, PART + 1))))]
            except zlib.error:
                pass  # two letters are not enough to say that this is an archive
        elif is_zip(data):
            if hidden_part(data):
                raise Closed
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    if info.flag_bits & 1:
                        raise Closed  # it has a password
                    yield from more(info.filename, take(z.open(info)), depth, room)
        elif data[257:262] == b"ustar":
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
                for info in t:
                    yield from more(info.name, take(t.extractfile(info)) if info.isreg() else b"", depth, room)
        elif data.startswith(b"PK\3\4"):
            raise Closed  # a zip without its end
        for name, content in found:
            yield from more(name, content, depth, room)
    except BAD:
        raise Closed from None


def more(name, content, depth, room):
    yield name, content
    if depth < DEPTH:
        yield from parts(content, depth + 1, room)
    elif content.startswith((*CLOSED, *(m for m, _ in STREAMS))) or is_zip(content):
        raise Closed
