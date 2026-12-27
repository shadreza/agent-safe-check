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
DEPTH = 4
CLOSED = (b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x28\xb5\x2f\xfd")  # 7z, rar, zstd: our Python cannot open them
STREAMS = ((b"\x1f\x8b", lambda f: gzip.GzipFile(fileobj=f)), (b"BZh", bz2.BZ2File), (b"\xfd7zXZ", lzma.LZMAFile))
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


def parts(data, depth=0, room=None):
    """(name, content) of each part of an archive, also of an archive in it. Nothing for a normal file."""
    room = room if room is not None else [MOST]

    def take(stream):
        out = stream.read(room[0] + 1)
        room[0] -= len(out)
        if room[0] < 0:
            raise Closed
        return out
    if data.startswith(CLOSED):
        raise Closed
    try:
        kind = next((k for magic, k in STREAMS if data.startswith(magic)), None)
        found = []
        if kind:
            found = [("", take(kind(io.BytesIO(data))))]
        elif is_zip(data):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    if info.flag_bits & 1:
                        raise Closed  # it has a password
                    yield from more(info.filename, take(z.open(info)), depth, room)
        elif data[257:262] == b"ustar":
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
                for info in t:
                    yield from more(info.name, take(t.extractfile(info)) if info.isreg() else b"", depth, room)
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
