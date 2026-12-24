"""Byte-exact Python copies of the three libraries the Rattle tools read with.

tools/validate and tools/scan read JSON with coilson, gzip with rattle_gzip and
tar with rattle_tar. Python's json, gzip and tarfile accept things those do not
(NaN, lone surrogates, UTF-16, a byte-order mark, multi-member gzip, a gzip
over 256 MiB, ...) and so would reach a different verdict on a hostile input.
These functions follow the Rattle code line by line instead; the differential
(tools/ci/differential.py) checks they agree. Standard library only.
"""

import zlib

# ---------------------------------------------------------------------------
# coilson (third_party/coilson/src/read.rt, number.rt, tree.rt)
# ---------------------------------------------------------------------------

MAX_DEPTH = 128
_WS = b" \t\n\r"


class JsonError(ValueError):
    pass


class Number:
    """A JSON number, kept as its text the way coilson keeps it."""

    def __init__(self, text):
        self.text = text

    def __eq__(self, other):
        return isinstance(other, Number) and other.text == self.text

    def __hash__(self):
        return hash(self.text)


def _skip(t, i):
    while i < len(t) and t[i] in _WS:
        i += 1
    return i


def _digits(t, i):
    j = i
    while j < len(t) and 48 <= t[j] <= 57:
        j += 1
    if j == i:
        raise JsonError("digits")
    return j


def _number(t, i):
    j = i
    if j < len(t) and t[j] == 45:
        j += 1
    if j < len(t) and t[j] == 48:
        j += 1
    else:
        j = _digits(t, j)
    if j < len(t) and t[j] == 46:
        j = _digits(t, j + 1)
    if j < len(t) and t[j] in b"eE":
        j += 1
        if j < len(t) and t[j] in b"+-":
            j += 1
        j = _digits(t, j)
    return Number(t[i:j].decode("ascii")), j


def _hex4(t, i):
    if i + 4 > len(t):
        raise JsonError("escape")
    v = 0
    for c in t[i:i + 4]:
        if 48 <= c <= 57:
            d = c - 48
        elif 65 <= c <= 70:
            d = c - 55
        elif 97 <= c <= 102:
            d = c - 87
        else:
            raise JsonError("escape")
        v = v * 16 + d
    return v, i + 4


_ESC = {34: '"', 92: "\\", 47: "/", 98: "\b", 102: "\f", 110: "\n", 114: "\r", 116: "\t"}


def _string(t, i):
    out = bytearray()
    while i < len(t):
        c = t[i]
        if c == 34:
            try:
                return out.decode("utf-8"), i + 1
            except UnicodeDecodeError:
                raise JsonError("utf-8")
        if c == 92:
            if i + 1 >= len(t):
                raise JsonError("escape")
            k = t[i + 1]
            if k in _ESC:
                out += _ESC[k].encode()
                i += 2
            elif k == 117:
                hi, i = _hex4(t, i + 2)
                if hi < 0xD800 or hi > 0xDBFF:
                    if 0xDC00 <= hi <= 0xDFFF:
                        raise JsonError("surrogate")  # char::from_u32 refuses it
                    out += chr(hi).encode()
                else:
                    if t[i:i + 2] != b"\\u":
                        raise JsonError("surrogate")
                    lo, i = _hex4(t, i + 2)
                    if lo < 0xDC00 or lo > 0xDFFF:
                        raise JsonError("surrogate")
                    out += chr(0x10000 + (hi - 0xD800) * 0x400 + (lo - 0xDC00)).encode()
            else:
                raise JsonError("escape")
        elif c < 32:
            raise JsonError("control")
        else:
            out.append(c)
            i += 1
    raise JsonError("unterminated")


def _value(t, i, depth, unique_root=False):
    i = _skip(t, i)
    if t.startswith(b"null", i):
        return None, i + 4
    if t.startswith(b"true", i):
        return True, i + 4
    if t.startswith(b"false", i):
        return False, i + 5
    if i < len(t) and t[i] == 34:
        return _string(t, i + 1)
    if i < len(t) and t[i] == 91:
        if depth == 0:
            raise JsonError("depth")
        items = []
        j = _skip(t, i + 1)
        if j < len(t) and t[j] == 93:
            return items, j + 1
        i += 1
        while True:
            v, i = _value(t, i, depth - 1)
            items.append(v)
            i = _skip(t, i)
            if i < len(t) and t[i] == 44:
                i += 1
            elif i < len(t) and t[i] == 93:
                return items, i + 1
            else:
                raise JsonError("array")
    if i < len(t) and t[i] == 123:
        if depth == 0:
            raise JsonError("depth")
        obj = {}  # a repeated name keeps its first place and its last value, as in tools/check
        j = _skip(t, i + 1)
        if j < len(t) and t[j] == 125:
            return obj, j + 1
        i += 1
        while True:
            i = _skip(t, i)
            if i >= len(t) or t[i] != 34:
                raise JsonError("name")
            name, i = _string(t, i + 1)
            i = _skip(t, i)
            if i >= len(t) or t[i] != 58:
                raise JsonError("colon")
            v, i = _value(t, i + 1, depth - 1)
            if unique_root and name in obj:
                raise JsonError("repeated member")
            obj[name] = v
            i = _skip(t, i)
            if i < len(t) and t[i] == 44:
                i += 1
            elif i < len(t) and t[i] == 125:
                return obj, i + 1
            else:
                raise JsonError("object")
    return _number(t, i)


def json_read(data, *, unique_root=False):
    """coilson::read: the document, or JsonError where coilson gives None."""
    data = bytes(data)
    try:
        v, i = _value(data, 0, MAX_DEPTH, unique_root)
    except RecursionError:
        raise JsonError("depth")
    if _skip(data, i) != len(data):
        raise JsonError("trailing")
    return v


def json_or_none(data, *, unique_root=False):
    try:
        return json_read(data, unique_root=unique_root)
    except JsonError:
        return None


# ---------------------------------------------------------------------------
# rattle_gzip 0.1.0 (src/lib.rt)
# ---------------------------------------------------------------------------

GZIP_LIMIT = 256 * 1024 * 1024


def is_gzip(data):
    return len(data) >= 3 and data[0] == 0x1F and data[1] == 0x8B and data[2] == 8


def _payload_start(d):
    if len(d) < 10 or d[0] != 0x1F or d[1] != 0x8B or d[2] != 8:
        return None
    flags = d[3]
    at = 10
    if flags & 4:
        if at > len(d) - 2:
            return None
        xlen = d[at] | (d[at + 1] << 8)
        at += 2
        if xlen > len(d) - at:
            return None
        at += xlen
    for bit in (8, 16):
        if flags & bit:
            nul = d.find(b"\0", at)
            if nul < 0:
                return None
            at = nul + 1
    if flags & 2:
        if at > len(d) - 2:
            return None
        at += 2
    return at


def gunzip(d):
    """rattle_gzip::gunzip: the bytes of exactly one member, or None."""
    d = bytes(d)
    start = _payload_start(d)
    if start is None or len(d) < 8 or start > len(d) - 8:
        return None
    trailer = len(d) - 8
    want_crc = int.from_bytes(d[trailer:trailer + 4], "little")
    want_size = int.from_bytes(d[trailer + 4:], "little")
    if want_size > GZIP_LIMIT:
        return None
    z = zlib.decompressobj(-15)
    try:
        # One byte more than ISIZE: inflating into a buffer of exactly ISIZE
        # bytes fails if the stream holds more.
        out = z.decompress(d[start:trailer], want_size + 1)
    except zlib.error:
        return None
    if not z.eof or len(out) > want_size:
        return None
    if len(out) != want_size:
        return None
    if zlib.crc32(out) & 0xFFFFFFFF != want_crc:
        return None
    if z.unused_data or z.unconsumed_tail:
        return None  # a further member
    return out


# ---------------------------------------------------------------------------
# rattle_tar 0.2.0 (src/lib.rt): entries and read_file
# ---------------------------------------------------------------------------

_MAX_SIZE = 1 << 48


def _octal(b):
    v = 0
    seen = False
    for c in b:
        if c == 0 or c == 32:
            break
        if c < 48 or c > 55:
            return None
        if v >= _MAX_SIZE:
            return None
        v = v * 8 + (c - 48)
        seen = True
    return v if seen else 0


def _field(b):
    i = b.find(b"\0")
    return b if i < 0 else b[:i]


def _checksum_ok(h):
    want = _octal(h[148:156])
    if want is None:
        return False
    uns = 0
    high = 0
    for i, c in enumerate(h):
        if 148 <= i < 156:
            c = 32
        uns += c
        if c >= 128:
            high += 1
    return want == uns or (uns >= high * 256 and want == uns - high * 256)


def _pax_path(rec):
    size = len(rec)
    at = 0
    found = None
    while at < size:
        n = 0
        i = at
        digits = 0
        while i < size and digits < 10:
            c = rec[i]
            if 48 <= c <= 57 and n <= 1000000:
                n = n * 10 + (c - 48)
                digits += 1
                i += 1
            else:
                digits = 10
        if n == 0 or at + n > size or i >= size:
            at = size
        else:
            k = i + 1
            key = bytearray()
            while k < at + n and rec[k] != 61:
                key.append(rec[k])
                k += 1
            if k < at + n and key == b"path":
                found = rec[k + 1:max(k + 1, at + n - 1)]
            at += n
    return found


def tar_entries(a):
    """rattle_tar::entries: [(name, start, size, kind)]."""
    out = []
    at = 0
    pending = None
    while at + 512 <= len(a):
        h = a[at:at + 512]
        if h.count(0) == 512 or not _checksum_ok(h):
            break
        kind = h[156]
        size = _octal(h[124:136])
        if size is None:
            size = 0
        start = at + 512
        run = size if size % 512 == 0 else size + (512 - size % 512)
        if run > len(a) - start:
            break
        if kind == ord("x"):
            pending = _pax_path(a[start:start + size])
        elif kind == ord("L"):
            pending = _field(a[start:start + size])
        elif kind == ord("g"):
            pass
        else:
            if pending is not None:
                name = pending
            else:
                name = _field(h[0:100])
                if h[257:262] == b"ustar":
                    pre = _field(h[345:500])
                    if pre:
                        name = pre + b"/" + name
            pending = None
            out.append((bytes(name), start, size, kind))
        at = start + run
    return out


def tar_read_file(a, path):
    """rattle_tar::read_file: the last regular member named exactly `path`."""
    found = None
    for name, start, size, kind in tar_entries(a):
        if kind in (48, 0) and name == path:
            found = a[start:start + size]
    return found
