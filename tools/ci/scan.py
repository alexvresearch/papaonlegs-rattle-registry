#!/usr/bin/env python3
"""Standard-library copy of the registry's malicious-code scan, for hosted CI.

THE AUTHORITATIVE SCANNER IS tools/scan, WRITTEN IN RATTLE (run as
`tools/validate --scan`). This copy exists only because a hosted GitHub runner
cannot build Rattle (bootstrapping takes hours) and this public repository
deliberately has no self-hosted runner. It runs on every pull request and every
push to main, through tools/ci/validate.py, and covers every rule of the scan on
every artifact:

  1. build-time code execution in MODULE.bazel (and the files it includes) /
     WORKSPACE / BUILD / .bzl / .scl / .bazelrc
  2. the capability greps (fs, net, process, env, os, io, unsafe, dialect),
     the proof-mark claims in site/catalog.json, and the version-to-version
     capability diff
  3. proof escape hatches (axioms, unproved modules, proved = False, FFI)
  5. tarball hygiene (prefix, paths, links, special files, modes, binaries,
     size, blobs, minified lines)
  6. text tricks (bidi controls, zero-width characters, mixed-script words)
  7. provenance, with --upstream <dir> from tools/scan/fetch_upstream.py

The rules are kept byte-for-byte in step with tools/scan/src/lib.rt and the
shell in tools/validate/src/scan.rt: both read the archive with the same
minimal ustar walk, strip comments with the same state machine, and print the
same lines, so the two outputs can be diffed (tools/ci/differential.py). If
they disagree, the Rattle tool is right and this script has a bug. Standard
library only, Python 3.8+, no network.

    python3 -I tools/ci/scan.py <registry-root> --artifacts <dir>
        [--upstream <dir>] [--capabilities-out FILE] [--check-capabilities FILE]
        [--binary-sets-out FILE] [--allowlist FILE] [--catalog FILE]
        [--fixture <module> <version> <prefix> <tar.gz>]...
"""

import hashlib
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # importing compat.py must not write into the checkout


def _load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


compat = _load("compat")  # coilson, rattle_gzip and rattle_tar, byte for byte

# ---------------------------------------------------------------------------
# Constants shared with tools/scan (keep in step)
# ---------------------------------------------------------------------------

LARGE_FILE = 1048576  # bytes
OCTAL_CAP = 1099511627776
BLOB_RUN = 256  # bytes of base64/hex with no break
MINIFIED_LINE = 1000  # bytes in one line of a code file
# What expand_std_groups may add to a file's squeezed text: this many times its
# length, plus this many bytes. Past that the file is reported (use-groups-large).
EXPANSION_FACTOR = 4
EXPANSION_SLACK = 65536

CAP_ORDER = ["dialect", "unsafe", "fs", "net", "process", "env", "os", "io"]
IO_CAPS = {"fs", "net", "process", "env", "os", "io"}

TRUSTED_REGISTRIES = [
    "https://raw.githubusercontent.com/papaonlegs/rattle-registry/main",
    "https://rattle.onle.gs",
    "https://rattle-registry-261221.web.app",
    "https://bcr.bazel.build",
]

DANGEROUS_FLAGS = [
    "action_env", "host_action_env", "repo_env", "test_env", "run_under",
    "workspace_status_command", "override_module", "override_repository",
    "credential_helper", "downloader_config", "experimental_downloader_config",
    "distdir", "script_path",
]
DANGEROUS_FLAG_PREFIXES = ["remote", "bes_", "experimental_remote"]

# Starlark calls that run or fetch something at build time.
BUILD_CALLS = [
    ("genrule", "build-genrule"),
    ("sh_binary", "build-sh"),
    ("sh_test", "build-sh"),
    ("sh_library", "build-sh"),
    ("run_shell", "build-run-shell"),
    ("actions.run", "build-actions-run"),
    ("execute", "build-execute"),
    ("repository_rule", "build-repository-rule"),
    ("module_extension", "build-module-extension"),
    ("use_extension", "build-extension-use"),
    ("use_repo_rule", "build-extension-use"),
    ("download", "build-download"),
    ("download_and_extract", "build-download"),
    ("local_path_override", "build-local-path"),
    ("local_repository", "build-local-path"),
    ("new_local_repository", "build-local-path"),
    ("git_override", "build-remote-source"),
    ("archive_override", "build-remote-source"),
    ("http_archive", "build-remote-source"),
    ("http_file", "build-remote-source"),
    ("git_repository", "build-remote-source"),
    ("register_toolchains", "build-register-toolchains"),
    ("register_execution_platforms", "build-register-toolchains"),
    ("rattle_logic", "hatch-logic"),
]

FFI_PROCESS = [b"posix_spawn", b"posix_spawnp", b"fork", b"vfork", b"execve", b"execv", b"execvp", b"system", b"popen", b"kill"]
FFI_NET = [b"socket", b"connect", b"bind", b"accept", b"sendto", b"recvfrom"]
FFI_FS = [b"open", b"openat", b"creat", b"unlink", b"unlinkat", b"rename", b"renameat", b"mkdir", b"rmdir"]

BINARY_EXTS = [".so", ".a", ".o", ".dylib", ".dll", ".exe", ".jar", ".whl",
               ".zip", ".class", ".pyc", ".tar", ".tgz", ".gz", ".xz", ".bz2",
               ".7z", ".wasm"]
CODE_EXTS = [".rt", ".rs", ".bzl", ".py", ".sh", ".js", ".antt"]
# What cc_library compiles or includes: read even if it isn't plain text.
FOREIGN_EXTS = [".c", ".cc", ".cpp", ".cxx", ".c++", ".cu", ".cl", ".m", ".mm",
                ".h", ".hh", ".hpp", ".ipp", ".hxx", ".h++", ".inc", ".inl",
                ".tcc", ".tlh", ".tli", ".s", ".asm"]
SKIP_DIRS = {"tests", "test", "testdata", "examples", "benches"}


# ---------------------------------------------------------------------------
# Archive walk
# ---------------------------------------------------------------------------

def octal(b):
    v = 0
    seen = False
    for c in b:
        if c == 0 or c == 32:
            break
        if c < 48 or c > 55:
            return None
        if v >= OCTAL_CAP:
            return None
        v = v * 8 + (c - 48)
        seen = True
    return v if seen else 0


def cstr(b):
    i = b.find(b"\0")
    return b if i < 0 else b[:i]


def checksum_ok(h):
    want = octal(h[148:156])
    if want is None:
        return False
    uns = 0
    sig = 0
    for i, c in enumerate(h):
        if 148 <= i < 156:
            c = 32
        uns += c
        sig += c - 256 if c >= 128 else c
    return want == uns or want == sig


def decimal_field(digits):
    """A decimal length: its value, or None. The value has a limit, not the
    number of digits: `000000000043` is 43 to every reader of tar files."""
    n = 0
    for c in digits:
        if not 48 <= c <= 57 or n >= 100000000:
            return None
        n = n * 10 + (c - 48)
    return n if digits else None


def pax_records(data):
    """PAX records `<len> <key>=<value>\n`; strict decimal lengths."""
    out = {}
    at_ = 0
    while at_ < len(data):
        # In place: a copy of the rest for every record takes quadratic time.
        sp = data.find(b" ", at_)
        if sp < 0:
            break
        n = decimal_field(data[at_:sp])
        if not n or n > len(data) - at_ or sp + 1 >= at_ + n:
            break
        body = data[sp + 1:at_ + n - 1]
        eq = body.find(b"=")
        if eq > 0:
            out[body[:eq]] = body[eq + 1:]
        at_ += n
    return out


# ---------------------------------------------------------------------------
# One plain form
#
# Tar readers can differ about which of two names counts, whether a folder's
# data is skipped or where a number ends. To reduce those differences the
# walk checks a subset of the formats used by `git archive` and GNU tar.
# Check the other tar findings too. A bad header can stop the walk early
# and even a well-formed GNU long link can cause `tar-reader-disagree`.
# ---------------------------------------------------------------------------

POSIX, OLD_GNU = 1, 2
FILE, HARD, SOFT, FOLDER = 48, 49, 50, 53  # the types a member may have


def form_of(h):
    """How the header says it is to be read: POSIX or OLD_GNU, or 0."""
    magic = h[257:265]
    return POSIX if magic == b"ustar\x00\x30\x30" else OLD_GNU if magic == b"ustar  \x00" else 0


def plain_number(field):
    """Octal digits, then NULs or spaces to the end of the field, one at least.
    Readers differ about the rest: tarfile takes ` 17`, `+17`, `1_7` and `0o17`
    for 17, GNU tar knows base 64 and base 256, and Bazel's reader takes a field
    that starts with a NUL for 0."""
    digits = 0
    while digits < len(field) and 48 <= field[digits] <= 55:
        digits += 1
    return 0 < digits < len(field) and not field[digits:].strip(b"\0 ")


def plain_text(field):
    """Nothing but NULs after the first NUL. A reader ends the text there, and
    may still look at what follows: that is how Bazel's reader recognises a form
    of header with a shorter prefix (see plain_fields)."""
    return not any(field[len(cstr(field)):])


def plain_numbers(h):
    """Mode, owner, group, size, time and checksum; the device numbers may also
    be left empty."""
    return (all(plain_number(h[a:b]) for a, b in ((100, 108), (108, 116), (116, 124), (124, 136), (136, 148), (148, 156)))
            and all(plain_number(f) or not any(f) for f in (h[329:337], h[337:345])))


def plain_fields(h, form):
    """Name, link target, owner's and group's name, prefix, and the last 12
    bytes, which are zero. In the old GNU form the prefix is zero too: GNU tar
    keeps times and a map of holes there, and tarfile reads a prefix all the
    same. The name isn't empty, also if a record holds the real one: busybox
    takes a header without a name for the end of the archive, and then reads
    its data as a header."""
    return (h[0] != 0 and all(plain_text(h[a:b]) for a, b in ((0, 100), (157, 257), (265, 297), (297, 329), (345, 500)))
            and (form == POSIX or not any(h[345:500])) and not any(h[500:512]))


def plain_start(h):
    """The name in the first header, which are the archive's first bytes. A
    program that looks for compression by itself, as bsdtar does, looks there
    again after gzip: with the right bytes it unpacks another archive that
    stands in the data. A name in plain text can start no compressed file but
    bzip2's, because only zeros may follow it (`plain_fields`): lzip's mark, for
    one, is text, a zero and more."""
    name = cstr(h[0:100])
    return plain_bytes(name) and not (name[:3] == b"BZh" and name[4:10] == b"1AY&SY")


def plain_bytes(text):
    """UTF-8 without control characters or a backslash, and not empty. A name
    in a PAX record is UTF-8 to some readers and plain bytes to others, a NUL
    ends it for some, and a backslash is a `/` on Windows."""
    # Stripping an enclosing directory can expose a drive prefix.
    if any(seg[:1].isalpha() and seg[1:2] == b":" for seg in text.split(b"/")):
        return False
    return bool(text) and is_text(text) and not any(
        ord(c) < 32 or ord(c) == 92 or 127 <= ord(c) <= 159 for c in text.decode("utf-8"))


def plain_path(path):
    """Every segment is a name: none is empty, `.` or `..`. Bazel tidies such a
    path up, so `src/./lib.rt` is a second src/lib.rt there."""
    return all(seg_kind(seg) == 2 for seg in path.split(b"/"))


def plain_length(path):
    """No longer than Linux takes a path, or a name in one. With a longer one some
    programs give up, and others go on with the name in the header."""
    return len(path) <= 4095 and all(len(seg) <= 255 for seg in path.split(b"/"))


def side_file(path):
    """`._x` is where a Mac's tar keeps what belongs to `x`, and there it unpacks
    into `x`, not into a file of its own."""
    return any(seg[:2] == b"._" for seg in path.split(b"/"))


def plain_name(name, folder):
    """A member's name: a plain path, with one `/` at its end if the member is a
    folder and none if not. To Bazel's reader the `/` alone can make a folder."""
    path = name[:-1] if name[-1:] == b"/" else name
    return plain_bytes(name) and plain_path(path) and (path != name) == folder \
        and plain_length(name) and not side_file(name)


def plain_time(text):
    """Seconds since 1970, with a fraction or without."""
    whole, dot, part = text.partition(b".")
    digits = lambda t, most: 0 < len(t) <= most and all(48 <= c <= 57 for c in t)
    return digits(whole, 11) and (digits(part, 19) if dot else True)


def plain_pax(data):
    """PAX records for the member that follows: `<length> <key>=<value>\\n`,
    nothing before, between or after them, each length without zeros in front,
    each key once and only these five, no empty value (which means "forget it"
    to some). So no `size` that isn't the header's, no `GNU.sparse.name`."""
    seen = set()
    at_ = 0
    while at_ < len(data):
        record = data[at_:]
        sp = record.find(b" ")
        if sp < 0:
            return False
        n = decimal_field(record[:sp])
        if not n or n > len(record) or sp + 1 >= n or record[0] == 48 or record[n - 1] != 10:
            return False
        key, eq, value = record[sp + 1:n - 1].partition(b"=")
        if not eq or key in seen:
            return False
        seen.add(key)
        if key in (b"path", b"linkpath"):
            good = plain_bytes(value)
        else:
            good = key in (b"mtime", b"atime", b"ctime") and plain_time(value)
        if not good:
            return False
        at_ += n
    return bool(seen)


def plain_comment(data):
    """What `git archive` writes for all members: one record, `comment`, with a
    commit's id. Any other global record would count for every member in some
    readers and for none in others."""
    head = {52: b"52 comment=", 76: b"76 comment="}.get(len(data))
    return head is not None and data.startswith(head) and data.endswith(b"\n") \
        and all(48 <= c <= 57 or 97 <= c <= 102 for c in data[11:-1])


def plain_long(h, data):
    """GNU tar's record of a long name or link target: its own header name, the
    text, one NUL. Some readers end the text at the first NUL, others only cut
    NULs off its end."""
    return cstr(h[0:100]) == b"././@LongLink" and len(cstr(data)) > 0 and len(data) == len(cstr(data)) + 1


def plain_target(target):
    """A symbolic link's target: any number of `..`, then names. A `..` after a
    name goes up from wherever that name leads, which its text doesn't say if
    the name is a link itself."""
    kinds = [seg_kind(seg) for seg in target.split(b"/")]
    return plain_bytes(target) and 0 not in kinds and kinds == sorted(kinds) and plain_length(target)


def plain_links(members, prefix):
    """A hard link names a file before it, letter for letter. A symbolic link
    has a plain target that doesn't start with the prefix: Bazel cuts that off
    there too, before 9.4."""
    files = set()
    for m in members:
        if m["kind"] == FILE:
            files.add(m["name"])
        elif m["kind"] == HARD and m["link"] not in files:
            return False
        elif m["kind"] == SOFT and (not plain_target(m["link"]) or m["link"] == prefix or under(prefix, m["link"])):
            return False
    return True


def same_folders(a, b):
    """The folders that two paths have in common are written the same in both.
    A disk that ignores case makes one folder of `src/` and `SRC/`. Only the
    first segment that differs matters: it must differ by more than case."""
    return next((folded(x) != folded(y) for x, y in zip(a.split(b"/"), b.split(b"/")) if x != y), True)


def clash(members):
    """Reject duplicates (names compared as `folded`), children of non-directories,
    and folders that differ only in case. Paths with a folder in common stand
    next to each other, so comparing neighbours is enough.
    A trailing slash makes a parent sort immediately before its first child.
    This avoids copying and hashing each path prefix separately."""
    kinds = {}
    real = {}
    for m in members:
        name = folded(m["name"].rstrip(b"/")) + b"/"
        if name in kinds:
            return True
        kinds[name] = m["kind"]
        real[name] = m["name"].rstrip(b"/")
    ordered = [real[name] for name in sorted(real)]
    if not all(map(same_folders, ordered, ordered[1:])):
        return True
    prev = None
    for name in sorted(kinds):
        if prev is not None and name.startswith(prev):
            return True
        prev = name if kinds[name] != FOLDER else None
    return False


def walk(tar):
    """Return (members, problems). Each member is a dict."""
    members = []
    problems = []
    at = 0
    pname = None
    plink = None
    form = 0
    records = set()  # the types of the records since the last member
    while at + 512 <= len(tar):
        h = tar[at:at + 512]
        if h == b"\0" * 512:
            rest = tar[at:]
            if rest.count(0) != len(rest):
                problems.append("tar-trailing")
            # Two blocks of zeros or more. With one or none the archive may have
            # lost its end, and not every reader says so.
            if rest[512:1024] != b"\0" * 512 or len(rest) % 512:
                problems.append("tar-odd-header:end")
            if records:
                problems.append("tar-odd-header:names")
            return members, problems
        if not checksum_ok(h):
            problems.append("tar-bad-header")
            return members, problems
        # The first header's form is the archive's: it decides how to read the
        # rest of a header, and nothing writes both.
        form = form or form_of(h)
        if not form or form_of(h) != form:
            problems.append("tar-odd-header:magic")
        if not plain_numbers(h):
            problems.append("tar-odd-header:number")
        if not plain_fields(h, form) or (at == 0 and not plain_start(h)):
            problems.append("tar-odd-header:field")
        kind = h[156]
        size = octal(h[124:136])
        mode = octal(h[100:108])
        if size is None or mode is None:
            problems.append("tar-bad-header")
            return members, problems
        start = at + 512
        run = (size + 511) // 512 * 512
        if run > len(tar) - start:
            problems.append("tar-bad-header")
            return members, problems
        data = tar[start:start + size]
        # No reader shows what stands between a member's data and the next block.
        if any(tar[start + size:start + run]):
            problems.append("tar-odd-header:padding")
        # Records carry even a long link target in their data. The link
        # field of the record's own header must be empty.
        if kind in b"xgLK" and any(h[157:257]):
            problems.append("tar-odd-header:names")
        # One record of a kind before a member, and a member after each: of two
        # names some readers take the first and some the last.
        if kind in b"xLK":
            if kind in records or (records and (kind == ord("x") or ord("x") in records)):
                problems.append("tar-odd-header:names")
            records.add(kind)
        if kind == ord("x"):
            if form != POSIX or not plain_pax(data):
                problems.append("tar-odd-header:pax")
            recs = pax_records(data)
            if b"path" in recs:
                pname = recs[b"path"]
            if b"linkpath" in recs:
                plink = recs[b"linkpath"]
        elif kind == ord("g"):
            if at != 0 or form != POSIX or not plain_comment(data):
                problems.append("tar-odd-header:global")
        elif kind in b"LK":
            if form != OLD_GNU or not plain_long(h, data):
                problems.append("tar-odd-header:longname")
            if kind == ord("L"):
                pname = cstr(data)
            else:
                plink = cstr(data)
        else:
            name = cstr(h[0:100])
            if h[257:262] == b"ustar":
                pre = cstr(h[345:500])
                if pre:
                    name = pre + b"/" + name
            if pname is not None:
                name = pname
            link = cstr(h[157:257])
            if plink is not None:
                link = plink
            # Files, folders and links. Readers differ about the rest: a member
            # of the oldest kind (type NUL) is a folder to some if its name ends
            # in `/`, and a sparse file has more headers in its data.
            if kind not in (FILE, HARD, SOFT, FOLDER):
                problems.append("tar-odd-header:type")
            # Only a file has data. Some readers skip a folder's or a link's,
            # others read it as headers and find members there.
            elif kind != FILE and size:
                problems.append("tar-odd-header:size")
            if (link or any(h[157:257])) and kind not in (HARD, SOFT):
                problems.append("tar-odd-header:names")
            if not plain_name(name, kind == FOLDER):
                problems.append("tar-odd-header:name")
            members.append({"name": name, "kind": kind, "mode": mode,
                            "link": link, "data": data, "start": start})
            pname = None
            plink = None
            records = set()
        at = start + run
    if at < len(tar):
        problems.append("tar-trailing")
    problems.append("tar-odd-header:end")
    if records:
        problems.append("tar-odd-header:names")
    return members, problems


def readers_agree(tar, members):
    """Does rattle_tar see the same members, at the same offsets, under the
    same names? One reader is what the scan reads; the other may be what a
    build extracts."""
    theirs = compat.tar_entries(tar)
    return len(theirs) == len(members) and all(
        e[1] == m["start"] and e[0] == m["name"] for e, m in zip(theirs, members))


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

def under(prefix, path):
    """`path` starts with `prefix` and a `/`. Nothing is under an empty prefix."""
    return bool(prefix) and path.startswith(prefix + b"/")


def contained(path):
    """No absolute path and no '..' segment."""
    if not path or path[:1] == b"/":
        return False
    return b".." not in path.split(b"/")


def seg_kind(seg):
    """0: empty or `.`; 1: `..` (up); 2: a name (down)."""
    if seg in (b"", b"."):
        return 0
    return 1 if seg == b".." else 2


def resolves_inside(base_dir, target):
    """Walking the segments of `base_dir` and then `target` from the root,
    the depth never goes above the root. An empty or absolute target fails."""
    if not target or target[:1] == b"/":
        return False
    depth = 0
    for k in [seg_kind(x) for x in base_dir.split(b"/")] + [seg_kind(x) for x in target.split(b"/")]:
        if k == 1:
            if depth == 0:
                return False
            depth -= 1
        elif k == 2:
            depth += 1
    return True


def dirname(rel):
    i = rel.rfind(b"/")
    return b"" if i < 0 else rel[:i]


def basename(rel):
    i = rel.rfind(b"/")
    return rel if i < 0 else rel[i + 1:]


def shipped(rel):
    return not any(seg in SKIP_DIRS for seg in rel.decode("utf-8", "replace").split("/")[:-1])


# ---------------------------------------------------------------------------
# Comment stripping (same state machine as tools/scan)
# ---------------------------------------------------------------------------

def is_ident(c):
    return (48 <= c <= 57) or (65 <= c <= 90) or (97 <= c <= 122) or c == 95 or c >= 128


CODE, LINE, BLOCK, STR, RAWOPEN, RAW, RAWCLOSE, CHARESC, TRIPLE = range(9)


def at(s, i):
    return s[i] if 0 <= i < len(s) else 0


def utf8_len(lead):
    if lead >= 240:
        return 4
    if lead >= 224:
        return 3
    if lead >= 192:
        return 2
    return 1


def strip_rust(text):
    """Remove // and nested /* */ comments, and the contents of string and
    char literals, one byte at a time. A literal survives as "" or ''."""
    out = bytearray()
    mode = CODE
    depth = hashes = seen = 0
    i = 0
    n = len(text)
    while i < n:
        c = at(text, i)
        d = at(text, i + 1)
        adv = 1
        if mode == CODE:
            if c == 47 and d == 47:
                mode = LINE
                adv = 2
            elif c == 47 and d == 42:
                mode = BLOCK
                depth = 1
                adv = 2
            elif c == 34:
                out += b'""'
                mode = STR
            elif c == 114 and (d == 34 or d == 35) and (
                    i == 0 or not is_ident(at(text, i - 1)) or at(text, i - 1) == 98):
                mode = RAWOPEN
                hashes = 0
            elif c == 39:
                if d == 92:
                    mode = CHARESC
                    seen = 0
                    adv = 2
                elif i + 1 < n:
                    ln = utf8_len(d)
                    if at(text, i + 1 + ln) == 39 and i + 1 + ln < n:
                        out += b"''"
                        adv = 2 + ln
                    else:
                        out.append(c)
                else:
                    out.append(c)
            else:
                out.append(c)
        elif mode == LINE:
            if c == 10:
                out.append(10)
                mode = CODE
        elif mode == BLOCK:
            if c == 47 and d == 42:
                depth += 1
                adv = 2
            elif c == 42 and d == 47:
                depth = depth - 1 if depth > 0 else 0
                adv = 2
                if depth == 0:
                    mode = CODE
            elif c == 10:
                out.append(10)
        elif mode == STR:
            if c == 92:
                adv = 2
            elif c == 34:
                mode = CODE
        elif mode == RAWOPEN:
            if c == 35:
                hashes += 1
            elif c == 34:
                out += b'""'
                mode = RAW
            else:
                out.append(c)
                mode = CODE
        elif mode == RAW:
            if c == 34:
                if hashes == 0:
                    mode = CODE
                else:
                    mode = RAWCLOSE
                    seen = 0
        elif mode == RAWCLOSE:
            if c == 35:
                seen += 1
                if seen >= hashes:
                    mode = CODE
            elif c == 34:
                seen = 0
            else:
                mode = RAW
        elif mode == CHARESC:
            if c == 39:
                out += b"''"
                mode = CODE
            elif seen >= 10:
                mode = CODE
            else:
                seen += 1
        i = i + adv if adv <= n - i else n
    return bytes(out)


def strip_hash_comments(text):
    """Starlark and .bazelrc: drop `#` comments, keep strings intact."""
    out = bytearray()
    mode = CODE
    quote = 0
    i = 0
    n = len(text)
    while i < n:
        c = at(text, i)
        d = at(text, i + 1)
        e = at(text, i + 2)
        adv = 1
        if mode == CODE:
            if c == 35:
                mode = LINE
            elif c == 34 or c == 39:
                quote = c
                if d == c and e == c:
                    mode = TRIPLE
                    out += bytes([c, c, c])
                    adv = 3
                else:
                    mode = STR
                    out.append(c)
            else:
                out.append(c)
        elif mode == LINE:
            if c == 10:
                out.append(10)
                mode = CODE
        elif mode == STR:
            out.append(c)
            if c == 92:
                if i + 1 < n:
                    out.append(d)
                adv = 2
            elif c == quote:
                mode = CODE
        else:
            if c == 92:
                out.append(c)
                if i + 1 < n:
                    out.append(d)
                adv = 2
            elif c == quote and d == quote and e == quote:
                out += bytes([c, c, c])
                adv = 3
                mode = CODE
            else:
                out.append(c)
        i = i + adv if adv <= n - i else n
    return bytes(out)


def strip_antt(text):
    """AnTT: `--` line comments and nested `{- -}` block comments."""
    out = bytearray()
    mode = CODE
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        c = at(text, i)
        d = at(text, i + 1)
        adv = 1
        if mode == CODE:
            if c == 123 and d == 45:
                mode = BLOCK
                depth = 1
                adv = 2
            elif c == 45 and d == 45:
                mode = LINE
                adv = 2
            else:
                out.append(c)
        elif mode == LINE:
            if c == 10:
                out.append(10)
                mode = CODE
        else:
            if c == 123 and d == 45:
                depth += 1
                adv = 2
            elif c == 45 and d == 125:
                depth = depth - 1 if depth > 0 else 0
                adv = 2
                if depth == 0:
                    mode = CODE
            elif c == 10:
                out.append(10)
        i = i + adv if adv <= n - i else n
    return bytes(out)


def squeeze(text):
    return bytes(c for c in text if c not in (32, 9, 10, 13))


def words(text):
    out = []
    cur = bytearray()
    for c in text:
        if is_ident(c):
            cur.append(c)
        else:
            if cur:
                out.append(bytes(cur))
                cur = bytearray()
    if cur:
        out.append(bytes(cur))
    return out


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def is_text(data):
    if b"\0" in data:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def unshown(c):
    """Controls, line ends and the invisible characters flagged by text_tricks."""
    return (c < 32 or 127 <= c < 160 or c in (0x061C, 0x2028, 0x2029, 0x2060, 0xFEFF)
            or 0x200B <= c <= 0x200F or 0x202A <= c <= 0x202E or 0x2066 <= c <= 0x2069)


def as_text(raw, separators):
    """Percent-encode hidden characters and literal percent signs. Invalid
    UTF-8 uses byte escapes for all non-ASCII bytes, as in tools/scan."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "".join("%%%02X" % b if b >= 128 or b == 37 or chr(b) in separators or unshown(b) else chr(b) for b in raw)
    return "".join("".join("%%%02X" % b for b in c.encode()) if c == "%" or c in separators or unshown(ord(c)) else c
                   for c in text)


def ident(rule, rest):
    """A finding id, `<rule>:<rest>`, or `<rule>` when there is no rest. Until
    it is printed it keeps its odd bytes (`surrogateescape`), so two ids stay
    as distinct as they are in tools/scan."""
    return rule + ":" + rest if rest else rule


def folded(name):
    """A name in lower case, as a disk that ignores case compares it. Such a disk
    also takes two letters outside ASCII for plain ones: U+017F for s, and
    U+212A for k."""
    return name.lower().replace(b"\xc5\xbf", b"s").replace(b"\xe2\x84\xaa", b"k")


def binary_kind(rel, data):
    if data[:4] == b"\x7fELF":
        return True
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return True
    if data[:8] == b"!<arch>\n":
        return True
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return True
    if data[:2] == b"\x1f\x8b":
        return True
    if data[:6] in (b"\xfd7zXZ\x00", b"7z\xbc\xaf\x27\x1c"):
        return True
    if data[:4] == b"\x00asm":
        return True
    if not is_text(data) and (data[:2] == b"MZ" or data[:3] == b"BZh"):
        return True
    low = folded(rel)
    return any(low.endswith(e.encode()) for e in BINARY_EXTS)


def is_picture(data):
    """A picture or a web font, by what the file holds and never by its name:
    the format's mark at the start, and its end, or the length it states,
    where the file ends. What is inside isn't looked at."""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return data.endswith(b"\0\0\0\0IEND\xaeB`\x82")
    if data[:3] == b"\xff\xd8\xff":
        return data.endswith(b"\xff\xd9")
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return data.endswith(b";")
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return int.from_bytes(data[4:8], "little") + 8 == len(data)
    if data[:4] in (b"wOFF", b"wOF2") and len(data) >= 12:
        return int.from_bytes(data[8:12], "big") == len(data)
    return False


def binary_sets(files):
    """{finding: the findings it can stand for}, for the files [(path, data)] of
    an unknown kind: one for each folder, over the files directly in it. It
    names the SHA-256 of what `sha256sum` prints for them in the order of their
    names, so it fits no other files, and none more or fewer."""
    folders = {}
    for rel, data in files:
        folder, name = dirname(rel), basename(rel)
        # Names that sha256sum would escape keep a finding of their own.
        if folder and name and not any(c < 32 or c in (92, 127) for c in rel):
            folders.setdefault(folder, set()).add((name, hashlib.sha256(data).hexdigest()))
    sets = {}
    for folder, held in folders.items():
        lines = b"".join(digest.encode() + b"  " + name + b"\n" for name, digest in sorted(held))
        path = folder.decode("utf-8", "surrogateescape")
        sets["binary-set:%s:%s" % (hashlib.sha256(lines).hexdigest(), path)] = {
            ident("binary", path + "/" + name.decode("utf-8", "surrogateescape")): digest for name, digest in held}
    return sets


# What a file is read as goes by its name in lower case: a disk that ignores
# case, as a Mac's does, opens `build.bazel` where Bazel asks for BUILD.bazel.
def is_code(rel):
    return is_starlark(rel) or is_bazelrc(rel) or any(folded(rel).endswith(e.encode()) for e in CODE_EXTS)


def is_starlark(rel):
    b = folded(basename(rel))
    # Bazel loads tools/build_rules/prelude_bazel into every BUILD file, and
    # MODULE.bazel can include files that end in .MODULE.bazel.
    return b in (b"build", b"build.bazel", b"module.bazel", b"workspace",
                 b"workspace.bazel", b"workspace.bzlmod", b"prelude_bazel") or b.endswith((b".bzl", b".scl", b".module.bazel"))


def is_foreign(rel):
    return any(folded(rel).endswith(e.encode()) for e in FOREIGN_EXTS)


def is_bazelrc(rel):
    return folded(rel).endswith(b"bazelrc")


def is_antt(rel):
    return folded(rel).endswith(b".antt")


def is_rust(rel):
    return folded(rel).endswith(b".rs")


def is_source(rel):
    return is_rust(rel) or folded(rel).endswith(b".rt")


def text_tricks(data):
    found = set()
    n = len(data)
    for i in range(n):
        if data[i] == 0xE2 and i + 2 < n:
            a, b = data[i + 1], data[i + 2]
            if a == 0x80 and 0xAA <= b <= 0xAE:
                found.add("text-bidi")
            if a == 0x81 and 0xA6 <= b <= 0xA9:
                found.add("text-bidi")
            if a == 0x80 and 0x8B <= b <= 0x8D:
                found.add("text-zero-width")
            if a == 0x81 and b == 0xA0:
                found.add("text-zero-width")
        if data[i] == 0xEF and i > 0 and i + 2 < n and data[i + 1] == 0xBB and data[i + 2] == 0xBF:
            found.add("text-zero-width")
    # Mixed-script words: ASCII letters together with Cyrillic or Greek letters.
    for w in words(data):
        ascii_letter = any((65 <= c <= 90) or (97 <= c <= 122) for c in w)
        if not ascii_letter:
            continue
        for c, d in zip(w, w[1:]):
            # A lead byte counts only with the byte that completes its letter:
            # in a file that isn't UTF-8 it may be a letter of another encoding.
            # U+0370..U+03FF Greek, U+0400..U+04FF Cyrillic.
            if (c == 0xCD and 0xB0 <= d <= 0xBF) or (0xCE <= c <= 0xD3 and 0x80 <= d <= 0xBF):
                found.add("text-mixed-script")
                break
    return found


def blob(data):
    b64 = 0
    hexr = 0
    up = lo = dg = False
    for c in data:
        is_hex = (48 <= c <= 57) or (65 <= c <= 70) or (97 <= c <= 102)
        is_b64 = (48 <= c <= 57) or (65 <= c <= 90) or (97 <= c <= 122) or c in (43, 47, 61)
        if is_hex:
            hexr += 1
            if hexr >= BLOB_RUN:
                return True
        else:
            hexr = 0
        if is_b64:
            b64 += 1
            up = up or 65 <= c <= 90
            lo = lo or 97 <= c <= 122
            dg = dg or 48 <= c <= 57
            if b64 >= BLOB_RUN and up and lo and dg:
                return True
        else:
            b64 = 0
            up = lo = dg = False
    return False


def minified(data):
    run = 0
    for c in data:
        if c == 10:
            run = 0
        else:
            run += 1
            if run > MINIFIED_LINE:
                return True
    return False


def occurs_after(sq, needle, rule):
    """Some occurrence of `needle` whose previous byte is not an identifier
    byte (rule 0) or is a `.` (rule 1)."""
    at_ = sq.find(needle)
    while at_ >= 0:
        prev = sq[at_ - 1] if at_ > 0 else 32
        if rule == 0 and not is_ident(prev):
            return True
        if rule == 1 and prev == 46:
            return True
        at_ = sq.find(needle, at_ + 1)
    return False


METHODS = ("execute", "download", "download_and_extract", "run_shell")


def find_calls(stripped):
    """The rule ids of build-time calls in comment-stripped Starlark."""
    found = set()
    sq = squeeze(stripped)
    for name, rule in BUILD_CALLS:
        if occurs_after(sq, name.encode() + b"(", 1 if name in METHODS else 0):
            found.add(rule)
    if occurs_after(sq, b"cc_deps=", 0):
        found.add("build-cc-deps")
    return found


def at_byte(s, i):
    return s[i] if 0 <= i < len(s) else 0


def list_value(sq, key):
    """For `key=[...]` in squeezed text: True if some such list is non-empty."""
    needle = key + b"=["
    at = sq.find(needle)
    while at >= 0:
        prev = sq[at - 1] if at > 0 else 32
        if not is_ident(prev):
            if at_byte(sq, at + len(needle)) != 93:
                return True
        at = sq.find(needle, at + 1)
    return False


def flag_false(sq, key):
    return occurs_after(sq, key + b"=False", 0)


def bazel_deps(sq):
    out = []
    needle = b'bazel_dep(name="'
    at = sq.find(needle)
    while at >= 0:
        prev = sq[at - 1] if at > 0 else 32
        end = sq.find(b'"', at + len(needle))
        if end < 0:
            break
        if not is_ident(prev):
            out.append(sq[at + len(needle):end])
        # At the next byte, not after this name: a string may hold the start of
        # a call, and its "name" then runs over a real one.
        at = sq.find(needle, at + 1)
    return out


def bazelrc_findings(stripped):
    found = set()
    for tok in stripped.replace(b"\t", b" ").replace(b"\r", b" ").replace(b"\n", b" ").split(b" "):
        if not tok.startswith(b"--"):
            continue
        name = tok[2:]
        val = b""
        eq = name.find(b"=")
        if eq >= 0:
            val = name[eq + 1:]
            name = name[:eq]
        if name.startswith(b"no") and name[2:].decode("utf-8", "replace") in DANGEROUS_FLAGS:
            name = name[2:]
        s = name.decode("utf-8", "surrogateescape")
        if s == "registry":
            if val.decode("utf-8", "replace").rstrip("/") not in TRUSTED_REGISTRIES:
                found.add("bazelrc-registry")
        elif s in DANGEROUS_FLAGS or any(s.startswith(p) for p in DANGEROUS_FLAG_PREFIXES) or s.startswith("@"):
            found.add("bazelrc-flag:" + s)
    return found


def use_path_byte(c):
    """A byte that can continue a squeezed `use` path: an identifier byte,
    `:` or the `*` of a glob."""
    return is_ident(c) or c == 58 or c == 42


def use_leaf_end(cur, top):
    """How much of `cur` the item that ends it names; `top` is where the item
    starts. `self` (or `self as x`, which squeezes to `selfasx`) names the
    group's own prefix, without its `::`; any other item names all of `cur`."""
    item = cur[top:]
    if item == b"self" or (item.startswith(b"selfas") and len(item) > 6):
        if top >= 2 and cur[top - 2:top] == b"::":
            return top - 2
        return top
    return len(cur)


def expansion_limit(n):
    """The most bytes expand_std_groups may add to `n` bytes of text."""
    return EXPANSION_FACTOR * n + EXPANSION_SLACK


def expand_std_groups(sq):
    """Squeezed Rust text with every path a `std::` use-tree names written out
    in full after it, one per line: `std::os::{fd::AsRawFd,linux}` adds
    `std::os::fd::AsRawFd` and `std::os::linux`. Groups nest to any depth;
    `self`, `as` renames, `*` globs and trailing commas are understood.
    Returns the text and whether the additions would have passed
    expansion_limit (they stop there, and the file is reported).

    One pass. A tree starts at any `std::` met outside a tree. Outside its
    groups it runs over path bytes, and any other byte ends it. Inside a group
    every byte but `{`, `,` and `}` belongs to the current item (a `$x` in a
    macro, say), and the tree ends only when its outermost group closes. Each
    item inside a group is written out when it ends, and so is the path
    before a nested group, so that an empty `{}` still names it. A path with
    no group is already in the text as it is."""
    limit = expansion_limit(len(sq))
    extra = bytearray()
    over = False
    active = False
    cur = bytearray()
    stack = []
    pending = False

    def emit(end):
        nonlocal over
        if over:
            return
        if len(extra) + 1 + end > limit:
            over = True
            return
        extra.append(10)
        extra.extend(cur[:end])

    for i in range(len(sq)):
        c = sq[i]
        if not active and sq.startswith(b"std::", i):
            active = True
            del cur[:]
            stack = []
            pending = False
        if active:
            if c == 123:
                if stack and pending:
                    emit(len(cur))
                stack.append(len(cur))
                pending = False
            elif c == 44 and stack:
                if pending:
                    emit(use_leaf_end(cur, stack[-1]))
                del cur[stack[-1]:]
                pending = False
            elif c == 125 and stack:
                if pending:
                    emit(use_leaf_end(cur, stack[-1]))
                del cur[stack[-1]:]
                stack.pop()
                pending = False
                if not stack:
                    active = False
            elif stack or use_path_byte(c):
                cur.append(c)
                pending = True
            else:
                active = False
    if active and stack and pending:
        emit(use_leaf_end(cur, stack[-1]))
    return sq + bytes(extra), over


def capabilities(rel, data):
    caps = set()
    if is_rust(rel):
        caps.add("dialect")
    code, groups_large = expand_std_groups(squeeze(strip_rust(data)))
    ws = set(words(strip_rust(data)))
    if b"#![dialect(Rust)]" in code:
        caps.add("dialect")
    if b"unsafe" in ws or b'extern"' in code or b"externfn" in code or b"asmfn" in code or b"intrinsics::" in code:
        caps.add("unsafe")
    ffi = b'extern"' in code or b"externfn" in code or b"asmfn" in code
    if b"std::fs" in code or b"std::os::fd" in code or b"std::os::unix::fs" in code or (
            ffi and any(w in ws for w in FFI_FS)):
        caps.add("fs")
    if b"std::net" in code or b"std::os::unix::net" in code or (ffi and any(w in ws for w in FFI_NET)):
        caps.add("net")
    if (ffi and any(w in ws for w in FFI_PROCESS)) or (b"std::process" in code and (b"Command" in ws or b"Child" in ws or b"Stdio" in ws)) or b"std::signal" in code:
        caps.add("process")
    if b"std::env" in code:
        caps.add("env")
    if b"std::os::linux" in code or b"std::os::raw" in code or b"std::os::unix::process" in code \
            or b"std::os::unix::io" in code:
        caps.add("os")
    if b"#[unconfined]" in code or b"std::io" in code:
        caps.add("io")
    hatches = set()
    if b'extern"' in code or b"externfn" in code or b"asmfn" in code:
        hatches.add("hatch-ffi")
    return caps, hatches, code.count(b"#[unconfined]"), code.count(b"#[partial]"), groups_large


def crate_root_mark(code):
    if b"#![total]" in code:
        return "total"
    if b"#![total(derives)]" in code:
        return "derives"
    if b"#![never_panics]" in code:
        return "never_panics"
    return "none"


def version_key(v):
    """registry_check::version_less, as a key to sort by: Bazel's order. Not
    int(), which refuses very long numbers and takes digits that aren't ASCII."""
    def part(p):
        if p and not p.strip("0123456789"):
            n = p.lstrip("0")
            return 0, len(n), n, p
        return 1, 0, "", p

    release, dash, pre = v.partition("+")[0].partition("-")
    return [part(p) for p in release.split(".")], not dash, [part(p) for p in pre.split(".")]


class Version:
    def __init__(self, module, version):
        self.module = module
        self.version = version
        self.findings = set()
        self.caps = set()
        self.hatches = set()
        self.sets = {}
        self.unconfined = 0
        self.partial = 0


def scan_archive(v, tar, prefix, catalog_entry, known_modules, bcr):
    members, problems = walk(tar)
    pre = prefix.encode()
    v.findings.update(problems)
    twice = clash(members)
    if twice:
        v.findings.add("tar-odd-header:twice")
    if not plain_links(members, pre):
        v.findings.add("tar-odd-header:link")
    if not readers_agree(tar, members):
        v.findings.add("tar-reader-disagree")
    lib_roots = []
    unknown = []
    outside = False
    patch_file = False  # a regular file <prefix>/MIRROR.patch
    if any(c >= 128 for c in pre):
        v.findings.add(ident("tar-name-non-ascii", prefix + "/"))
    for m in members:
        name = m["name"]
        kind = m["kind"]
        if name.rstrip(b"/") == pre:
            if kind in (ord("1"), ord("2")):
                v.findings.add(ident("tar-link", name.decode("utf-8", "surrogateescape")))
            if kind != ord("5"):
                v.findings.add(ident("tar-outside-prefix", name.decode("utf-8", "surrogateescape")))
            continue
        if not under(pre, name):
            v.findings.add(ident("tar-outside-prefix", name.decode("utf-8", "surrogateescape")))
            outside = True
            rel = name
        else:
            rel = name[len(pre) + 1:]
        rs = rel.rstrip(b"/").decode("utf-8", "surrogateescape")
        if not contained(name):
            v.findings.add(ident("tar-unsafe-path", rs))
        # clash folds ASCII and two letters more. Flag other names for manual review of
        # collisions under Unicode case folding and normalization.
        if any(c >= 128 for c in rel):
            v.findings.add(ident("tar-name-non-ascii", rs))
        # A link gives a file a second name, so what the file is read as here
        # says nothing of how the link is used: every link is reported.
        if kind in (ord("1"), ord("2")):
            v.findings.add(ident("tar-link", rs))
        if kind == ord("2"):
            if not resolves_inside(dirname(rel.rstrip(b"/")), m["link"]):
                v.findings.add(ident("tar-link-escape", rs))
        elif kind == ord("1"):
            link = m["link"]
            if not (under(pre, link) and contained(link)):
                v.findings.add(ident("tar-link-escape", rs))
        elif kind not in (0, ord("0"), ord("5"), ord("7")):
            v.findings.add(ident("tar-special", rs))
        if m["mode"] & 0o7000:
            v.findings.add(ident("tar-setuid", rs))
        if kind not in (0, ord("0"), ord("7")):
            continue
        if under(pre, name) and rel == b"MIRROR.patch":
            patch_file = True
        data = m["data"]
        if m["mode"] & 0o111 and not data.startswith(b"#!"):
            v.findings.add(ident("tar-exec-nonscript", rs))
        if len(data) > LARGE_FILE:
            v.findings.add(ident("file-large", rs))
        if binary_kind(rel, data):
            v.findings.add(ident("binary", rs))
            # A build file may start with `MZ = 1`, so code is read all the same.
            if not is_code(rel) and not is_foreign(rel):
                continue
        if not is_text(data):
            if not is_code(rel) and not is_foreign(rel):
                if not is_picture(data):
                    v.findings.add(ident("binary", rs))
                    unknown.append((rel, data))
                continue
            # A compiler may read past the odd byte, so the scan does too.
            v.findings.add(ident("text-odd-bytes", rs))
        for t in text_tricks(data):
            v.findings.add(ident(t, rs))
        if blob(data):
            v.findings.add(ident("blob", rs))
        if is_code(rel) and minified(data):
            v.findings.add(ident("minified", rs))
        if is_starlark(rel):
            st = strip_hash_comments(data)
            sq = squeeze(st)
            for rule in find_calls(st):
                v.findings.add(ident(rule, rs))
                if rule.startswith("hatch-"):
                    v.hatches.add(rule)
            for dep in bazel_deps(sq):
                d = dep.decode("utf-8", "surrogateescape")
                if d != "rattle" and d not in known_modules and d not in bcr:
                    v.findings.add(ident("build-dep-external", d))
            if list_value(sq, b"axioms"):
                v.findings.add(ident("hatch-axioms", rs))
                v.hatches.add("hatch-axioms")
            if list_value(sq, b"unproved") or list_value(sq, b"unproved_tests"):
                v.findings.add(ident("hatch-unproved", rs))
                v.hatches.add("hatch-unproved")
            if flag_false(sq, b"proved") or flag_false(sq, b"proves_on_build"):
                v.findings.add(ident("hatch-proved-false", rs))
                v.hatches.add("hatch-proved-false")
        if is_bazelrc(rel):
            for f in bazelrc_findings(strip_hash_comments(data)):
                v.findings.add(ident(f, rs))
        if is_antt(rel):
            st = strip_antt(data)
            ws = words(st.replace(b".", b" "))
            if b"axiom" in ws or b"Prim.Axiom" in squeeze(st):
                v.findings.add(ident("hatch-axiom", rs))
                v.hatches.add("hatch-axiom")
        if is_source(rel):
            caps, hatches, unc, par, groups_large = capabilities(rel, data)
            if groups_large:
                v.findings.add(ident("use-groups-large", rs))
            for h in hatches:
                v.findings.add(ident(h, rs))
                v.hatches.add(h)
            if shipped(rel):
                v.caps.update(caps)
                v.unconfined += unc
                v.partial += par
                b = folded(basename(rel))
                if (b == b"lib.rt" or b == b"lib.rs") and folded(basename(dirname(rel))) == b"src":
                    mark = crate_root_mark(squeeze(strip_rust(data)))
                    if is_rust(rel):
                        mark = "none"
                    lib_roots.append((rs, mark))
    # Two files can have one name, or one outside the prefix the name of one
    # inside. One finding could speak for both then, so there are no sets.
    v.sets = {} if twice or outside else binary_sets(unknown)
    for c in v.caps:
        v.findings.add("cap-" + c)
    if catalog_entry is not None:
        claim_checks(v, catalog_entry, lib_roots)
        mirror_checks(v, catalog_entry, patch_file)


def says_io(caveats):
    """`IO` where the byte before is not an ASCII letter."""
    i = caveats.find(b"IO")
    while i >= 0:
        prev = caveats[i - 1] if i > 0 else 32
        if not ((65 <= prev <= 90) or (97 <= prev <= 122)):
            return True
        i = caveats.find(b"IO", i + 1)
    return False


def claim_checks(v, entry, lib_roots):
    proof = entry.get("proof", "")
    caveats = entry.get("caveats", "")
    total = "#![total]" in proof
    never = "#![never_panics]" in proof
    if not (total or never):
        return
    for rs, mark in lib_roots:
        ok = mark == "total" or (never and not total and mark == "never_panics")
        if not ok and mark == "derives" and "total(derives)" in caveats:
            ok = True
        if not ok and "not total" in caveats:
            ok = True
        if not ok:
            v.findings.add(ident("claim-root-mark", rs))
    if v.caps & IO_CAPS and not says_io(caveats.encode()):
        v.findings.add("claim-io-undisclosed")
    if "unsafe" in v.caps and "unsafe" not in caveats:
        v.findings.add("claim-unsafe-undisclosed")
    if "dialect" in v.caps and "dialect" not in caveats:
        v.findings.add("claim-dialect-undisclosed")


def declares_patch(entry):
    """A non-blank `mirror_patch` (lib.rt `declares_patch`)."""
    return len(entry.get("mirror_patch", "").encode().strip(b" \t\n\r")) > 0


def mirror_checks(v, entry, patch_file):
    """`mirror_patch` against the archive (lib.rt `mirror_checks`)."""
    if not entry.get("mirror"):
        return
    declared = declares_patch(entry)
    if not declared and patch_file:
        v.findings.add("claim-mirror-patch-undeclared:MIRROR.patch")
    if declared and not patch_file:
        v.findings.add("claim-mirror-patch-missing")


def mirror_provenance(entry, found):
    """lib.rt `mirror_provenance`: an unmodified mirror that differs from its pin."""
    if entry is None or not entry.get("mirror") or declares_patch(entry):
        return set()
    if any(f.startswith("provenance-") and f != "provenance-unavailable" for f in found):
        return {"claim-mirror-differs-undeclared"}
    return set()


def diff_versions(versions):
    """Compare to the highest strictly lower version, keeping the first
    of any ties. A release also compares to the last lower release."""
    ordered = sorted(((version_key(v.version), v) for v in versions), key=lambda pair: pair[0])
    prev = first = last_key = last_release = None
    for key, cur in ordered:
        if key != last_key:
            if last_key is not None and last_key[1]:
                last_release = first
            prev, first, last_key = first, cur, key
        for before in (prev, last_release if key[1] else None):
            if before is None:
                continue
            for c in cur.caps - before.caps:
                cur.findings.add("new-cap-" + c)
            for h in cur.hatches - before.hatches:
                cur.findings.add("new-" + h)


def with_sets(v, allow):
    """The findings, with one for a whole folder in place of those it stands
    for if the allowlist has exactly that one."""
    kept, gone = set(), set()
    for fid, members in v.sets.items():
        if allow_key(v.module, v.version, fid) in allow:
            kept.add(fid)
            gone.update(members)
    return (v.findings - gone) | kept


# ---------------------------------------------------------------------------
# Provenance (tools/scan/src/lib.rt `provenance`, tools/validate/src/scan.rt
# `add_provenance`)
# ---------------------------------------------------------------------------

def files_under(tar, prefix):
    """Regular files and symlinks under `prefix/`, as [(rel, data)]."""
    members, _ = walk(tar)
    out = []
    for m in members:
        if m["kind"] in (0, 48, 55, 50) and under(prefix, m["name"]):
            rel = m["name"][len(prefix) + 1:]
            data = b"symlink -> " + m["link"] if m["kind"] == 50 else m["data"]
            out.append((rel, data))
    return out


def provenance(ours_tar, prefix, upstream_tar, upstream_prefix):
    ours = files_under(ours_tar, prefix)
    theirs = files_under(upstream_tar, upstream_prefix)
    last_ours = dict(ours)  # lookup() keeps the last match
    last_theirs = dict(theirs)
    found = set()
    for rel, data in ours:
        if rel not in last_theirs:
            found.add(ident("provenance-extra", rel.decode("utf-8", "surrogateescape")))
        elif last_theirs[rel] != data:
            found.add(ident("provenance-differs", rel.decode("utf-8", "surrogateescape")))
    for rel, _ in theirs:
        if rel not in last_ours:
            found.add(ident("provenance-missing", rel.decode("utf-8", "surrogateescape")))
    if not ours:
        found.add("provenance-empty")
    return found


def add_provenance(v, raw, prefix, upstream, entry=None):
    base = "%s/%s@%s" % (upstream, v.module, v.version)
    up = compat_read(base + ".tar")
    up_prefix = compat_read(base + ".prefix")
    if up is None or up_prefix is None:
        v.findings.add("provenance-unavailable")
        return
    ours = compat.gunzip(raw)
    if ours is None:
        return
    found = provenance(ours, prefix.encode(), up, up_prefix.rstrip(b"\n\r "))
    v.findings.update(found)
    # A mirror the catalogue calls unmodified must match its pin.
    v.findings.update(mirror_provenance(entry, found))


# ---------------------------------------------------------------------------
# The run (tools/validate/src/scan.rt `run`)
# ---------------------------------------------------------------------------

def compat_read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except (OSError, ValueError):  # ValueError: the path has a NUL
        return None


def scan_label(module, version):
    return "%s@%s" % tuple(as_text(x.encode("utf-8", "surrogateescape"), " :@") for x in (module, version))


def allow_key(module, version, finding):
    """A finding's invalid bytes must not change its module label."""
    return scan_label(module, version) + " " + as_text(finding.encode("utf-8", "surrogateescape"), "")


def parse_allowlist(data):
    """(keys in file order, bcr, malformed indexes, parsed), as parse_allowlist."""
    tree = compat.json_or_none(data) if data is not None else None
    items = tree.get("entries") if isinstance(tree, dict) else None
    if not isinstance(items, list):
        return [], set(), [], False
    keys, malformed = [], []
    for i, e in enumerate(items):
        vals = [e.get(k) if isinstance(e, dict) else None for k in ("module", "version", "finding", "reason")]
        if all(isinstance(x, str) for x in vals) and all(vals[:3]) \
                and len(vals[3].encode().strip(b" \t\n\r")) >= 10:
            keys.append(allow_key(*vals[:3]))
        else:
            malformed.append(i)
    bcr = set()
    b = tree.get("bcr_modules")
    if "bcr_modules" in tree:
        if isinstance(b, list):
            for x in b:
                if isinstance(x, str):
                    bcr.add(x)
                else:
                    malformed.append(2 ** 64 - 1)  # usize::MAX
        else:
            malformed.append(2 ** 64 - 1)
    return keys, bcr, malformed, True


def catalog_claim(catalog, module, version):
    """The catalogue entry as catalog_claim reads it for `version`, or None."""
    mods = catalog.get("modules") if isinstance(catalog, dict) else None
    if not isinstance(mods, dict) or module not in mods:
        return None
    entry = mods[module]
    if not isinstance(entry, dict):
        entry = {}
    claim = {k: entry[k] if isinstance(entry.get(k), str) else "" for k in ("proof", "caveats")}
    # An object mirror_pin names the versions it covers (registry_check
    # pin_covers); the others are the author's own releases.
    pin = entry.get("mirror_pin")
    claim["mirror"] = entry.get("mirror") is True and (not isinstance(pin, dict) or version in pin)
    # Keyed by version; any other shape reads as no patch (tools/validate
    # fails it structurally).
    patches = entry.get("mirror_patch")
    patch = patches.get(version) if isinstance(patches, dict) else None
    claim["mirror_patch"] = patch if isinstance(patch, str) else ""
    return claim


def jobs_for(root, artifacts):
    """One job per version directory whose source.json parses (scan_jobs)."""
    validate = _load("validate")
    return validate.scan_jobs(root, artifacts)


def catalog_parses(catalog):
    """tools/validate/src/scan.rt catalog_parses, for a catalogue already read."""
    mods = catalog.get("modules") if isinstance(catalog, dict) else None
    return isinstance(mods, dict) and all(isinstance(entry, dict) for entry in mods.values())


def run(jobs, known, catalog_path, allowlist_path, upstream, fixtures, sets=None):
    """Scan `jobs` [(module, version, prefix, path)]. Returns (output bytes,
    number of unallowlisted findings, {module: {version: caps}}). Adds to the
    list `sets` what --binary-sets-out writes."""
    catalog = compat.json_or_none(compat_read(catalog_path) or b"")
    # A catalogue that does not parse would make every module look
    # uncatalogued and silently skip the claim checks, so it is a failure.
    catalog_ok = catalog_parses(catalog)
    keys, bcr, malformed, parsed = parse_allowlist(compat_read(allowlist_path))
    problems = []
    if not parsed:
        problems.append("security/allowlist.json is missing, not valid JSON, or has no entries array")
    for bad in malformed:
        problems.append("allowlist entry %d lacks module, version, finding or a reason" % bad)

    by_module = {}
    order = []
    for module, version, prefix, path in jobs:
        v = Version(module, version)
        raw = compat_read(path)
        claim = catalog_claim(catalog, module, version)
        if raw is None:
            v.findings.add("artifact-missing")
        else:
            tar = compat.gunzip(raw) if compat.is_gzip(raw) else None
            if tar is None:
                v.findings.add("artifact-not-gzip")
            else:
                scan_archive(v, tar, prefix, claim, set(known), bcr)
            if upstream is not None:
                add_provenance(v, raw, prefix, upstream, claim)
        by_module.setdefault(module, []).append(v)
        order.append(v)

    for vs in by_module.values():
        diff_versions(vs)
    if sets is not None:
        sets += [{"module": v.module, "version": v.version, "finding": fid, "files": {f.split(":", 1)[1]: v.sets[fid][f] for f in sorted(v.sets[fid])}}
                 for v in order for fid in sorted(v.sets) if not any("\ud800" <= c <= "\udfff" for c in fid)]  # the allowlist must be UTF-8

    fail = 0
    allowed_n = 0
    used = set()
    capmap = {}
    out = ["Report uses percent-escaped names.\n"]
    allow = set(keys)
    all_keys = []
    for v in sorted(order, key=lambda x: (x.module.encode(), version_key(x.version))):
        label = scan_label(v.module, v.version)
        caps = [c for c in CAP_ORDER if c in v.caps] or ["pure"]
        capmap.setdefault(v.module, {})[v.version] = caps
        out.append("scan %s: caps=%s unconfined=%d partial=%d\n" % (
            label, ",".join(caps), v.unconfined, v.partial))
        for fid in sorted(with_sets(v, allow), key=lambda f: f.encode("utf-8", "surrogateescape")):
            key = allow_key(v.module, v.version, fid)
            all_keys.append(key)
            if key in allow:
                used.add(key)
                allowed_n += 1
                out.append("  allowed " + key + "\n")
            else:
                fail += 1
                out.append("  unacknowledged " + key + "\n")
    # The whole-registry verdict over every key, as scan.rt computes it.
    if all(k in allow for k in all_keys) != (fail == 0):
        out.append("  FAIL internal: per-finding and overall verdicts disagree\n")
        fail += 1
    for p in problems:
        fail += 1
        out.append("  FAIL allowlist: " + p + "\n")
    if not catalog_ok:
        fail += 1
        out.append("  FAIL catalog: site/catalog.json must be valid JSON with a modules object whose entries are objects\n")
    if not fixtures:
        for key in keys:
            if key not in used and not (" provenance-" in key and upstream is None):
                out.append("  note stale allowlist entry " + key + "\n")
    out.append("\n")
    if fail == 0:
        out.append("PASS - %d allowlisted finding(s), no unallowlisted finding\n" % allowed_n)
    else:
        out.append("FAILED - %d unallowlisted finding(s)\n" % fail)
    return "".join(out).encode("utf-8", "surrogateescape"), fail, capmap


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv):
    root = "."
    artifacts = None
    caps_out = None
    caps_check = None
    sets_out = None
    catalog_path = None
    allowlist_path = None
    upstream = None
    fixtures = []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--artifacts" and i + 1 < len(argv):
            artifacts = argv[i + 1]
            i += 2
        elif a == "--capabilities-out" and i + 1 < len(argv):
            caps_out = argv[i + 1]
            i += 2
        elif a == "--check-capabilities" and i + 1 < len(argv):
            caps_check = argv[i + 1]
            i += 2
        elif a == "--binary-sets-out" and i + 1 < len(argv):
            sets_out = argv[i + 1]
            i += 2
        elif a == "--catalog" and i + 1 < len(argv):
            catalog_path = argv[i + 1]
            i += 2
        elif a == "--allowlist" and i + 1 < len(argv):
            allowlist_path = argv[i + 1]
            i += 2
        elif a == "--upstream" and i + 1 < len(argv):
            upstream = argv[i + 1]
            i += 2
        elif a == "--fixture" and i + 4 < len(argv):
            fixtures.append(tuple(argv[i + 1:i + 5]))
            i += 5
        else:
            root = a
            i += 1

    validate = _load("validate")
    known = validate.subdirs(root + "/modules")
    if fixtures:
        jobs = fixtures
    elif artifacts is None:
        print("scan: --artifacts <dir> is required (the scan reads every artifact)")
        return 2
    else:
        jobs = jobs_for(root, artifacts)
    sets = []
    out, fail, capmap = run(jobs, known, catalog_path if catalog_path is not None else root + "/site/catalog.json",
                            allowlist_path if allowlist_path is not None else root + "/security/allowlist.json", upstream, bool(fixtures), sets)

    if caps_out:
        with open(caps_out, "w") as f:
            json.dump(capmap, f, indent=2, sort_keys=True)
            f.write("\n")
    if sets_out:
        # Python only: what to put in an allowlist entry for a whole folder.
        with open(sets_out, "w") as f:
            json.dump(sets, f, indent=2)
            f.write("\n")
    if caps_check:
        try:
            with open(caps_check, "rb") as f:
                committed = json.loads(f.read())
        except (OSError, ValueError):
            committed = None
        if committed != capmap:
            # Python only: the site's capability badges are built from this file.
            sys.stdout.buffer.write(out)
            print("  FAIL %s is out of date; regenerate it with --capabilities-out" % caps_check)
            return 1
    sys.stdout.buffer.write(out)
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
