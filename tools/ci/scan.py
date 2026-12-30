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
import re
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
# A `.bazelrc` is quiet about these flags, on a line for one of these commands. Every other flag is reported.
RC_COMMANDS = ["build", "test", "common", "run", "query", "fetch", "mod"]
RC_FLAGS = ["incompatible_strict_action_env", "test_output", "test_timeout", "keep_going", "jobs",
            "experimental_convenience_symlinks", "enable_bzlmod"]
# Characters that show as nothing, or end a line where an editor shows none: U+00AD, U+034F, U+061C, U+115F, U+1160,
# U+17B4, U+17B5, U+180B to U+180F, U+200E, U+200F, U+2028, U+2029, U+2061 to U+2064, U+206A to U+206F, U+2800, U+3164,
# U+FE00 to U+FE0E, U+FFA0, U+FFF9 to U+FFFB, the tags U+E0000 to U+E007F and the selectors U+E0100 to U+E01EF.
INVISIBLE = re.compile(
    rb"\xc2\xad|\xcd\x8f|\xd8\x9c|\xe1\x85[\x9f\xa0]|\xe1\x9e[\xb4\xb5]|\xe1\xa0[\x8b-\x8f]|\xe2\x80[\x8e\x8f\xa8\xa9]"
    rb"|\xe2\x81[\xa1-\xa4\xaa-\xaf]|\xe2\xa0\x80|\xe3\x85\xa4|\xef\xb8[\x80-\x8e]|\xef\xbe\xa0|\xef\xbf[\xb9-\xbb]"
    rb"|\xf3\xa0[\x80\x81\x84-\x86][\x80-\xbf]|\xf3\xa0\x87[\x80-\xaf]")
# U+FE0F follows many a picture. After plain text, another selector or nothing, it has no picture to change.
LOOSE_SELECTOR = re.compile(
    rb"(?:\A|[\x00-\x7f]|\xef\xb8[\x80-\x8f]|\xf3\xa0[\x84-\x87][\x80-\xbf])\xef\xb8\x8f")
# Overrides: a name that isn't directly called is used under another one, so it counts by itself.
OVERRIDES = [("git_override", "build-remote-source"), ("archive_override", "build-remote-source"),
             ("local_path_override", "build-local-path"), ("single_version_override", "build-remote-source"),
             ("multiple_version_override", "build-remote-source")]

# Names that count by themselves, however they are used and whatever they are called afterwards.
BUILD_NAMES = [
    ("genrule", "build-genrule"),
    ("repository_rule", "build-repository-rule"),
    ("module_extension", "build-module-extension"),
    ("use_extension", "build-extension-use"),
    ("use_repo_rule", "build-extension-use"),
    ("register_toolchains", "build-register-toolchains"),
    ("register_execution_platforms", "build-register-toolchains"),
]

# Starlark calls that run or fetch something at build time.
BUILD_CALLS = [
    ("sh_binary", "build-sh"),
    ("sh_test", "build-sh"),
    ("sh_library", "build-sh"),
    ("run_shell", "build-run-shell"),
    ("actions.run", "build-actions-run"),
    ("execute", "build-execute"),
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


CODE, LINE, STR, TRIPLE = range(4)


def at(s, i):
    return s[i] if 0 <= i < len(s) else 0


def utf8_len(lead):
    # As the compiler counts it, also for a byte that leads nothing.
    return 1 if lead < 0x80 else 2 if lead < 0xE0 else 3 if lead < 0xF0 else 4


# The compiler's white space. A vertical tab is not among them.
WHITE = (9, 10, 12, 13, 32)

# What a piece of source is.
# A MARK is the `r#` of a raw name: code, but no part of the name. A LONE is a
# quote that never closes.
SPACE, COMMENT, STRING, CHARACTER, MARK, LONE, OTHER = range(7)

# The compiler reads to the end of the file for each lone quote, so a file with
# more of them than this is not put to it, and counts as not read.
MOST_LONE = 16


def is_word_byte(c):
    return (48 <= c <= 57) or (65 <= c <= 90) or (97 <= c <= 122) or c == 95


def word_end(text, i):
    n = len(text)
    while i < n and is_word_byte(text[i]):
        i += 1
    return i


def decimal_end(text, i):
    n = len(text)
    while i < n and (48 <= text[i] <= 57 or text[i] == 95):
        i += 1
    return i


def number_end(text, i):
    """A number's digits, fraction and exponent, and then the rest of its last word."""
    end = decimal_end(text, i)
    later = at(text, end + 1)
    if at(text, end) == 46 and later != 46 and not is_word_byte(later):
        return end + 1
    if at(text, end) == 46 and 48 <= later <= 57:
        end = decimal_end(text, end + 1)
    if at(text, end) in (101, 69) and at(text, end + 1) in (43, 45):
        end += 2
    return word_end(text, end)


def block_end(text, i):
    """Where the comment that opens at `i` closes, if it does. They nest."""
    previous = 0
    depth = 1
    for j in range(i + 2, len(text)):
        c = text[j]
        if previous == 47 and c == 42:
            previous = 0
            depth += 1
        elif previous != 42 or c != 47:
            previous = c
        elif depth == 1:
            return j + 1
        else:
            previous = 0
            depth -= 1
    return None


def closing_quote(text, i):
    """Where the string or character that opens at `i` closes."""
    quote = text[i]
    escaped = False
    for j in range(i + 1, len(text)):
        if not escaped and text[j] == quote:
            return j
        escaped = not escaped and text[j] == 92
    return None


def quoted(text, i, dead):
    """What the quote at `i` starts: (end, the closing quote or None, whether a
    closing quote was looked for in vain). `dead` holds the kinds of quote for
    which it was: nothing closes a later one of those either."""
    quote = text[i]
    first = at(text, i + 1)
    if quote == 34 or first == 92 or at(text, i + 1 + utf8_len(first)) == quote:
        close = None if quote in dead else closing_quote(text, i)
        if close is None:
            dead.add(quote)
            return i + 1, None, True
        return close + 1, close, False
    # A lifetime keeps its word, so that no prefix is read out of it.
    return (word_end(text, i + 1) if is_word_byte(first) else i + 1), None, False


def raw_quote(text, i):
    """The opening quote of a raw string at `i`: (letters, quote), or None."""
    letters = 2 if at(text, i) in (98, 99) else 1
    if at(text, i + letters - 1) != 114:
        return None
    k = i + letters
    while at(text, k) == 35:
        k += 1
    return (letters, k) if at(text, k) == 34 else None


def closing_raw(text, hashes, start):
    seen = 0
    for j in range(start, len(text)):
        if text[j] == 34:
            seen = 1
        elif text[j] == 35 and seen > 0:
            seen += 1
        else:
            seen = 0
        if seen > hashes:
            return j
    return None


def piece(text, i, dead):
    """The piece of source at `i`: (kind, end, opening quote, closing quote)."""
    c = text[i]
    d = at(text, i + 1)
    if c in WHITE:
        return SPACE, i + 1, 0, 0
    if c == 47 and d == 47:
        j = text.find(b"\n", i + 2)
        return COMMENT, len(text) if j < 0 else j, 0, 0
    if c == 47 and d == 42:
        j = block_end(text, i)
        # An unclosed one is no comment to the compiler, so it is read.
        return (OTHER, len(text), 0, 0) if j is None else (COMMENT, j, 0, 0)
    if c in (34, 39):
        end, close, lone = quoted(text, i, dead)
        if close is None:
            return (LONE if lone else OTHER), end, 0, 0
        return (STRING if c == 34 else CHARACTER), end, i, close
    if 48 <= c <= 57:
        return OTHER, number_end(text, i), 0, 0
    if c == 114 and d == 35 and is_word_byte(at(text, i + 2)):
        return MARK, i + 2, 0, 0
    if is_word_byte(c):
        raw = raw_quote(text, i)
        if raw is not None:
            letters, quote = raw
            hashes = quote - i - letters
            j = closing_raw(text, hashes, quote + 1)
            if j is None:
                return OTHER, len(text), 0, 0
            return STRING, j + 1, quote, j - hashes
        e = at(text, i + 2)
        if (c == 98 and d in (34, 39) and not (d == 39 and is_word_byte(e) and at(text, i + 3) != 39)) or (
                c == 99 and d == 34):
            end, close, _ = quoted(text, i + 1, dead)
            if close is not None:
                return (STRING if d == 34 else CHARACTER), end, i + 1, close
            return OTHER, i + 1, 0, 0
        return OTHER, word_end(text, i), 0, 0
    return OTHER, i + 1, 0, 0


def preamble(text):
    """Where the compiler starts to read: after a byte order mark and a `#!` line."""
    start = 3 if text.startswith(b"\xef\xbb\xbf") else 0
    if text[start:start + 2] != b"#!":
        return start
    i = start + 2
    n = len(text)
    while i < n:
        kind, end, _, _ = piece(text, i, set())
        if kind != SPACE and kind != COMMENT:
            break
        i = end
    if at(text, i) == 91:
        return start
    j = text.find(b"\n", start + 2)
    return n if j < 0 else j


def pieces(text):
    i = preamble(text)
    n = len(text)
    dead = set()
    while i < n:
        kind, end, quote, close = piece(text, i, dead)
        yield kind, i, end, quote, close
        i = end


def strip_rust(text, keep=False):
    """Remove comments, and the contents of string and char literals, as the
    compiler divides the text. A literal survives as "" or ''. With `keep`,
    what a string holds stays in it."""
    out = bytearray()
    for kind, i, end, quote, close in pieces(text):
        if kind == MARK:
            continue
        if kind == COMMENT:
            # A comment keeps the words around it apart, as it does for the compiler.
            out += b" " + b"\n" * text.count(b"\n", i, end)
        elif kind == STRING:
            out += bytes(c for c in text[i:quote] if c in (98, 99))
            out += b'"' + (text[quote + 1:close + 1] if keep else b'"')
        elif kind == CHARACTER:
            out += text[i:quote] + b"''"
        else:
            out += text[i:end]
    return bytes(out)


def read_well(text):
    """Is `text` what the Rattle scan would take for read? It also asks the
    compiler's own lexer, which this copy can't."""
    return sum(1 for p in pieces(text) if p[0] == LONE) <= MOST_LONE


def tokens(text):
    """The words, strings and marks of source: (is a string, its bytes)."""
    out = []
    for kind, i, end, quote, close in pieces(text):
        if kind == STRING:
            out.append((True, text[quote + 1:close]))
        elif kind not in (SPACE, COMMENT, MARK):
            out.append((False, text[i:end]))
    return out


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
            elif c == 92 and (d == 10 or (d == 13 and e == 10)):
                out.append(32)  # outside a string, it joins the line to the next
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


def antt_ends_word(first, second, third):
    if first in b" \n(){}.;,@\"":
        return True
    if first == 0xC2:
        return second in (0xAB, 0xBB)
    return first == 0xE2 and second == 0xA6 and third in (0x83, 0x84)


def antt_literal_len(text, i):
    """How many more bytes go with the `b` of a byte literal at `i`, or 0."""
    if at(text, i) != 98 or at(text, i + 1) != 39:
        return 0

    def closes(j):
        return at(text, j) == 39 and antt_ends_word(at(text, j + 1), at(text, j + 2), at(text, j + 3))

    plain = at(text, i + 2)
    if 32 <= plain <= 126 and plain not in (39, 92) and closes(i + 3):
        return 2
    if plain == 92 and at(text, i + 3) in b"\\\"'nrt0" and closes(i + 4):
        return 3
    return 0


# Where the scan of antt text is.
GAP, IN_WORD, LINE_COMMENT, BLOCK_COMMENT, IN_STRING, IN_NAME = range(6)


def antt_word_step(first, second, third):
    if first == 123 and second == 45:
        return BLOCK_COMMENT, 1
    if first == 34:
        return IN_STRING, 0
    if first == 0xC2 and second == 0xAB:
        return IN_NAME, 1
    if first == 0xE2 and second == 0xA6 and third in (0x83, 0x84):
        return GAP, 2
    if first == 46 and second == 98 and third == 39:
        return IN_WORD, 0
    return (GAP if first in b" \n(){}.;,@" else IN_WORD), 0


def strip_antt(text):
    """AnTT with spaces in place of its comments, by antt's own rules for
    comments and strings, as the compiler's antt_without_comments has them."""
    kept = bytearray(text)
    mode = GAP
    outer = 0  # block comments open around the one being read
    i = 0
    n = len(text)
    while i < n:
        first = text[i]
        second = at(text, i + 1)
        third = at(text, i + 2)
        was_comment = mode in (LINE_COMMENT, BLOCK_COMMENT)
        more = 0
        if mode == GAP:
            literal = antt_literal_len(text, i)
            if first == 45 and second == 45:
                mode = LINE_COMMENT
            elif literal:
                mode, more = IN_WORD, literal
            else:
                mode, more = antt_word_step(first, second, third)
        elif mode == IN_WORD:
            mode, more = antt_word_step(first, second, third)
        elif mode == BLOCK_COMMENT:
            if first == 123 and second == 45:
                outer, more = outer + 1, 1
            elif first == 45 and second == 125:
                more = 1
                if outer:
                    outer -= 1
                else:
                    mode = GAP
        elif first == 10 or (mode == IN_STRING and first == 34):
            mode = GAP
        elif mode == IN_STRING and first == 92 and second != 10:
            more = 1
        elif mode == IN_NAME and first == 0xC2 and second == 0xBB:
            mode, more = GAP, 1
        if was_comment or mode in (LINE_COMMENT, BLOCK_COMMENT):
            for j in (i, i + more):
                if j < n and text[j] != 10:
                    kept[j] = 32
        i += 1 + more
    return bytes(kept)


def squeeze(text):
    return bytes(c for c in text if c not in WHITE)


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
    if INVISIBLE.search(data) or LOOSE_SELECTOR.search(data):
        found.add("text-invisible")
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


def squeeze_code(text):
    """`squeeze` for Starlark: two names stay a space apart."""
    out = bytearray()
    gap = False
    for c in text:
        if c in WHITE:
            gap = True
            continue
        if gap and out and is_ident(c) and is_ident(out[-1]):
            out.append(32)
        out.append(c)
        gap = False
    return bytes(out)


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


# ---------------------------------------------------------------------------
# A BUILD or MODULE file read into its parts
# ---------------------------------------------------------------------------

B_NAME, B_TEXT, B_NUMBER, B_MARK, B_END = range(5)
# The tokens a file may come to once its names are filled in.
B_LIMIT = 100000
CONSTANTS = (b"True", b"False", b"None")
RESERVED = (b"and", b"break", b"continue", b"def", b"elif", b"else", b"for", b"if", b"in", b"lambda",
            b"not", b"or", b"pass", b"return")


def build_tokens(data, loose=False):
    """A BUILD file as (kind, text), or None. A text keeps what stands between
    its quotes as it is written; a statement ends with B_END. With `loose`, for
    a `.bzl` file, any other sign is a mark too and brackets aren't counted."""
    out = []
    i, depth, n = 0, 0, len(data)
    while i < n:
        c = data[i]
        if c in (9, 12, 13, 32):
            i += 1
        elif c == 10 or (c == 59 and not depth):
            if not depth:
                out.append((B_END, b""))
            i += 1
        elif c == 35:
            j = data.find(b"\n", i)
            i = n if j < 0 else j
        elif c == 92 and data[i + 1:i + 2] == b"\n":
            i += 2
        elif c == 92 and data[i + 1:i + 3] == b"\r\n":
            i += 3
        elif c in (34, 39) or is_ident(c):
            raw = False
            if is_ident(c):
                j = i
                while j < n and is_ident(data[j]):
                    j += 1
                word = data[i:j]
                if word not in (b"r", b"b", b"rb", b"br") or data[j:j + 1] not in (b'"', b"'"):
                    out.append((B_NUMBER if 48 <= c <= 57 else B_NAME, word))
                    i = j
                    continue
                raw, i, c = b"r" in word, j, data[j]
            triple = data[i:i + 3] == bytes((c,)) * 3
            j = i + (3 if triple else 1)
            content = bytearray()
            while True:
                if j >= n:
                    return None
                d = data[j]
                if d == 92:
                    if raw or j + 1 >= n or data[j + 1] in (10, 13):
                        return None
                    content += data[j:j + 2]
                    j += 2
                    continue
                if d == c and (not triple or data[j:j + 3] == bytes((c,)) * 3):
                    break
                if d == 10 and not triple:
                    return None
                content.append(d)
                j += 1
            out.append((B_TEXT, bytes(content)))
            i = j + (3 if triple else 1)
        elif data[i:i + 2] == b"<<":
            out.append((B_MARK, b"<<"))
            i += 2
        elif c in b"([{":
            depth += 1
            out.append((B_MARK, data[i:i + 1]))
            i += 1
        elif c in b")]}":
            if not depth and not loose:
                return None
            depth -= 1
            out.append((B_MARK, data[i:i + 1]))
            i += 1
        elif c in b",=+:.-" or loose:
            out.append((B_MARK, data[i:i + 1]))
            i += 1
        else:
            return None
    if depth and not loose:
        return None
    out.append((B_END, b""))
    return out


def mark(c):
    return (B_MARK, c)


def fold_plus(tokens):
    """`"a" + "b"` is one text, `[a] + [b]` one list."""
    out = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token == mark(b"+") and out and i + 1 < len(tokens):
            after = tokens[i + 1]
            if out[-1][0] == B_TEXT and after[0] == B_TEXT:
                out[-1] = (B_TEXT, out[-1][1] + after[1])
                i += 2
                continue
            if out[-1] == mark(b"]") and after == mark(b"["):
                out.pop()
                if out and out[-1] == mark(b","):
                    out.pop()
                if out and out[-1] != mark(b"["):
                    out.append(mark(b","))
                i += 2
                continue
        out.append(token)
        i += 1
    return out


def written(content):
    """A text as the plain form writes it: in double quotes, with no blank."""
    out = bytearray(b'"')
    i = 0
    while i < len(content):
        c = content[i]
        if c == 92 and i + 1 < len(content) and content[i + 1] not in WHITE:
            out += content[i:i + 2]
            i += 2
            continue
        if c == 34:
            out += b'\\"'
        elif c == 92:
            out += b"\\x5c"
        elif c in WHITE:
            out += b"\\x%02x" % c
        else:
            out.append(c)
        i += 1
    out.append(34)
    return bytes(out)


def name_first(tokens):
    """The statement, with the `name` of a `bazel_dep` before what else it says."""
    if tokens[:2] != [(B_NAME, b"bazel_dep"), mark(b"(")]:
        return tokens
    depth = 0
    for i, token in enumerate(tokens):
        if token[0] == B_MARK and token[1] in b"([{":
            depth += 1
        elif token[0] == B_MARK and token[1] in b")]}":
            depth -= 1
        elif depth == 1 and token == (B_NAME, b"name") and tokens[i + 1:i + 2] == [mark(b"=")]:
            j, inner = i + 2, 0
            while j < len(tokens):
                t = tokens[j]
                if t[0] == B_MARK and t[1] in b"([{":
                    inner += 1
                elif t[0] == B_MARK and t[1] in b")]}":
                    if not inner:
                        break
                    inner -= 1
                elif t == mark(b",") and not inner:
                    break
                j += 1
            if i == 2:
                return tokens
            rest = tokens[2:i] + tokens[j + 1 if tokens[j] == mark(b",") else j:]
            return tokens[:2] + tokens[i:j] + [mark(b",")] + rest
    return tokens


def written_pairs(tokens, k):
    """The pairs of the written `{key: value, …}.items()` whose `{` is at `k`,
    and where it closes; or None."""
    def at(j):
        return tokens[j] if j < len(tokens) else (B_END, b"")

    def value(t):
        return t[0] in (B_TEXT, B_NUMBER) or t[0] == B_NAME and t[1] in CONSTANTS

    k += 1
    items = []
    while at(k) != mark(b"}"):
        if not (value(at(k)) and at(k + 1) == mark(b":") and value(at(k + 2))):
            return None
        items.append([at(k), at(k + 2)])
        k += 3
        if at(k) == mark(b","):
            k += 1
        elif at(k) != mark(b"}"):
            return None
    if [at(k + 1), at(k + 2), at(k + 3), at(k + 4)] != [mark(b"."), (B_NAME, b"items"), mark(b"("), mark(b")")]:
        return None
    return items, k + 4


# The folder's own name: a value that can't be told.
FOLDER_NAME = [(B_NAME, b"package_name"), (B_MARK, b"("), (B_MARK, b")"), (B_MARK, b"."), (B_NAME, b"split"),
               (B_MARK, b"("), (B_TEXT, b"/"), (B_MARK, b")"), (B_MARK, b"["), (B_MARK, b"-"), (B_NUMBER, b"1"),
               (B_MARK, b"]")]


def rattle_constant(found):
    """Is what a name stands for a constant of Rattle's? Its rules are written
    in lower case."""
    return bool(found) and found[0].startswith(b"@rattle//") and found[1].isupper()


def takes_rattle(line):
    """Does a `bazel_dep` or `module` give the name `rattle` to another module?"""
    if line[:2] not in ([(B_NAME, b"bazel_dep"), mark(b"(")], [(B_NAME, b"module"), mark(b"(")]):
        return False
    segments, depth, start = [], 0, 2
    for i, t in enumerate(line):
        ended = False
        if t[0] == B_MARK and t[1] in (b"(", b"[", b"{"):
            depth += 1
        elif t[0] == B_MARK and t[1] in (b")", b"]", b"}"):
            ended = depth == 1
            depth -= 1
        elif t == mark(b",") and depth == 1:
            ended = True
        if ended:
            if i > start:
                segments.append(line[start:i])
            start = i + 1
    own = taken = False
    for position, segment in enumerate(segments):
        if segment[1:2] == [mark(b"=")] and segment[2:3]:
            key, value = segment[0], segment[2]
            if key == (B_NAME, b"name") and value == (B_TEXT, b"rattle"):
                own = True
            if key == (B_NAME, b"repo_name") and value[0] == B_TEXT:
                if b"\\" in value[1]:
                    return True
                taken = taken or value[1] == b"rattle"
        elif position and segment[0][0] == B_TEXT and (segment[0][1] == b"rattle" or b"\\" in segment[0][1]):
            return True
    return taken and not own


def written_list(tokens, k, width):
    """The items of the written list whose `[` is at `k`, each a tuple of
    `width` values, and where it closes; or None."""
    def at(j):
        return tokens[j] if j < len(tokens) else (B_END, b"")

    if at(k) == mark(b"{") and width == 2:
        return written_pairs(tokens, k)
    if at(k) != mark(b"["):
        return None
    k += 1
    items = []
    while at(k) != mark(b"]"):
        if width == 1:
            if at(k)[0] != B_TEXT:
                return None
            items.append([at(k)])
            k += 1
        else:
            if at(k) != mark(b"("):
                return None
            k += 1
            item = []
            for n in range(width):
                t = at(k)
                if not (t[0] in (B_TEXT, B_NUMBER) or t[0] == B_NAME and t[1] in CONSTANTS):
                    return None
                item.append(t)
                k += 1
                if at(k) == mark(b","):
                    k += 1
                elif n + 1 < width:
                    return None
            if at(k) != mark(b")"):
                return None
            k += 1
            items.append(item)
        if at(k) == mark(b","):
            k += 1
        elif at(k) != mark(b"]"):
            return None
    return items, k


def loads(line, loaded, names):
    """`load("file", "a", b = "c")`: what each name stands for. False where it
    binds a name that already has a value."""
    if line[:2] != [(B_NAME, b"load"), mark(b"(")] or not line[2:3] or line[2][0] != B_TEXT:
        return True
    label = line[2][1]
    for n in range(3, len(line)):
        if line[n][0] == B_TEXT and line[n - 1] == mark(b","):
            local = line[n][1]
        elif line[n][0] == B_TEXT and line[n - 1] == mark(b"=") and line[n - 2][0] == B_NAME:
            local = line[n - 2][1]
        else:
            continue
        # The very same load again changes nothing.
        if local in names or loaded.get(local, (label, line[n][1])) != (label, line[n][1]):
            return False
        loaded[local] = (label, line[n][1])
    return True


class Plain:
    """A BUILD or MODULE file in the plain form: calls and assignments of
    values written out, joined by `+`, or listed by a comprehension over a
    written list. Names and comprehension variables are filled in."""

    def __init__(self):
        self.text = b""
        self.calls = []  # the callee of each call
        self.loaded = {}  # a loaded name: the file it is from, its name there
        self.extensions = set()  # what `use_extension` or `use_repo_rule` is bound to
        self.renames = False  # a module is given the name `rattle`


def read_plain(data):
    """`data` as a `Plain`, or None where it isn't the plain form."""
    toks = build_tokens(data)
    if toks is None:
        return None
    plain = Plain()
    names = {}  # a name bound here: its value
    lines = []  # the statements as tokens
    out = []  # the statement so far
    frames = []  # each open bracket: its closer, where it stands in `out`, is it a statement
    assigned = None
    have = False  # a value stands last
    made = 0

    def at(k):
        return toks[k] if k < len(toks) else (B_END, b"")

    def filled(tokens):
        """`tokens` with every name's value in its place, or None."""
        result = []
        for k, token in enumerate(tokens):
            kind, text = token
            if kind == B_NAME and text not in CONSTANTS:
                after = tokens[k + 1] if k + 1 < len(tokens) else None
                before = tokens[k - 1] if k else None
                if after not in (mark(b"="), mark(b"("), mark(b".")) and before != mark(b".") \
                        and text not in plain.extensions \
                        and not rattle_constant(plain.loaded.get(text)):
                    value = names.get(text)
                    if value is None or len(result) + len(value) > B_LIMIT:
                        return None
                    result += value
                    continue
            result.append(token)
        return fold_plus(result)

    i = 0
    while i < len(toks):
        kind, text = token = toks[i]
        if kind == B_END:
            if out or assigned is not None:
                if not have or frames:
                    return None
                value = filled(out)
                if value is None:
                    return None
                made += len(value)
                if made > B_LIMIT:
                    return None
                if assigned is not None:
                    names[assigned] = value
                    lines.append([(B_NAME, assigned), mark(b"=")] + value)
                else:
                    lines.append(name_first(value))
                    if not loads(value, plain.loaded, names):
                        return None
                    if value[:1] == [(B_NAME, b"load")] and any(k == B_TEXT and b"\\" in t for k, t in value):
                        return None
                    if any(word in plain.loaded for word in CONSTANTS):
                        return None
            out, assigned, have = [], None, False
            i += 1
            continue
        if not out and not frames:
            # What a statement starts with.
            if assigned is None and kind == B_NAME and text not in RESERVED:
                if at(i + 1) == mark(b"="):
                    if text in CONSTANTS or text in plain.loaded or text in plain.extensions:
                        return None
                    assigned = text
                    have = False
                    i += 2
                    continue
                if at(i + 1) == mark(b"("):
                    plain.calls.append(text)
                    out = [token, mark(b"(")]
                    frames.append((b")", 1, False))
                    have = False
                    i += 2
                    continue
                if at(i + 1) == mark(b".") and at(i + 2)[0] == B_NAME and at(i + 3) == mark(b"("):
                    plain.calls.append(text + b"." + at(i + 2)[1])
                    out = [token, mark(b"."), at(i + 2), mark(b"(")]
                    frames.append((b")", 3, False))
                    have = False
                    i += 4
                    continue
                return None
            if assigned is None and token == mark(b"["):
                out = [token]
                frames.append((b"]", 0, True))
                have = False
                i += 1
                continue
            if assigned is None and kind != B_TEXT:
                return None
        if not have:
            if kind in (B_TEXT, B_NUMBER):
                out.append(token)
                have = True
            elif kind == B_NAME:
                if text in RESERVED:
                    return None
                after = at(i + 1)
                if toks[i:i + len(FOLDER_NAME)] == FOLDER_NAME:
                    out += FOLDER_NAME
                    have = True
                    i += len(FOLDER_NAME)
                    continue
                if after == mark(b"=") and frames and frames[-1][0] == b")" and out[-1] in (mark(b"("), mark(b",")):
                    out += [token, after]
                    i += 2
                    continue
                if after == mark(b"("):
                    element = bool(frames) and frames[-1][2] and len(out) == 1
                    bound = assigned is not None and not out and text in (b"use_extension", b"use_repo_rule")
                    if not (text == b"glob" or bound or element):
                        return None
                    if bound:
                        plain.extensions.add(assigned)
                    if element or bound:
                        plain.calls.append(text)
                    out += [token, after]
                    frames.append((b")", len(out) - 1, False))
                    i += 2
                    continue
                if after == mark(b"."):
                    return None
                out.append(token)
                have = True
            elif kind == B_MARK and text in b"([{":
                out.append(token)
                frames.append(({b"(": b")", b"[": b"]", b"{": b"}"}[text], len(out) - 1, False))
            elif kind == B_MARK and text in b")]}":
                if not frames or frames[-1][0] != text or out[-1] not in (mark(b"("), mark(b"["), mark(b"{"), mark(b",")):
                    return None
                frames.pop()
                out.append(token)
                have = True
            else:
                return None
            i += 1
            continue
        # A value stands last.
        if token == mark(b"<<") and out[-1][0] == B_NUMBER and at(i + 1)[0] == B_NUMBER:
            i += 2
            continue
        if token == mark(b"+"):
            out.append(token)
            have = False
        elif token == mark(b",") and frames:
            out.append(token)
            have = False
        elif token == mark(b":") and frames and frames[-1][0] == b"}":
            out.append(token)
            have = False
        elif kind == B_MARK and text in b")]}" and frames and frames[-1][0] == text:
            frames.pop()
            out.append(token)
        elif token == (B_NAME, b"for") and frames and frames[-1][0] == b"]":
            _, start, statement = frames[-1]
            variables, j = [at(i + 1)], i + 2
            while at(j) == mark(b",") and at(j + 1)[0] == B_NAME:
                variables.append(at(j + 1))
                j += 2
            if variables[0][0] != B_NAME or at(j) != (B_NAME, b"in") or any(v[1] in CONSTANTS for v in variables) \
                    or len(set(variables)) < len(variables):
                return None
            element = out[start + 1:]
            depth = 0
            for t in element:
                if t[0] == B_MARK and t[1] in b"([{":
                    depth += 1
                elif t[0] == B_MARK and t[1] in b")]}":
                    depth -= 1
                elif t == mark(b",") and not depth:
                    return None  # more than one element before `for`
            k = j + 1
            if at(k) in (mark(b"["), mark(b"{")):
                listed = written_list(toks, k, len(variables))
                if listed is None:
                    return None
                items, k = listed
            elif at(k)[0] == B_NAME:
                value = names.get(at(k)[1], [])
                listed = written_list(value, 0, len(variables))
                if listed is None or listed[1] != len(value) - 1:
                    return None
                items = listed[0]
            else:
                return None
            if at(k + 1) != mark(b"]"):
                return None
            del out[start:]
            frames.pop()
            copies = []
            for item in items:
                made += len(element)
                if made > B_LIMIT:
                    return None
                copy = []
                for n, t in enumerate(element):
                    after = element[n + 1] if n + 1 < len(element) else None
                    before = element[n - 1] if n else None
                    refers = t in variables and after not in (mark(b"="), mark(b"("), mark(b".")) and before != mark(b".")
                    copy.append(item[variables.index(t)] if refers else t)
                copies.append(copy)
            if statement:
                # Each call of a statement's comprehension stands for itself.
                if at(k + 2)[0] != B_END:
                    return None
                for copy in copies:
                    value = filled(copy)
                    if value is None:
                        return None
                    lines.append(name_first(value))
                out, have = [], False
            else:
                out.append(mark(b"["))
                for n, copy in enumerate(copies):
                    if n:
                        out.append(mark(b","))
                    out += copy
                out.append(mark(b"]"))
            i = k + 2
            continue
        else:
            return None
        i += 1

    text = []
    for line in lines:
        previous = None
        for n, (kind, value) in enumerate(line):
            # A name loaded under another name is written as what it is.
            if kind == B_NAME and line[n + 1:n + 2] == [mark(b"(")] and (not n or line[n - 1] != mark(b".")):
                value = plain.loaded.get(value, (b"", value))[1]
            if previous in (B_NAME, B_NUMBER) and kind in (B_NAME, B_NUMBER):
                text.append(b" ")
            text.append(written(value) if kind == B_TEXT else value)
            previous = kind
        plain.renames = plain.renames or takes_rattle(line)
        text.append(b"\n")
    plain.text = b"".join(text)
    return plain


METHODS = ("execute", "download", "download_and_extract", "run_shell")


# Calls a BUILD or MODULE file may make without a finding of their own.
PLAIN_CALLS = (b"load", b"module", b"bazel_dep", b"package", b"package_name", b"exports_files", b"glob", b"filegroup",
               b"alias", b"test_suite", b"licenses", b"use_repo")
RATTLE_RULES = (b"@rattle//bazel:rules.bzl", b"@rattle//bazel:proofs.bzl")


def is_build_file(rel):
    b = folded(basename(rel))
    return b in (b"build", b"build.bazel") or b.endswith(b"module.bazel")


# What `native` gives that declares nothing.
NATIVE_QUIET = (b"glob", b"package_name", b"package_relative_label", b"repo_name", b"repository_name",
                b"module_name", b"module_version", b"existing_rule", b"existing_rules")


def makes_rules(data):
    """Does a `.bzl` file define a rule, or use one: `rule`, what `native`
    gives, or a name it loads from another file?"""
    toks = build_tokens(data, True)
    if toks is None:
        return True
    loaded = set()
    loading = 0  # how deep in the brackets of a `load`
    for i, (kind, text) in enumerate(toks):
        before = toks[i - 1] if i else (B_END, b"")
        after = toks[i + 1] if i + 1 < len(toks) else (B_END, b"")
        if loading:
            if (kind, text) == mark(b"("):
                loading += 1
            elif (kind, text) == mark(b")"):
                loading -= 1
                if loading == 1:
                    loading = 0
            elif kind == B_TEXT and b"\\" in text:
                return True
            elif kind == B_TEXT and before == mark(b",") and after != mark(b"="):
                loaded.add(text)
            elif kind == B_NAME and after == mark(b"="):
                loaded.add(text)
            continue
        if kind != B_NAME or before == mark(b"."):
            continue
        if text == b"load" and after == mark(b"("):
            loading = 1  # its `(` comes next
            continue
        if after == mark(b"=") and before in (mark(b"("), mark(b",")):
            continue  # a keyword
        if text in (b"rule", b"repository_rule") or text in loaded:
            return True
        if text == b"native":
            attribute = toks[i + 2] if i + 2 < len(toks) else (B_END, b"")
            if after != mark(b".") or attribute[1] not in NATIVE_QUIET:
                return True
    return any(word in loaded for word in CONSTANTS) or binds_constant(toks)


def binds_constant(toks):
    """Is `True`, `False` or `None` given a value: left of a `=`, a parameter,
    or a variable of `for` or `lambda`?"""
    depth = 0
    definition = variables = False
    left = False  # a constant stands left in this line
    first = True
    for i, (kind, text) in enumerate(toks):
        if kind == B_END:
            depth, definition, variables, left, first = 0, False, False, False, True
            continue
        before = toks[i - 1] if i else (B_END, b"")
        after = toks[i + 1] if i + 1 < len(toks) else (B_END, b"")
        if first:
            definition = (kind, text) == (B_NAME, b"def")
            first = False
        if kind == B_MARK and text in b"([{":
            depth += 1
        elif kind == B_MARK and text in b")]}":
            depth -= 1
        elif (kind, text) in ((B_NAME, b"for"), (B_NAME, b"lambda")):
            variables = True
        elif (kind, text) in ((B_NAME, b"in"), mark(b":")):
            variables = False
        elif (kind, text) == mark(b"=") and not depth and left:
            if after != mark(b"=") and before not in (mark(b"="), mark(b"!"), mark(b"<"), mark(b">")):
                return True
        elif kind == B_NAME and text in CONSTANTS:
            if variables or definition and depth and before != mark(b"="):
                return True
            left = left or not depth or before in (mark(b"("), mark(b"["), mark(b","))
    return False


def call_findings(plain):
    """(rule, the name it is about) for the calls of a plain file."""
    found = set()
    known = {name.encode() for name, _ in BUILD_NAMES + BUILD_CALLS}
    if plain.renames:
        found.add(("build-alias", b""))
    # A harmless name that another file gives isn't the harmless one.
    for name, (label, _) in plain.loaded.items():
        if name in PLAIN_CALLS and label not in RATTLE_RULES:
            found.add(("build-call", name))
    for callee in plain.calls:
        head, dot, attribute = callee.partition(b".")
        if dot:
            if head not in plain.extensions and attribute not in known:
                found.add(("build-call", callee))
            continue
        label, name = plain.loaded.get(callee, (None, callee))
        if name != callee:
            found.add(("build-alias", b""))
        if label in RATTLE_RULES or name in PLAIN_CALLS or name in known:
            continue
        found.add(("build-call", name))
    return found


def find_calls(stripped):
    """The rule ids of build-time calls in comment-stripped Starlark."""
    found = set()
    sq = squeeze_code(stripped)
    named = set(words(stripped))
    for name, rule in BUILD_NAMES:
        if name.encode() in named:
            found.add(rule)
    for name, rule in BUILD_CALLS:
        if occurs_after(sq, name.encode() + b"(", 1 if name in METHODS else 0):
            found.add(rule)
    if occurs_after(sq, b"cc_deps=", 0):
        found.add("build-cc-deps")
    if overrides_elsewhere(stripped):
        found.add("build-remote-source")
    for name, rule in OVERRIDES:
        if used_uncalled(sq, name.encode()):
            found.add(rule)
    return found


def used_uncalled(sq, name):
    """Does `name` stand somewhere as a word of its own without its bracket right after it?"""
    at_ = sq.find(name)
    while at_ >= 0:
        before = sq[at_ - 1] if at_ > 0 else 32
        after = sq[at_ + len(name)] if at_ + len(name) < len(sq) else 32
        if not is_ident(before) and not is_ident(after) and after != 40:
            return True
        at_ = sq.find(name, at_ + 1)
    return False


def overrides_elsewhere(stripped):
    """Does a version override take the module from another registry, or patch it? `**` may give either."""
    for call, opened in build_calls(squeeze(plain_quotes(stripped))):
        head = call[:opened + 1]
        for name in (b"single_version_override(", b"multiple_version_override("):
            if head.endswith(name) and not (len(head) > len(name) and is_ident(head[-len(name) - 1])) and any(
                    keyword(call[opened:], k) >= 0 for k in (b"registry=", b"patches=", b"patch_cmds=", b"**")):
                return True
    return False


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


def given(sq, key):
    """In the filled-in text: is the attribute `key` given anything but `[]`?"""
    for before in (b"(", b","):
        needle = before + key + b"="
        at = sq.find(needle)
        while at >= 0:
            if sq[at + len(needle):at + len(needle) + 3] not in (b"[],", b"[])"):
                return True
            at = sq.find(needle, at + 1)
    return False


def plainly_true(rest):
    """Does this squeezed text start with a value that is `True` and nothing else?"""
    if not rest.startswith(b"True"):
        return False
    if len(rest) == 4 or rest[4] in b",)]}":
        return True
    after = rest[5:]
    return rest[4] == 32 and not any(after.startswith(w) and not (len(after) > len(w) and is_ident(after[len(w)]))
                                     for w in (b"and", b"or", b"if", b"in", b"not"))


def not_true(sq, key):
    """Some `key=`, or `key` in quotes before a `:`, whose value is not plainly `True`."""
    for needle in (key + b"=", b'"' + key + b'":', b"'" + key + b"':"):
        at = sq.find(needle)
        while at >= 0:
            prev = sq[at - 1] if at > 0 and needle.startswith(key) else 32
            rest = sq[at + len(needle):]
            if not is_ident(prev) and not rest.startswith(b"=") and not plainly_true(rest):
                return True
            at = sq.find(needle, at + 1)
    return False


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


def names_rattle_version(sq):
    """Does a `bazel_dep` on `rattle` say which version? Rattle is in no registry, so whichever one served that
    version would hand a consumer without an override its toolchain. Anything but no version or an empty one counts,
    and so do arguments from a list or a dictionary."""
    needle = b'bazel_dep(name="rattle"'
    inside, after, depth, quote, escaped = False, 0, 0, 0, False
    for i, c in enumerate(sq):
        if not inside:
            if sq.startswith(needle, i) and not (i > 0 and is_ident(sq[i - 1])):
                inside, after, depth, quote, escaped = True, i + len(needle), 0, 0, False
        elif i < after:
            continue
        elif quote:
            if escaped:
                escaped = False
            elif c == 92:
                escaped = True
            elif c == quote:
                quote = 0
        elif c in b"\"'":
            quote = c
        elif c in b"([{":
            depth += 1
        elif c in b")]}":
            if depth:
                depth -= 1
            else:
                inside = False
        elif c == 42:
            return True
        elif sq.startswith(b"version=", i) and not is_ident(sq[i - 1]):
            value = sq[i + 8:i + 11]
            if value[:2] not in (b'""', b"''") or value[2:3] not in (b",", b")"):
                return True
    return False


def deps_unread(stripped):
    """Is there a `bazel_dep` whose name `bazel_deps` can't be said to have read: more of that word than calls with a
    name first, in double quotes, that ends where the value ends?"""
    sq = squeeze_code(stripped)
    needle = b'bazel_dep(name="'
    plain = 0
    at = sq.find(needle)
    while at >= 0:
        prev = sq[at - 1] if at > 0 else 32
        end = sq.find(b'"', at + len(needle))
        if not is_ident(prev) and end > at + len(needle) and sq[end + 1:end + 2] in (b",", b")"):
            plain += 1
        at = sq.find(needle, at + 1)
    return plain != words(stripped).count(b"bazel_dep")


def quiet_flag(name, value, negated):
    """Some flags are quiet only with a harmless value. `--define checked=take` would take proofs without checking them."""
    if name == "sandbox_default_allow_network":
        return negated or value == b"false"
    if name == "define":
        return value == b"checked=off"
    if name == "symlink_prefix":
        return value == b"/" or value[:1] not in (b"", b"/") and b".." not in value.split(b"/")
    return name in RC_FLAGS


def bazelrc_findings(data):
    found = set()
    for line in bazelrc_lines(data):
        usual = unquoted(line[0]).split(b":")[0].decode("utf-8", "replace") in RC_COMMANDS
        for tok in (unquoted(w) for w in line):
            if not tok.startswith(b"-") or tok in (b"-", b"--"):
                continue
            name, _, val = tok.partition(b"=")
            long = name.startswith(b"--")
            if long:
                name = name[2:]
            s = name.decode("utf-8", "surrogateescape")
            negated = long and s.startswith("no") and s[2:] in (
                DANGEROUS_FLAGS + RC_FLAGS + ["sandbox_default_allow_network"])
            if negated:
                s = s[2:]
            if s == "registry":
                if val.decode("utf-8", "replace").rstrip("/") not in TRUSTED_REGISTRIES:
                    found.add("bazelrc-registry")
            elif not (usual and quiet_flag(s, val, negated)):
                found.add("bazelrc-flag:" + s)
    return found


def is_launcher(rel, data):
    """A file that decides which program runs when somebody types `bazel` in the unpacked archive."""
    parts = folded(rel).split(b"/")
    if parts[-1] == b".bazeliskrc":
        return True
    if parts[-1] == b".bazelversion":
        return re.fullmatch(rb"[0-9.]+(\r?\n)?", data) is None
    return len(parts) > 1 and parts[-2] == b"tools" and (parts[-1] == b"bazel" or parts[-1].startswith(b"bazel."))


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


# `#[cfg(test)]`, as tokens: what follows it is in no build but a test's.
CFG_TEST = ((False, b"#"), (False, b"["), (False, b"cfg"), (False, b"("), (False, b"test"), (False, b")"), (False, b"]"))


def cfg_test(toks, start, end):
    return tuple(toks[start:end + 1]) == CFG_TEST


def joined(folder, path):
    """`path` from `folder`, with `.` and `..` worked out."""
    out = []
    for seg in (folder + b"/" + path).split(b"/"):
        if seg == b"..":
            if out:
                out.pop()
        elif seg not in (b"", b"."):
            out.append(seg)
    return b"/".join(out)


def source_reaches(rel, toks):
    """(files, folders) that a source file's `mod` lines and path attributes
    name. A `mod` under `#[cfg(test)]` is in no build but a test's."""
    files, folders = [], []
    here = dirname(rel)
    # A crate root or `mod.rs` has its modules beside it, any other file below
    # a folder of its own name.
    beside = joined(here, basename(rel).rsplit(b".", 1)[0])
    test_only = False
    depth = start = 0
    for i, token in enumerate(toks):
        if token == (False, b"path") and token_at(toks, i + 1) == (False, b"="):
            string, name = token_at(toks, i + 2)
            if string:
                files += [joined(here, name), joined(beside, name)]
                # On an inline `mod`, it names a folder.
                folders += [joined(here, name), joined(beside, name)]
        if token == (False, b"mod") and not (test_only and not depth):
            string, name = token_at(toks, i + 1)
            after = token_at(toks, i + 2)
            if not string and name:
                if after == (False, b";"):
                    files += [joined(place, name) + end for place in (here, beside)
                              for end in (b".rs", b".rt", b"/mod.rs", b"/mod.rt")]
                elif after == (False, b"{"):
                    folders += [joined(here, name), joined(beside, name)]
        if depth:
            if token == (False, b"["):
                depth += 1
            elif token == (False, b"]"):
                depth -= 1
                if not depth and cfg_test(toks, start, i):
                    test_only = True
        elif token == (False, b"#") and token_at(toks, i + 1) == (False, b"["):
            pass
        elif token == (False, b"[") and i and toks[i - 1] == (False, b"#"):
            depth, start = 1, i - 1
        elif token != (False, b"pub"):
            test_only = False
    return files, folders


def build_calls(sq):
    """Squeezed Starlark cut after each `)` that closes a top-level call: each
    piece, and where its call's own bracket opens in it, or -1."""
    out = []
    start = depth = quote = i = 0
    opened = -1
    while i < len(sq):
        c = sq[i]
        if quote:
            if c == 92:
                i += 1
            elif c == quote:
                quote = 0
        elif c in (34, 39):
            quote = c
        elif c == 40:
            if not depth:
                opened = i - start
            depth += 1
        elif c == 41 and depth:
            depth -= 1
            if not depth:
                out.append((sq[start:i + 1], opened))
                start, opened = i + 1, -1
        i += 1
    out.append((sq[start:], opened))
    return out


def quoted_strings(sq):
    out = []
    quote = start = i = 0
    while i < len(sq):
        c = sq[i]
        if quote:
            if c == 92:
                i += 1
            elif c == quote:
                out.append(sq[start:i])
                quote = 0
        elif c in (34, 39):
            quote, start = c, i + 1
        i += 1
    return out


def plain_quotes(code):
    """`code` with every text written in double quotes, its inner ones
    escaped, a triple-quoted text too."""
    out = bytearray()
    quote, triple, i = 0, False, 0
    while i < len(code):
        c = code[i]
        if not quote:
            if c in (34, 39):
                quote, triple = c, code[i:i + 3] == bytes((c,)) * 3
                out.append(34)
                i += 3 if triple else 1
                continue
            out.append(c)
        elif c == 92 and code[i + 1:i + 2] and code[i + 1] in WHITE:
            out += b"\\x5c"
        elif c == 92:
            out += code[i:i + 2]
            i += 2
            continue
        elif triple and code[i:i + 3] == bytes((quote,)) * 3:
            out.append(34)
            quote = 0
            i += 3
            continue
        elif not triple and c == quote:
            out.append(34)
            quote = 0
        elif c == 34:
            out += b'\\"'
        elif c in WHITE:
            out += b"\\x%02x" % c
        else:
            out.append(c)
        i += 1
    return bytes(out)


def keyword(call, needle):
    """Where `needle` starts a word among a squeezed call's own arguments, its
    strings and inner brackets skipped, or -1."""
    quote = depth = i = 0
    while i < len(call):
        c = call[i]
        if quote:
            if c == 92:
                i += 1
            elif c == quote:
                quote = 0
        elif c in (34, 39):
            quote = c
        elif c in b"([{":
            depth += 1
        elif c in b")]}" and depth:
            depth -= 1
        elif depth == 1 and call.startswith(needle, i) and not is_ident(call[i - 1] if i else 32):
            return i
        i += 1
    return -1


def plain_value(call, needle):
    """The value after `needle`, a key and its quote, if it is one string and
    nothing else."""
    at = keyword(call, needle)
    if at < 0:
        return None
    start = at + len(needle)
    end = call.find(b'"', start)
    if end < 0 or call[end + 1:end + 2] not in (b",", b")"):
        return None
    return call[start:end]


def test_only(call):
    """Does the call say `testonly=True`, and nothing more to it?"""
    needle = b"testonly=True"
    at = keyword(call, needle)
    return at >= 0 and call[at + len(needle):at + len(needle) + 1] in (b",", b")")


def call_value(call, key):
    """The string after `key="` in a squeezed call, or nothing."""
    needle = key + b'="'
    at = call.find(needle)
    while at >= 0:
        if not is_ident(call[at - 1] if at > 0 else 32):
            end = call.find(b'"', at + len(needle))
            return call[at + len(needle):end] if end >= 0 else b""
        at = call.find(needle, at + 1)
    return b""


# What a path through `std` can reach.
STD_REACH = (b"fs", b"net", b"process", b"env", b"io", b"os", b"signal")


# Macros of the standard library and of logging, which take values: a `std` given to one is a value.
VALUE_MACROS = (b"print", b"println", b"eprint", b"eprintln", b"format", b"format_args", b"write", b"writeln",
                b"panic", b"unreachable", b"assert", b"assert_eq", b"assert_ne", b"debug_assert", b"debug_assert_eq",
                b"debug_assert_ne", b"vec", b"dbg", b"trace", b"debug", b"info", b"warn", b"error")


# Words an expression can follow, as in `if !(..)`, which is no macro call.
EXPRESSION_WORDS = (b"if", b"while", b"return", b"match", b"in", b"else", b"break", b"yield")


def renamed_std(toks):
    """Can a path to IO be written here without `std::` in front? True where a
    `use` item renames `std`, names `std::os` or `std::os::unix`, or takes all
    of one of the three with `*`, and where a macro's variable stands for part
    of such a path, and for some forms within macros. The other names are not
    followed."""
    marks = [None if string else text for string, text in toks]

    def at(i):
        return marks[i] if 0 <= i < len(marks) else None

    def path(i):
        return at(i) == b":" and at(i + 1) == b":"

    # What the path read so far ends in: 1 `std`, 2 `std::os`, 3 `std::os::unix`.
    def step(seen, word):
        if word == b"self":
            return seen
        if word == b"std":
            return 1
        if (seen, word) == (1, b"os"):
            return 2
        return 3 if (seen, word) == (2, b"unix") else 0

    def name(mark):
        return mark is not None and (mark[:1].isalpha() or mark[:1] == b"_" or mark[:1] >= b"\x80")

    def bare(i):
        """`std` not followed by an ordinary name."""
        if at(i) != b"std" or at(i - 1) == b"$":
            return False
        if path(i + 1):
            return at(i + 3) != b"{" and not (name(at(i + 3)) and at(i + 3) != b"os")
        return at(i + 1) != b":"

    # Inside a `use` item: what stood before each open `{`, the path now read,
    # and whether it has ended in a name or `*` that is bound as it stands.
    groups, using, seen, leaf = [], False, 0, False
    # Tokens after a macro variable: 1 `$`, 2 the variable, 3 a list in braces.
    after, depth = 0, 0
    second = False  # within another variable that follows one
    # Open brackets: [macro name, repetition, keyword, bare `std`, bare `std` not given to a value macro].
    opened, closed = [], False
    for i, mark in enumerate(marks):
        if second and not (mark == b"$" or (name(mark) and mark != b"as")):
            if mark == b"as" or (path(i) and at(i + 2) in STD_REACH):
                return True
            second = False
        if closed:  # just after `$( ... )`: the `*`, or what separates the repeats
            if mark in (b"*", b"+", b"?"):
                after, closed = 2, False
                continue
            closed = at(i + 1) in (b"*", b"+")
            if closed:
                continue
        if after == 1:
            after = 2
        elif after == 2:
            if bare(i):
                return True
            second |= mark == b"$" and at(i + 1) != b"crate"
            if mark == b"{":
                after, depth = 3, 1
            elif mark not in (b"crate", b":"):
                after = 0
        elif after == 3:
            if bare(i):
                return True
            second |= mark == b"$" and at(i + 1) != b"crate"
            if mark in (b"{", b"}"):
                depth += 1 if mark == b"{" else -1
                after = 3 if depth else 0
            elif not (name(mark) or mark in (b",", b":", b"*")):
                after = 0
        if mark == b"$" and at(i + 1) != b"crate":
            after = 1
            if at(i - 1) == b"crate" and at(i - 2) == b"extern":
                return True
        if mark in (b"(", b"[", b"{"):
            macro = at(i - 2) if at(i - 1) == b"!" and name(at(i - 2)) else None
            opened.append([macro, at(i - 1) == b"$", False, False, False])
        elif mark in (b")", b"]", b"}") and opened:
            macro, repeated, key, std, alone = opened.pop()
            value = macro in VALUE_MACROS
            if macro is not None and ((key and std) or (alone and not value and macro not in EXPRESSION_WORDS)):
                return True
            if opened:
                opened[-1][2] |= key
                opened[-1][3] |= std
                opened[-1][4] |= alone and not value
            closed = repeated
        if opened:
            opened[-1][2] |= mark in (b"use", b"extern", b"$") or (mark == b"crate" and not path(i + 1))
            opened[-1][3] |= bare(i)
            opened[-1][4] |= bare(i)
        if mark == b"$" and at(i + 1) != b"crate":
            if using:
                return True
            if path(i + 2):
                # `$a::net`, `$a::$b::X`
                if at(i + 4) in STD_REACH or (at(i + 4) == b"$" and path(i + 6)):
                    return True
        if mark == b"std":
            if path(i + 1) and at(i + 3) == b"$":
                return True
            if at(i + 1) == b"as" and at(i - 1) == b"crate" and at(i - 2) == b"extern":
                return True
        if not using:
            if mark == b"use" and at(i + 1) != b"<":
                groups, using, seen, leaf = [], True, 0, False
            continue
        if mark == b":":
            continue
        if mark == b"{":
            groups.append(seen)
            leaf = False
        elif mark == b"*":
            if seen:
                return True
            leaf = False
        elif mark == b"as" and leaf:
            if seen:
                return True
            leaf = False
        elif mark is not None and (mark[:1].isalpha() or mark[:1] == b"_" or mark[:1] >= b"\x80"):
            seen, leaf = step(seen, mark), True
        else:
            # `,`, `}`, `;` or anything else ends the name.
            if leaf and seen > 1:
                return True
            leaf = False
            if mark == b",":
                seen = groups[-1] if groups else 0
            elif mark == b"}" and groups:
                seen = groups.pop()
            else:
                using = False
    return False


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
    if renamed_std(tokens(data)):
        caps.update(("fs", "net", "process", "env", "os", "io"))
    hatches = set()
    if b'extern"' in code or b"externfn" in code or b"asmfn" in code:
        hatches.add("hatch-ffi")
    return caps, hatches, code.count(b"#[unconfined]"), code.count(b"#[partial]"), groups_large


def crate_root_mark(toks):
    """The mark that a crate's root file sets for the whole crate: `#![..]`
    outside every bracket, so not in a macro's body or an inline module."""
    marks = [None if string else text for string, text in toks]
    found, depth = set(), 0
    for i, mark in enumerate(marks):
        if mark in (b"(", b"[", b"{"):
            depth += 1
        elif mark in (b")", b"]", b"}"):
            depth -= 1 if depth else 0
        elif not depth and marks[i:i + 3] == [b"#", b"!", b"["]:
            if marks[i + 3:i + 5] == [b"total", b"]"]:
                found.add("total")
            elif marks[i + 3:i + 8] == [b"total", b"(", b"derives", b")", b"]"]:
                found.add("derives")
            elif marks[i + 3:i + 5] == [b"never_panics", b"]"]:
                found.add("never_panics")
    for mark in ("total", "derives", "never_panics"):
        if mark in found:
            return mark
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


def names_source(token):
    """Is `token` a string that names a `.rs` or `.rt` file, with no escape in it?"""
    string, name = token
    return string and b"\\" not in name and (name.endswith(b".rs") or name.endswith(b".rt"))


def token_at(toks, i):
    return toks[i] if 0 <= i < len(toks) else (False, b"")


def other_path_attr(toks):
    """Does an attribute name a module's file with anything but a plain `.rs` or `.rt`?"""
    conditional = False  # a `cfg_attr(` came after the last `#`
    for i, token in enumerate(toks):
        if token == (False, b"#"):
            conditional = False
        elif token == (False, b"cfg_attr") and token_at(toks, i + 1) == (False, b"("):
            conditional = True
        elif token == (False, b"path") and token_at(toks, i + 1) == (False, b"="):
            prev = token_at(toks, i - 1)
            attribute = prev == (False, b"[") or (conditional and prev == (False, b","))
            if attribute and not names_source(token_at(toks, i + 2)):
                return True
    return False


# `concat!(env!("OUT_DIR"),`, as tokens.
GENERATED = ((False, b"concat"), (False, b"!"), (False, b"("), (False, b"env"), (False, b"!"), (False, b"("),
             (True, b"OUT_DIR"), (False, b")"), (False, b","))


def includes_other(toks):
    """An `include!` of anything but a `.rs` or `.rt` file, by name or out of
    the folder a Cargo build script writes to."""
    for i, token in enumerate(toks):
        if token != (False, b"include") or token_at(toks, i + 1) != (False, b"!"):
            continue
        j = i + 3
        if tuple(toks[j:j + len(GENERATED)]) == GENERATED:
            j += len(GENERATED)
        if token_at(toks, i + 2) not in ((False, b"("), (False, b"["), (False, b"{")) or not names_source(
                token_at(toks, j)):
            return True
    return False


def bazelrc_lines(data):
    """The words of each line as Bazel reads them, or more of them: lines joined
    at a closing backslash, quotes and backslashes dropped, and only a whole
    line taken as a comment."""
    joined = data.replace(b"\\\r\n", b"").replace(b"\\\n", b"")
    for line in joined.split(b"\n"):
        for c in (9, 11, 12, 13):
            line = line.replace(bytes([c]), b" ")
        raw = [w for w in line.split(b" ") if w]
        if raw and not raw[0].startswith(b"#"):
            yield raw


def unquoted(word):
    return word.translate(None, b"\"'\\")


def imports_other(data):
    """A `.bazelrc` that reads a file which is not itself named as one."""
    for raw in bazelrc_lines(data):
        if not unquoted(raw[0]).startswith((b"import", b"try-import")):
            continue
        rest = []
        for w in raw[1:]:
            if w.startswith(b"#"):
                break
            rest.append(unquoted(w))
        if rest and (any(b"#" in w for w in rest) or not folded(rest[-1]).endswith(b"bazelrc")):
            return True
    return False


def source_folders(members, pre):
    """The folders that hold source, in lower case, and whether any of it is a `.rs` file."""
    folders = set()
    has_rs = False
    for m in members:
        name = m["name"]
        if m["kind"] not in (0, ord("0"), ord("7")) or not under(pre, name):
            continue
        rel = name[len(pre) + 1:]
        if is_source(rel):
            folders.add(folded(dirname(rel)))
            has_rs = has_rs or is_rust(rel)
    return folders, has_rs


def below_source(rel, folders):
    d = folded(dirname(rel))
    while True:
        if d in folders:
            return True
        if not d:
            return False
        d = dirname(d)


def holds_code(rel, data):
    """Would anything here count if the compiler read this file as source?"""
    caps, hatches, unc, par, groups_large = capabilities(rel, data)
    if caps or hatches or unc or par or groups_large or not read_well(data):
        return True
    toks = tokens(data)
    return other_path_attr(toks) or includes_other(toks)


# A file in more folders than this counts whatever takes it.
DEEPEST = 32


class Reach:
    """What shipped code takes from the folders that `shipped` leaves out, and
    the capabilities of what is in them, held back until that is known."""

    def __init__(self, module):
        self.files = []
        self.folders = []
        self.held = []  # (path, (files, folders), capabilities, unconfined, partial)
        self.targets = []  # (library target, its root)
        # (label, the root's package, the files it may be) of each library that
        # isn't for tests alone. No files: its root can't be told.
        self.libraries = []
        self.present = set()  # the files of the archive
        self.declared = set()  # the targets, as paths
        # Packages with a target whose name isn't one plain text: it may stand
        # where any file of the package would.
        self.loose = set()
        self.named = {module.encode()}  # targets that a label names
        self.own = {module.encode()}  # names this module gives its own repository
        self.outer = []  # (repository, label after `//`), until `own` is complete

    def build(self, rel, stripped, whole, is_plain):
        """Read a BUILD or `.bzl` file. Without `whole`, one of a left-out
        folder: only its libraries that aren't for tests alone."""
        here = dirname(rel)
        in_build = basename(rel) in (b"BUILD", b"BUILD.bazel")
        names, strings = set(), []
        # What isn't plain may declare any target.
        if in_build and not is_plain:
            self.loose.add(joined(here, b""))
        for call, opened in build_calls(squeeze(plain_quotes(stripped))):
            head = call[:opened + 1]
            text = call
            inside = call[opened:]
            library = head.endswith(b"rattle_library(") and not test_only(inside)
            own = plain_value(inside, b'name="')
            if in_build and keyword(inside, b"name=") >= 0:
                if own is None or b"\\" in own:
                    self.loose.add(joined(here, b""))
                elif own:
                    self.declared.add(joined(here, own))
            own = own or b""
            if library and in_build:
                self.library(here, inside)
            elif library:
                # A macro's paths are read where it is called.
                self.record(here, inside, joined(here, b""), [])
            elif not whole:
                continue
            names.add(own)
            if head.endswith(b"test("):
                text = call[:opened]  # what stands before the call, a list say
            elif head.endswith(b"library("):
                self.targets.append((call_value(call[opened:], b"name"), joined(here, call_value(call[opened:], b"root"))))
            elif rel == b"MODULE.bazel" and head.endswith(b"module(") and not (len(head) > 7 and is_ident(head[-8])):
                name = call_value(call[opened:], b"repo_name")
                if name:
                    self.own.add(name)
                    self.named.add(name)
            for string in quoted_strings(text):
                self.label(here, string)
            strings += quoted_strings(text.replace(b'name="' + own + b'"', b"name="))
        # A target of this file named without its `:`.
        for string in strings:
            if string in names and string:
                self.label(here, b":" + string)

    def library(self, here, inside):
        """What a library builds: its `root`, or `src/lib` without one."""
        root = plain_value(inside, b'root="')
        package, paths = joined(here, b""), []
        if keyword(inside, b"root=") < 0:
            paths = [joined(here, b"src/lib.rt"), joined(here, b"src/lib.rs")]
        elif root is None or b"\\" in root or root.startswith(b"@"):
            pass
        elif root.startswith(b"//"):
            other, colon, name = root[2:].partition(b":")
            package = joined(other, b"")
            if colon:
                paths = [joined(other, name)]
        else:
            paths = [joined(here, root[1:] if root.startswith(b":") else root)]
        self.record(here, inside, package, paths)

    def record(self, here, inside, package, paths):
        name = plain_value(inside, b'name="') or b""
        self.libraries.append((b"//" + joined(here, b"") + b":" + name, package, paths))

    def roots(self):
        """Of each library: its label, the files of the archive that are its
        root, and whether that says which code it is."""
        for label, package, paths in self.libraries:
            found = [p for p in paths if p in self.present]
            # A target of that name stands where a file would.
            yield label, found, bool(found) and package not in self.loose and not any(p in self.declared for p in paths)

    def label(self, here, text):
        if text.endswith((b"__pkg__", b"__subpackages__")):
            return  # who may see a target, not what it takes
        if text.startswith(b"@"):
            repo, slashes, rest = text.lstrip(b"@").partition(b"//")
            if not slashes:
                return
            if repo:
                self.outer.append((repo.rstrip(b"+~"), rest))
                return
            text = b"//" + rest
        if text.startswith(b"//"):
            package, colon, name = text[2:].partition(b":")
        elif text.startswith(b":"):
            package, colon, name = here, b":", text[1:]
        else:
            return
        if colon:
            self.named.add(name)
            self.files.append(joined(package, name))
        # A whole package only when its path is one that `shipped` leaves out.
        if not shipped(joined(package, b"BUILD")) and not name.endswith((b".rs", b".rt")):
            self.folders.append(joined(package, b""))

    def reached(self):
        """The held files that shipped code takes, and what those take in turn."""
        by_path, by_folder = {}, {}
        order, seen = [], set()

        def take(i):
            if i not in seen:
                seen.add(i)
                order.append(i)

        for i, held in enumerate(self.held):
            path = held[0]
            by_path.setdefault(path, []).append(i)
            slashes = [k for k, c in enumerate(path) if c == 47]
            for k in slashes[:DEEPEST]:
                if k:
                    by_folder.setdefault(path[:k], []).append(i)
            if len(slashes) > DEEPEST:
                take(i)

        def take_listed(index, key):
            for i in index.pop(key, ()):
                take(i)

        for repo, rest in self.outer:
            if repo in self.own:
                self.label(b"", b"//" + rest)
        for f in self.files:
            take_listed(by_path, f)
        for name, root in self.targets:
            if name in self.named:
                take_listed(by_path, root)
        everything = False
        for _, found, told in self.roots():
            everything = everything or not told
            for root in found:
                take_listed(by_path, root)
        for d in self.folders:
            take_listed(by_folder, d)
        if everything:
            for i in range(len(self.held)):
                take(i)
        for i in order:  # grows as it is read
            files, folders = self.held[i][1]
            for f in files:
                take_listed(by_path, f)
            for d in folders:
                take_listed(by_folder, d)
        return [self.held[i] for i in order]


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
    marked = {}  # each source file: its name in the report, its crate mark
    reach = Reach(v.module)
    unknown = []
    outside = False
    patch_file = False  # a regular file <prefix>/MIRROR.patch
    folders, has_rs = source_folders(members, pre)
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
        reach.present.add(rel)
        data = m["data"]
        if m["mode"] & 0o111 and not data.startswith(b"#!"):
            v.findings.add(ident("tar-exec-nonscript", rs))
        if len(data) > LARGE_FILE:
            v.findings.add(ident("file-large", rs))
        if is_launcher(rel, data):
            v.findings.add(ident("build-launcher", rs))
        # Beside `.rs` files, every other file is read as source too. One that
        # holds code is for a reader to judge, and the finding pins its bytes.
        if (has_rs and under(pre, name) and not is_source(rel) and below_source(rel, folders)
                and holds_code(rel, data)):
            v.findings.add(ident("hidden-source", hashlib.sha256(data).hexdigest() + ":" + rs))
        # The Rattle scan also asks the compiler's lexer, and reports a source
        # file that it divides differently. This copy sees what it can by itself.
        if under(pre, name) and is_source(rel) and not read_well(data):
            v.findings.add(ident("hidden-source", hashlib.sha256(data).hexdigest() + ":" + rs))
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
            # Only where a person reads it as a program: test data holds such characters on purpose.
            if t != "text-invisible" or is_code(rel) or is_foreign(rel):
                v.findings.add(ident(t, rs))
        if blob(data):
            v.findings.add(ident("blob", rs))
        if is_code(rel) and minified(data):
            v.findings.add(ident("minified", rs))
        if is_starlark(rel):
            st = strip_hash_comments(data)
            plain = read_plain(data) if is_build_file(rel) else None
            if is_build_file(rel) and plain is None:
                v.findings.add(ident("build-not-plain", rs))
            if not is_build_file(rel) and makes_rules(data):
                v.findings.add(ident("build-bzl", rs))
            if plain is not None:
                for rule, name in call_findings(plain):
                    name = name.decode("utf-8", "surrogateescape")
                    v.findings.add(ident(rule + ":" + name if name else rule, rs))
            reach.build(rel, st if plain is None else plain.text, shipped(rel), plain is not None)
            # The rules read the file as it is written, and the plain form too.
            for view in (st,) if plain is None else (st, plain.text):
                sq = squeeze_code(view)
                for rule in find_calls(view):
                    v.findings.add(ident(rule, rs))
                    if rule.startswith("hatch-"):
                        v.hatches.add(rule)
                for dep in bazel_deps(sq):
                    d = dep.decode("utf-8", "surrogateescape")
                    if d != "rattle" and d not in known_modules and d not in bcr:
                        v.findings.add(ident("build-dep-external", d))
                if folded(rel).endswith(b"module.bazel") and deps_unread(view):
                    v.findings.add(ident("build-dep-unread", rs))
                # A consumer reads the module file at the top and what it includes, no other.
                if (rel == b"MODULE.bazel" or rel.endswith(b".MODULE.bazel")) and names_rattle_version(sq):
                    v.findings.add(ident("dep-rattle-version", rs))
                filled_in = plain is not None and view is plain.text
                if list_value(sq, b"axioms") or filled_in and given(sq, b"axioms"):
                    v.findings.add(ident("hatch-axioms", rs))
                    v.hatches.add("hatch-axioms")
                if list_value(sq, b"unproved") or list_value(sq, b"unproved_tests") \
                        or filled_in and (given(sq, b"unproved") or given(sq, b"unproved_tests")):
                    v.findings.add(ident("hatch-unproved", rs))
                    v.hatches.add("hatch-unproved")
                if not_true(sq, b"proved") or not_true(sq, b"proves_on_build"):
                    v.findings.add(ident("hatch-proved-false", rs))
                    v.hatches.add("hatch-proved-false")
        if is_bazelrc(rel):
            for f in bazelrc_findings(data):
                v.findings.add(ident(f, rs))
            if imports_other(data):
                v.findings.add(ident("bazelrc-import", rs))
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
            if is_rust(rel):
                toks = tokens(data)
                if other_path_attr(toks):
                    v.findings.add(ident("path-attr", rs))
                if includes_other(toks):
                    v.findings.add(ident("include-macro", rs))
            taken = source_reaches(rel, tokens(data))
            mark = "none" if is_rust(rel) else crate_root_mark(tokens(data))
            marked[rel] = (rs, mark)
            if not shipped(rel):
                reach.held.append((rel, taken, caps, unc, par))
            else:
                reach.files += taken[0]
                reach.folders += taken[1]
                v.caps.update(caps)
                v.unconfined += unc
                v.partial += par
                b = folded(basename(rel))
                if (b == b"lib.rt" or b == b"lib.rs") and folded(basename(dirname(rel))) == b"src":
                    lib_roots.append((rs, mark))
    for _, _, caps, unc, par in reach.reached():
        v.caps.update(caps)
        v.unconfined += unc
        v.partial += par
    # Two files can have one name, or one outside the prefix the name of one
    # inside. One finding could speak for both then, so there are no sets.
    v.sets = {} if twice or outside else binary_sets(unknown)
    for c in v.caps:
        v.findings.add("cap-" + c)
    if catalog_entry is not None:
        unread = []
        for label, found, told in reach.roots():
            if not told:
                unread.append(label.decode("utf-8", "surrogateescape"))
            lib_roots += [marked[p] for p in found if p in marked and marked[p] not in lib_roots]
        claim_checks(v, catalog_entry, lib_roots, unread)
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


def claim_checks(v, entry, lib_roots, unread):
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
    if "not total" not in caveats:
        for label in unread:
            v.findings.add(ident("claim-root-unread", label))
    if v.caps & IO_CAPS and not says_io(caveats.encode()):
        v.findings.add("claim-io-undisclosed")
    if "unsafe" in v.caps and "unsafe" not in caveats:
        v.findings.add("claim-unsafe-undisclosed")
    if "dialect" in v.caps and "dialect" not in caveats:
        v.findings.add("claim-dialect-undisclosed")


def declares_patch(entry):
    """A non-blank `mirror_patch` (lib.rt `declares_patch`)."""
    return len(entry.get("mirror_patch", "").encode().strip()) > 0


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
                and len(re.findall("[a-zA-Z0-9]", vals[3])) >= 10:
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
                # Eleven blanks: the line belongs to the one above, also in the comment of the check.
                if fid.startswith("dep-rattle-version:"):
                    out.append("           leave out `version` in the bazel_dep on rattle; your consumer's override decides which Rattle is used\n")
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
