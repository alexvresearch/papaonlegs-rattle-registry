#!/usr/bin/env python3
"""Look for an archive that the scan accepts and that another program unpacks as other files.

    python3 -I tools/scan/testdata/fuzz_tar.py <repo-root> <work-dir> [--archives N] [--seed S]
        [--bazel <version>]... [--rattle <validate-binary>] [--scan <scan.py>]

Each archive starts as a random one in the plain form ("One plain form" in tools/scan/src/lib.rt). Most are then
changed in one to three places: a header's field, a record, a member's place, data that holds another member, the
padding, the end, the gzip header. Checksums are put right again.

An archive is accepted if tools/ci/scan.py has no finding that puts its files in doubt: none that starts with `tar-`
or `artifact-`, but for those in HARMLESS, and `tar-reader-disagree` where GNU tar's record of a long link target
explains it. GNU tar, Python's tarfile, busybox and bsdtar (if installed) and each --bazel (a version for bazelisk)
then unpack it, and must find the files that the scan read. Each program must first unpack a known good archive.
Later refusals are counted, but if a program had unpacked something else by then, that is a difference. (Bazel leaves
nothing to look at.) Each program and scanner has a time limit, except tarfile, which runs in this process. With
--rattle, the Rattle scanner must print what scan.py prints about every archive, accepted or not. Empty archives and
archives with just the prefix folder are compared too.
For hard links the comparison checks file contents only. A separate copy with the same bytes also passes.

--scan selects the Python scanner for both archive selection and the --rattle comparison. With one from before the
plain form, this finds the tricks that the form is there for, which shows that it can find something. Each run gets a
new directory under <work-dir>. Differences cause exit status 1 and are kept in its differ/ directory. For a scanner
disagreement the entire batch is kept, since findings can depend on earlier versions.
Use a throwaway machine. A good run takes minutes, so CI has none.
"""

import argparse
import collections
import gzip
import importlib.util
import io
import itertools
import os
import random
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zlib

sys.dont_write_bytecode = True
P = "fx_odd-1.0.0"
HARMLESS = ("tar-link:", "tar-name-non-ascii:", "tar-setuid:", "tar-exec-nonscript:")  # about names and modes only
PATIENCE = 120  # seconds for one program and one archive (or for Bazel and one batch, ten times that)

FIELDS = {"name": (0, 100), "mode": (100, 108), "uid": (108, 116), "gid": (116, 124), "size": (124, 136),
          "mtime": (136, 148), "type": (156, 157), "link": (157, 257), "magic": (257, 265), "uname": (265, 297),
          "gname": (297, 329), "major": (329, 337), "minor": (337, 345), "prefix": (345, 500), "last": (500, 512)}
NUMBERS = ("mode", "uid", "gid", "size", "mtime", "major", "minor")
SEGMENTS = ["a", "b", "A", "src", "docs", "lib.rt", "BUILD.bazel", "a.txt", "n" * 40, "m" * 97, "\u00e9", " ", "x ", "a.", "-rf",
            "*", "cc:d", "#", "%s", "~", "'", "PaxHeaders", "@LongLink", "..."]
# What compressed files start with. Some programs look for these again after gzip.
MARKS = (b"\x1f\x8b\x08\x04", b"BZh91AY&SY", b"\xfd7zXZ\0", b"\x28\xb5\x2f\xfd", b"LZIP\0\x14", b"LRZI\0\x06", b"]\0\0\x01\0", b"\x1f\x9d")
KEYS = ["path", "linkpath", "size", "mtime", "atime", "ctime", "comment", "uid", "gid", "uname", "hdrcharset", "GNU.sparse.name",
        "GNU.sparse.major", "GNU.sparse.minor", "GNU.sparse.realsize", "GNU.sparse.size", "GNU.sparse.map",
        "GNU.sparse.numblocks", "SCHILY.realsize", "SCHILY.archtype", "LIBARCHIVE.creationtime"]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Making archives: lists of [header, data, padding], and an end
# ---------------------------------------------------------------------------

def lay(chunk, checksum=True, **fields):
    """Write header fields, each cut or filled to its width, and the checksum."""
    h = bytearray(chunk[0])
    for f, text in fields.items():
        a, b = FIELDS[f]
        h[a:b] = text[:b - a].ljust(b - a, b"\0")
    if checksum:
        h[148:156] = b" " * 8
        h[148:155] = b"%06o\0" % sum(h)
    chunk[0] = bytes(h)
    return chunk


def parts(raw):
    end = 512 + int(raw[124:135], 8)
    return [raw[:512], raw[512:end], raw[end:]]


class Maker:
    def __init__(self, seed, fx):
        self.r, self.fx = random.Random(seed), fx

    def member(self, *args, **more):
        return parts(self.fx.member(*args, **more))

    # A random archive in the plain form.

    def path(self):
        return "/".join([P] + [self.r.choice(SEGMENTS) for _ in range(self.r.choice((1, 1, 2, 2, 3, 4, 7)))])

    def target(self, name):
        names = "/".join(self.r.choice(SEGMENTS) for _ in range(self.r.choice((1, 1, 2, 3))))
        return "../" * self.r.randrange(name.count("/")) + names if self.r.random() < .9 else ".."

    def number(self, width, value):
        digits = b"%o" % value
        if self.r.random() < .7:
            digits = digits.rjust(width - self.r.choice((1, 1, 2)), b"0")
        return (digits + self.r.choice((b"\0", b" ", b" \0", b"\0 ")) + b"\0" * width)[:width]

    def data(self):
        """Often what a reader that is out of step takes for members."""
        if self.r.random() < .4:
            return b"".join(self.fx.member(self.path(), b"hidden\n" * self.r.randrange(80)) for _ in range(self.r.randrange(1, 3)))
        return bytes(self.r.choice(b"ab\n\0") for _ in range(self.r.choice((0, 1, 6, 100, 511, 512, 513, 1024))))

    def entry(self, name, kind, gnu, data=b"", link=""):
        """A member. Its name and target are in records if they are long, and now and then if not."""
        r, out, pairs, prefix = self.r, [], [], b""
        raw, target = name.encode(), link.encode()
        long_name, long_link = len(raw) > 100 or r.random() < .1, target and (len(target) > 100 or r.random() < .1)
        if gnu:
            out = [self.member("././@LongLink", text + b"\0", k, gnu=True) for k, text, long in (("L", raw, long_name), ("K", target, long_link)) if long]
        else:
            cuts = [i for i, c in enumerate(raw[:-1]) if c == 47 and i <= 155 and len(raw) - i - 1 <= 100]
            if cuts and r.random() < .5:
                cut = r.choice(cuts)
                prefix, raw = raw[:cut], raw[cut + 1:]
            elif long_name:
                pairs.append(("path", name))
                raw = r.choice((raw, b"other.data"))
            pairs += [("linkpath", link)] * bool(long_link)
            pairs += [(k, r.choice(("0", "1734912345", "1734912345.123456789"))) for k in ("mtime", "atime", "ctime") if r.random() < .05]
            r.shuffle(pairs)
            out = [parts(self.fx.records(*pairs))] * bool(pairs)
        r.shuffle(out)
        modes = (0o644, 0o444, 0, 0o600, 0o100644) if kind == "0" else (0o755, 0o700, 0o777, 0o40755)
        return out + [lay(self.member("", data, kind, gnu=gnu), name=raw, link=target, prefix=prefix, mode=self.number(8, r.choice(modes)),
                          uid=self.number(8, r.choice((0, 1000, 0o777777))), mtime=self.number(12, r.choice((0, 1734912345, 8 ** 10))),
                          size=self.number(12, len(data)), uname=r.choice((b"", b"root", b"\xff")), major=r.choice((b"", b"0000000\0")))]

    def plain(self):
        r, chunks, files = self.r, [], []
        gnu = r.random() < .5
        if not gnu and r.random() < .3:
            chunks = [parts(self.fx.records(("comment", "%0*x" % (r.choice((40, 64)), r.getrandbits(160))), kind="g"))]
        if r.random() < .8:
            chunks += self.entry(P + "/", "5", gnu)
        for _ in range(r.randrange(1, 7)):
            name, kind = self.path(), r.choice("000005521")
            if kind == "5":
                chunks += self.entry(name + "/", kind, gnu)
            elif kind == "0":
                files.append(name)
                chunks += self.entry(name, kind, gnu, self.data())
            elif kind == "2" or files:
                chunks += self.entry(name, kind, gnu, link=self.target(name) if kind == "2" else r.choice(files))
        return chunks, b"\0" * 512 * r.choice((2, 2, 3, 20))

    # One change to it.

    def odd_number(self, now):
        n, width = now.strip(b"\0 "), len(now)
        return self.r.choice((b" " + n, b"\0" + n, b"+" + n, b"-" + n, b"0o" + n, n[:2] + b"_" + n[2:], b"", n + b"8", n.rjust(width, b"0"),
                              b"\x80" + bytes(width - 1), b"\xff" * width, n + b"\0" + n, n + b" 1", b"\x80" + bytes(width - 3) + b"\2\0",
                              b"%o" % self.r.choice((0, 1, 511, 512, 513, 1024, 1536))))

    def odd_path(self):
        p = self.r.choice((self.path(), self.target("a/b/c/d")))
        return self.r.choice((p, p + "/", p + "/.", p + "/..", p + "//", "/" + p, "./" + p, "", P, P + "/", p.replace("/", "//", 1),
                              p.replace("/", "/./", 1), p.replace("/", "/a/../", 1), p + "\0x", p + "\0", p + "\\x", p + "\n", p.upper(),
                              p + "\udcff", "../" + p, "._" + p, p.replace("/", "/._", 1), p + "/" + "n" * self.r.choice((255, 256))))

    def odd_field(self, chunk):
        r, f = self.r, self.r.choice(list(FIELDS))
        if f in NUMBERS:
            text = self.odd_number(chunk[0][slice(*FIELDS[f])])
        elif f == "type":
            text = bytes([r.choice(b"\x0001234567xgXLKSVMDNA" + bytes([r.randrange(256)]))])
        elif f == "magic":
            text = r.choice((b"ustar\x0000", b"ustar  \0", b"", b"ustar\0\0\0", b"ustar 00", b"ustar\x0001", b"ustar  0"))
        elif f == "last":
            text = r.choice((b"\0" * 8 + b"tar\0", b"x", b"\0" * 11 + b"1"))
        elif f == "name" and r.random() < .3:
            text = r.choice(MARKS) + b"abcd"
        elif f == "prefix" and r.random() < .3:
            text = r.choice(((P + "/a").encode().ljust(131, b"\0") + b"00000000000 00000000000 ", (P + "/" + "a" * 150).encode()))
        else:
            text = self.odd_path().encode("utf-8", "surrogateescape")
        lay(chunk, **{f: text})

    def odd_record(self):
        r = self.r
        if r.random() < .3:
            return self.member(r.choice(("././@LongLink", "././@LongLink", P + "/a/", "x")), self.odd_path() + r.choice(("\0", "\0", "", "\0\0")),
                               r.choice("LLK"), gnu=r.random() < .7)
        values = ("0", "1", "512", "1024", "-1", "1.5", "1e3", "", "BINARY", "xustar", "0,5", "000", "0" * 40)
        pairs = [(k, self.odd_path() if "path" in k or "name" in k else r.choice(values)) for k in r.choices(KEYS[:3] * 4 + KEYS, k=r.choice((1, 1, 1, 2, 3)))]
        kind = r.choice("xxxxxgX")
        chunk = parts(self.fx.records(*pairs, kind=kind, rest=r.choice((b"",) * 6 + (b"\0" * 9, b"\n", b"5 a=\n"))))
        if r.random() < .2:  # its length, its last byte, or anything in it
            text, at = bytearray(chunk[1]), r.choice((0, len(chunk[1]) - 1, r.randrange(len(chunk[1]))))
            text[at:at + r.choice((0, 1, 1, 1))] = bytes([r.choice(b"0019 =\n\0" + bytes([r.randrange(256)]))])
            chunk = self.member("records", bytes(text), kind)
        return chunk

    def change(self, chunks, end):
        r, i = self.r, self.r.randrange(len(chunks) or 1)
        what = r.choice(("field",) * 4 + ("record",) * 3 + ("nest",) * 2 + ("again", "drop", "move", "padding", "byte", "size", "form", "end"))
        if what == "record" or not chunks:
            chunks.insert(r.choice((0, i, i, len(chunks))), self.odd_record())
        elif what == "field":
            self.odd_field(chunks[i])
        elif what == "nest":  # a member as the data of a folder, a link, a file or a record
            chunks[i][1:] = self.fx.member(self.path(), b"hidden\n"), b""
            lay(chunks[i], size=self.number(12, len(chunks[i][1])), type=r.choice((b"5", b"5", b"2", b"1", b"0", b"x", b"D", chunks[i][0][156:157])))
        elif what == "again":
            chunks.insert(r.randrange(len(chunks) + 1), list(chunks[i]))
        elif what == "drop":
            chunks.pop(i)
        elif what == "move":
            chunks.insert(r.randrange(len(chunks)), chunks.pop(i))
        elif what == "padding":
            chunks[i][2] = (bytes(r.randrange(2) for _ in range(20)) + chunks[i][2])[:len(chunks[i][2])]
        elif what == "byte":
            h = bytearray(chunks[i][0])
            h[r.randrange(512)] = r.choice((0, 32, 47, 48, 49, 255, r.randrange(256)))
            chunks[i][0] = bytes(h)
            lay(chunks[i], checksum=r.random() < .8)
        elif what == "size":  # says more or less than there is
            lay(chunks[i], size=self.number(12, max(0, len(chunks[i][1]) + r.choice((-512, -1, 1, 512, 1024)))))
        elif what == "form":
            for c in r.choice((chunks, [chunks[i]])):
                lay(c, magic=r.choice((b"ustar\x0000", b"ustar  \0")))
        elif what == "end":
            hidden = self.fx.member(self.path(), b"hidden\n")
            end = r.choice((b"", b"\0" * 512, b"\0" * 100, b"\0" * 1100, end + b"x", b"\0" * 512 + hidden + end, b"\0" * 1024 + hidden + end, end[:-1]))
        return chunks, end

    def archive(self):
        r = self.r
        chunks, end = self.plain()
        for _ in range(r.choice((0, 1, 1, 1, 1, 2, 3))):
            chunks, end = self.change(chunks, end)
        raw = gzip.compress(b"".join(b"".join(c) for c in chunks) + end, 1, mtime=0)
        if r.random() < .03:  # a second gzip member, bytes after the first, header fields that few programs write
            extra = raw[:3] + b"\x1e" + raw[4:10] + b"\x02\0abname\0comment\0"
            raw = r.choice((raw + gzip.compress(b"\0" * 512, 1, mtime=0), raw + b"\0" * 9, raw + b"x", raw[:-1],
                            extra + (zlib.crc32(extra) & 0xFFFF).to_bytes(2, "little") + raw[10:]))
        return raw


# ---------------------------------------------------------------------------
# What each program finds: {path: "folder" | ("link", target) | ("file", bytes)}
# ---------------------------------------------------------------------------

def scan_tree(scan, tar):
    tree, links = {}, {}
    for m in scan.walk(tar)[0]:
        name = m["name"].rstrip(b"/")
        for i, c in enumerate(name):
            if c == 47 and i:
                tree.setdefault(name[:i], "folder")
        if m["kind"] == 49:
            links[name] = m["link"]
            tree[name] = "unresolved hard link"
        else:
            links.pop(name, None)
            tree[name] = {53: "folder", 50: ("link", m["link"])}.get(m["kind"], ("file", m["data"]))
    # An older scanner selected with --scan can accept forward references.
    # Resolve chains once, leaving a distinct value for a cycle or absent target.
    while links:
        key = next(iter(links))
        chain = []
        while key in links:
            chain.append(key)
            key = links.pop(key)
        target = tree.get(key, "unresolved hard link")
        for name in chain:
            tree[name] = target
    return tree


def disk_tree(top, start=b""):
    tree = {}
    os.chmod(top, 0o700)
    for e in os.scandir(top):
        name = start + e.name
        if e.is_symlink():
            tree[name] = ("link", os.readlink(e.path))
        elif e.is_dir(follow_symlinks=False):
            tree[name] = "folder"
            tree.update(disk_tree(e.path, name + b"/"))
        elif e.is_file(follow_symlinks=False):
            os.chmod(e.path, 0o600)
            with open(e.path, "rb") as f:
                tree[name] = ("file", f.read())
        else:
            tree[name] = "special file"  # Never open a FIFO or device.
    return tree


def patient(cmd, inputs, times=1, **more):
    """A program that never ends must not hold up the run without a word."""
    try:
        return subprocess.run(cmd, timeout=PATIENCE * times, **more)
    except subprocess.TimeoutExpired:
        raise SystemExit("%s did not end in %g seconds. Inputs retained at %s" % (cmd[0], PATIENCE * times, inputs))


def left_behind(want, tree):
    """What a program that failed had unpacked by then, if the scan read it differently. A file may be cut short."""
    def part(path, got):
        real = want.get(path)
        return got == real or (isinstance(got, tuple) and isinstance(real, tuple) and got[0] == real[0] == "file"
                               and real[1].startswith(got[1]))
    return {path: got for path, got in tree.items() if not part(path, got)}


def has_long_target(tar):
    """`rattle_tar` counts GNU tar's record of a long link target as a member, which is no difference in the files."""
    return any(tar[i:i + 13] == b"././@LongLink" and tar[i + 156:i + 157] == b"K" for i in range(0, len(tar), 512))


def check_signal(program, run, inputs):
    """Stop before cleanup so the current input or batch survives a crash."""
    if run.returncode < 0:
        raise SystemExit("%s terminated by signal %d. Inputs retained at %s" % (program, -run.returncode, inputs))


def check_report(program, run, inputs, names):
    """Matching crashes, usage messages and incomplete scans must never count as agreement."""
    check_signal(program, run, inputs)
    if run.returncode not in (0, 1):
        raise SystemExit("%s scanner exited with status %d. Inputs retained at %s" % (program, run.returncode, inputs))
    lines = run.stdout.splitlines()
    expected = [n.split(".")[0].encode() for n in names]
    row = re.compile(rb"scan fx@([0-9]+): caps=[a-z]+(?:,[a-z]+)* unconfined=[0-9]+ partial=[0-9]+")
    scanned = [row.fullmatch(line) for line in lines if line.startswith(b"scan ")]
    failed = sum(line.startswith(b"  unacknowledged ") for line in lines)
    allowed = sum(line.startswith(b"  allowed ") for line in lines)
    verdict = (b"FAILED - %d unallowlisted finding(s)" % failed if failed else
               b"PASS - %d allowlisted finding(s), no unallowlisted finding" % allowed)
    if ([m[1] if m else None for m in scanned] != expected or run.returncode != bool(failed)
            or not lines or lines[-1] != verdict):
        raise SystemExit("%s scanner report missing or incomplete for status %d. Inputs retained at %s" %
                         (program, run.returncode, inputs))


def unpack(program, archive, into):
    """What went wrong, or nothing. After `exit 0` the program had something to say and may have skipped a member, as
    busybox does below a folder that its owner can't write to."""
    if program != "tarfile":
        cmd = {"tar": ["tar"], "busybox": ["busybox", "tar"], "bsdtar": ["bsdtar"]}[program] + ["xzf", archive, "-C", into]
        run = patient(cmd, archive, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        check_signal(program, run, archive)
        return "exit %d: %s" % (run.returncode, run.stderr.decode("utf-8", "replace")) if run.returncode or run.stderr else ""
    try:
        with tarfile.open(archive, "r:gz", encoding="utf-8", errors="surrogateescape") as t:
            t.extractall(into, filter="tar")  # which changes no plain name, and writes nowhere else
    except (tarfile.TarError, OSError, EOFError, KeyError, ValueError, OverflowError) as e:
        return repr(e)
    return ""


def with_program(program, work, names, bazels):
    """(archive, tree, error) for each archive."""
    if program in bazels:
        yield from bazels[program].unpack(names)
        return
    for n in names:
        into = os.path.join(work, "out", n)
        os.mkdir(into)
        error = unpack(program, os.path.join(work, "in", n), into)
        tree = disk_tree(into.encode())
        # A special file is a difference even if extraction then failed.
        yield n, tree, "" if "special file" in tree.values() else error
        shutil.rmtree(into)


class Bazel:
    """A repository rule that unpacks a list of archives with ctx.extract, which is what http_archive and the
    modules of a registry use."""

    def __init__(self, work, version):
        self.version, self.dir, self.base, self.runs = version, "%s/bazel-%s" % (work, version), "%s/base-%s" % (work, version), 0
        os.makedirs(self.dir, exist_ok=True)
        self.write("BUILD.bazel", "")
        self.write("MODULE.bazel", 'ext = use_extension("//:ext.bzl", "ext")\nuse_repo(ext, "all")\n')
        self.write("ext.bzl", '''def _unpack(ctx):
    for name in ctx.read(Label("//:list.txt"), watch = "no").splitlines():
        ctx.extract(ctx.path("%s/in/" + name), output = name + "/%s", strip_prefix = "%s", watch_archive = "no")
    ctx.file("BUILD.bazel", "")

unpack = repository_rule(implementation = _unpack, attrs = {"run": attr.string()})
ext = module_extension(implementation = lambda ctx: unpack(name = "all", run = ctx.read(Label("//:run.txt"))))
''' % (work, P, P))

    def write(self, name, text):
        with open(os.path.join(self.dir, name), "w") as f:
            f.write(text)

    def bazel(self, *args):
        return patient(["bazel", "--ignore_all_rc_files", "--output_base=" + self.base, "--host_jvm_args=-Xmx700m"] + list(args),
                       os.path.join(os.path.dirname(self.dir), "in"), times=10, cwd=self.dir, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, env=dict(os.environ, USE_BAZEL_VERSION=self.version))

    def check_version(self):
        run = self.bazel("version", "--gnu_format")
        expected = "bazel " + self.version
        # Bazelisk puts a line with its own version first.
        actual = [l for l in run.stdout.decode("utf-8", "replace").splitlines() if not l.startswith("Bazelisk ")]
        if run.returncode or actual != [expected]:
            raise SystemExit("Expected %s, got %r (exit %d). %s" %
                             (expected, actual, run.returncode, run.stderr.decode("utf-8", "replace")[-500:]))

    def unpack(self, names):
        left = list(names)
        inputs = os.path.join(os.path.dirname(self.dir), "in")
        while left:
            self.runs += 1
            self.write("list.txt", "\n".join(left))
            self.write("run.txt", str(self.runs))
            run = self.bazel("query", "--lockfile_mode=off", "@all//:all")
            check_signal("bazel", run, inputs)
            if run.returncode == 0:
                break
            text = run.stderr.decode("utf-8", "replace")
            # Bazel stops at the first refusal. A filename in a progress line
            # or an unrelated query failure does not identify a refusal.
            marker = "Error in extract:"
            errors = "\n".join(line.partition(marker)[2] for line in text.splitlines() if marker in line)
            bad = set(re.findall(r"[\w.-]+\.tar\.gz(?![\w.-])", errors)).intersection(left)
            if len(bad) != 1:
                sys.exit("bazel %s exited with status %d. Inputs retained at %s\n%s" %
                         (self.version, run.returncode, inputs, text[-3000:]))
            name = bad.pop()
            left.remove(name)
            yield name, {}, marker + errors
        # An empty extraction can leave no output directory. Check the
        # repository itself exists before treating a missing child as empty.
        repo = os.path.join(self.base, "external/+ext+all")
        if left and not os.path.isdir(repo):
            sys.exit("bazel %s: missing output repository %s" % (self.version, repo))
        for n in left:
            path = os.path.join(repo, n)
            yield n, disk_tree(path.encode()) if os.path.lexists(path) else {}, ""


def first_difference(want, got):
    show = lambda v: "nothing" if v is None else v if isinstance(v, str) else "%s %r" % (v[0], v[1][:60])
    k = min(k for k in set(want) | set(got) if k not in want or k not in got or want[k] != got[k])
    return "%r: the scan has %s, it unpacks %s" % (k, show(want.get(k)), show(got.get(k)))


def check_extractors(programs, work, bazels):
    """Check each extractor once, independently of the generator and scanner."""
    name, data = "control.tar.gz", b"ok\n"
    path = os.path.join(work, "in", name)
    member = tarfile.TarInfo(P + "/check")
    member.size = len(data)
    with tarfile.open(path, "x:gz", format=tarfile.USTAR_FORMAT) as archive:
        archive.addfile(member, io.BytesIO(data))
    expected = {P.encode(): "folder", member.name.encode(): ("file", data)}
    for p in programs:
        (_, tree, error), = with_program(p, work, [name], bazels)
        if tree != expected or error and not error.startswith("exit 0:"):
            raise SystemExit("%s failed to unpack %s: %s" % (p, path, error or first_difference(expected, tree)))
    os.unlink(path)


def main():
    ap = argparse.ArgumentParser(usage=__doc__.split("\n\n")[1])
    ap.add_argument("root", type=os.path.abspath)
    ap.add_argument("work", type=os.path.abspath)
    for name, default in (("--archives", 20000), ("--seed", 1), ("--batch", 400), ("--show", 10)):
        ap.add_argument(name, type=int, default=default)
    ap.add_argument("--bazel", action="append", default=[])
    ap.add_argument("--rattle")
    ap.add_argument("--scan")
    a = ap.parse_args()
    if a.archives < 1 or a.batch < 1:
        ap.error("--archives and --batch must be positive")
    if any(os.path.basename(v) != v for v in a.bazel):
        ap.error("--bazel takes a version, not a path")
    root = a.root
    os.makedirs(a.work, exist_ok=True)
    work = tempfile.mkdtemp(prefix="fuzz-tar-", dir=a.work)
    print("Run directory:", work, flush=True)
    for d in ("in", "out", "differ"):
        os.mkdir(os.path.join(work, d))
    scan_path = a.scan or root + "/tools/ci/scan.py"
    scan = load("scan", scan_path)
    make = Maker(a.seed, load("make_fixtures", root + "/tools/scan/testdata/make_fixtures.py"))
    if a.rattle:
        for name, text in (("catalog.json", '{"modules": {}}'), ("allowlist.json", '{"entries": []}')):
            with open(os.path.join(work, name), "w") as f:
                f.write(text)
    bazels = {"bazel " + v: Bazel(work, v) for v in a.bazel}
    for box in bazels.values():
        box.check_version()
    programs = ["tar", "tarfile"] + [t for t in ("busybox", "bsdtar") if shutil.which(t)] + list(bazels)
    for t in programs:
        if t != "tarfile" and t not in bazels:
            run = patient([t] + ["--version"] * (t != "busybox"), work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            print("%s is %s" % (t, run.stdout.decode("utf-8", "replace").split("\n")[0]))
    check_extractors(programs, work, bazels)
    counts, why, differ, refused = [collections.Counter() for _ in range(4)]
    for start in range(0, a.archives, a.batch):
        want, names = {}, []
        for i in range(start, min(a.archives, start + a.batch)):
            raw = make.archive()
            tar = scan.compat.gunzip(raw)
            v = scan.Version("fx", "1.0.0")
            if tar is None:
                v.findings.add("artifact-not-gzip")
            else:
                scan.scan_archive(v, tar, P, None, set(), set())
            harmless = HARMLESS + ("tar-reader-disagree",) * (tar is not None and has_long_target(tar))
            bad = [f for f in v.findings if f.startswith(("tar-", "artifact-")) and not f.startswith(harmless)]
            why.update({f if f.startswith("tar-odd-header") else f.split(":")[0] for f in bad})
            name = "%07d.tar.gz" % i
            if not bad:
                want[name] = scan_tree(scan, tar)
            if name in want or a.rattle:
                names.append(name)
                with open(os.path.join(work, "in", name), "wb") as f:
                    f.write(raw)
        counts.update(archives=min(a.batch, a.archives - start), accepted=len(want))

        for p in programs:
            for n, tree, error in with_program(p, work, want, bazels):
                expected = want[n]
                if p in bazels:
                    # ctx.extract strips the prefix and can create the output
                    # folder even for an empty archive. A file or link at that
                    # path, or any child of the folder, still counts.
                    if tree == {P.encode(): "folder"}:
                        tree = {}
                    if expected == {P.encode(): "folder"}:
                        expected = {}
                if error.startswith("exit 0:") and tree == expected:
                    error = ""
                if error and left_behind(want[n], tree):
                    # It says that it failed, but it has unpacked something else by then.
                    tree, error = left_behind(want[n], tree), ""
                    expected = {path: v for path, v in expected.items() if path in tree}
                if error or tree != expected:
                    seen = refused if error else differ
                    seen[p] += 1
                    if seen[p] <= a.show:
                        print(n, p, "refuses it: " + " ".join(error.split())[:200] if error else "DIFFERS at " + first_difference(expected, tree), flush=True)
                    if not error or seen[p] <= a.show:
                        shutil.copy(os.path.join(work, "in", n), os.path.join(work, "differ", p.replace(" ", "-") + "-" + n))

        if a.rattle:
            args = [root, "--catalog", work + "/catalog.json", "--allowlist", work + "/allowlist.json"]
            for n in names:
                args += ["--fixture", "fx", n.split(".")[0], P, os.path.join(work, "in", n)]
            r, p = [patient(c + args, work + "/in", times=10, stdout=subprocess.PIPE) for c in ([a.rattle], [sys.executable, "-I", scan_path])]
            check_report("Rattle", r, os.path.join(work, "in"), names)
            check_report("Python", p, os.path.join(work, "in"), names)
            if (r.returncode, r.stdout) != (p.returncode, p.stdout):
                differ["the Rattle scanner"] += 1
                saved = os.path.join(work, "differ", "scanners-%07d" % start)
                os.rename(os.path.join(work, "in"), saved)
                os.mkdir(os.path.join(work, "in"))
                lines = itertools.zip_longest(r.stdout.splitlines(True), p.stdout.splitlines(True))
                x, y = next(((x, y) for x, y in lines if x != y), (r.returncode, p.returncode))
                print("%s: the two scanners DIFFER: Rattle %r, Python %r" % (saved, x, y), flush=True)
                continue
        for n in names:
            os.unlink(os.path.join(work, "in", n))

    for b in bazels.values():
        b.bazel("shutdown")
    if not differ and not refused:
        shutil.rmtree(work)
    print("%d archives, %d accepted; the others have: " % (counts["archives"], counts["accepted"]) + ", ".join("%s %d" % e for e in sorted(why.items())))
    for p in programs + ["the Rattle scanner"] * bool(a.rattle):
        print("%-20s %d differ, %d refused" % (p, differ[p], refused[p]))
    print("DIFFERENT" if differ else "nobody unpacks an accepted archive as other files than the scan read")
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
