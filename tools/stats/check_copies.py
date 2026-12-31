#!/usr/bin/env python3
"""Before a deploy: is what Bazel and install.sh read in the rendered site the commit's own bytes?

    check_copies.py SOURCE PUBLIC

SOURCE is the commit's files, as they were sent to be rendered; PUBLIC is what came back. The pages are made on another
machine, so the files that are only copied there are compared here: bazel_registry.json, install.sh, the page's script
and style sheet, proofs.json, and everything under modules/. A file that differs, is missing or has no source stops the deploy, and
so does anything in PUBLIC but real files and folders with plain names.
"""
import os
import re
import sys

PLAIN = re.compile(r"[A-Za-z0-9._+-]+")

COPIED = {"bazel_registry.json": "bazel_registry.json", "install.sh": "site/install.sh", "app.js": "site/app.js",
          "styles.css": "site/styles.css", "proofs.json": "site/proofs.json"}


def read(path):
    """The bytes of a plain file, or None. A link is none: it would show whatever it points at."""
    if os.path.islink(path) or not os.path.isfile(path):
        return None
    with open(path, "rb") as f:
        return f.read()


def under(root, top):
    """Every file and link below root/top, as paths from root."""
    for here, folders, files in os.walk(os.path.join(root, top)):
        links = [d for d in folders if os.path.islink(os.path.join(here, d))]
        for name in files + links:
            yield os.path.relpath(os.path.join(here, name), root)


def not_plain(public):
    """Whatever is no real file or folder, or has another kind of name."""
    if os.path.islink(public):
        return ["."]
    bad = []
    for here, folders, files in os.walk(public):
        for name in folders + files:
            path = os.path.join(here, name)
            if not PLAIN.fullmatch(name) or os.path.islink(path) or not (os.path.isdir(path) or os.path.isfile(path)):
                bad.append(os.path.relpath(path, public))
    return sorted(bad)


def wrong(source, public):
    """The paths of PUBLIC that are not as SOURCE has them."""
    pairs = dict(COPIED)
    pairs.update((p, p) for p in under(public, "modules"))
    for path in under(source, "modules"):
        parts = path.split(os.sep)
        if len(parts) == 3 and parts[2] == "metadata.json" or len(parts) == 4 and parts[3] in ("MODULE.bazel",
                                                                                            "source.json"):
            pairs[path] = path
    bad = []
    for path, origin in pairs.items():
        copy = read(os.path.join(public, path))
        if copy is None or copy != read(os.path.join(source, origin)):
            bad.append(path)
    return sorted(bad)


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    odd, bad = not_plain(argv[2]), wrong(argv[1], argv[2])
    for path in odd[:20]:
        print("error: %r in the rendered site: plain names only, of real files and folders" % path, file=sys.stderr)
    for path in bad[:20]:
        print("error: %r in the rendered site is not the commit's file" % path, file=sys.stderr)
    return 1 if odd or bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
