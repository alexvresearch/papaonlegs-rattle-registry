#!/usr/bin/env python3
"""Add a module version to this registry.

Downloads the artifact, computes its integrity, and takes MODULE.bazel out of the
archive itself rather than from a copy someone pasted — the registry's MODULE.bazel
then cannot drift from the source it points at, which is the usual way a registry
entry goes subtly wrong.

    python3 tools/publish.py \\
        --module rattle_crypto --version 0.1.0 \\
        --url https://github.com/papaonlegs/rattle-crypto/releases/download/v0.1.0/rattle-crypto-0.1.0.tar.gz

`--strip-prefix` defaults to the archive's single top-level directory, which is
what both GitHub release tarballs and `git archive --prefix` produce.

Run tools/validate.py afterwards; CI runs it on every pull request anyway.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import re
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def integrity_of(data: bytes) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(data).digest()).decode()


def sole_top_level(names: list[str]) -> str | None:
    tops = {n.split("/", 1)[0] for n in names if n and not n.startswith("/")}
    tops.discard(".")
    return tops.pop() if len(tops) == 1 else None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--module", required=True, help="module name, as declared in its MODULE.bazel")
    ap.add_argument("--version", required=True, help="version, as declared in its MODULE.bazel")
    ap.add_argument("--url", required=True, help="URL of the source archive (prefer a release asset)")
    ap.add_argument("--strip-prefix", default=None, help="defaults to the archive's top-level directory")
    ap.add_argument("--homepage", default=None, help="only used when creating a new module")
    args = ap.parse_args()

    print(f"fetching {args.url}")
    try:
        with urllib.request.urlopen(args.url, timeout=120) as resp:
            data = resp.read()
    except Exception as exc:  # noqa: BLE001
        print(f"error: could not download: {exc}", file=sys.stderr)
        return 1
    integrity = integrity_of(data)
    print(f"  {len(data)} bytes, {integrity}")

    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
            names = tar.getnames()
            prefix = args.strip_prefix if args.strip_prefix is not None else (sole_top_level(names) or "")
            wanted = f"{prefix}/MODULE.bazel" if prefix else "MODULE.bazel"
            if wanted not in names:
                print(f"error: archive has no {wanted}", file=sys.stderr)
                return 1
            member = tar.extractfile(wanted)
            module_text = member.read().decode() if member else ""
    except tarfile.TarError as exc:
        print(f"error: not a readable tar archive: {exc}", file=sys.stderr)
        return 1

    # Refuse to record a version the module itself does not claim.
    declared = re.search(r"""version\s*=\s*["']([^"']+)["']""", module_text)
    if not declared or declared.group(1) != args.version:
        got = declared.group(1) if declared else "none"
        print(f"error: archive's MODULE.bazel declares version {got}, not {args.version}", file=sys.stderr)
        return 1

    vdir = ROOT / "modules" / args.module / args.version
    vdir.mkdir(parents=True, exist_ok=True)
    (vdir / "MODULE.bazel").write_text(module_text)
    source = {"integrity": integrity, "url": args.url}
    if prefix:
        source["strip_prefix"] = prefix
    (vdir / "source.json").write_text(json.dumps(source, indent=4) + "\n")

    meta_path = ROOT / "modules" / args.module / "metadata.json"
    if meta_path.is_file():
        meta = json.loads(meta_path.read_text())
    else:
        meta = {
            "homepage": args.homepage or "",
            "maintainers": [],
            "repository": [],
            "versions": [],
            "yanked_versions": {},
        }
    versions = [v for v in meta.get("versions", []) if v != args.version] + [args.version]
    # Sort numerically where we can so 0.10.0 lands after 0.9.0.
    def key(v: str) -> tuple:
        return tuple(int(p) if p.isdigit() else 0 for p in re.split(r"[.-]", v)[:4])

    meta["versions"] = sorted(set(versions), key=key)
    meta_path.write_text(json.dumps(meta, indent=4) + "\n")

    print(f"wrote modules/{args.module}/{args.version}/ and updated metadata.json")
    print("now run: python3 tools/validate.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
