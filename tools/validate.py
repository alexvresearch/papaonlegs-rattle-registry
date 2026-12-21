#!/usr/bin/env python3
"""Validate every module entry in this registry.

A registry whose integrity hashes are wrong is worse than no registry: Bazel will
refuse the download and the failure looks like a network problem. So this fetches
each artifact and checks it, rather than trusting what is written down.

For every modules/<name>/<version>/ it checks:
  * source.json parses and has url + integrity (+ strip_prefix where needed);
  * the artifact downloads and its sha256 matches the recorded integrity;
  * MODULE.bazel declares exactly that name and version;
  * the version appears in the module's metadata.json;
  * the archive really contains MODULE.bazel at strip_prefix, so the module
    resolves once unpacked.

Exits non-zero if anything is wrong. No third-party dependencies.

    python3 tools/validate.py [--offline]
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
MODULE_RE = re.compile(r"module\s*\(", re.S)
NAME_RE = re.compile(r"""name\s*=\s*["']([^"']+)["']""")
VERSION_RE = re.compile(r"""version\s*=\s*["']([^"']+)["']""")


class Problems:
    def __init__(self) -> None:
        self.items: list[str] = []

    def add(self, where: str, msg: str) -> None:
        self.items.append(f"{where}: {msg}")
        print(f"  FAIL {where}: {msg}")

    def ok(self, where: str, msg: str) -> None:
        print(f"  ok   {where}: {msg}")


def integrity_of(data: bytes) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(data).digest()).decode()


def module_decl(text: str) -> tuple[str | None, str | None]:
    """Pull name and version out of the module(...) call, ignoring bazel_dep()s."""
    m = MODULE_RE.search(text)
    if not m:
        return None, None
    depth, i = 0, m.end() - 1
    while i < len(text):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                break
        i += 1
    block = text[m.end() : i]
    n = NAME_RE.search(block)
    v = VERSION_RE.search(block)
    return (n.group(1) if n else None), (v.group(1) if v else None)


def check_version(name: str, version: str, listed: list[str], p: Problems, offline: bool) -> None:
    where = f"{name}@{version}"
    vdir = ROOT / "modules" / name / version
    src_path, mod_path = vdir / "source.json", vdir / "MODULE.bazel"

    if not src_path.is_file():
        p.add(where, "missing source.json")
        return
    if not mod_path.is_file():
        p.add(where, "missing MODULE.bazel")
        return

    try:
        src = json.loads(src_path.read_text())
    except json.JSONDecodeError as exc:
        p.add(where, f"source.json is not valid JSON: {exc}")
        return

    for field in ("url", "integrity"):
        if not src.get(field):
            p.add(where, f"source.json has no {field}")
            return

    declared_name, declared_version = module_decl(mod_path.read_text())
    if declared_name != name:
        p.add(where, f"MODULE.bazel declares name {declared_name!r}, expected {name!r}")
    if declared_version != version:
        p.add(where, f"MODULE.bazel declares version {declared_version!r}, expected {version!r}")

    if version not in listed:
        p.add(where, "not listed in metadata.json versions")

    if offline:
        p.ok(where, "structure fine (integrity not checked: --offline)")
        return

    try:
        with urllib.request.urlopen(src["url"], timeout=60) as resp:
            data = resp.read()
    except Exception as exc:  # noqa: BLE001 - any failure to fetch is a failure to validate
        p.add(where, f"could not download {src['url']}: {exc}")
        return

    got = integrity_of(data)
    if got != src["integrity"]:
        p.add(where, f"integrity mismatch\n         recorded {src['integrity']}\n         actual   {got}")
        return

    # The archive must actually contain MODULE.bazel where strip_prefix says, or
    # the module will not resolve even though every hash matched.
    prefix = src.get("strip_prefix", "")
    wanted = f"{prefix}/MODULE.bazel" if prefix else "MODULE.bazel"
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
            names = tar.getnames()
    except tarfile.TarError as exc:
        p.add(where, f"artifact is not a readable tar archive: {exc}")
        return
    if wanted not in names:
        p.add(where, f"archive has no {wanted} (strip_prefix likely wrong)")
        return

    p.ok(where, f"{len(data)} bytes, integrity matches, {wanted} present")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--offline", action="store_true", help="skip downloads; check structure only")
    args = ap.parse_args()

    p = Problems()

    reg = ROOT / "bazel_registry.json"
    if not reg.is_file():
        p.add("registry", "bazel_registry.json is missing")
    else:
        try:
            json.loads(reg.read_text())
            p.ok("registry", "bazel_registry.json parses")
        except json.JSONDecodeError as exc:
            p.add("registry", f"bazel_registry.json is not valid JSON: {exc}")

    modules_dir = ROOT / "modules"
    if not modules_dir.is_dir():
        p.add("registry", "no modules/ directory")
        print("\nFAILED")
        return 1

    for mod in sorted(x for x in modules_dir.iterdir() if x.is_dir()):
        name = mod.name
        meta_path = mod / "metadata.json"
        listed: list[str] = []
        if not meta_path.is_file():
            p.add(name, "missing metadata.json")
        else:
            try:
                meta = json.loads(meta_path.read_text())
                listed = list(meta.get("versions") or [])
                p.ok(name, f"metadata lists {len(listed)} version(s)")
            except json.JSONDecodeError as exc:
                p.add(name, f"metadata.json is not valid JSON: {exc}")

        on_disk = sorted(x.name for x in mod.iterdir() if x.is_dir())
        for missing in sorted(set(listed) - set(on_disk)):
            p.add(f"{name}@{missing}", "listed in metadata.json but has no directory")
        for version in on_disk:
            check_version(name, version, listed, p, args.offline)

    if p.items:
        print(f"\nFAILED — {len(p.items)} problem(s)")
        return 1
    print("\nPASS — every module entry checks out")
    return 0


if __name__ == "__main__":
    sys.exit(main())
