#!/usr/bin/env python3
"""Run rattle-guard over the newest listed version of each of the maintainer's own libraries, and keep what it said.

    guard.py --tool FILE --out FILE [--root REGISTRY] [--as "COMMAND"] [--run-url URL] [--commit SHA]

rattle-guard (github.com/ProofGap/rattle-guard) reads Rattle source and says where a contract says less than it seems
to. It is code that we didn't write: the workflow takes one release of it by its checksum, gives the job no right to
write anything, and `--as` runs the tool without a network as a user with no rights. It reads; nothing of the library
is built or run. What it reports is a hint, not a fault. The file keeps the tool's counts and its own words, with its
version, and none of its scores. Notes of our own, on findings that somebody has read, are in `notes.json`, each for
one finding: its library, version, rule, file, grade and line. The artifact can be read by anybody as soon as the run
ends, so a finding of a high grade goes into it only if it has such a note; of the others the file holds the number
alone.
"""
import argparse
import base64
import datetime
import hashlib
import io
import json
import os
import shlex
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "proofs"))

from proofs import fetch, read_json, version_order  # noqa: E402

OWN = "papaonlegs/"
VERSION = "0.16.0"
TOOL_TIME = 100
SEVERITIES = ("critical", "high", "medium", "low", "info")
# What may be shown before anybody has read it. Every other grade waits for a note, one we don't know too.
UNREAD_SHOWN = ("medium", "low", "info")
COUNTS = ("rt_files", "fn_count", "pub_fn_count", "ensures_count", "total_count", "unsafe_count", "extern_count",
          "axiom_count", "unproved_targets")
# A note is about one finding. Another grade or line is another finding, which somebody has to read first.
NOTE_AT = ("library", "version", "rule_id", "file", "severity", "line")
FINDING = ("rule_id", "severity", "confidence", "title", "file", "line", "count", "message")
MEANING = ("What rattle-guard counts and says about the source, in its own words. A finding is a hint, not a fault: "
           "the tool reads text, and builds and proves nothing. It is no mark for quality. A critical or high finding is "
           "shown once somebody has read it; until then only its number, under `not_read_yet`. Write to "
           "https://github.com/papaonlegs/rattle-registry/issues if something here is wrong.")


def ours(root):
    """[(name, newest version that isn't yanked)] of the libraries whose repository is the maintainer's own."""
    out = []
    catalog = read_json(os.path.join(root, "site", "catalog.json"))["modules"]
    for name in sorted(catalog):
        if not str(catalog[name].get("repo", "")).startswith(OWN):
            continue
        metadata = read_json(os.path.join(root, "modules", name, "metadata.json"))
        versions = [v for v in metadata["versions"] if v not in (metadata.get("yanked_versions") or {})]
        if versions:
            out.append((name, max(versions, key=version_order)))
    return out


def unpack(archive, integrity, prefix, into):
    """The folder of the library's files. The archive must be the one the registry records."""
    algorithm, _, wanted = integrity.partition("-")
    if algorithm not in ("sha256", "sha384", "sha512") or base64.b64encode(
            hashlib.new(algorithm, archive).digest()).decode() != wanted:
        raise ValueError("the archive is not the one the registry records")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:*") as tar:
        tar.extractall(into, filter="data")
    return os.path.join(into, prefix) if prefix else into


def scan(tool, folder, prefix_command=()):
    """What `rattle-guard scan` says about `folder`, as JSON. Its exit status says whether it liked what it read,
    so only an answer that isn't a report stops the run."""
    p = subprocess.run([*prefix_command, tool, "scan", ".", "--format", "json"], cwd=folder, timeout=TOOL_TIME,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        report = json.loads(p.stdout)
        found = report["version"], report["summary"], report["metrics"], report["findings"]
    except (ValueError, KeyError, TypeError):
        raise RuntimeError("no report from the tool (exit %d): %s" % (p.returncode, p.stderr.decode("utf-8", "replace")[-500:]))
    if found[0] != VERSION:
        raise RuntimeError("the tool says it is version %s, not %s" % (found[0], VERSION))
    return report


def kept(report, name, version, looked):
    """What of a report goes into the file."""
    for note in looked:
        lacks = [k for k in NOTE_AT + ("note",) if note.get(k) is None]
        if lacks:
            raise ValueError("a note in notes.json lacks %s: %s" % (", ".join(lacks), json.dumps(note, sort_keys=True)))
    findings, unread = [], {}
    for item in report["findings"]:
        finding = {k: item[k] for k in FINDING if k in item}
        for note in looked:
            if tuple(note[k] for k in NOTE_AT) == (name, version, *(item.get(k) for k in NOTE_AT[2:])):
                finding["our_note"] = note["note"]
        if "our_note" not in finding and item.get("severity") not in UNREAD_SHOWN:
            severity = str(item.get("severity"))
            unread[severity] = unread.get(severity, 0) + 1
            continue
        findings.append(finding)
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (rank.get(f.get("severity"), len(rank)), str(f.get("file")), f.get("line") or 0,
                                 str(f.get("rule_id"))))
    return {"summary": {k: report["summary"].get(k, 0) for k in SEVERITIES},
            "counts": {k: report["metrics"][k] for k in COUNTS if k in report["metrics"]},
            "not_parsed": report.get("not_parsed", []), "findings": findings, "not_read_yet": unread}


def run(root, tool, prefix_command=(), get=fetch):
    notes = read_json(os.path.join(HERE, "notes.json"), {})
    libraries = {}
    for name, version in ours(root):
        source = read_json(os.path.join(root, "modules", name, version, "source.json"))
        with tempfile.TemporaryDirectory(prefix="guard-") as work:
            os.chmod(work, 0o755)
            folder = unpack(get(source["url"]), source["integrity"], source.get("strip_prefix", ""), work)
            entry = kept(scan(tool, folder, prefix_command), name, version, notes.get("looked", []))
        libraries[name] = dict(entry, version=version, integrity=source["integrity"])
    if not libraries:
        raise RuntimeError("no library of our own is listed")
    return {"tool": {"name": "rattle-guard", "version": VERSION}, "meaning": MEANING, "mended": notes.get("mended", []),
            "libraries": libraries}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=".")
    ap.add_argument("--tool", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--as", dest="prefix", default="", help="a command that the tool is run through")
    ap.add_argument("--run-url")
    ap.add_argument("--commit")
    a = ap.parse_args(argv[1:])
    result = run(a.root, os.path.abspath(a.tool), shlex.split(a.prefix))
    result.update(date=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"), run=a.run_url,
                  commit=a.commit)
    with open(a.out, "w") as f:
        json.dump(result, f, indent=1, sort_keys=True)
        f.write("\n")
    # Counts only: what the findings say is read by a person before it goes on a page.
    for name, entry in sorted(result["libraries"].items()):
        print("%s@%s: %s" % (name, entry["version"],
                             ", ".join("%d %s" % (entry["summary"][s], s) for s in SEVERITIES)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
