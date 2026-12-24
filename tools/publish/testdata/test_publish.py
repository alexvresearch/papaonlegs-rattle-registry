"""Publish synthetic releases and check the results with both validators.

After building //tools/publish:publish and //tools/validate:validate run
    python3 -I tools/publish/testdata/test_publish.py .

With --python-only, verify just the fixture expectations using the Python
validator. All files are temporary and these checks use no network.
"""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HOME = "https://github.com/fx-owner/fx_a"
META = "modules/fx_a/metadata.json"


def snapshot(root):
    return {str(p.relative_to(root)): p.read_bytes() if p.is_file() else None
            for p in root.rglob("*")}


def invoke(args):
    p = subprocess.run(args, capture_output=True, timeout=60)
    if p.returncode not in (0, 1) or p.stderr:
        raise RuntimeError((args, p.returncode, p.stdout[-500:], p.stderr[-500:]))
    return p.returncode, p.stdout


def main(top, python_only):
    f = runpy.run_path(str(top / "tools/check/testdata/make_fixtures.py"))
    publish = top / "bazel-bin/tools/publish/publish"
    validate = top / "bazel-bin/tools/validate/validate"
    python = top / "tools/ci/validate.py"
    problems = []

    def check(title, ok, detail):
        print("ok  " if ok else "FAIL", title, "" if ok else detail)
        if not ok:
            problems.append(title)

    def compare(title, root, art, valid):
        args = [root, "--artifacts", art, "--scan"]
        py = invoke([sys.executable, "-I", python, *args])
        check(title + " validation", (py[0] == 0) == valid, py[1][-500:])
        if not python_only:
            rt = invoke([validate, *args])
            check(title + " validators agree", rt == py, (rt[1][-500:], py[1][-500:]))

    cases = [
        ("first release", "1.0.0", HOME, True),
        ("scoped subdirectory", "1.0.0", HOME + "/tree/main/packages/@scope/fx_a", True),
        ("build metadata", "1.0.0+build", HOME, False),
        ("invalid identifier", "1.0.0_1", HOME, False),
        ("largest numeric identifier", "1.0.0-18446744073709551615", HOME, True),
        ("oversized numeric identifier", "1.0.0-18446744073709551616", HOME, False),
        ("wrong homepage", "1.0.0", "https://github.com/other/fx_a", False),
        ("empty folder", "1.0.0", HOME + "/tree/main/", False),
        ("missing homepage", "1.0.0", None, False),
    ]
    with tempfile.TemporaryDirectory(prefix="publish-check-") as temp:
        for i, (title, version, homepage, valid) in enumerate(cases):
            folder = Path(temp) / str(i)
            written, direct, art = folder / "written", folder / "direct", folder / "art"
            c = f["base"]()
            common = {k: v for k, v in c["registry"].items() if not k.startswith("modules/")}
            c["registry"] = dict(common)
            url = f["release"](version=version)
            f["add_version"](c, version, url)
            c["registry"][META] = f["metadata"](version, homepage=homepage or "")
            f["write_tree"](direct, c["registry"])
            f["write_tree"](written, common)
            f["write_tree"](art, c["artifacts"])
            compare(title + " direct", direct, art, valid)
            if python_only:
                continue
            args = [publish, "--module", "fx_a", "--version", version, "--url", url,
                    "--artifact", art / url.split("/")[-1], "--registry", written]
            if homepage:
                args += ["--homepage", homepage]
            before = snapshot(written)
            rc, msg = invoke(args)
            check(title + " publish", (rc == 0) == valid, msg[-500:])
            if rc:
                check(title + " unchanged on rejection", snapshot(written) == before, msg[-500:])
            else:
                compare(title + " published", written, art, True)
                got = json.loads((written / META).read_bytes())
                check(title + " saved homepage", got.get("homepage") == homepage, got)
            if i == 0 and rc == 0:
                # A second version reuses the homepage and preserves extra fields.
                v = "0.9.0"
                older = f["release"](version=v)
                f["add_version"](c, v, older)
                f["write_tree"](art, c["artifacts"])
                extra = {"maintainers": [{"name": "Example"}], "yanked_versions": {version: "test"}}
                (written / META).write_text(json.dumps(dict(got, **extra)))
                rc, output = invoke([publish, "--module", "fx_a", "--version", v, "--url", older,
                                     "--artifact", art / older.split("/")[-1], "--registry", written])
                check("earlier version", rc == 0, output[-500:])
                compare("after insertion", written, art, True)
                inserted = json.loads((written / META).read_bytes())
                check("metadata preserved", inserted == dict(got, versions=[v, version], **extra), inserted)

                # Attempt a new version on malformed data. A refusal must not
                # even leave an empty version directory behind.
                bad = [
                    ("conflicting homepage", json.dumps(dict(got, homepage="https://github.com/other/fx_a"))),
                    ("invalid versions", json.dumps(dict(got, versions=[version, None]))),
                    ("missing versions", json.dumps({"homepage": HOME})),
                    ("existing build metadata", json.dumps(dict(got, versions=["1.0.0+meta"]))),
                    ("reversed list", json.dumps(dict(got, versions=[version, v]))),
                    ("duplicate versions field", json.dumps(got)[:-1] + ', "versions": []}'),
                    ("duplicate homepage field", json.dumps(got)[:-1] + ', "homepage": "' + HOME + '"}'),
                    ("empty file", ""),
                    ("malformed file", "{"),
                ]
                new_root = folder / "rejected"
                f["write_tree"](new_root, common)
                (new_root / META).parent.mkdir(parents=True)
                retry = [new_root if arg == written else arg for arg in args]
                for label, data in bad:
                    (new_root / META).write_text(data)
                    before = snapshot(new_root)
                    code, output = invoke(retry)
                    check(label + " refused", code == 1, output[-500:])
                    check(label + " unchanged", snapshot(new_root) == before, output[-500:])
    print(len(problems), "failure(s)")
    return int(bool(problems))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--python-only", action="store_true")
    options = parser.parse_args()
    sys.exit(main(options.root.resolve(), options.python_only))
