"""Who may change yanks. All trees and authors here are synthetic."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import droplet_check as dc  # noqa: E402


META = "modules/sample/metadata.json"
KEEPER = {"login": "caretaker", "id": 34}
YANK = {"1": "withdrawn"}
MISSING = object()


def tree(yanks=MISSING, versions=("1", "2")):
    data = {"versions": versions, "maintainers": [{"github": "caretaker", "github_user_id": 34}]}
    if yanks is not MISSING:
        data["yanked_versions"] = yanks
    return {META: json.dumps(data).encode(), dc.CATALOG: b'{"modules":{"sample":{"repo":"creator/sample"}}}'}


def review(main, head, *, base=None, owner=False, author=KEEPER):
    base = main if base is None else base
    changed = sorted(p for p in base.keys() | head.keys() if base.get(p) != head.get(p))
    problems, notes, _ = dc.published(main, head, base, changed, author, owner)
    files, info = dc.merge_data(main, head, base, changed, owner)
    return files, info, problems, notes


class YankOwner(unittest.TestCase):
    def denied(self, main, head, **kwargs):
        _, info, _, notes = review(main, head, **kwargs)
        self.assertEqual(len(info["problems"]), 1, info)
        problem = info["problems"][0]
        for part in ("yanked_versions", META, "registry owner", "Open an issue", "privately"):
            self.assertIn(part, problem)
        self.assertFalse(any("It yanks" in n for n in notes))

    def test_only_the_registry_owner_can_change_yanks(self):
        for before, after in ((MISSING, YANK), ({}, YANK), (YANK, {"1": "replacement"}),
                              (YANK, {}), (YANK, MISSING), (YANK, {"2": "replacement"})):
            with self.subTest(before=before, after=after):
                main, head = tree(before), tree(after)
                self.denied(main, head)
                files, info, problems, notes = review(main, head, owner=True)
                self.assertEqual(files, head)
                self.assertEqual((info["problems"], problems), ([], []))
                self.assertEqual(len(notes), 1)

    def test_maintainer_and_repository_owner_both_need_an_issue(self):
        for author in (KEEPER, {"login": "creator", "id": 92}):
            _, info, problems, notes = review(tree({}), tree(YANK), author=author)
            self.assertEqual((problems, notes), ([], []))  # only merge_data reports the problem
            self.assertEqual(len(info["problems"]), 1)
            self.assertIn("Open an issue", info["problems"][0])
        self.denied(tree(), tree(YANK), author={"login": "other", "id": 27})

    def test_new_and_deleted_modules(self):
        main = {dc.CATALOG: b'{"modules":{}}'}
        self.denied(main, tree(YANK))
        self.denied(tree(YANK), main)
        self.denied(tree(YANK), main, base=tree({}))
        for head in (tree({}), tree()):
            self.assertEqual(review(main, head)[1]["problems"], [])

    def test_adding_a_version_or_reordering_keys_does_not_change_a_yank(self):
        for before, after in (({}, MISSING), (MISSING, {}), (YANK, YANK),
                              ({"1": "a", "2": "b"}, {"2": "b", "1": "a"})):
            for owner in (False, True):
                with self.subTest(before=before, after=after, owner=owner):
                    main, head = tree(before), tree(after, ("1", "2", "3"))
                    files, info, problems, notes = review(main, head, owner=owner)
                    self.assertEqual(files, head)
                    self.assertEqual(info["changed"], {"sample": ["3"]})
                    self.assertEqual((info["problems"], problems, notes), ([], [], []))

    def test_conflict_compares_individual_entries_to_base_and_main(self):
        base = tree({"1": "old", "2": "old"})
        main = tree({"1": "new", "2": "new"})
        for current in ({"1": "new", "2": "old"}, {"1": "old", "2": "old"}, {"1": "new", "2": "new"}):
            _, info, problems, notes = review(main, tree(current, ("1", "2", "3")), base=base)
            self.assertEqual(info["conflicts"], [META])
            self.assertEqual((info["problems"], problems, notes), ([], [], []))
        self.denied(main, tree({"1": "new", "2": "other"}), base=base)
        self.denied(main, tree({"2": "old"}), base=base)
        # A yank added or removed on main alone cannot block an unrelated version addition.
        for was, now in ((YANK, {}), ({}, YANK)):
            _, info, problems, notes = review(tree(now), tree(was, ("1", "2", "3")), base=tree(was))
            self.assertEqual((info["problems"], problems, notes), ([], [], []))
        # Nor can yanks in a form the validator refuses, whether main or the base has them.
        for was, now in (([], {}), ({}, [])):
            for current in (was, now):
                with self.subTest(was=was, now=now, current=current):
                    _, info, problems, notes = review(tree(now), tree(current, ("1", "2", "3")), base=tree(was))
                    self.assertEqual((info["problems"], problems, notes), ([], [], []))

    def test_malformed_yanks_cannot_hide_a_change(self):
        for bad in ([], None, "reason", {"1": None}, {"1": []}):
            self.denied(tree(), tree(bad))
        self.denied(tree({"1": None}), tree())
        for raw in (b"{", b"[]", b"null"):
            for main in (tree(YANK), tree()):
                with self.subTest(raw=raw, main=main):
                    _, info, _, _ = review(main, {**main, META: raw})
                    self.assertEqual(len(info["problems"]), 1)
                    self.assertIn("It is not possible to check `yanked_versions` in", info["problems"][0])

    def test_repeated_keys_have_the_same_effect_as_in_the_validator(self):
        # Json::get and tools/ci/compat.py both take the last occurrence.
        for raw in (b'{"yanked_versions":{"1":"withdrawn"},"yanked_versions":{}}',
                    b'{"yanked_versions":{"1":"withdrawn","1":"other"}}'):
            head = tree(YANK)
            head[META] = raw
            self.denied(tree(YANK), head)

    def test_leave_other_files_alone(self):
        main = tree(YANK)
        path = "modules/sample/3/metadata.json"
        head = {**main, path: b'{"yanked_versions":{"3":"unrelated"}}'}
        files, info, problems, notes = review(main, head)
        self.assertEqual(files, head)
        self.assertEqual((info["problems"], problems, notes), ([], [], []))


if __name__ == "__main__":
    unittest.main()
