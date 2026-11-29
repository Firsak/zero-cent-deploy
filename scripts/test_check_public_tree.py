"""Tests for scripts/check-public-tree.py (personal identifiers)."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "check_public_tree", Path(__file__).with_name("check-public-tree.py")
)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class PersonalIdentifiers(unittest.TestCase):
    def hits_for(self, text: str, prose: bool = True) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.txt"
            path.write_text(text, encoding="utf-8")
            return checker.hits(str(path), prose)

    def test_personal_strings_are_found_even_without_prose_checks(self):
        samples = [
            "domain = \"blog." + "firsov" + "dev.com\"",
            "git@github-" + "firsak:owner/repo.git",
            "name = \"assume-" + "exposed\"",
            "repo@1450" + "214372",
        ]
        for sample in samples:
            for prose in (True, False):
                found = self.hits_for(sample, prose)
                self.assertTrue(any("made-up" in hit for hit in found), (sample, found))

    def test_neutral_examples_pass(self):
        text = "domain = \"blog.example.com\"\ngit@github.com:owner/my-blog.git\n"
        self.assertEqual(self.hits_for(text), [])


if __name__ == "__main__":
    unittest.main()
