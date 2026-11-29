"""Tests for scripts/export-public-tree.py, on a temporary git repository.

Every run gets its own HOME and a PATH with only git and a fake secret scanner, so the user's git
configuration, a real gitleaks or docker never take part.
"""

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
EXPORT = SCRIPTS / "export-public-tree.py"
_spec = importlib.util.spec_from_file_location("check_public_tree", SCRIPTS / "check-public-tree.py")
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

# Private paths come from the shared definition, so this file does not spell them out.
PRIVATE_DIR = next(p for p in checker.PRIVATE if p.endswith("/") and p not in checker.ANY_DEPTH)
PRIVATE_FILE = next(p for p in checker.PRIVATE if not p.endswith("/"))
# Names that are private in every directory, written in pieces so that this file does not name
# a private path in one piece; the tests below then fail when the shared definition loses one.
NESTED_PRIVATE = ("CLAUDE" ".md", "." "claude/", "AGENTS" ".md", "." "omc/", "." "omc-workspace")
CYRILLIC_WORD = chr(0x43F) + chr(0x440)
GITLEAKS_IMAGE = re.search(
    r"^GITLEAKS_IMAGE=(\S+)$", (SCRIPTS / "check.sh").read_text(), re.MULTILINE
).group(1)


class ExportPublicTree(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        os.symlink(shutil.which("git"), self.bin / "git")
        self.log = self.root / "scanner.log"
        self.env = {
            "PATH": str(self.bin),
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "SCANNER_LOG": str(self.log),
        }
        self.fake_scanner("gitleaks")
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test Author")
        self.git("config", "user.email", "author@example.com")
        self.write("README.md", "Hello\n")
        self.write("bin/tool", "#!/bin/sh\n", mode=0o755)
        self.write(PRIVATE_DIR + "notes.txt", "internal\n")
        self.write(PRIVATE_FILE, "internal\n")

    def git(self, *args, cwd=None):
        return subprocess.run(
            ["git", *args], cwd=cwd or self.repo, env=self.env, check=True,
            capture_output=True, text=True,
        ).stdout

    def write(self, name, text, mode=0o644):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        path.chmod(mode)

    def fake_scanner(self, name, exit_code=0):
        """A stand-in for gitleaks or docker that logs its arguments and exits with `exit_code`."""
        script = self.bin / name
        script.write_text(f'#!/bin/sh\necho "{name} $PWD $*" >> "$SCANNER_LOG"\nexit {exit_code}\n')
        script.chmod(0o755)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "work")

    def run_script(self, *args):
        return subprocess.run(
            [sys.executable, str(EXPORT), *args],
            cwd=self.repo, env=self.env, capture_output=True, text=True,
        )

    def export(self, *extra, out=None):
        out = out or self.root / "out"
        return self.run_script("--out", str(out), *extra), out

    def committed(self, out):
        return set(self.git("ls-files", cwd=out).splitlines())

    def test_private_files_excluded_and_modes_kept(self):
        self.commit()
        result, out = self.export("--message", "First")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(p.name for p in out.iterdir() if p.name != ".git"), ["README.md", "bin"])
        self.assertTrue(os.access(out / "bin" / "tool", os.X_OK))
        self.assertFalse(os.access(out / "README.md", os.X_OK))
        log = self.git("log", "--format=%an <%ae>|%cn|%s", cwd=out).splitlines()
        self.assertEqual(log, ["Test Author <author@example.com>|Test Author|First"])
        self.assertEqual(self.git("remote", cwd=out).strip(), "")
        self.assertEqual(self.log.read_text(), f"gitleaks {out} dir . --redact --no-banner\n")
        self.assertIn("files: 2", result.stdout)

    def test_uncommitted_file_is_not_exported(self):
        self.commit()
        self.write("draft.txt", "not committed\n")
        result, out = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((out / "draft.txt").exists())

    def test_nested_private_names_are_not_exported(self):
        for entry in NESTED_PRIVATE:
            self.write("sub/" + entry + ("x.txt" if entry.endswith("/") else ""), "internal\n")
        self.write("sub/" + PRIVATE_FILE + ".txt", "only the name starts like a private one\n")
        self.write("sub/keep.txt", "public\n")
        self.commit()
        result, out = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.committed(out),
            {"README.md", "bin/tool", "sub/keep.txt", "sub/" + PRIVATE_FILE + ".txt"},
        )

    def test_is_private_compares_whole_path_components(self):
        for entry in NESTED_PRIVATE:
            name = entry.rstrip("/")
            self.assertTrue(checker.is_private(f"a/b/{name}"), entry)
            self.assertTrue(checker.is_private(f"a/b/{name}/x"), entry)
            self.assertFalse(checker.is_private(f"a/{name}.txt"), entry)
            self.assertFalse(checker.is_private(f"a/x{name}"), entry)
        self.assertTrue(checker.is_private(PRIVATE_DIR + "x"))
        self.assertTrue(checker.is_private(PRIVATE_DIR.rstrip("/")))
        self.assertFalse(checker.is_private("sub/" + PRIVATE_DIR + "x"))  # private at the root only

    def test_git_attributes_have_no_effect(self):
        self.write(".gitattributes", "subst.txt export-subst\nignored.txt export-ignore\n")
        self.write("subst.txt", "commit $Format:%H$ by $Format:%ae$\n")
        self.write("ignored.txt", "kept\n")
        self.write("info.txt", "commit $Format:%H$\n")
        self.write("ident.txt", "$Id$\n")
        self.write("filtered.txt", "original\n")
        (self.repo / ".git" / "info").mkdir(exist_ok=True)
        (self.repo / ".git" / "info" / "attributes").write_text(
            "info.txt export-subst\nident.txt ident\nfiltered.txt filter=mark\n"
        )
        self.git("config", "filter.mark.smudge", "echo SMUDGED")
        self.commit()
        result, out = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("subst.txt", "ignored.txt", "info.txt", "ident.txt", "filtered.txt"):
            self.assertEqual((out / name).read_bytes(), (self.repo / name).read_bytes(), name)
        self.assertIn("ignored.txt", self.committed(out))

    def test_tracked_file_matched_by_ignore_rules_is_committed(self):
        self.write(".gitignore", "*.log\n")
        self.write("keep.log", "tracked although the exported .gitignore matches it\n")
        self.write("global.txt", "tracked although the global excludes match it\n")
        self.git("add", "-f", "keep.log")
        self.commit()
        (self.home / "excludes").write_text("global.txt\n")
        (self.home / ".gitconfig").write_text(f"[core]\n\texcludesFile = {self.home / 'excludes'}\n")
        (self.home / ".config" / "git").mkdir(parents=True)
        (self.home / ".config" / "git" / "ignore").write_text("global.txt\n")
        result, out = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.committed(out), {".gitignore", "README.md", "bin/tool", "global.txt", "keep.log"}
        )

    def test_symlink_inside_public_tree_is_kept(self):
        os.symlink("README.md", self.repo / "link")
        self.commit()
        result, out = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(os.readlink(out / "link"), "README.md")

    def test_symlink_to_private_file_is_refused(self):
        os.symlink(PRIVATE_DIR + "notes.txt", self.repo / "link")
        self.commit()
        result, _ = self.export()
        self.assertEqual(result.returncode, 1)
        self.assertIn("private", result.stderr)

    def test_symlink_outside_tree_is_refused(self):
        os.symlink("../outside", self.repo / "link")
        self.commit()
        result, _ = self.export()
        self.assertEqual(result.returncode, 1)
        self.assertIn("outside", result.stderr)

    def test_symlink_escaping_by_realpath_is_refused(self):
        # By its text `escape` points to `deep`; the kernel follows `up` to `deep` first, so
        # the three `..` then leave the tree.
        self.write("deep/a/b/f.txt", "x\n")
        os.symlink("../..", self.repo / "deep/a/b/up")
        os.symlink("deep/a/b/up/../../..", self.repo / "escape")
        self.commit()
        expected = "symlink escape -> deep/a/b/up/../../.. points outside the public tree (by realpath)"
        result, out = self.export()
        self.assertEqual(result.returncode, 1)
        self.assertIn(expected, result.stderr)
        self.assertFalse((out / ".git").exists())
        result = self.run_script("--check-only")
        self.assertEqual(result.returncode, 1)
        self.assertIn(expected, result.stderr)

    def test_submodule_is_refused(self):
        self.commit()
        head = self.git("rev-parse", "HEAD").strip()
        self.git("update-index", "--add", "--cacheinfo", f"160000,{head},vendor/lib")
        self.git("commit", "-q", "-m", "submodule")
        result, _ = self.export()
        self.assertEqual(result.returncode, 1)
        self.assertIn("vendor/lib is a submodule", result.stderr)
        result = self.run_script("--check-only")
        self.assertEqual(result.returncode, 1)
        self.assertIn("vendor/lib is a submodule", result.stderr)

    def test_non_empty_out_is_refused(self):
        self.commit()
        out = self.root / "full"
        out.mkdir()
        (out / "keep").write_text("x")
        result, _ = self.export(out=out)
        self.assertEqual(result.returncode, 1)
        self.assertIn("not an empty directory", result.stderr)
        self.assertEqual([p.name for p in out.iterdir()], ["keep"])

    def test_out_inside_repo_is_refused(self):
        self.commit()
        result, _ = self.export(out=self.repo / "export")
        self.assertEqual(result.returncode, 1)
        self.assertIn("inside the repository", result.stderr)

    def test_cyrillic_file_fails_and_dir_is_left(self):
        self.write("note.txt", CYRILLIC_WORD + "\n")
        self.commit()
        result, out = self.export()
        self.assertEqual(result.returncode, 1)
        self.assertIn("Cyrillic", result.stderr)
        self.assertTrue((out / "note.txt").exists())
        self.assertFalse((out / ".git").exists())

    def test_mention_of_private_path_fails(self):
        for number, entry in enumerate(checker.PRIVATE):
            self.write(f"doc{number}.md", "see sub/" + entry + "\n")
        self.commit()
        result, _ = self.export()
        self.assertEqual(result.returncode, 1)
        for number in range(len(checker.PRIVATE)):
            self.assertIn(f"doc{number}.md:1: mentions a private path", result.stderr)

    def test_private_key_fails(self):
        self.write("key.pem", "-----BEGIN " + "PRIVATE KEY-----\nabc\n")
        self.commit()
        result, _ = self.export()
        self.assertEqual(result.returncode, 1)
        self.assertIn("possible secret", result.stderr)

    def test_commit_message_is_scanned(self):
        self.commit()
        messages = {
            "Cyrillic text": "Release " + CYRILLIC_WORD,
            "(decision id)": "Release as decided in " + "U" + "17",
            "mentions a private path": "Release without " + PRIVATE_DIR,
        }
        for number, (problem, message) in enumerate(messages.items()):
            result, out = self.export("--message", message, out=self.root / f"out{number}")
            self.assertEqual(result.returncode, 1, message)
            self.assertIn("commit message:1:", result.stderr)
            self.assertIn(problem, result.stderr)
            self.assertFalse((out / ".git").exists())
            result = self.run_script("--check-only", "--message", message)
            self.assertEqual(result.returncode, 1, message)
            self.assertIn(problem, result.stderr)

    def test_author_override(self):
        self.commit()
        result, out = self.export("--author", "Other Name <other@example.com>")
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.git("log", "--format=%an <%ae>|%cn <%ce>", cwd=out).strip()
        self.assertEqual(log, "Other Name <other@example.com>|Other Name <other@example.com>")
        result, _ = self.export("--author", "no email", out=self.root / "out2")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Name <email>", result.stderr)

    def test_export_refused_without_gitleaks(self):
        (self.bin / "gitleaks").unlink()
        self.commit()
        result, out = self.export()
        self.assertEqual(result.returncode, 1)
        self.assertIn("gitleaks did not run (neither gitleaks nor docker is installed)", result.stderr)
        self.assertFalse((out / ".git").exists())

    def test_allow_no_gitleaks_exports_with_warning(self):
        (self.bin / "gitleaks").unlink()
        self.commit()
        result, out = self.export("--allow-no-gitleaks")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("WARNING: gitleaks did NOT run", result.stderr)
        self.assertIn("WARNING: exported WITHOUT gitleaks", result.stderr)
        self.assertTrue((out / ".git").exists())

    def test_gitleaks_finding_blocks_export_even_when_allowed_to_skip(self):
        self.fake_scanner("gitleaks", exit_code=1)
        self.commit()
        for number, extra in enumerate([(), ("--allow-no-gitleaks",)]):
            result, out = self.export(*extra, out=self.root / f"out{number}")
            self.assertEqual(result.returncode, 1)
            self.assertIn("gitleaks found secrets or failed (exit 1)", result.stderr)
            self.assertFalse((out / ".git").exists())

    def test_docker_runs_the_pinned_image_without_a_local_gitleaks(self):
        (self.bin / "gitleaks").unlink()
        self.fake_scanner("docker")
        self.write(".gitleaks.toml", 'title = "test"\n')
        self.commit()
        result, out = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.log.read_text(),
            f"docker {out} run --rm --network=none -v {out}:/tree:ro -w /tree {GITLEAKS_IMAGE} "
            "dir . --config .gitleaks.toml --redact --no-banner\n",
        )

    def test_docker_that_cannot_start_counts_as_no_gitleaks(self):
        (self.bin / "gitleaks").unlink()
        self.fake_scanner("docker", exit_code=125)
        self.commit()
        result, out = self.export()
        self.assertEqual(result.returncode, 1)
        self.assertIn("gitleaks did not run (docker could not run the gitleaks image", result.stderr)
        self.assertFalse((out / ".git").exists())
        result, out = self.export("--allow-no-gitleaks", out=self.root / "out2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("WARNING: gitleaks did NOT run", result.stderr)

    def test_check_only_checks_the_working_tree(self):
        self.write(".gitignore", "*.tmp\n")
        self.commit()
        result = self.run_script("--check-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("3 public files of the working tree pass every export check", result.stdout)
        self.assertFalse(self.log.exists())  # gitleaks is left to the gates that already run it
        self.write("README.md", "Hello " + CYRILLIC_WORD + "\n")  # uncommitted change
        self.write("new.md", "see " + PRIVATE_DIR + "x\n")  # untracked
        self.write("junk.tmp", CYRILLIC_WORD + "\n")  # ignored: never exported
        self.write(PRIVATE_DIR + "more.txt", CYRILLIC_WORD + "\n")  # private
        result = self.run_script("--check-only")
        self.assertEqual(result.returncode, 1)
        self.assertIn("README.md:1: Cyrillic text", result.stderr)
        self.assertIn("new.md:1: mentions a private path", result.stderr)
        self.assertNotIn("junk.tmp", result.stderr)
        self.assertNotIn("more.txt", result.stderr)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["bin", "home", "repo"])

    def test_check_only_takes_no_export_options(self):
        result = self.run_script("--check-only", "--ref", "HEAD")
        self.assertEqual(result.returncode, 2)


class CheckPublicTreeCli(unittest.TestCase):
    """The command line of scripts/check-public-tree.py, which the export runs with --root."""

    def run_checker(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPTS / "check-public-tree.py"), *args],
            capture_output=True, text=True,
        )

    def test_missing_root_is_a_clean_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_checker("--root", str(Path(tmp) / "missing"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("not a directory", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_root_walks_the_directory_or_checks_the_given_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "clean.md").write_text("plain words\n")
            (Path(tmp) / "bad.md").write_text("as decided in " + "U" + "17\n")
            walked = self.run_checker("--root", tmp)
            given = self.run_checker("clean.md", "--root", tmp)
        self.assertEqual(walked.returncode, 1)
        self.assertIn("bad.md:1: U" + "17 (decision id)", walked.stdout)
        self.assertEqual(given.returncode, 0, given.stdout + given.stderr)


if __name__ == "__main__":
    unittest.main()
