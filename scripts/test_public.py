"""Black-box tests for the publication gate. All inputs are synthetic."""

import gzip
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

CHECK = Path(__file__).with_name("check-public.py").resolve()
MARKER = "sensitive" + "Sample42"
SECRET = "gh" + "p_" + MARKER * 2


class PublicCheck(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env["CHECK_PUBLIC_DOMAINS"] = "restricted" + ".example"

    def gate(self, *paths, allowed=False):
        result = subprocess.run(
            [sys.executable, CHECK, *paths], cwd=self.root, env=self.env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.assertNotIn(MARKER, result.stdout)
        self.assertNotIn("Traceback", result.stdout)
        self.assertEqual(result.returncode, 0 if allowed else 1, result.stdout)
        self.assertIn("passed" if allowed else "failed", result.stdout)

    def test_staged_blob_instead_of_worktree(self):
        def git(*args):
            subprocess.run(["git", *args], cwd=self.root, env=self.env,
                           check=True, capture_output=True)
        git("init", "-q")
        path = self.root / "file with\nnewline"
        path.write_text(SECRET)
        git("add", "-f", "--", path.name)
        path.write_text("safe")
        self.gate()
        git("add", "-f", "--", path.name)
        path.write_text(SECRET)
        self.gate(allowed=True)
        self.gate(path)

    def test_private_bytes(self):
        path = self.root / "binary"
        for value in (
            SECRET, "password=" + MARKER, '"api_key": "' + MARKER + '"',
            "Authorization: Bearer " + MARKER, "https://user:" + MARKER + "@example.org",
            "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
            "/" + "Users/" + MARKER, "/" + "home/" + MARKER,
            "C:" + "\\Users\\" + MARKER, "thr_" + MARKER, "proj_" + MARKER,
            "host." + "internal", "host." + "corp.sample.org",
            "build." + "restricted" + ".example", "sk-" + MARKER * 2,
        ):
            with self.subTest(case=value[:3]):
                path.write_bytes(b"\xff\0" + value.encode() + b"\0")
                self.gate(path)

    def test_go_symbol_context(self):
        path = self.root / "program"
        for header in (b"\x7fELF", b"\xcf\xfa\xed\xfe"):
            for prefix in (b"type:.eq.", b"go:itab."):
                path.write_bytes(header + b"\0" + prefix + b"internal/abi.Test")
                self.gate(path, allowed=True)
                path.write_bytes(path.read_bytes() + b"\0host." + b"internal")
                self.gate(path)

    def test_private_names(self):
        for name in ("registry.sqlite-wal", "state.db", "reports/summary.md",
                     "report.json", "OpenSpec/plan.md", ".env.production",
                     "profile.yaml", ".config/hooks.json", "settings.json",
                     "debug.log.1", "notes." + "local.txt", "logs/current"):
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.root) as folder:
                path = Path(folder) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("ordinary content")
                self.gate(folder)

    def test_safe_examples(self):
        path = self.root / "config.go"
        path.write_text('thr_a thr_199 thr_last git.example.invalid host.internal.test '
                        'token=strings.Trim(value) token=$TOKEN password=<placeholder> '
                        'registry.db .env logs/ config.json')
        self.gate(path, allowed=True)
        self.gate(CHECK, Path(__file__).resolve(), allowed=True)

    def test_archives(self):
        path = self.root / "release.zip"
        for name, content, allowed in (
            ("bin/tool", b"safe", True),
            ("bin/tool", gzip.compress(SECRET.encode()), False),
            ("logs/" + MARKER, b"safe", False),
            ("../escape", b"safe", False),
        ):
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(name, content)
            self.gate(path, allowed=allowed)
        path = self.root / "release.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            info = tarfile.TarInfo("tool")
            info.size = len(SECRET)
            archive.addfile(info, io.BytesIO(SECRET.encode()))
        self.gate(path)

    def test_fail_closed(self):
        path = self.root / (MARKER + ".zip")
        self.gate(path)
        path.write_bytes(b"broken")
        self.gate(path)
        link = self.root / "link"
        link.symlink_to(path)
        self.gate(link)


if __name__ == "__main__":
    unittest.main()
