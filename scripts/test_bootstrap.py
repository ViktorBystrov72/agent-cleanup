"""Offline tests. Only the fixture wrapper runs as a child process."""

import hashlib
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "bootstrap", Path(__file__).with_name("bootstrap-rattle.py"))
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)


def archive(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, kind in entries:
            entry = tarfile.TarInfo(name)
            entry.type = kind
            entry.size = int(kind == tarfile.REGTYPE)
            tar.addfile(entry, io.BytesIO(b"x"))
    return buf.getvalue()


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        self.wrapper = self.root / "fixture.sh"
        self.wrapper.write_text("""#!/bin/sh
set -eu
test "$0" = "$(cd ../.. && pwd -P)/run"
test "$1" = "$PWD/main.rt"
test "$(cat "$1")" = "fixture source"
test -x ../../rattle
test -f ../../shim/shim.o
printf fixture > vectors
chmod 500 vectors
cat ../../answers
""")
        policy = Path(__file__).resolve().parents[1] / "rattle/policy.rt"
        digest = hashlib.sha256(policy.read_bytes()).hexdigest()
        self.answers = f"agent-cleanup/rattle/v1 {digest}\n".encode()
        for tier, count in [(b"emergency", 40), (b"low", 30), (b"watch", 30), (b"normal", 1)]:
            denied = tier + b" false\n"
            self.answers += (denied * 3 + tier + b" true\n" + denied * 28) * count
        self.assets = {}
        for name, data in [("LIBRARY", archive((n, tarfile.REGTYPE) for n in bootstrap.FILES)),
                           ("COMPILER", b"fixture compiler")]:
            repo, tag, asset, _ = getattr(bootstrap, name)
            digest = hashlib.sha256(data).hexdigest()
            self.replace(bootstrap, name, (repo, tag, asset, digest))
            self.assets[f"repos/{repo}/releases/assets/{asset}"] = data
            self.assets[f"repos/{repo}/releases/tags/{tag}"] = f"sha256:{digest}\n".encode()
        self.replace(tempfile, "tempdir", str(self.scratch))
        self.replace(bootstrap, "WRAPPER", self.wrapper)
        self.replace(bootstrap, "CLT", self.root)
        (self.root / "SDKs/MacOSX.sdk").mkdir(parents=True)
        self.config = self.root / ".config/agent-cleanup/config.json"
        self.config.parent.mkdir(parents=True)
        self.config.touch()
        self.replace(Path, "home", lambda: self.root)
        self.replace(bootstrap.platform, "system", lambda: "Darwin")
        self.replace(bootstrap.platform, "machine", lambda: "arm64")
        self.replace(bootstrap.platform, "mac_ver", lambda: ("26.0", "", ""))
        self.replace(os, "geteuid", lambda: 501)
        self.replace(bootstrap.shutil, "which", lambda tool: tool)
        self.replace(subprocess, "check_output", self.output)
        self.replace(subprocess, "run", self.run_command)
        env = patch.dict(os.environ, CI="")
        env.start()
        self.addCleanup(env.stop)
        self.translated = b"0"
        self.calls = []
        self.reject = False

    def replace(self, obj, name, value):
        change = patch.object(obj, name, value)
        change.start()
        self.addCleanup(change.stop)

    def output(self, cmd, **kwargs):
        if cmd[0] == "/usr/sbin/sysctl":
            return self.translated
        if cmd[:2] == ["go", "env"]:
            return b"arm64\ndarwin\narm64\n1\n"
        self.assertEqual(cmd[:4], ["gh", "api", "--hostname", "github.com"])
        self.calls.append("metadata")
        return self.assets[cmd[4]]

    def run_command(self, cmd, *, check, cwd=None, stdout=None):
        self.assertTrue(check)
        if cmd[0] == "gh":
            self.calls.append("download")
            stdout.write(self.assets[cmd[4]])
            return
        self.assertEqual(cwd, bootstrap.ROOT)
        self.assertEqual(cmd[:3], ["go", "run", "./cmd/agent-cleanup"])
        self.calls.append(cmd[3])
        if cmd[3:] == ["rattle-source"]:
            stdout.write(b"fixture source")
            kit = Path(stdout.name).parents[2]
            self.assertEqual(kit.stat().st_mode & 0o777, 0o700)
            (kit / "answers").write_bytes(self.answers)
            return
        self.assertEqual(cmd[3], "enable-rattle")
        self.assertEqual(len(cmd), 5)
        binary = Path(cmd[4])
        self.assertTrue(binary.is_absolute())
        self.assertEqual(binary.parents[1].name, "work")
        self.assertEqual(binary.name, "vectors")
        self.assertEqual(binary.read_bytes(), b"fixture")
        if self.reject:
            raise subprocess.CalledProcessError(1, cmd)

    def tearDown(self):
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_success(self):
        bootstrap.bootstrap()
        self.assertEqual(self.calls, ["rattle-source", "metadata", "download",
                                      "metadata", "download", "enable-rattle"])

    def test_preflight(self):
        for obj, name, value in [(bootstrap.platform, "system", lambda: "Linux"),
                                 (bootstrap.platform, "machine", lambda: "x86_64"),
                                 (bootstrap.platform, "mac_ver", lambda: ("15", "", "")),
                                 (bootstrap.shutil, "which", lambda tool: None),
                                 (os, "geteuid", lambda: 0), (self, "translated", b"1")]:
            with self.subTest(name=name), patch.object(obj, name, value):
                with self.assertRaises(bootstrap.BootstrapError):
                    bootstrap.bootstrap()
        with patch.dict(os.environ, CI="true"), self.assertRaises(bootstrap.BootstrapError):
            bootstrap.bootstrap()
        self.config.unlink()
        with self.assertRaisesRegex(bootstrap.BootstrapError, "init"):
            bootstrap.bootstrap()
        self.assertEqual(self.calls, [])

    def test_bad_metadata_or_bytes(self):
        for url in self.assets:
            with self.subTest(url=url), patch.dict(self.assets, {url: b"wrong"}):
                with self.assertRaisesRegex(bootstrap.BootstrapError, "mismatch"):
                    bootstrap.bootstrap()
                self.assertNotIn("enable-rattle", self.calls)

    def test_archive_rejected(self):
        member = ("shim/shim.o", tarfile.REGTYPE)
        for entries in [[], [member, member], [("../escape", tarfile.REGTYPE)],
                        [("/escape", tarfile.REGTYPE)], [("extra", tarfile.REGTYPE)],
                        [("shim/shim.o", tarfile.SYMTYPE)], [("shim/shim.o", tarfile.LNKTYPE)],
                        [("shim/shim.o", tarfile.FIFOTYPE)], [("../escape", tarfile.DIRTYPE)]]:
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as tmp:
                kit = Path(tmp)
                path = kit / "kit.tar.gz"
                path.write_bytes(archive(entries))
                with self.assertRaises(bootstrap.BootstrapError):
                    bootstrap.unpack(path, kit)
                self.assertFalse((self.scratch / "escape").exists())

    def test_wrapper_failure_or_invalid_binary(self):
        for command in ["exit 1", "rm vectors", "mv vectors other; ln -s other vectors"]:
            with self.subTest(command=command):
                self.wrapper.write_text("#!/bin/sh\ntouch vectors\nchmod 500 vectors\n"
                                        "cat ../../answers\n" + command + "\n")
                with self.assertRaises((bootstrap.BootstrapError, FileNotFoundError)):
                    bootstrap.bootstrap()
                self.assertNotIn("enable-rattle", self.calls)

    def test_invalid_decisions(self):
        good = self.answers
        self.assertEqual(len(good.splitlines()), 3233)
        stale = bytearray(good)
        stale[good.index(b"\n") - 1] ^= 1
        for self.answers in [stale, good.split(b"\n", 1)[1], good.replace(b"v1", b"v0", 1),
                             good[:-1], good + b"extra\n", good.replace(b"true", b"fals", 1)]:
            with self.assertRaises(bootstrap.BootstrapError):
                bootstrap.bootstrap()
            self.assertNotIn("enable-rattle", self.calls)

    def test_timeout(self):
        self.wrapper.write_text("#!/bin/sh\nexec sleep 30\n")
        with patch.object(bootstrap, "BUILD_TIMEOUT", 0.1):
            with self.assertRaisesRegex(bootstrap.BootstrapError, "timed out"):
                bootstrap.bootstrap()
        self.assertNotIn("enable-rattle", self.calls)

    def test_empty_source(self):
        with patch.object(subprocess, "run", return_value=None):
            with self.assertRaisesRegex(bootstrap.BootstrapError, "empty Rattle source"):
                bootstrap.bootstrap()
        self.assertEqual(self.calls, [])

    def test_cli_rejection(self):
        self.reject = True
        with self.assertRaises(subprocess.CalledProcessError):
            bootstrap.bootstrap()
        self.assertEqual(self.calls.count("enable-rattle"), 1)


if __name__ == "__main__":
    unittest.main()
