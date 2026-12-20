"""Exercise both bootstrap paths with synthetic profiles and no downloads."""

import errno
import hashlib
import io
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import silicon_bootstrap as b

IMAGE = struct.pack("<8I", 0xfeedfacf, 0x0100000c, 0, 2, 1, 8, 0, 0) + b"fixture!"
DIGEST = hashlib.sha256(IMAGE).hexdigest()


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.scratch = self.root / "build"
        self.scratch.mkdir()
        self.project = self.root / "trusted project"
        self.project.mkdir()
        self.config = self.root / ".config/agent-cleanup/config.json"
        self.config.parent.mkdir(parents=True)
        self.config.touch()
        self.mock(tempfile, "tempdir", self.scratch.as_posix())
        self.mock(Path, "home", lambda: self.root)
        self.mock(b.platform, "mac_ver", lambda: ("26.0", "", ""))
        self.mock(b.platform, "system", lambda: "Darwin")
        self.mock(b.platform, "machine", lambda: "arm64")
        self.mock(os, "geteuid", lambda: 501)
        self.mock(b.shutil, "which", lambda name: "/bin/" + name)
        self.mock(b.shutil, "disk_usage", lambda path: type("Disk", (), {"free": 3 << 30}))
        self.dev = self.root / "Contents/Developer"
        self.dev.mkdir(parents=True)
        self.mock(b, "run", self.fake_run)
        self.mock(b.silicon_source, "fetch", self.fetch)
        self.mock(b.silicon_source, "validate_local", self.validate_local)
        env = patch.dict(os.environ, {"HOME": str(self.root), "SAMPLE_KEY": "never-pass",
                                     "MAKEFLAGS": "unsafe", "RATTLE_ARCHIVE": "unexpected"},
                         clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.mock(sys, "stdout", io.StringIO())
        self.calls = []
        self.answers = b.expected_answers()
        self.policy = (b.ROOT / "rattle/policy.rt").read_bytes()
        self.results = {"Rosetta check": b"0", "developer tools": bytes(self.dev),
                        "Go preflight": b"arm64 darwin arm64 1",
                        "Rust " + b.NIGHTLY: b"rustc 1.99-nightly\nhost: aarch64-apple-darwin\n",
                        "rattle-source": self.policy + b"\nfn main() {}\n",
                        "policy check": self.answers,
                        "enable-rattle": b.MATCH, "check-rattle": b.MATCH}
        self.failure = None

    def mock(self, obj, name, value):
        change = patch.object(obj, name, value)
        change.start()
        self.addCleanup(change.stop)

    def tearDown(self):
        self.assertEqual(list(self.scratch.iterdir()), [])
        self.assertTrue(self.config.is_file())
        self.assertTrue(self.project.is_dir())

    def step(self, name):
        self.calls.append(name)
        if name == self.failure:
            raise OSError(errno.ENOSPC, "storage unavailable")

    def fetch(self, dest):
        self.assertEqual(dest.stat().st_mode & 0o777, 0o700)
        (dest / "partial").touch()
        self.step("fetch")

    def validate_local(self, root):
        self.step("inspect")
        if "RATTLE_SILICON" in os.environ:
            if root != self.project:
                raise b.silicon_source.SourceError("bad project")
        return root

    def fake_run(self, stage, args, cwd, env, **options):
        for key in ("SAMPLE_KEY", "RATTLE_ARCHIVE", "MAKEFLAGS"):
            self.assertNotIn(key, env)
        if stage == "Rattle Silicon build":
            self.assertEqual(args, ["/usr/bin/make", "bootstrap"])
            (cwd / "target").mkdir()
        if stage == "Go build" and "RATTLE_SILICON" in os.environ:
            self.assertEqual(args[:len(b.OFFLINE)], b.OFFLINE)
            self.assertEqual(env["GOPROXY"], "off")
        if stage == "policy build":
            self.assertEqual(args[0], b.SANDBOX)
            self.assertIn(b.BUILD_PROFILE, args)
            self.assertIn("DEVELOPER=" + str(self.dev.parent), args)
            self.assertEqual(env, b.environment(cwd, cwd))
            self.assertEqual((cwd / "main.rt").read_bytes(), self.results["rattle-source"])
            exe = cwd / "vectors"
            exe.write_bytes(IMAGE)
            exe.chmod(0o700)
        if stage == "policy check":
            self.assertEqual(args[0], b.SANDBOX)
            self.assertIn(b.RUN_PROFILE, args)
            self.assertEqual(env, {})
            self.assertEqual(args[-1].read_bytes(), IMAGE)
            self.assertEqual(args[-1].stat().st_mode & 0o777, 0o500)
        if stage in ("enable-rattle", "check-rattle"):
            self.assertEqual(args[-2:], ["--sha256", DIGEST])
            self.assertEqual(env["AGENT_CLEANUP_RATTLE_WORK"], str(cwd))
            if stage == "enable-rattle":
                self.assertTrue(args[2].is_absolute())
                self.assertEqual(args[2].read_bytes(), IMAGE)
        self.step(stage)
        return self.results.get(stage, b"")

    def test_source_build_and_confirmation(self):
        b.bootstrap()
        self.assertLess(self.calls.index("fetch"), self.calls.index("Rattle Silicon build"))
        self.assertEqual(self.calls[-4:], ["policy build", "policy check",
                                          "enable-rattle", "check-rattle"])

    def test_local_reuse_and_no_fallback(self):
        os.environ["RATTLE_SILICON"] = str(self.project)
        for _ in range(2):
            b.bootstrap()
        for value in ("", "elsewhere"):
            os.environ["RATTLE_SILICON"] = value
            with self.assertRaises(b.silicon_source.SourceError):
                b.bootstrap()
        self.assertEqual(self.calls.count("enable-rattle"), 2)
        for step in ("fetch", "Rattle Silicon build", "Cargo", "Rust " + b.NIGHTLY):
            self.assertNotIn(step, self.calls)

    def test_preflight_before_download(self):
        for key, result in (("Rosetta check", b"1"), ("Go preflight", b"arm64 darwin amd64 0"),
                            ("Rust " + b.NIGHTLY, b"host: x86_64-apple-darwin")):
            with self.subTest(key=key), patch.dict(self.results, {key: result}), \
                    self.assertRaises(b.BootstrapError):
                b.bootstrap()
        for obj, name, fn in ((b.platform, "system", lambda: "Linux"),
                              (b.platform, "machine", lambda: "x86_64"),
                              (b.platform, "mac_ver", lambda: ("15.6", "", "")),
                              (os, "geteuid", lambda: 0),
                              (b.shutil, "which", lambda tool: None if tool == "rustup" else tool),
                              (b.shutil, "disk_usage", lambda path: type("Disk", (), {"free": 1}))):
            with self.subTest(name=name), patch.object(obj, name, fn), \
                    self.assertRaises(b.BootstrapError):
                b.bootstrap()
        with patch.dict(os.environ, CI="1"), self.assertRaises(b.BootstrapError):
            b.bootstrap()
        self.config.unlink()
        with self.assertRaisesRegex(b.BootstrapError, "init"):
            b.bootstrap()
        self.config.touch()
        self.assertNotIn("fetch", self.calls)

    def test_failed_stages_leave_no_artifacts(self):
        for stage in ("sandbox preflight", "fetch", "Rattle Silicon build", "Go build",
                      "policy build", "policy check"):
            with self.subTest(stage=stage):
                self.failure = stage
                with self.assertRaises(OSError):
                    b.bootstrap()
                self.assertNotIn("enable-rattle", self.calls)
                self.assertEqual(list(self.scratch.iterdir()), [])

    def test_exact_header_and_every_answer(self):
        header, body = self.answers.split(b"\n", 1)
        self.assertEqual(len(body.splitlines()), 3232)
        stale = bytearray(self.answers)
        stale[len(header) - 1] ^= 1
        for data in (body, stale, self.answers.replace(b"v1", b"v0", 1),
                     self.answers[:-1], self.answers + b"extra\n",
                     self.answers.replace(b"true", b"fals", 1)):
            self.results["policy check"] = data
            with self.assertRaises(b.BootstrapError):
                b.bootstrap()
        self.results["rattle-source"] = b""
        with self.assertRaises(b.BootstrapError):
            b.bootstrap()
        self.assertNotIn("enable-rattle", self.calls)

    def test_unconfirmed_activation_is_an_error(self):
        for stage in ("enable-rattle", "check-rattle"):
            for data in (b"", b"Rattle not configured\n", b.MATCH + b"extra"):
                with patch.dict(self.results, {stage: data}), \
                        self.assertRaisesRegex(b.BootstrapError, "unconfirmed"):
                    b.bootstrap()
            self.failure = stage
            with self.assertRaisesRegex(b.BootstrapError, "unconfirmed"):
                b.bootstrap()
            self.failure = None

    def test_private_snapshot_rejects_invalid_output(self):
        path = self.root / "binary"
        dest = self.root / "copy"
        for data in (b"", b"x" * 32, b"#! /bin/sh\n"):
            path.write_bytes(data)
            path.chmod(0o700)
            with self.assertRaises(b.BootstrapError):
                b.snapshot(path, dest)
        path.write_bytes(IMAGE)
        link = self.root / "alias"
        link.symlink_to(path)
        with self.assertRaises(OSError):
            b.snapshot(link, dest)
        self.assertFalse(dest.exists())


class ProcessTests(unittest.TestCase):
    def test_interrupt_during_process_setup(self):
        # Raise a real signal before Popen returns or at the first registration.
        code = """
import os, signal, sys
sys.path.insert(0, sys.argv[1])
import silicon_bootstrap as m
point, sig = sys.argv[2], int(sys.argv[3])
signal.signal(sig, m.interrupt)
popen = m.subprocess.Popen
ids = []
def start(*args, **kwargs):
    child = popen(*args, **kwargs)
    ids.append(child.pid)
    if point == "start":
        os.kill(os.getpid(), sig)
    return child
def register(*args):
    os.kill(os.getpid(), sig)
m.subprocess.Popen = start
m.selectors.DefaultSelector.register = register
try:
    m.run("probe", [sys.executable, "-c", "import time; time.sleep(15)"], sys.argv[1], {})
except m.BootstrapError as error:
    if str(error) != "interrupted" or len(ids) != 1:
        sys.exit(2)
    try:
        os.killpg(ids[0], 0)
    except ProcessLookupError:
        sys.exit(0)
    os.killpg(ids[0], signal.SIGKILL)
sys.exit(1)
"""
        for point in ("start", "register"):
            for sig in (signal.SIGINT, signal.SIGTERM):
                with self.subTest(point=point, sig=sig):
                    result = subprocess.run([sys.executable, "-B", "-c", code, SCRIPTS,
                                             point, str(int(sig))], timeout=8)
                    self.assertEqual(result.returncode, 0)

    def test_timeout_allows_cleanup_and_stops_stubborn_children(self):
        with tempfile.TemporaryDirectory() as temp:
            for ignore in (False, True):
                code = """
import os, pathlib, signal, sys, time
def stop(sig, frame):
    pathlib.Path('stopped').touch()
    sys.exit(0)
signal.signal(signal.SIGTERM, signal.SIG_IGN if int(sys.argv[1]) else stop)
pathlib.Path('pid').write_text(str(os.getpid()))
time.sleep(20)
"""
                with self.subTest(ignore=ignore), self.assertRaisesRegex(b.BootstrapError, "timed out"):
                    b.run("fixture", [sys.executable, "-c", code, str(int(ignore))], temp, {}, timeout=1)
                with self.assertRaises(ProcessLookupError):
                    os.killpg(int((Path(temp) / "pid").read_text()), 0)
                self.assertEqual((Path(temp) / "stopped").exists(), not ignore)
                (Path(temp) / "stopped").unlink(missing_ok=True)

    def test_limits_and_errors(self):
        for code, reason in (("import time; time.sleep(20)", "timed out"),
                             ("import os,time; os.close(1); os.close(2); time.sleep(20)", "timed out"),
                             ("print('long output')", "limit"),
                             ("import sys; sys.stderr.write('x')", "stderr"),
                             ("raise SystemExit(1)", "failed")):
            with self.subTest(code=code), self.assertRaisesRegex(b.BootstrapError, reason):
                b.run("fixture", [sys.executable, "-c", code], SCRIPTS, {},
                      timeout=0.5 if reason == "timed out" else 5, limit=4, quiet=True)

    def test_signal_tears_down_process_group_and_scratch(self):
        # Limit signals to the fixture interpreter and its private children.
        code = """
import os, signal, sys
sys.path.insert(0, sys.argv[1])
import silicon_bootstrap as m
def preflight(local, kit):
    (kit / "partial").touch()
    command = 'import os, signal, time; os.kill(os.getppid(), ' + sys.argv[2] + '); time.sleep(30)'
    m.run("probe", [sys.executable, "-c", command], kit, {}, timeout=10)
m.preflight = preflight
signal.signal(int(sys.argv[2]), m.interrupt)
try:
    m.bootstrap()
except m.BootstrapError as error:
    sys.exit(0 if str(error) == "interrupted" else 2)
sys.exit(1)
"""
        with tempfile.TemporaryDirectory() as temp:
            for sig in (signal.SIGINT, signal.SIGTERM):
                with self.subTest(sig=sig):
                    result = subprocess.run([sys.executable, "-B", "-c", code, SCRIPTS, str(int(sig))],
                                            env={"TMPDIR": temp}, timeout=8)
                    self.assertEqual(result.returncode, 0)
                    self.assertEqual(os.listdir(temp), [])


if __name__ == "__main__":
    unittest.main()
