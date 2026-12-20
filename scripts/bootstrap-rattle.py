"""Build the optional native policy helper and hand it to the Go verifier."""

import hashlib
import os
from pathlib import Path
import platform
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / "internal/policy/testdata/mac-wrapper.sh"
CLI = ["go", "run", "./cmd/agent-cleanup"]
BUILD_TIMEOUT = 300
CLT = Path("/Library/Developer/CommandLineTools")
LIBRARY = ("saadfikri/rattle-mac", "v0.1.0", 908369458,
           "577611fb4c12de2865c22f91e60828d121c9ac44f89f52c89c6c1d263b6fe026")
COMPILER = ("punnerud/rattle", "rattle-native-aarch64-macos-2026-12-19", 907826270,
            "5da56f7c9996c94252cd9f5ccade00d9616ee70af63f1884f33bdabcf7bb8e5b")
FILES = {"shim/shim.o", "shim/threads.o"} | {
    f"toolchain/{lib}/{lib}.{ext}"
    for lib in "core os access heap global alloc std".split()
    for ext in ("interface", "codegen-interface", "object")
}


class BootstrapError(Exception):
    """A diagnostic safe to show without echoing tool output."""


def preflight():
    if os.getenv("CI"):
        raise BootstrapError("bootstrap is disabled in CI")
    if (platform.system() != "Darwin" or platform.machine() != "arm64"
            or int(platform.mac_ver()[0].split(".")[0] or 0) < 26
            or subprocess.check_output(
                ["/usr/sbin/sysctl", "-n", "sysctl.proc_translated"]).strip() != b"0"):
        raise BootstrapError("native Apple silicon with macOS 26 or later required")
    if os.geteuid() == 0:
        raise BootstrapError("run as an unprivileged user")
    for tool in ("go", "gh", "/bin/bash", "/usr/bin/sandbox-exec", str(CLT / "usr/bin/ld")):
        if not shutil.which(tool):
            raise BootstrapError(f"missing required tool: {tool}")
    if not (CLT / "SDKs/MacOSX.sdk").is_dir() or not WRAPPER.is_file():
        raise BootstrapError("missing macOS SDK or build wrapper")
    if not (Path.home() / ".config/agent-cleanup/config.json").is_file():
        raise BootstrapError("run agent-cleanup init first")
    target = subprocess.check_output(
        ["go", "env", "GOHOSTARCH", "GOOS", "GOARCH", "CGO_ENABLED"], cwd=ROOT)
    if target.split() != [b"arm64", b"darwin", b"arm64", b"1"]:
        raise BootstrapError("native arm64 Go with cgo required")


def fetch(pin, dest):
    repo, tag, asset, digest = pin
    gh = ["gh", "api", "--hostname", "github.com"]
    release = f"repos/{repo}/releases"
    actual = subprocess.check_output(
        [*gh, f"{release}/tags/{tag}", "--jq", f".assets[] | select(.id == {asset}) | .digest"])
    if actual.strip() != f"sha256:{digest}".encode():
        raise BootstrapError("release metadata mismatch")
    with dest.open("xb") as out:
        subprocess.run([*gh, f"{release}/assets/{asset}", "-H", "Accept: application/octet-stream"],
                       stdout=out, check=True)
    checksum = hashlib.sha256()
    with dest.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
    if checksum.hexdigest() != digest:
        raise BootstrapError("download checksum mismatch")


def unpack(archive, kit):
    remaining = FILES.copy()
    directories = {str(p) for name in FILES for p in Path(name).parents}
    with tarfile.open(archive, "r:gz") as source:
        for entry in source:
            if entry.isdir() and entry.name in directories:
                continue
            if (entry.name not in remaining or entry.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    or entry.issparse() or not 0 < entry.size <= 16_000_000):
                raise BootstrapError("unexpected library archive entry")
            remaining.remove(entry.name)
            dest = kit / entry.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with source.extractfile(entry) as data, dest.open("xb") as out:
                shutil.copyfileobj(data, out)
    if remaining:
        raise BootstrapError("incomplete library archive")


def expected_answers():
    # The Go verifier independently recomputes these decisions from policy.Decide.
    digest = hashlib.sha256((ROOT / "rattle/policy.rt").read_bytes()).hexdigest()
    answers = bytearray(f"agent-cleanup/rattle/v1 {digest}\n".encode())
    for free in range(101):
        tier = "emergency" if free < 40 else "low" if free < 70 else "watch" if free < 100 else "normal"
        for mask in range(32):
            eligible = "true" if mask == 3 else "false"
            answers.extend(f"{tier} {eligible}\n".encode())
    return answers


def compile_vectors(kit, work):
    wrapper = kit / "run"
    shutil.copyfile(WRAPPER, wrapper)
    wrapper.chmod(0o500)
    # Bound both output and elapsed time, including children of the wrapper.
    deadline = time.monotonic() + BUILD_TIMEOUT
    expected = expected_answers()
    answers = bytearray()
    with selectors.DefaultSelector() as selector, subprocess.Popen(
        [wrapper, work / "main.rt"], cwd=work, env={"PATH": "/usr/bin:/bin"},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as proc:
        try:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not selector.select(left):
                    raise BootstrapError("sandboxed build timed out")
                block = os.read(proc.stdout.fileno(), 65536)
                if not block:
                    break
                answers.extend(block)
                if len(answers) > len(expected):
                    raise BootstrapError("excessive wrapper output")
            if proc.wait(timeout=deadline - time.monotonic()):
                raise BootstrapError("sandboxed build or execution failed")
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (PermissionError, ProcessLookupError):
                    # macOS can report EPERM for a group that just exited.
                    if proc.poll() is None:
                        proc.kill()
    if answers != expected:
        raise BootstrapError("expected 3232 matching decisions")
    binary = work / "vectors"
    if not stat.S_ISREG(binary.lstat().st_mode) or not os.access(binary, os.X_OK):
        raise BootstrapError("missing native executable")
    return binary


def bootstrap():
    preflight()
    with tempfile.TemporaryDirectory(prefix="rattle-") as scratch:
        kit = Path(scratch).resolve()
        (kit / "work").mkdir()
        work = Path(tempfile.mkdtemp(dir=kit / "work"))
        with (work / "main.rt").open("xb") as source:
            subprocess.run([*CLI, "rattle-source"], cwd=ROOT, stdout=source, check=True)
            if source.tell() == 0:
                raise BootstrapError("empty Rattle source")
        fetch(LIBRARY, kit / "kit.tar.gz")
        fetch(COMPILER, kit / "rattle")
        unpack(kit / "kit.tar.gz", kit)
        (kit / "rattle").chmod(0o500)
        binary = compile_vectors(kit, work)
        subprocess.run([*CLI, "enable-rattle", binary], cwd=ROOT, check=True)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        bootstrap()
    except BootstrapError as error:
        sys.exit(f"Rattle bootstrap failed: {error}")
    except (OSError, subprocess.SubprocessError, tarfile.TarError, EOFError, ValueError):
        sys.exit("Rattle bootstrap failed: check prerequisites, downloads and CLI verification")
