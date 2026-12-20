"""Build the optional Rattle policy from source and confirm the installed image."""

from contextlib import ExitStack, contextmanager
import hashlib
import os
from pathlib import Path
import platform
import selectors
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
import time

import silicon_source

ROOT = Path(__file__).resolve().parents[1]
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
NIGHTLY = "nightly-2026-08-15"
SANDBOX = "/usr/bin/sandbox-exec"
OFFLINE = [SANDBOX, "-p", "(version 1)(allow default)(deny network*)"]
MATCH = b"Rattle enabled: 3232 decisions matched\n"
MAX_IMAGE = 32 << 20
BUILD_PROFILE = """(version 1)
(deny default)
(allow process-exec process-fork sysctl-read file-read-metadata)
(deny network*)
(deny file-write*)
(allow file-read* file-map-executable
    (literal "/") (subpath "/System") (subpath "/usr/bin") (subpath "/usr/lib")
    (subpath "/usr/share") (subpath "/bin") (subpath "/sbin")
    (subpath (param "DEVELOPER"))
    (literal "/Library/Preferences/com.apple.dt.Xcode.plist")
    (literal "/private/etc/localtime")
    (literal "/dev/null") (literal "/dev/random") (literal "/dev/urandom")
    (subpath (param "RUNTIME")) (literal (param "BIN"))
    (literal (param "SCRIPTS")) (literal (param "CHECK"))
    (literal (param "BOOTSTRAP")) (literal (param "GRAMMAR"))
    (subpath (param "WORK")))
(allow file-write* (subpath (param "WORK")) (literal "/dev/null"))"""

RUN_PROFILE = """(version 1)
(deny default)
(deny network*)
(deny file-write*)
(allow process-exec (literal (param "EXE")))
(allow file-read* file-map-executable
    (literal (param "EXE"))
    (subpath "/usr/lib")
    (subpath "/System/Library/Frameworks")
    (subpath "/System/Library/PrivateFrameworks"))
(allow file-read* (literal "/") (literal "/dev/null") (literal "/dev/urandom"))
(allow sysctl-read (sysctl-name-prefix "hw."))"""


class BootstrapError(Exception):
    """A diagnostic safe to show without echoing tool output."""


def require(ok, message):
    if not ok:
        raise BootstrapError(message)


@contextmanager
def defer_interrupts():
    """Keep a signal from separating a new process from its cleanup handler."""
    pending = False

    def remember(signum, frame):
        nonlocal pending
        pending = True

    previous = {}
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, remember)
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    if pending:
        raise BootstrapError("interrupted")


def stop_group(child):
    # Let Go cancel its sandbox and remove the executable before escalating.
    try:
        os.killpg(child.pid, signal.SIGTERM)
        child.wait(timeout=2)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        pass
    # The leader may have exited with descendants still in the group.
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run(stage, args, cwd, env, *, timeout=30, limit=1 << 20, quiet=False):
    """Do not leave child processes writing into a directory being removed."""
    with selectors.DefaultSelector() as sel, ExitStack() as processes:
        child = None
        output = bytearray()
        deadline = time.monotonic() + timeout
        try:
            with defer_interrupts():
                child = processes.enter_context(subprocess.Popen(
                    args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True))
            sel.register(child.stdout, selectors.EVENT_READ)
            sel.register(child.stderr, selectors.EVENT_READ)
            while sel.get_map():
                events = sel.select(max(0, deadline - time.monotonic()))
                require(events and time.monotonic() < deadline, stage + " timed out")
                for key, _ in events:
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        sel.unregister(key.fd)
                        continue
                    limit -= len(chunk)
                    require(limit >= 0, stage + " exceeded the output limit")
                    if key.fileobj == child.stdout:
                        output.extend(chunk)
                    elif quiet:
                        raise BootstrapError(stage + " wrote to stderr")
            try:
                code = child.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise BootstrapError(stage + " timed out") from None
            require(code == 0, stage + " failed")
        except BaseException:
            if child is not None:
                with defer_interrupts():
                    stop_group(child)
            raise
        return bytes(output)


def environment(home, work, *keep):
    env = {name: os.environ[name] for name in keep if name in os.environ}
    env.update(PATH=SYSTEM_PATH, HOME=str(home), TMPDIR=str(work))
    return env


def preflight(local, kit):
    require(not os.getenv("CI"), "bootstrap is disabled in CI")
    require(os.geteuid() != 0, "run as an unprivileged user")
    require(platform.system() == "Darwin" and platform.machine() == "arm64"
            and int(platform.mac_ver()[0].split(".")[0] or 0) >= 26,
            "native Apple silicon with macOS 26 or later required")
    config = Path.home() / ".config/agent-cleanup/config.json"
    require(config.is_file() and not config.is_symlink(), "run agent-cleanup init first")
    go = shutil.which("go")
    require(go and shutil.which(SANDBOX), "Go and sandbox-exec are required")
    env = environment(kit, kit)
    require(run("Rosetta check", ["/usr/sbin/sysctl", "-n", "sysctl.proc_translated"],
                kit, env).strip() == b"0", "Rosetta is unsupported")
    dev = Path(os.fsdecode(run("developer tools", ["/usr/bin/xcode-select", "-p"],
                               kit, env).strip())).resolve(strict=True)
    require(dev.name in ("Developer", "CommandLineTools"), "unexpected developer directory")
    for tool in ("clang", "ld", "ar"):
        run("locating " + tool, ["/usr/bin/xcrun", "--find", tool], kit, env)
    run("macOS SDK", ["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"], kit, env)
    run("sandbox preflight", [*OFFLINE, "/usr/bin/true"], kit, env)

    go_env = environment(Path.home(), kit, "GOCACHE", "GOPATH", "GOMODCACHE", "GOARCH",
                         "GOOS", "CGO_ENABLED")
    go_env.update(GOENV="off", GOWORK="off", GOTOOLCHAIN="local")
    if local:
        go_env["GOPROXY"] = "off"
    target = run("Go preflight", [go, "env", "GOHOSTARCH", "GOOS", "GOARCH", "CGO_ENABLED"],
                 ROOT, go_env)
    require(target.split() == [b"arm64", b"darwin", b"arm64", b"1"],
            "native Go with cgo required")
    require(shutil.disk_usage(kit).free >= (128 << 20 if local else 2 << 30),
            "insufficient space for a temporary build")
    rust_env = None
    if not local:
        rustup = shutil.which("rustup")
        require(rustup, "install rustup and " + NIGHTLY + " first")
        rust_env = environment(kit, kit, "RUSTUP_HOME", "CARGO_HOME")
        rust_env.setdefault("RUSTUP_HOME", str(Path.home() / ".rustup"))
        rust_env.setdefault("CARGO_HOME", str(Path.home() / ".cargo"))
        rust_env.update(PATH=SYSTEM_PATH + ":" + str(Path(rustup).absolute().parent),
                        RUSTUP_AUTO_INSTALL="0")
        rust = [rustup, "run", NIGHTLY]
        version = run("Rust " + NIGHTLY, [*rust, "rustc", "-vV"], kit, rust_env)
        require(b"host: aarch64-apple-darwin" in version.splitlines()
                and b"-nightly" in version, "native Rust nightly required")
        run("Cargo", [*rust, "cargo", "--version"], kit, rust_env)
    return Path(go).absolute(), go_env, rust_env, dev


def compiler_args(root, dev, work):
    # Full Xcode also loads frameworks next to its Developer directory.
    if dev.name == "Developer" and dev.parent.name == "Contents":
        dev = dev.parent
    paths = {"WORK": work, "DEVELOPER": dev, "RUNTIME": root / ".build/.antt",
             "BIN": root / "target/release/rattle-silicon", "SCRIPTS": root / "scripts",
             "CHECK": root / "scripts/check-syntax.py", "BOOTSTRAP": root / "scripts/bootstrap.py",
             "GRAMMAR": root / "antt/Syntax.antt"}
    args = [SANDBOX]
    for name, path in paths.items():
        args.extend(["-D", f"{name}={path}"])
    return [*args, "-p", BUILD_PROFILE]


def expected_answers():
    digest = hashlib.sha256((ROOT / "rattle/policy.rt").read_bytes()).hexdigest()
    answers = bytearray(f"agent-cleanup/rattle/v1 {digest}\n".encode())
    for free in range(101):
        tier = "emergency" if free < 40 else "low" if free < 70 else "watch" if free < 100 else "normal"
        for mask in range(32):
            eligible = "true" if mask == 3 else "false"
            answers.extend(f"{tier} {eligible}\n".encode())
    return answers


def snapshot(path, dest):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_mode & 0o100
                and 32 <= st.st_size <= MAX_IMAGE, "invalid compiler output")
        data = f.read(MAX_IMAGE + 1)
    require(len(data) == st.st_size and struct.unpack_from("<4I", data) ==
            (0xfeedfacf, 0x0100000c, 0, 2), "expected a thin arm64 executable")
    with dest.open("xb") as out:
        out.write(data)
    dest.chmod(0o500)
    return hashlib.sha256(data).hexdigest()


def confirm(cli, env, kit, image, digest):
    env = dict(env, AGENT_CLEANUP_RATTLE_WORK=str(kit))
    for args in (["enable-rattle", image], ["check-rattle"]):
        result = run(args[0], [cli, *args, "--sha256", digest], kit, env, quiet=True)
        require(result == MATCH, "missing activation confirmation")


def bootstrap():
    preferred = os.environ.get("RATTLE_SILICON")
    with tempfile.TemporaryDirectory(prefix="rattle-") as tmp:
        kit = Path(tmp).resolve()
        go, go_env, rust_env, dev = preflight(preferred is not None, kit)
        if preferred is not None:
            root = silicon_source.validate_local(Path(preferred))
        else:
            root = kit / "source"
            root.mkdir(mode=0o700)
            silicon_source.fetch(root)
            run("Rattle Silicon build", ["/usr/bin/make", "bootstrap"], root, rust_env,
                timeout=1800, limit=8 << 20)
            silicon_source.validate_local(root)

        cli = kit / "agent-cleanup"
        isolation = OFFLINE if preferred is not None else []
        run("Go build", [*isolation, go, "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                         "-o", cli, "./cmd/agent-cleanup"], ROOT, go_env, timeout=300)
        env = environment(Path.home(), kit)
        source = run("rattle-source", [cli, "rattle-source"], kit, env, quiet=True)
        require(source.startswith((ROOT / "rattle/policy.rt").read_bytes()) and source,
                "unexpected Rattle source")
        work = kit / "work"
        work.mkdir(mode=0o700)
        (work / "main.rt").write_bytes(source)
        compiler = root / ".build/bin/rattle-silicon"
        run("policy build", [*compiler_args(root, dev, work), compiler,
                             "build", "main.rt", "-o", "vectors"],
            work, environment(work, work), timeout=300)
        image = kit / "helper"
        digest = snapshot(work / "vectors", image)
        expected = expected_answers()
        answers = run("policy check", [SANDBOX, "-D", f"EXE={image}", "-p", RUN_PROFILE, image],
                      kit, {}, timeout=5, limit=len(expected), quiet=True)
        require(answers == expected, "expected 3232 matching decisions and the current header")
        try:
            confirm(cli, env, kit, image, digest)
        except (BootstrapError, OSError, KeyboardInterrupt) as exc:
            raise BootstrapError("activation unconfirmed. Run agent-cleanup check-rattle") from exc
    print(MATCH.decode(), end="")


def interrupt(signum, frame):
    raise BootstrapError("interrupted")
