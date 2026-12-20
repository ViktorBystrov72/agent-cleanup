"""Acquire pinned Rattle Silicon sources or inspect a trusted local build."""

import gzip
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import socket
import stat
import tarfile
import urllib.request
import zlib

REVISION = "ff490236de7b377fc781a161ad1b3e541b5b4897"
URL = "https://codeload.github.com/ViktorBystrov72/rattle-silicon/tar.gz/" + REVISION
ARCHIVE_SHA256 = "3fa628271d08964a2332e555b9667638a86f2a7db51263fd484649f682d51213"
SOURCE_SHA256 = "79f52a42f0f6896aa2a35de8764cff16ad0961278355a672559543d2ac7cc3fe"
MAX_DOWNLOAD = 128 * 1024
MAX_UNPACKED = 512 * 1024
SOURCES = {
    "Cargo.lock", "Cargo.toml", "LICENSE", "Makefile", "NOTICE",
    "antt/Syntax.antt", "scripts/artifacts.py", "scripts/bootstrap.py",
    "scripts/check-syntax.py", "src/driver.rs", "src/lower.rs",
    "src/lower/expr.rs", "src/lower/loops.rs", "src/main.rs",
}
ARCHIVE_FILES = SOURCES | {
    ".github/workflows/ci.yml", ".gitignore", "README.md", "antt/README.md",
    "examples/answer.rt", "examples/changed.rt", "scripts/mac-wrapper.sh",
    "scripts/test_artifacts.py", "scripts/test_bootstrap.py", "scripts/test_syntax.py",
    "scripts/verify.py", "src/driver_tests.rs", "src/lower/tests.rs",
    "tests/acceptance_test.py", "tests/compiler_test.py",
}
LINKS = {
    ".build/bin/rattle-silicon": "../../target/release/rattle-silicon",
    ".build/bin/antt": "../.antt/antt",
    ".build/upstream": ".antt/upstream",
}


class SourceError(Exception):
    """Source or installation failed validation."""


def _verify(files):
    digest = hashlib.sha256()
    for name in sorted(SOURCES):
        digest.update(name.encode("ascii") + b"\0" + hashlib.sha256(files[name]).digest())
    if digest.hexdigest() != SOURCE_SHA256:
        raise SourceError("Rattle Silicon source checksum mismatch")


def _unpack(data):
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        raw = stream.read(MAX_UNPACKED + 1)
    if len(raw) > MAX_UNPACKED:
        raise SourceError("Rattle Silicon archive expands beyond limit")

    root = "rattle-silicon-" + REVISION
    expected = {root + "/" + name: name for name in ARCHIVE_FILES}
    expected[root] = None
    for name in ARCHIVE_FILES:
        for parent in Path(name).parents:
            if parent != Path("."):
                expected[root + "/" + str(parent)] = None

    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            # Match literal names before any path normalization, including unused entries.
            if member.name not in expected:
                raise SourceError("Unexpected or duplicate Rattle Silicon archive entry")
            name = expected.pop(member.name)
            if name is None:
                if not member.isdir() or member.size:
                    raise SourceError("Invalid Rattle Silicon archive directory")
            elif (member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                  or member.sparse is not None or not 0 < member.size <= MAX_UNPACKED):
                raise SourceError("Invalid Rattle Silicon archive file")
            elif name in SOURCES:
                files[name] = archive.extractfile(member).read()
    if expected:
        raise SourceError("Incomplete Rattle Silicon archive")
    _verify(files)
    return files


def _download():
    # Restart an interrupted transfer once. Never retry validation failures.
    for attempt in range(2):
        try:
            with urllib.request.urlopen(URL, timeout=30) as response:
                length = getattr(response, "headers", {}).get("Content-Length")
                if length is not None:
                    if not length.isascii() or not length.isdecimal() or len(length) > 20:
                        raise SourceError("Invalid Rattle Silicon response size")
                    length = int(length)
                    if length > MAX_DOWNLOAD:
                        raise SourceError("Rattle Silicon archive exceeds download limit")
                data = response.read(MAX_DOWNLOAD + 1)
                if length is not None and len(data) < length:
                    raise http.client.IncompleteRead(data, length - len(data))
                if length is not None and len(data) != length:
                    raise SourceError("Invalid Rattle Silicon response size")
                return data
        except (OSError, http.client.HTTPException) as exc:
            cause = getattr(exc, "reason", exc)
            if attempt or not isinstance(cause, (socket.timeout, TimeoutError, ConnectionError,
                                                 http.client.IncompleteRead)):
                raise SourceError("Failed to download Rattle Silicon archive") from None


def fetch(destination: Path) -> None:
    """Populate an existing empty private directory, leaving cleanup to the caller."""
    info = destination.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or any(destination.iterdir())):
        raise SourceError("Expected an empty private source directory")
    data = _download()
    if len(data) > MAX_DOWNLOAD or hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
        raise SourceError("Invalid Rattle Silicon download")
    try:
        files = _unpack(data)
    except (tarfile.TarError, gzip.BadGzipFile, EOFError, zlib.error, ValueError):
        raise SourceError("Malformed Rattle Silicon archive") from None
    for name, content in files.items():
        path = destination / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(content)


def _check(path, kind, *, ancestor=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise SourceError("Missing Rattle Silicon installation entry") from None
    system_parent = ancestor and info.st_uid == 0
    if not kind(info.st_mode) or (info.st_uid != os.getuid() and not system_parent):
        raise SourceError("Unexpected Rattle Silicon path type or owner")
    # A root-owned sticky temporary directory protects the next owned component.
    sticky = system_parent and info.st_mode & stat.S_ISVTX
    if not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022 and not sticky:
        raise SourceError("Writable by others in Rattle Silicon path")
    if not stat.S_ISDIR(info.st_mode) and info.st_nlink != 1:
        raise SourceError("Unexpected hard link in Rattle Silicon installation")
    return info


def _read(path, limit):
    if not 0 < _check(path, stat.S_ISREG).st_size <= limit:
        raise SourceError("Invalid Rattle Silicon file size")
    with path.open("rb") as stream:
        return stream.read(limit + 1)


def validate_local(path: Path) -> Path:
    """Trust the operator to supply stable binaries built from these sources.

    Never import or execute checkout code here. The CLI verifies the full AnTT
    manifest against the installed binary and grammar before using them.
    """
    if path.anchor != "/" or ".." in path.parts or "\0" in str(path):
        raise SourceError("Expected an absolute Rattle Silicon project path")
    for parent in reversed(path.parents):
        _check(parent, stat.S_ISDIR, ancestor=True)
    _check(path, stat.S_ISDIR)
    for name in ("antt", "scripts", "src", "src/lower", "target", "target/release",
                 ".build", ".build/bin", ".build/.antt", ".build/.antt/upstream"):
        _check(path / name, stat.S_ISDIR)

    # check-syntax.py imports bootstrap from this directory. Reject shadow
    # modules, packages and cached bytecode even when Python runs with -B.
    if any("scripts/" + entry.name not in ARCHIVE_FILES for entry in (path / "scripts").iterdir()):
        raise SourceError("Unexpected file on Rattle Silicon Python import path")
    _verify({name: _read(path / name, MAX_UNPACKED) for name in SOURCES})
    for name, target in LINKS.items():
        link = path / name
        _check(link, stat.S_ISLNK)
        if os.readlink(link) != target:
            raise SourceError("Unexpected Rattle Silicon link target")
    for name in ("target/release/rattle-silicon", ".build/.antt/antt"):
        binary = path / name
        if not _check(binary, stat.S_ISREG).st_size or not os.access(binary, os.X_OK):
            raise SourceError("Expected an executable Rattle Silicon installation")
    try:
        manifest = json.loads(_read(path / ".build/.antt/manifest.json", MAX_UNPACKED))
    except (ValueError, RecursionError):
        raise SourceError("Malformed AnTT manifest") from None
    if (not isinstance(manifest, dict) or not isinstance(manifest.get("upstream"), dict)
            or not all(isinstance(manifest.get(k), str) and manifest[k]
                       for k in ("revision", "archive", "toolchain", "antt"))):
        raise SourceError("Incomplete AnTT manifest")
    return path
