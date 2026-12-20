#!/usr/bin/env python3
"""Scan the Git index by default, or the specified release files/directories.

Set CHECK_PUBLIC_DOMAINS to comma-separated additional private DNS suffixes.
Only fixed diagnostics and item numbers are safe to print in CI.
"""

import gzip
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import zipfile

LIMIT = 256 * 1024 * 1024
PRIVATE_NAME = re.compile(
    r"(^|/)(?:\.git|\.bb|\.codex|\.claude|\.config|\.agents|openspec|local|"
    r"logs?|reports?|state|credentials|__pycache__)(?:/|$)"
    r"|(^|/)(?:\.env(?:\..*)?|\.DS_Store|id_(?:rsa|ed25519)|"
    r"(?:[\w.-]+[.-])?(?:config|settings|hooks|profile|state|registry|audit|reports?|"
    r"credentials|secrets?|scheduling)(?:[.-][\w-]+)*\.(?:jsonl?|ya?ml|toml|ini|csv|html?|txt|xml|plist))$"
    r"|(?:^|[./_-])reports?(?:[._-][0-9-]+)?\.md$|\.local\.|\.(?:sqlite3?|db|log|out|key|p12|pfx|pyc)(?:[.-].*)?$", re.I)
RULES = {
    "private path": rb"(?:/(?:Users|home)/|/root/|/private/(?:var|tmp)/|/var/folders/|[a-z]:[\\/]+Users[\\/]+)(?![<$%])[-\w.@+]+",
    "session identifier": rb"(?<![a-z0-9])(?:thr|proj|env|msg|ses|run|agt)_[a-z0-9]{10,}(?![a-z0-9])",
    # Exclude Go's time symbol and a runtime string adjacent to a package path.
    "private domain": rb"(?<![\w-])(?!(?-i:time\.Local\b|instead\.internal/sync\.))"
                      rb"[a-z0-9-]+\.(?:corp|internal|intranet|lan|local)\b(?!\.(?:invalid|example|test)\b)",
    "private key": rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    "access token": rb"(?:gh[pousr]_|github_pat_|glpat-|sk-|xox[baprs]-)[\w-]{16,}|(?:AKIA|ASIA)[A-Z0-9]{16}",
    "authorization": rb"\b(?:bearer|basic)[ \t]+[a-z0-9+/._=-]{12,}|\b[a-z]{2,16}://[^/\s:@]+:[^/\s@]+@",
    "credential": rb"""\b(?:[\w-]*[_-])?(?:password|passwd|token|api[_-]?key|secret|access[_-]?key)["']?\s*[:=]\s*["']?(?!(?:example|placeholder|redacted|changeme)\b)[\w+/.-]{8,}(?![\w+/.(\-])""",
    "database": rb"^SQLite format 3\x00",
}
RULES = {name: re.compile(pattern, re.I) for name, pattern in RULES.items()}


class Unsafe(Exception):
    """A fixed, public diagnostic."""


def check(data):
    # Go links adjacent literal strings without separators. Restrict this
    # allowance to executable formats and well-known symbol/path contexts.
    binary = data.startswith((b"\xcf\xfa\xed\xfe", b"\x7fELF"))
    for label, pattern in RULES.items():
        target = data
        if label == "private domain" and binary:
            target = re.sub(rb"/(?:x509|guard|merge|reuse)\.local(?=\0| string)", b"/symbol", data)
            target = re.sub(rb"(?:type:\.eq|go:itab)\.internal/", b"symbol/", target)
            target = target.replace(b".local/cache", b"/cache").replace(b".local/share/", b"/share/").replace(b".local.cache.", b".cache.")
        if label == "authorization" and binary:
            target = data.replace(b"x509: invalid " + b"basic " + b"constraintsx509:", b"x509:")
        if pattern.search(target):
            raise Unsafe(label)
    for suffix in os.getenv("CHECK_PUBLIC_DOMAINS", "").split(","):
        suffix = suffix.strip().strip(".")
        if suffix and re.search(rb"(?<![\w-])" + re.escape(suffix.encode()) + rb"(?![\w-])", data, re.I):
            raise Unsafe("private domain")


def scan(name, data, budget, depth=0):
    if depth > 5 or len(data) > budget[0]:
        raise Unsafe("scan limit exceeded")
    budget[0] -= len(data)
    name = name.replace("\\", "/")
    check(os.fsencode(name))
    if PRIVATE_NAME.search(name) or ".." in name.split("/") or name.startswith("/"):
        raise Unsafe("private or unsafe filename")
    stream = io.BytesIO(data)
    lower = name.lower()
    if data.startswith(b"\x1f\x8b") or lower.endswith((".gz", ".tgz")):
        with gzip.GzipFile(fileobj=stream) as gz:
            inner = name
            if lower.endswith(".tgz"):
                inner = name[:-4] + ".tar"
            elif lower.endswith(".gz"):
                inner = name[:-3]
            scan(inner, gz.read(budget[0] + 1), budget, depth + 1)
    elif lower.endswith(".zip") or zipfile.is_zipfile(stream):
        with zipfile.ZipFile(stream) as archive:
            check(archive.comment)
            for entry in archive.infolist():
                check(entry.comment)
                if stat.S_ISLNK(entry.external_attr >> 16):
                    raise Unsafe("archive link")
                with archive.open(entry) as member:
                    scan(entry.filename, member.read(budget[0] + 1), budget, depth + 1)
    elif lower.endswith(".tar") or data[257:262] == b"ustar":
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:") as archive:
            for entry in archive:
                if entry.isdir():
                    scan(entry.name, b"", budget, depth + 1)
                elif entry.isfile() and entry.size <= budget[0]:
                    with archive.extractfile(entry) as member:
                        scan(entry.name, member.read(), budget, depth + 1)
                else:
                    raise Unsafe("unsupported archive member")
    elif lower.endswith((".xz", ".bz2", ".zst", ".7z", ".rar")):
        raise Unsafe("unsupported archive")
    else:
        check(data)


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def index():
    for record in git("ls-files", "--stage", "--full-name", "-z", ":/").split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        mode, oid, stage = meta.split()
        if mode not in (b"100644", b"100755") or stage != b"0":
            raise Unsafe("unsupported index entry")
        if int(git("cat-file", "-s", oid)) > LIMIT:
            raise Unsafe("scan limit exceeded")
        yield os.fsdecode(name), git("cat-file", "blob", oid)


def files(path, name):
    mode = path.lstat().st_mode
    if stat.S_ISDIR(mode):
        for child in sorted(path.iterdir()):
            yield from files(child, name + "/" + child.name)
    elif stat.S_ISREG(mode):
        with path.open("rb") as stream:
            yield name, stream.read(LIMIT + 1)
    else:
        raise Unsafe("unsupported artifact")


def main(args):
    count = 0
    try:
        sources = [files(Path(arg), Path(arg).name or ".") for arg in args] if args else [index()]
        for source in sources:
            before = count
            for name, data in source:
                scan(name, data, [LIMIT])
                count += 1
            if before == count:
                raise Unsafe("empty input")
    except Exception as error:
        # Library exceptions can include filenames, archive entries or payloads.
        reason = str(error) if isinstance(error, Unsafe) else "unsafe or unreadable input"
        print(f"Public check failed at item {count + 1} ({reason})", file=sys.stderr)
        return 1
    print(f"Public check passed ({count} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
