"""Offline source and installation checks. Never build or run a compiler."""

import gzip
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import silicon_source as source
else:
    import silicon_source as source


ROOT = "rattle-silicon-" + source.REVISION
CONTENT = b"fixture"
CHECKSUM = hashlib.sha256(b"".join(
    name.encode() + b"\0" + hashlib.sha256(CONTENT).digest()
    for name in sorted(source.SOURCES)
)).hexdigest()


def archive(*, extra=(), omit=(), changed=None, replace=None):
    entries = {ROOT: tarfile.DIRTYPE}
    for name in sorted(source.ARCHIVE_FILES):
        path = Path(ROOT) / name
        for parent in reversed(path.parents):
            if parent != Path("."):
                entries[str(parent)] = tarfile.DIRTYPE
        entries[str(path)] = tarfile.REGTYPE
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, kind in [*entries.items(), *extra]:
            if name in omit:
                continue
            member = tarfile.TarInfo(name)
            member.type = (replace or {}).get(name, kind)
            data = b"modified" if name == changed else CONTENT
            if member.isreg():
                member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    return buf.getvalue()


class SourceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.root = self.base / "project"
        self.root.mkdir(mode=0o700)
        checksum = patch.object(source, "SOURCE_SHA256", CHECKSUM)
        checksum.start()
        self.addCleanup(checksum.stop)
        download = patch.object(source.urllib.request, "urlopen")
        self.urlopen = download.start()
        self.addCleanup(download.stop)
        self.urlopen.side_effect = AssertionError("Unexpected download")

    def fetch(self, data):
        self.urlopen.side_effect = None
        self.urlopen.return_value = io.BytesIO(data)
        with patch.object(source, "ARCHIVE_SHA256", hashlib.sha256(data).hexdigest()):
            source.fetch(self.root)

    def reject(self, data):
        with self.assertRaises(source.SourceError):
            self.fetch(data)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_extract_only_verified_sources(self):
        self.fetch(archive())
        self.urlopen.assert_called_once_with(source.URL, timeout=30)
        files = {str(p.relative_to(self.root)): p.read_bytes()
                 for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(files, dict.fromkeys(source.SOURCES, CONTENT))
        self.assertTrue({"LICENSE", "NOTICE", "Cargo.lock", "Makefile"} <= files.keys())

    def test_bad_digest_before_decompression(self):
        self.urlopen.side_effect = None
        self.urlopen.return_value = io.BytesIO(archive())
        with patch.object(source.gzip, "GzipFile", side_effect=AssertionError), \
                self.assertRaises(source.SourceError):
            source.fetch(self.root)
        self.assertEqual(self.urlopen.call_count, 1)

    def test_interrupted_response(self):
        self.urlopen.side_effect = None
        response = self.urlopen.return_value.__enter__.return_value
        response.headers = {}
        response.read.side_effect = http.client.IncompleteRead(b"private-content")
        with self.assertRaises(source.SourceError) as error:
            source.fetch(self.root)
        self.assertEqual(response.read.call_count, 2)
        self.assertNotIn("private-content", str(error.exception))
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.urlopen.call_count, 2)

    def test_retry_partial_read(self):
        data = archive()
        self.urlopen.side_effect = [http.client.IncompleteRead(data[:12]), io.BytesIO(data)]
        with patch.object(source, "ARCHIVE_SHA256", hashlib.sha256(data).hexdigest()):
            source.fetch(self.root)
        self.assertEqual(self.urlopen.call_count, 2)

    def test_retry_short_body(self):
        data = archive()
        short = io.BytesIO(data[:12])
        full = io.BytesIO(data)
        short.headers = full.headers = {"Content-Length": str(len(data))}
        self.urlopen.side_effect = [short, full]
        with patch.object(source, "ARCHIVE_SHA256", hashlib.sha256(data).hexdigest()):
            source.fetch(self.root)
        self.assertEqual(self.urlopen.call_count, 2)
        self.assertTrue(short.closed and full.closed)

    def test_invalid_response_length_is_final(self):
        for length in ("invalid", "-1", "0", str(source.MAX_DOWNLOAD + 1)):
            with self.subTest(length=length):
                response = io.BytesIO(b"private-content")
                response.headers = {"Content-Length": length}
                self.urlopen.reset_mock()
                self.urlopen.side_effect = [response]
                with self.assertRaises(source.SourceError):
                    source.fetch(self.root)
                self.assertEqual(self.urlopen.call_count, 1)
                self.assertEqual(list(self.root.iterdir()), [])

    def test_one_retry_on_timeout(self):
        data = archive()
        self.urlopen.side_effect = [source.socket.timeout(), io.BytesIO(data)]
        with patch.object(source, "ARCHIVE_SHA256", hashlib.sha256(data).hexdigest()):
            source.fetch(self.root)
        self.assertEqual(self.urlopen.call_count, 2)

    def test_repeated_disconnect(self):
        self.urlopen.side_effect = ConnectionResetError("private-content")
        with self.assertRaises(source.SourceError) as error:
            source.fetch(self.root)
        self.assertNotIn("private-content", str(error.exception))
        self.assertEqual(self.urlopen.call_count, 2)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_bounds_and_corruption(self):
        data = archive()
        with patch.object(source, "MAX_DOWNLOAD", len(data) - 1):
            self.reject(data)
        with patch.object(source, "MAX_UNPACKED", len(gzip.decompress(data)) - 1):
            self.reject(data)
        for bad in (data[:-5], b"bad", gzip.compress(b"bad tar")):
            self.reject(bad)

    def test_literal_paths_duplicates_and_missing_entries(self):
        for name in ("/outside", "other/Makefile", ROOT + "/../escape",
                     ROOT + "//Makefile", ROOT + "/./Makefile", ROOT + "/unknown",
                     ROOT + "/Makefile", ROOT + "/scripts", ROOT):
            with self.subTest(name=name):
                self.reject(archive(extra=[(name, tarfile.REGTYPE)]))
        for name in (ROOT, ROOT + "/src", ROOT + "/LICENSE", ROOT + "/README.md"):
            with self.subTest(missing=name):
                self.reject(archive(omit=[name]))
        self.reject(archive(changed=ROOT + "/scripts/bootstrap.py"))

    def test_wrong_types_even_for_unused_files(self):
        name = ROOT + "/README.md"
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE,
                     tarfile.CHRTYPE, tarfile.DIRTYPE):
            with self.subTest(kind=kind):
                self.reject(archive(replace={name: kind}))
        self.reject(archive(replace={ROOT + "/src": tarfile.REGTYPE}))

    def test_nonempty_destination(self):
        (self.root / "src").symlink_to(self.base)
        with self.assertRaises(source.SourceError):
            source.fetch(self.root)

    def install(self):
        for name in source.SOURCES:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(CONTENT)
        (self.root / ".build/.antt/upstream").mkdir(parents=True)
        (self.root / ".build/bin").mkdir()
        (self.root / "target/release").mkdir(parents=True)
        for name in ("target/release/rattle-silicon", ".build/.antt/antt"):
            path = self.root / name
            path.write_bytes(CONTENT)
            path.chmod(0o700)
        for name, target in source.LINKS.items():
            (self.root / name).symlink_to(target)
        manifest = dict(revision="r", archive="a", toolchain="t", antt="b", upstream={})
        (self.root / ".build/.antt/manifest.json").write_text(json.dumps(manifest))

    def test_local_twice_without_git_or_network(self):
        self.install()
        with patch.dict(os.environ, {"PATH": ""}):
            for _ in range(2):
                self.assertEqual(source.validate_local(self.root), self.root)
        self.urlopen.assert_not_called()

    def test_local_paths(self):
        self.install()
        alias = self.base / "alias"
        alias.symlink_to(self.base)
        for path in (Path("project"), alias / "project", self.root / "../project"):
            with self.subTest(path=path), self.assertRaises(source.SourceError):
                source.validate_local(path)
        with patch.object(source.os, "getuid", return_value=os.getuid() + 1):
            with self.assertRaises(source.SourceError):
                source.validate_local(self.root)

    def test_redirected_and_writable_components(self):
        self.install()
        for name in ("", "src", "scripts/bootstrap.py", ".build", ".build/bin",
                     ".build/.antt", ".build/.antt/manifest.json", ".build/.antt/antt",
                     ".build/.antt/upstream", "target", "target/release",
                     "target/release/rattle-silicon"):
            with self.subTest(name=name):
                path = self.root / name
                mode = path.stat().st_mode
                path.chmod(mode | 0o020)
                with self.assertRaises(source.SourceError):
                    source.validate_local(self.root)
                path.chmod(mode)
                saved = self.base / "saved"
                path.rename(saved)
                path.symlink_to(saved)
                with self.assertRaises(source.SourceError):
                    source.validate_local(self.root)
                path.unlink()
                saved.rename(path)

    def test_hard_link_to_binary(self):
        self.install()
        os.link(self.root / "target/release/rattle-silicon", self.base / "alias")
        with self.assertRaises(source.SourceError):
            source.validate_local(self.root)

    def test_wrong_links_and_nonexecutables(self):
        self.install()
        for name, target in source.LINKS.items():
            link = self.root / name
            link.unlink()
            link.symlink_to("./" + target)
            with self.assertRaises(source.SourceError):
                source.validate_local(self.root)
            link.unlink()
            link.symlink_to(target)
        for name in ("target/release/rattle-silicon", ".build/.antt/antt"):
            path = self.root / name
            path.chmod(0o600)
            with self.assertRaises(source.SourceError):
                source.validate_local(self.root)
            path.chmod(0o700)

    def test_modified_files_and_import_shadowing(self):
        self.install()
        for name in ("scripts/json.py", "scripts/__pycache__", "scripts/bootstrap"):
            path = self.root / name
            path.touch()
            with self.assertRaises(source.SourceError):
                source.validate_local(self.root)
            path.unlink()
        for name in ("src/main.rs", ".build/.antt/manifest.json"):
            path = self.root / name
            original = path.read_bytes()
            path.write_bytes(b"private-content")
            with self.assertRaises(source.SourceError) as error:
                source.validate_local(self.root)
            self.assertNotIn("private-content", str(error.exception))
            path.write_bytes(original)
            path.unlink()
            with self.assertRaises(source.SourceError):
                source.validate_local(self.root)
            path.write_bytes(original)


if __name__ == "__main__":
    unittest.main()
