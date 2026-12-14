"""Artifact writer: safe paths, hashes, permissions and redacted content."""

import hashlib

from vuln_scanner.store.artifacts import ArtifactWriter, safe_component


def test_safe_component_blocks_traversal():
    assert "/" not in safe_component("../../etc/passwd")
    assert ".." not in safe_component("../../etc/passwd").split("_")


def test_safe_component_is_bounded():
    name = safe_component("x" * 300)
    assert len(name) <= 89


def test_write_returns_hash_and_size(tmp_path):
    writer = ArtifactWriter(tmp_path / "artifacts")
    record = writer.write(tool="nmap", target="https://lab.test/a?b=1", kind="stdout", content="hello")
    assert record.path.exists()
    assert record.sha256 == hashlib.sha256(b"hello").hexdigest()
    assert record.size == 5
    assert record.path.read_text() == "hello"


def test_write_uses_restrictive_permissions(tmp_path):
    writer = ArtifactWriter(tmp_path / "artifacts")
    record = writer.write(tool="nmap", target="t", kind="stderr", content="oops")
    assert record.path.stat().st_mode & 0o777 == 0o600
    assert record.path.parent.stat().st_mode & 0o777 == 0o700


def test_write_stays_under_root(tmp_path):
    root = tmp_path / "artifacts"
    writer = ArtifactWriter(root)
    record = writer.write(tool="../../evil", target="../../etc/passwd", kind="stdout", content="x")
    assert root.resolve() in record.path.resolve().parents
