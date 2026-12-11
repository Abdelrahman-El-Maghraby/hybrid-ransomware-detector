"""A1 (part 5.7b): core/quarantine.py paths the vault tests leave out.

Every item is an inert text file in a temporary folder, vaulted with a fixed
test key. The "tampered" and "cut" cases rewrite bytes of a vault file the test
has just written; nothing outside the temporary folder is read or changed."""

import os
import struct
import types
from pathlib import Path

import pytest

from core import quarantine as q

pytestmark = pytest.mark.skipif(not q.QUARANTINE_AVAILABLE, reason="cryptography not installed")

KEY = bytes(range(32))


@pytest.fixture
def vault(tmp_path):
    return q.QuarantineVault(tmp_path / "vault", tmp_path / "keys", chunk_size=4096,
                             master_key=KEY)


def _inert(tmp_path, name="sample.txt", data=b"inert test content\n" * 50):
    path = tmp_path / "files" / name
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(data)
    return path


def _vaulted(vault, tmp_path):
    meta = vault.quarantine(_inert(tmp_path), reason="test")
    return meta, Path(meta["vault_file"])


def _first_frame(raw):
    """Offset of the first ciphertext frame: magic, salt, prefix, header, metadata."""
    head = len(q.MAGIC) + 16 + 8
    _chunk, meta_len = q._HEADER.unpack(raw[head:head + q._HEADER.size])
    return head + q._HEADER.size + meta_len


# --------------------------------------------------------------- set-up and keys

def test_the_audit_user_falls_back_when_no_login_name(monkeypatch):
    import getpass

    def no_user():
        raise KeyError("no passwd entry")
    monkeypatch.setattr(getpass, "getuser", no_user)
    assert q._os_user() == "unknown user"


def test_without_cryptography_the_vault_refuses_and_the_self_test_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(q, "QUARANTINE_AVAILABLE", False)
    with pytest.raises(q.QuarantineError, match="needs the 'cryptography' package"):
        q.QuarantineVault(tmp_path / "v", tmp_path / "k")
    assert q.QuarantineVault.self_test() is False


@pytest.mark.parametrize("key", [b"short", "x" * 32, bytes(33)])
def test_a_master_key_must_be_32_bytes(tmp_path, key):
    with pytest.raises(q.QuarantineError, match="exactly 32 bytes"):
        q.QuarantineVault(tmp_path / "v", tmp_path / "k", master_key=key)


def test_a_corrupt_key_file_is_never_replaced(tmp_path):
    keys = tmp_path / "k"
    keys.mkdir()
    (keys / q.KEY_FILE_NAME).write_bytes(b"\x01" * 31)
    vault = q.QuarantineVault(tmp_path / "v", keys)
    with pytest.raises(q.QuarantineError, match=r"corrupt \(31 bytes, expected 32\)"):
        vault.key_fingerprint()
    assert (keys / q.KEY_FILE_NAME).read_bytes() == b"\x01" * 31


def test_a_key_created_meanwhile_by_another_process_is_used(tmp_path, monkeypatch):
    keys = tmp_path / "k"
    theirs = bytes(reversed(range(32)))

    def lose_the_race(path, data, create_only=False):
        Path(path).write_bytes(theirs)             # the other process wrote first
        raise FileExistsError(path)
    monkeypatch.setattr(q, "write_atomic", lose_the_race)
    vault = q.QuarantineVault(tmp_path / "v", keys)
    assert vault._master_key == theirs


# ------------------------------------------------------------------------ ids

def test_ids_must_be_given_and_unambiguous(vault):
    vault.vault_dir.mkdir(parents=True)
    for name in ("abc111", "abc222"):
        (vault.vault_dir / f"{name}.quar").write_bytes(b"")
    with pytest.raises(q.QuarantineError, match="Empty quarantine id"):
        vault.resolve_id("  ")
    with pytest.raises(q.QuarantineError, match="ambiguous"):
        vault.resolve_id("abc")
    with pytest.raises(q.QuarantineError, match="No quarantined item"):
        vault.resolve_id("zzz")
    assert vault.resolve_id("ABC1") == "abc111"


# ----------------------------------------------------------------- quarantine

def test_symbolic_links_and_folders_are_not_quarantined(vault, tmp_path):
    target = _inert(tmp_path)
    link = tmp_path / "files" / "link.txt"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links not available")
    with pytest.raises(q.QuarantineError, match="symbolic link"):
        vault.quarantine(link)
    with pytest.raises(q.QuarantineError, match="File not found"):
        vault.quarantine(tmp_path / "files")
    assert target.exists()


def test_a_vault_that_fails_its_check_is_removed_and_the_original_kept(vault, tmp_path,
                                                                        monkeypatch):
    src = _inert(tmp_path)
    monkeypatch.setattr(vault, "_decrypt_stream", lambda path, sink: ({}, "0" * 64))
    with pytest.raises(q.QuarantineError, match="verification failed"):
        vault.quarantine(src)
    assert src.exists()
    assert list(vault.vault_dir.glob("*.quar")) == []


def test_the_original_stays_when_its_path_cannot_be_checked(vault, tmp_path, monkeypatch):
    src = _inert(tmp_path)

    class Os:                                       # this module's os only
        def __getattr__(self, name):
            return getattr(os, name)

        @staticmethod
        def lstat(path):
            raise OSError("gone")
    monkeypatch.setattr(q, "os", Os())
    meta = vault.quarantine(src)
    assert meta["original_removed"] is False and src.exists()
    assert vault.verify(meta["id"])


def test_the_original_stays_when_it_cannot_be_deleted(vault, tmp_path, monkeypatch, caplog):
    src = _inert(tmp_path)
    real_unlink = Path.unlink

    def unlink(self, missing_ok=False):
        if self == src.resolve():
            raise PermissionError("locked by another program")
        return real_unlink(self, missing_ok=missing_ok)
    monkeypatch.setattr(Path, "unlink", unlink)
    meta = vault.quarantine(src)
    assert meta["original_removed"] is False and src.exists()
    assert "could not delete the original" in caplog.text


# ------------------------------------------------------- damaged vault files

def _rewrite(path, change):
    raw = bytearray(path.read_bytes())
    path.write_bytes(bytes(change(raw)))


@pytest.mark.parametrize("change, message", [
    (lambda raw: b"NOTVAULT" + raw[8:], "bad magic"),
    (lambda raw: raw[:20], "Truncated vault header"),
    (lambda raw: raw[:36] + struct.pack(">I", 2 * 1024 * 1024) + raw[40:],
     "Implausible metadata length"),
    (lambda raw: raw[:_first_frame(raw)], "truncated before the end-of-file frame"),
    (lambda raw: raw[:_first_frame(raw)] + struct.pack(">I", 10 ** 6)
     + raw[_first_frame(raw) + 4:], "Implausible frame length"),
    (lambda raw: raw[:_first_frame(raw) + 40], "Truncated ciphertext frame"),
    (lambda raw: raw + b"!", "Unexpected data after end-of-file frame"),
])
def test_a_damaged_vault_file_is_reported_not_decrypted(vault, tmp_path, change, message):
    meta, path = _vaulted(vault, tmp_path)
    _rewrite(path, change)
    with pytest.raises(q.QuarantineError, match=message):
        vault.read_metadata(meta["id"])
    assert vault.verify(meta["id"]) is False


# -------------------------------------------------------------------- restore

def test_restore_into_a_folder_uses_the_original_name(vault, tmp_path):
    meta, _ = _vaulted(vault, tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    restored = vault.restore(meta["id"], destination=out)
    assert restored == out / "sample.txt"
    assert restored.read_bytes() == b"inert test content\n" * 50


def test_a_restore_whose_content_does_not_match_leaves_nothing_behind(vault, tmp_path,
                                                                       monkeypatch):
    meta, _ = _vaulted(vault, tmp_path)
    real = vault._decrypt_stream

    def decrypt(path, sink):
        found, digest = real(path, sink)
        return found, (digest if sink is None else "0" * 64)
    monkeypatch.setattr(vault, "_decrypt_stream", decrypt)
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(q.QuarantineError, match="does not match the recorded SHA-256"):
        vault.restore(meta["id"], destination=out / "back.txt")
    assert list(out.iterdir()) == []                  # no temp file, no placeholder
    assert vault.verify(meta["id"])                   # still in the vault


def test_is_empty_file_is_false_when_the_file_cannot_be_examined():
    def broken():
        raise OSError("I/O error")
    assert q._is_empty_file(types.SimpleNamespace(is_file=broken)) is False
