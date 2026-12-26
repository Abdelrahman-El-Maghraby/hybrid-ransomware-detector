"""core/recovery.py: the file recovery store fed by runtime protection.

Everything here works on throwaway files in pytest's temporary folders. The
end-to-end test runs the harmless simulator (tools/encryption_simulator.py)
under the guard, as tests/test_runtime_guard.py does, and the guard may stop
only that simulator."""

import os
import sys
import time
import zlib
from pathlib import Path

import pytest

from core import recovery as R
from core.recovery import Recorder, RecoveryStore
from core.runtime_guard import encrypted_looking

RANDOM = os.urandom(64 * 1024)
TEXT = b"quarterly report, keep me\n" * 400


def store(tmp_path, **kw) -> RecoveryStore:
    return RecoveryStore(tmp_path / "store", **kw)


def test_same_encryption_test_as_the_guard():
    import gzip
    for sample in (RANDOM, TEXT, b"", gzip.compress(RANDOM), b"%PDF-1.7\n" + RANDOM,
                   b"Salted__" + RANDOM, b"\x1f\x8b\xa4\x63" + RANDOM):
        assert R._looks_encrypted(sample) == encrypted_looking(sample[:64 * 1024])


def test_save_read_roundtrip_and_dedup(tmp_path):
    s = store(tmp_path)
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_bytes(TEXT)
    b.write_bytes(TEXT)
    sha = s.save_file(str(a))
    assert sha and s.save_file(str(b)) == sha
    st = s.stats()
    assert st["files"] == 2 and st["versions"] == 2
    assert len(list((tmp_path / "store" / "objects").rglob("*"))) == 2   # one dir, one blob
    v = s.latest(str(a))
    assert v is not None and s.read(v) == TEXT


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_store_is_private(tmp_path):
    s = store(tmp_path)
    (tmp_path / "a.txt").write_bytes(TEXT)
    s.save_file(str(tmp_path / "a.txt"))
    assert (tmp_path / "store").stat().st_mode & 0o077 == 0
    blob = next(p for p in (tmp_path / "store" / "objects").rglob("*") if p.is_file())
    assert blob.stat().st_mode & 0o077 == 0


def test_encrypted_and_large_files_are_not_kept(tmp_path):
    s = store(tmp_path, max_file_bytes=100_000)
    assert s.save_bytes(str(tmp_path / "x.docx"), RANDOM) is None
    assert s.save_bytes(str(tmp_path / "y.txt"), b"a" * 200_000) is None
    assert s.stats()["skipped_encrypted"] == 1 and s.stats()["skipped_large"] == 1
    assert s.paths() == []


def test_versions_are_capped_per_file(tmp_path):
    s = store(tmp_path, versions=2)
    p = str(tmp_path / "a.txt")
    for i in range(4):
        s.save_bytes(p, TEXT + str(i).encode())
    assert s.stats()["versions"] == 2
    assert s.read(s.latest(p)).endswith(b"3")


def test_budget_drops_oldest_extra_versions_first(tmp_path):
    s = store(tmp_path, max_bytes=4000, versions=5)
    only = str(tmp_path / "only.txt")
    many = str(tmp_path / "many.txt")
    s.save_bytes(only, os.urandom(600).hex().encode())          # incompressible-ish text
    for i in range(6):
        s.save_bytes(many, os.urandom(600).hex().encode())
    assert s.used_bytes() <= 4000
    assert s.latest(only) is not None, "a file's only copy went before extra versions"


def test_copies_written_by_a_stopped_process_are_dropped(tmp_path):
    """A half-encrypted file can pass the randomness test; once the guard stops
    its writer, nothing that writer wrote may be restored."""
    s = store(tmp_path)
    p = str(tmp_path / "a.txt")
    s.save_bytes(p, TEXT)                                   # baseline
    half = os.urandom(2048) + TEXT[2048:]
    assert not R._looks_encrypted(half)
    assert s.save_bytes(p, half, pid=4242) is None          # newly random: never kept
    edited = TEXT + b"looks like an ordinary edit\n"
    s.save_bytes(p, edited, pid=4242)
    assert s.read(s.latest(p)) == edited
    assert s.forget_writer([4242]) == 1
    assert s.read(s.latest(p)) == TEXT

    rec = Recorder(s)
    rec.forget([77])
    rec.offer(p, None, pid=77)                              # refused at the door
    assert not rec._queue


def test_damaged_copy_is_refused(tmp_path):
    s = store(tmp_path)
    p = tmp_path / "a.txt"
    p.write_bytes(TEXT)
    sha = s.save_file(str(p))
    blob = tmp_path / "store" / "objects" / sha[:2] / sha
    blob.write_bytes(R.BLOB_MAGIC + zlib.compress(b"something else"))
    with pytest.raises(ValueError):
        s.read(s.latest(str(p)))


def test_baseline_newest_first_within_budget_and_skips(tmp_path):
    root = tmp_path / "docs"
    (root / "sub").mkdir(parents=True)
    (root / "skip").mkdir()
    for i in range(5):
        f = root / f"f{i}.txt"
        f.write_bytes(os.urandom(800).hex().encode())
        os.utime(f, (1_000_000 + i, 1_000_000 + i))
    (root / "sub" / "deep.txt").write_bytes(TEXT)
    (root / "skip" / "no.txt").write_bytes(TEXT + b"x")
    (root / "enc.bin").write_bytes(RANDOM)
    s = store(tmp_path, max_bytes=1 << 20)
    assert s.baseline([str(root)], skip=[str(root / "skip")]) == 6
    assert str(root / "skip" / "no.txt") not in s.paths()
    assert str(root / "enc.bin") not in s.paths()
    assert s.baseline([str(root)]) == 1                           # only the skipped one is new

    small = RecoveryStore(tmp_path / "small", max_bytes=2500)
    small.baseline([str(root)])
    kept = small.paths()
    assert str(root / "f4.txt") in kept and str(root / "f0.txt") not in kept


def test_a_half_encrypted_copy_from_an_unknown_writer_is_not_kept(tmp_path):
    """The best-effort event source cannot always name the writer (pid 0), so
    forget_writer cannot drop the copy it made. A new copy whose start has just
    turned random is refused at the door, whoever wrote it: the good copy stays
    the one that is restored (Windows CI, test_demo_guard: 11 of 12 restored)."""
    root = tmp_path / "docs"
    root.mkdir()
    f = root / "a.txt"
    f.write_bytes(TEXT)
    s = store(tmp_path)
    s.baseline([str(root)])
    half = os.urandom(2048) + TEXT[2048:]          # a writer stopped after one piece
    assert not R._looks_encrypted(half)
    f.write_bytes(half)
    assert s.save_file(str(f), pid=0) is None      # what the recorder offers
    assert s.skipped_encrypted == 1
    assert s.read(s.latest(str(f))) == TEXT
    items = s.damaged([str(root)])
    assert [(Path(i.path).name, i.state) for i in items] == [("a.txt", "partial")]
    res = s.restore(items, tmp_path / "out")
    assert [Path(r).read_bytes() for r in res["restored"]] == [TEXT]
    # an ordinary edit is still kept as the newest good copy
    f.write_bytes(TEXT + b"a normal edit\n")
    assert s.save_file(str(f), pid=0) is not None


def test_a_restored_timestamp_does_not_hide_a_partly_encrypted_file(tmp_path):
    """Same size and the old modification time (an encryptor that puts the
    timestamp back, or one that was stopped before the time changed) must not
    let a file whose start is now random pass as unchanged."""
    root = tmp_path / "docs"
    root.mkdir()
    f = root / "a.txt"
    f.write_bytes(TEXT)
    old = f.stat()
    s = store(tmp_path)
    s.baseline([str(root)])
    with open(f, "r+b") as fh:
        fh.write(os.urandom(2048))
    os.utime(f, ns=(old.st_atime_ns, old.st_mtime_ns))
    assert f.stat().st_size == old.st_size
    items = s.damaged([str(root)])
    assert [(Path(i.path).name, i.state) for i in items] == [("a.txt", "partial")]


def test_partly_encrypted_file_is_found(tmp_path):
    """Intermittent encryption, or a writer stopped after its first piece: only
    the start of the file is random, which the whole-head test does not see."""
    import io
    import zipfile
    root = tmp_path / "docs"
    root.mkdir()
    part, edited, zipped, same, emptied, blank = (
        root / n for n in ("part.txt", "edit.txt", "z.txt", "same.txt", "emptied.txt",
                           "blank.txt"))
    for f in (part, edited, zipped, same, emptied):
        f.write_bytes(TEXT)
    blank.write_bytes(b"")
    s = store(tmp_path)
    s.baseline([str(root)])
    part.write_bytes(os.urandom(2048) + TEXT[2048:])  # first 2 KiB only
    assert not R._looks_encrypted(part.read_bytes())
    edited.write_bytes(TEXT + b"a normal edit\n" * 50)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("r.bin", os.urandom(6000))
    zipped.write_bytes(buf.getvalue())             # a known format is not counted
    emptied.write_bytes(b"")                       # truncated, stopped before writing
    items = s.damaged([str(root)])
    assert sorted((Path(i.path).name, i.state) for i in items) == [
        ("emptied.txt", "partial"), ("part.txt", "partial")]  # blank.txt was always empty
    res = s.restore(items, tmp_path / "out")
    assert [Path(p).read_bytes() for p in res["restored"]] == [TEXT, TEXT]


def test_random_bytes_that_happen_to_look_like_pgp_still_count(tmp_path):
    """Bytes that start with a real OpenPGP session-key packet, written over a
    plain file, still count as damage: ransomware can write one on purpose, and
    with the older one-byte check about 1 random buffer in 2,000 also passed. A
    real container that changed is not damage. (A fixed real header, not a
    search through random buffers: with the strict check none passes.)"""
    from detectors.file_integrity import encrypted_container_format

    # gpg -c's first packet (AES-256, iterated S2K) and the next packet's tag.
    skesk = bytes.fromhex("8c0d0409030aa9f637a0018216faffd2")

    def lucky() -> bytes:
        return skesk + os.urandom(len(TEXT) - len(skesk))

    first = lucky()
    assert encrypted_container_format(first) == "pgp"
    assert not R._looks_encrypted(first)
    root = tmp_path / "docs"
    root.mkdir()
    plain, sealed = root / "plain.txt", root / "sealed.gpg"
    plain.write_bytes(TEXT)
    sealed.write_bytes(first)
    s = store(tmp_path)
    s.baseline([str(root)])
    plain.write_bytes(first)
    sealed.write_bytes(lucky())
    items = s.damaged([str(root)])
    assert [(Path(i.path).name, i.state) for i in items] == [("plain.txt", "partial")]


def test_damaged_and_restore_never_overwrite(tmp_path):
    root = tmp_path / "docs"
    root.mkdir()
    a, b, c = root / "a.txt", root / "b.txt", root / "c.txt"
    for f in (a, b, c):
        f.write_bytes(TEXT + f.name.encode())
    s = store(tmp_path)
    s.baseline([str(root)])
    a.write_bytes(RANDOM)                         # encrypted in place
    b.rename(root / "b.txt.locked")               # renamed away
    items = s.damaged()
    assert {(i.path, i.state) for i in items} == {(str(a), "encrypted"), (str(b), "missing")}
    assert s.damaged([str(tmp_path / "elsewhere")]) == []

    dest = tmp_path / "out"
    res = s.restore(items, dest)
    assert not res["failed"] and len(res["restored"]) == 2
    rel = R._relative(str(a))
    assert (dest / rel).read_bytes() == TEXT + b"a.txt"
    assert a.read_bytes() == RANDOM                 # the original is never touched
    again = s.restore(items, dest)                  # second run: new names, no overwrite
    assert all(".recovered-1" in p for p in again["restored"])


def test_relative_keeps_drive_as_folder():
    from pathlib import PureWindowsPath
    assert R._relative("/home/u/a.txt").parts[-3:] == ("home", "u", "a.txt")
    assert str(R._relative(str(PureWindowsPath("C:/Users/u/a.txt")))).replace("\\", "/") \
        .startswith("C")


def test_a_stored_path_with_dot_dot_cannot_leave_the_restore_folder(tmp_path):
    """Self-pentest F3: "/home/u/../../etc/x" used to restore to dest/../../etc/x."""
    assert ".." not in R._relative("/home/u/../../etc/passwd").parts
    assert R._relative("..") == R._relative("/") == R.PurePath("file")
    s = store(tmp_path)
    victim = tmp_path / "docs" / "a.txt"
    victim.parent.mkdir()
    victim.write_bytes(TEXT)
    s.baseline([str(victim.parent)])
    victim.write_bytes(RANDOM)
    version = s.damaged()[0].version
    crafted = R.RecoveryItem("/x/" + "../" * 12 + str(tmp_path / "escaped.txt").lstrip("/"),
                             "encrypted", version)
    dest = tmp_path / "out"
    res = s.restore([crafted], dest)
    assert not (tmp_path / "escaped.txt").exists()
    assert res["restored"] and all(str(dest) in p for p in res["restored"])


def test_recorder_copies_good_writes_only(tmp_path):
    s = store(tmp_path)
    rec = Recorder(s)
    rec.start()
    good, bad = tmp_path / "good.txt", tmp_path / "bad.txt"
    good.write_bytes(TEXT)
    bad.write_bytes(RANDOM)
    rec.offer(str(good), None)
    rec.offer(str(bad), None)                       # content checked by the worker
    rec.offer(str(bad), True)                       # the source already knew: not queued
    rec.drain()
    rec.stop()
    assert s.paths() == [str(good)]


def test_recorder_queue_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "QUEUE_SIZE", 2)
    rec = Recorder(store(tmp_path))                 # not started: nothing drains
    for i in range(5):
        rec.offer(f"/nowhere/{i}", None)
    assert rec.dropped == 3


def versions_of(s, path):
    return [s.read(R.StoredVersion(*row)) for row in s._db.execute(
        "SELECT path, sha256, size, mtime, saved_at FROM versions WHERE path=? ORDER BY saved_at",
        (str(path),))]


def test_a_file_is_copied_when_it_has_settled(tmp_path, monkeypatch):
    """A program saves in pieces, and each piece is an event. One copy, of the finished file: a
    copy of every piece would push the good older versions out (CR-51)."""
    monkeypatch.setattr(R, "SETTLE_SECONDS", 0.4)
    s, path = store(tmp_path), tmp_path / "report.txt"
    rec = Recorder(s)
    rec.start()
    try:
        for size in (400, 4000, len(TEXT)):
            path.write_bytes(TEXT[:size])
            rec.offer(str(path), False)
            time.sleep(0.1)
        assert versions_of(s, path) == []                   # not settled yet
        deadline = time.monotonic() + 10
        while not versions_of(s, path) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert versions_of(s, path) == [TEXT]
    finally:
        rec.stop()
    assert versions_of(s, path) == [TEXT]


def test_a_file_that_never_rests_is_copied_too(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "SETTLE_SECONDS", 5.0)
    monkeypatch.setattr(R, "LONGEST_WAIT", 0.3)
    s, path = store(tmp_path), tmp_path / "events.log"
    rec = Recorder(s)
    rec.start()
    try:
        deadline = time.monotonic() + 10
        while not versions_of(s, path) and time.monotonic() < deadline:
            with open(path, "ab") as fh:
                fh.write(b"one more line\n")
            rec.offer(str(path), False)
            time.sleep(0.02)
        assert versions_of(s, path) != []
    finally:
        rec.stop()


def test_what_still_waits_is_copied_at_the_end(tmp_path):
    s, files = store(tmp_path), [tmp_path / f"{i}.txt" for i in range(3)]
    rec = Recorder(s)
    rec.start()
    for path in files:
        path.write_bytes(TEXT + path.name.encode())
        rec.offer(str(path), False)
    rec.stop()                                              # long before the quiet second is over
    assert len(s.paths()) == 3 and not rec._queue


def test_an_emptied_file_is_no_version(tmp_path):
    """Many programs empty a file before they write it again; so does an encryptor."""
    s, path = store(tmp_path, versions=1), tmp_path / "a.txt"
    s.save_bytes(str(path), TEXT)
    assert s.save_bytes(str(path), b"") is None
    assert versions_of(s, path) == [TEXT]


def test_a_partly_random_new_file_pushes_no_good_copy_out(tmp_path):
    """An encryptor that encrypts each file in part and gives it a new name: there is no older
    copy of that name to compare with. Its files must not use up the space of the good ones."""
    good = [os.urandom(500).hex().encode() for _ in range(4)]
    s = store(tmp_path, max_bytes=3500)
    for i, data in enumerate(good):
        assert s.save_bytes(str(tmp_path / f"{i}.txt"), data)
    for i in range(6):
        half = os.urandom(2048) + TEXT[2048:]
        assert not R._looks_encrypted(half)
        s.save_bytes(str(tmp_path / f"{i}.txt.locked"), half)
    assert [versions_of(s, tmp_path / f"{i}.txt") for i in range(4)] == [[g] for g in good]
    assert s.skipped_budget >= 5


def test_validation(tmp_path):
    from engine.validation import validate_config
    docs = tmp_path / "docs"
    docs.mkdir()
    base = {"runtime_guard": True, "runtime_guard_dirs": str(docs), "recovery_store": True,
            "recovery_dir": str(tmp_path / "rec")}
    _e, warnings = validate_config(dict(base, runtime_guard=False))
    assert any("nothing feeds the store" in w for w in warnings)
    errors, _w = validate_config(dict(base, recovery_dir=str(docs / "inside")))
    assert any("RECOVERY_DIR is inside" in e for e in errors)
    errors, _w = validate_config(base)
    assert not any("RECOVERY" in e for e in errors)
    errors, _w = validate_config({"recovery_versions": 0})
    assert any("RECOVERY_VERSIONS" in e for e in errors)


def test_guard_from_config_attaches_the_store(tmp_path, monkeypatch):
    from core import runtime_guard as G
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "a.txt").write_bytes(TEXT)
    cfg = {"runtime_guard": True, "runtime_guard_dirs": str(docs),
           "runtime_guard_source": "watchdog", "recovery_store": True,
           "recovery_dir": str(tmp_path / "rec"), "recovery_max_mb": 64}
    guard = G.guard_from_config(cfg)
    assert guard is not None and guard.recorder is not None
    guard._baseline.join(timeout=30)
    assert guard.recorder.store.paths() == [str(docs / "a.txt")]
    assert guard.status()["recovery"]["files"] == 1
    guard.stop()
    assert G.guard_from_config(dict(cfg, recovery_store=False)).recorder is None


def recover_after_attack(source_factory, n=60, sim_args=("--hold", "0.04", "--delay", "0.01")):
    """Baseline, run the simulator under the guard until it is stopped, then
    check that every file it encrypted comes back with its original content.
    Returns (encrypted files, restored files). Shared with the fanotify tests."""
    import subprocess
    import tempfile
    import time

    from core.containment import ancestors, contain_pids, process_table
    from core.runtime_guard import BehaviourTracker, RuntimeGuard
    from tests.test_runtime_guard import SIM, finish, make_victims

    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as r:
        folder = Path(d)
        make_victims(folder, n)
        originals = {p.name: p.read_bytes() for p in folder.glob("doc_*.txt")}
        s = RecoveryStore(Path(r) / "rec")
        keep = ancestors(os.getpid(), process_table())
        stopped: list = []
        sim = None

        def stopper(v):
            res = contain_pids([v.pid], keep=keep)
            stopped.extend(res.pids)
            return {"stopped": res.stopped, "skipped": res.skipped, "failed": res.failed,
                    "pids": res.pids}

        guard = RuntimeGuard(source_factory([d]), BehaviourTracker(), stopper,
                             may_stop=lambda pid: sim is not None and pid == sim.pid)
        guard.recorder = Recorder(s)
        assert s.baseline([d]) == n + 1                 # the files and the marker
        if not guard.start():
            pytest.skip(f"{guard.source.name} source unavailable here")
        time.sleep(0.5)
        try:
            sim = subprocess.Popen([sys.executable, str(SIM), d, *sim_args],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and not stopped and sim.poll() is None:
                time.sleep(0.02)
            assert stopped[:1] == [sim.pid], "the simulator was not stopped"
            time.sleep(0.3)
            guard.recorder.drain()
            items = s.damaged([d])
            encrypted = {p.name for p in folder.glob("doc_*.txt")
                         if not p.read_bytes().startswith(b"quarterly")}
            assert encrypted, "the simulator encrypted nothing before the stop"
            assert {Path(i.path).name for i in items} == encrypted
            res = s.restore(items, Path(r) / "out")
            assert not res["failed"]
            for p in res["restored"]:
                assert Path(p).read_bytes() == originals[Path(p).name]
            return encrypted, res["restored"]
        finally:
            guard.stop()
            finish(sim, guard.source)


def test_files_encrypted_before_the_stop_are_recovered():
    """End to end with the best-effort source (every OS). The simulator writes
    each file in pieces, so a half-encrypted file is seen too; it must not
    become the copy that is restored."""
    from core import runtime_sources as S
    # 200 files: with 60 the simulator sometimes finished before the
    # best-effort source saw it on a busy Linux runner (CI, Python 3.9)
    encrypted, restored = recover_after_attack(S.WatchdogSource, n=200)
    assert len(restored) == len(encrypted)


def test_cli_recover(tmp_path, monkeypatch, capsys):
    """--recover-list and --recover DEST, called the way main() calls them."""
    import argparse

    import RansomwareScanner as RS
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "a.txt").write_bytes(TEXT)
    rec = tmp_path / "rec"
    monkeypatch.setitem(RS.CONFIG, "recovery_dir", str(rec))
    args = argparse.Namespace(recover=None, recover_list=True, recover_under=[])
    with pytest.raises(SystemExit):                         # no store yet
        RS._recover_files(args)
    s = RecoveryStore(rec)
    s.baseline([str(docs)])
    s.close()
    (docs / "a.txt").write_bytes(RANDOM)
    RS._recover_files(args)
    assert "encrypted" in capsys.readouterr().out
    out = tmp_path / "out"
    RS._recover_files(argparse.Namespace(recover=str(out), recover_list=False,
                                         recover_under=[str(docs)]))
    restored = list(out.rglob("a.txt"))
    assert len(restored) == 1 and restored[0].read_bytes() == TEXT
    with pytest.raises(SystemExit):                         # not empty: refused
        RS._recover_files(argparse.Namespace(recover=str(out), recover_list=False,
                                             recover_under=[]))
