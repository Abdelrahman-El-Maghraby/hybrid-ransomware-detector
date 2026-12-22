"""Who wrote a changed file? The rules of the best-effort source (core/runtime_sources.py).

The system names the processes that have a file open, not its writer. Real files are changed here;
the lookup is scripted, so each case is the same on every system: `known=True` is what Linux and
macOS say (open for writing), `known=False` is Windows, which does not tell reading from writing
and gives the state of the file at that moment and how much each process has written (CR-50)."""

import os
import subprocess
import sys
import time

import pytest

from core import containment
from core import runtime_sources as S
from core.containment import Holder
from core.open_files import Seen, state
from core.recovery import Recorder, RecoveryStore
from core.runtime_guard import BehaviourTracker, RuntimeGuard

TEXT = b"quarterly report, first quarter\n" * 300
WORD = "Microsoft Word"


def make(folder, n):
    paths = []
    for i in range(n):
        path = os.path.join(str(folder), f"doc_{i:03d}.txt")
        with open(path, "wb") as fh:
            fh.write(TEXT)
        os.utime(path, (time.time() - 5000,) * 2)        # last saved long ago
        paths.append(path)
    return paths


def encrypt(paths):
    for path in paths:
        with open(path, "wb") as fh:
            fh.write(os.urandom(8192))


def write(paths, data, when):
    """Files last written `when` seconds after a moment in the past."""
    for path in paths:
        with open(path, "wb") as fh:
            fh.write(data)
        os.utime(path, (1_800_000_000 + when,) * 2)


class Stage:
    """The source with a lookup that finds what `open` says: (pid, name, path) for each open file.
    On Windows (known=False) `written` gives the bytes of each process that can be asked, and the
    files in `changing` were changed while Windows was asked who has them open."""

    def __init__(self, folder, known=True, **kw):
        self.known, self.open, self.looks = known, [], 0
        self.written, self.changing = {}, set()
        self.source = S.WatchdogSource([str(folder)], holders=self.lookup, **kw)

    def lookup(self, _dirs, _files):
        self.looks += 1
        out = []
        for pid, name, path in self.open:
            at, holder = state(path), Holder(pid, name, files=[path])
            if at is not None and not self.known:
                holder.seen = {path: Seen(path, pid, at, path not in self.changing,
                                          self.written.get(pid))}
            out.append(holder)
        return out

    def step(self, paths, now):
        return self.source.attribute(paths, now=now)


both = pytest.mark.parametrize("known", [True, False], ids=["writing-known", "windows"])


# ------------------------------------------------------------------ nobody is accused for nothing
@both
def test_a_program_that_only_has_a_document_open_is_not_the_writer(tmp_path, known):
    """Word and LibreOffice keep every document open that the user has on the screen. An encryptor
    that no look ever finds works in the same folder: the old rule ("the only process that holds
    anything there") stopped Word."""
    docs, stage = make(tmp_path, 40), Stage(tmp_path, known)
    stage.open = [(4242, WORD, docs[0]), (4242, WORD, docs[1])]
    events = []
    for i in range(8):
        batch = docs[5 * i:5 * i + 5]
        encrypt(batch)
        events += stage.step(batch, 10 + 0.2 * i)
    assert stage.looks and [e for e in events if e.pid] == []
    assert stage.source.unattributed == 40


def test_a_reader_of_the_changed_files_is_not_the_writer(tmp_path):
    """A sync client opens each file after it was changed, to upload it (Windows: known=False)."""
    docs, stage = make(tmp_path, 30), Stage(tmp_path, known=False)
    events = []
    for i in range(10):
        batch = docs[3 * i:3 * i + 3]
        encrypt(batch)
        stage.open = [(77, "OneDrive.exe", batch[0])]
        events += stage.step(batch, 10 + 0.2 * i)
    assert [e for e in events if e.pid] == []


@both
def test_an_ordinary_save_makes_nobody_a_writer(tmp_path, known):
    """An editor saves two notes; right after that somebody unseen encrypts files beside them."""
    docs, stage = make(tmp_path, 20), Stage(tmp_path, known)
    events = []
    for i, note in enumerate(docs[:4]):
        stage.open = [(55, "editor", docs[i + 1])]
        with open(note, "ab") as fh:
            fh.write(b"one more line\n")
        events += stage.step([note], 10 + 0.2 * i)
    stage.open = []
    encrypt(docs[4:])
    events += stage.step(docs[4:], 11)
    assert {e.pid for e in events} == {0}


@both
def test_who_had_the_files_open_before_is_not_the_writer(tmp_path, known):
    """A backup has read two documents. Seconds later somebody unseen encrypts them."""
    docs, stage = make(tmp_path, 12), Stage(tmp_path, known)
    encrypt(docs[:1])                                    # looks begin
    stage.open = [(88, "backup", docs[10]), (88, "backup", docs[11])]
    stage.step(docs[:1], 10)
    stage.open = []
    for when, batch in ((12, docs[1:2]), (12.5, docs[2:])):
        encrypt(batch)
        assert stage.step(batch, when) == []
    assert stage.step([], 12.6) == [] and stage.source.waiting() == 12


@both
@pytest.mark.parametrize("later", [3, 0, -5000], ids=["later", "same-time", "old-time-put-back"])
def test_who_saved_the_files_before_is_not_the_writer(tmp_path, known, later):
    """An editor saves two notes and closes them. Three seconds later somebody unseen encrypts them,
    and may give them the time they had before."""
    docs, stage = make(tmp_path, 12), Stage(tmp_path, known)
    encrypt(docs[:1])                                    # looks begin
    write(docs[10:], TEXT + b"one more line", 10)
    stage.open = [(55, "editor", docs[10]), (55, "editor", docs[11])]
    stage.step(docs[:1], 10)
    stage.open = []
    write(docs[1:], os.urandom(8192), 10 + later)
    assert stage.step(docs[1:], 13) == [] and stage.source.waiting() == 12


def test_one_file_is_not_enough_and_the_same_file_counts_once(tmp_path):
    docs, stage = make(tmp_path, 12), Stage(tmp_path)
    for i in range(4):                                   # one container file, saved again and again
        stage.open = [(55, "vault", docs[0])]
        encrypt(docs[:1])
        assert stage.step(docs[:1], 10 + i) == []
        stage.open = []
        assert stage.step(docs[:1], 10.5 + i) == []
    encrypt(docs[1:])
    assert stage.step(docs[1:], 14) == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths")
def test_protected_programs_and_this_tool_are_never_the_writer(tmp_path):
    docs, stage = make(tmp_path, 12), Stage(tmp_path)
    who = {"system": Holder(77, "tracker-miner-fs-3", exe="/usr/libexec/tracker-miner-fs-3"),
           "critical": Holder(78, "csrss", critical=True), "me": Holder(os.getpid(), "me"),
           "disguised": Holder(500, "svchost.exe", exe="/tmp/drop/svchost.exe")}

    def named_for(kind):
        def lookup(_dirs, _files):
            holder = who[kind]
            holder.files = list(held)
            return [holder]
        stage.source = S.WatchdogSource([str(tmp_path)], holders=lookup)
        out = []
        for i in range(4):
            held[:] = docs[2 * i + 2:2 * i + 3]
            encrypt(docs[2 * i:2 * i + 2])
            out += stage.step(docs[2 * i:2 * i + 2], 10 + 0.1 * i)
        return {e.pid for e in out}

    held = []
    assert [named_for(kind) for kind in ("system", "critical", "me")] == [set()] * 3
    assert named_for("disguised") == {500}               # a borrowed name protects nobody


# ------------------------------------------------------------------ the encryptor is found
def run_encryptor(stage, docs, steps, finish=lambda paths: paths, start=10.0):
    """An encryptor does two files a step; each look finds it at the one after them."""
    out = []
    for i in range(steps):
        done, following = docs[2 * i:2 * i + 2], docs[2 * i + 2]
        encrypt(done)
        stage.open = [(500, "enc", following)]
        out.append(stage.step(finish(done), start + 0.1 * i))
    return out


@both
def test_the_writer_is_named_from_the_second_file_on(tmp_path, known):
    docs, stage = make(tmp_path, 20), Stage(tmp_path, known)
    first, second, third, fourth = run_encryptor(stage, docs, 4)
    assert first == second == []                         # seen, but nothing shown yet
    # two files that it had open were changed after that: all that waited are its work
    assert [(e.pid, e.process, e.path, e.encrypted, e.ts) for e in third] == [
        (500, "enc", path, True, 10 + 0.1 * (i // 2)) for i, path in enumerate(docs[:6])]
    assert [e.path for e in fourth] == docs[6:8]
    assert stage.source.unattributed == 0


@both
def test_a_new_name_does_not_hide_the_writer(tmp_path, known):
    """Most families append their own ending: the file that was seen open has another name now."""
    docs, stage = make(tmp_path, 20), Stage(tmp_path, known)

    def lock(paths):
        for path in paths:
            os.replace(path, path + ".locked")
        return [path + ".locked" for path in paths]

    events = run_encryptor(stage, docs, 4, finish=lock)
    assert {(e.pid, os.path.basename(e.path)[-7:]) for step in events for e in step} == {
        (500, ".locked")}
    assert [len(step) for step in events] == [0, 0, 6, 2]


@both
def test_the_encryptor_is_stopped_and_not_word(tmp_path, known):
    docs, stage = make(tmp_path, 40), Stage(tmp_path, known)
    stopped = []
    guard = RuntimeGuard(stage.source, BehaviourTracker(),
                         lambda v: stopped.append((v.pid, v.process)) or {"pids": [v.pid]})
    for i in range(10):
        encrypt(docs[2 * i:2 * i + 2])
        stage.open = [(4242, WORD, docs[0]), (4242, WORD, docs[39]), (500, "enc", docs[2 * i + 2])]
        guard.handle(stage.step(docs[2 * i:2 * i + 2], 10 + 0.1 * i))
    assert stopped == [(500, "enc")]


@both
def test_a_second_encryptor_is_stopped_too(tmp_path, known):
    """What still changes after the first one was stopped is not its work."""
    docs, stage = make(tmp_path, 80), Stage(tmp_path, known)
    stopped = []
    guard = RuntimeGuard(stage.source, BehaviourTracker(), lambda v: (
        stopped.append(v.pid) or {"stopped": [v.process], "pids": [v.pid]}))
    for i in range(16):
        pid = 500 if i < 8 else 600
        encrypt(docs[2 * i:2 * i + 2])
        stage.open = [(pid, "enc", docs[2 * i + 2])]
        guard.handle(stage.step(docs[2 * i:2 * i + 2], 10 + 0.1 * i))
    assert stopped == [500, 600]


@both
def test_a_busy_computer_does_not_hide_the_writer(tmp_path, known):
    """An encryptor that keeps every processor busy holds this tool up, too: here it looks once in
    three seconds. The files tell that they were being written when the encryptor had them open."""
    docs, stage = make(tmp_path, 50), Stage(tmp_path, known)
    events = []
    write(docs[:1], os.urandom(8192), -1)
    for i in range(5):
        batch, at_work = docs[8 * i:8 * i + 8], docs[8 * i + 8]
        write(batch[1:], os.urandom(8192), 3 * i - 1)
        write([at_work], os.urandom(4096), 3 * i)            # the look finds it half done,
        stage.open = [(500, "enc", at_work)]
        events += stage.step(batch, 10 + 3 * i)
        write([at_work], os.urandom(8192), 3 * i + 0.05)     # and a moment later it is done
    assert {e.pid for e in events} == {500} and len(events) == 40


def test_a_note_counts_and_waits_for_its_writer_too(tmp_path):
    docs, stage = make(tmp_path, 10), Stage(tmp_path)
    note = tmp_path / "HOW_TO_DECRYPT.txt"
    note.write_text("pay")
    assert stage.step([str(note)], 10) == [] and stage.source.unattributed == 1
    events = [e for step in run_encryptor(stage, docs, 3, start=10.1) for e in step]
    assert (500, str(note), False) in [(e.pid, e.path, e.encrypted) for e in events]


def test_the_one_with_the_most_proofs_is_the_writer(tmp_path):
    """A backup that reads ahead of the encryptor is shown with a file now and then."""
    docs, stage = make(tmp_path, 40), Stage(tmp_path, known=False)
    events = []
    for i in range(9):
        encrypt(docs[2 * i:2 * i + 2])
        stage.open = [(500, "enc", docs[2 * i + 2])]
        if i % 3 == 0:
            stage.open.append((88, "backup", docs[2 * i + 3]))
        events += stage.step(docs[2 * i:2 * i + 2], 10 + 0.1 * i)
    assert len(events) == 18 and {e.pid for e in events} == {500}


def test_of_two_with_the_same_proofs_the_one_that_wrote_more_is_the_writer(tmp_path):
    """A program that shows each file (a preview) has it open while it is being encrypted."""
    docs, stage = make(tmp_path, 20), Stage(tmp_path, known=False)
    events = []
    for i in range(4):
        encrypt(docs[2 * i:2 * i + 2])
        stage.written = {500: 16384 * i, 99: 200 * i}
        stage.open = [(500, "enc", docs[2 * i + 2]), (99, "preview", docs[2 * i + 2])]
        events += stage.step(docs[2 * i:2 * i + 2], 10 + 0.1 * i)
    assert len(events) == 8 and {e.pid for e in events} == {500}


# ------------------------------------------------------------------ Windows: how much it has written
@pytest.mark.parametrize("wrote, named", [(16384, True), (50, False), (None, False)],
                         ids=["the-encryptor", "a-virus-scanner", "not-ours-to-ask"])
def test_a_file_that_changed_during_the_question(tmp_path, wrote, named):
    """Windows takes 1 to 10 ms to tell who has a file open. When the file was changed meanwhile, the
    answer names its writer, or a program that opened it right after the writer had closed it."""
    docs, stage = make(tmp_path, 20), Stage(tmp_path, known=False)
    stage.changing = set(docs)
    events = []
    for i in range(5):
        encrypt(docs[2 * i:2 * i + 2])
        stage.written = {} if wrote is None else {500: 1_000_000 + wrote * i}
        stage.open = [(500, "it", docs[2 * i + 2])]
        events += stage.step(docs[2 * i:2 * i + 2], 10 + 0.1 * i)
    assert [e.path for e in events] == (docs[:10] if named else [])


def test_nobody_is_charged_with_more_than_it_has_written(tmp_path):
    """A program is shown with two files. The other files are the work of somebody unseen: it cannot
    have written them all."""
    docs, stage = make(tmp_path, 40), Stage(tmp_path, known=False)
    stage.written = {55: 1000}
    encrypt(docs[:20])
    stage.open = [(55, "editor", docs[20]), (55, "editor", docs[21])]
    assert stage.step(docs[:20], 10) == []
    encrypt(docs[20:30])
    stage.open, stage.written = [(55, "editor", docs[39])], {55: 1000 + 2 * 8192}
    events = stage.step(docs[20:30], 10.1)
    assert [(e.pid, e.path) for e in events] == [(55, path) for path in docs[20:22]]
    assert stage.source.waiting() == stage.source.unattributed == 28
    stage.written = {55: 1000 + 30 * 8192}              # now it can be all: its work goes on
    assert {(e.pid, e.path) for e in stage.step([], 10.2)} == {
        (55, path) for path in docs[:20] + docs[22:30]}


def test_a_file_that_was_not_asked_about_was_not_let_go(tmp_path):
    """An editor has 30 documents open, and all are encrypted meanwhile. A look does not ask about
    all of them: that nobody was found there means nothing."""
    docs, stage = make(tmp_path, 30), Stage(tmp_path, known=False)
    real, asked = stage.source._holders, []

    def lookup(dirs, files):
        asked.append(len(files))
        return [h for h in real(dirs, files) if not stage.source.waiting() or h.files[0] in files
                or stage.looks == 1]
    stage.source._holders = lookup
    encrypt(docs[:1])
    stage.open = [(4242, WORD, path) for path in docs]
    assert stage.step(docs[:1], 10) == []
    events = []
    for i in range(1, 8):
        encrypt(docs[4 * i:4 * i + 4])
        events += stage.step(docs[4 * i:4 * i + 4], 10 + 0.1 * i)
    assert events == [] and max(asked) == S.MAX_HELD_FILES + 1


def test_a_look_that_failed_is_no_proof(tmp_path, monkeypatch):
    """An editor has two documents open, and somebody else encrypts them. On a busy computer lsof
    does not answer in time: that the editor was not found then says nothing about it."""
    docs, answers = make(tmp_path, 3), [True, False]

    def lookup(*_args):
        if not answers.pop(0):
            raise subprocess.TimeoutExpired("lsof", 5)
        return [Holder(55, "editor", files=docs[:2], started="then")]
    for name in ("_linux_holders", "_windows_holders", "_lsof_holders"):
        monkeypatch.setattr(containment, name, lookup)
    source = S.WatchdogSource([str(tmp_path)])
    encrypt(docs[:2])
    assert source.attribute(docs[:2], now=10) == []
    events = source.attribute(docs[2:], now=10.1)        # an ordinary change is told all the same
    assert [(e.pid, e.path) for e in events] == [(0, docs[2])]
    assert source.waiting() == 2 and answers == []


def test_linux_looks_at_the_protected_folders_as_a_whole(tmp_path, monkeypatch):
    """/proc lists the open files of each process, whatever their folder. The next folder of an
    encryptor is seen before the first change in it; elsewhere each folder costs time."""
    folder = tmp_path / "sub"
    folder.mkdir()
    asked = []
    monkeypatch.setattr(containment, "look_up_holders",
                        lambda dirs, files: asked.append((list(dirs), list(files))) or [])
    (first, second), source = make(folder, 2), S.WatchdogSource([str(tmp_path)])
    encrypt([first, second])
    for system in ("linux", "win32"):
        monkeypatch.setattr(S.sys, "platform", system)
        source.attribute([first, second], now=10)
    assert asked == [([str(tmp_path)], [second]), ([str(folder)], [second])]


# ------------------------------------------------------------------ what is kept, and how long
def test_nobody_is_asked_about_ordinary_changes(tmp_path):
    """Only an encrypted-looking file or a note is worth a look: ordinary work is not disturbed."""
    docs, stage = make(tmp_path, 5), Stage(tmp_path)
    events = stage.step([*docs, str(tmp_path / "gone.txt")], 10)
    assert [(e.pid, e.encrypted) for e in events] == [(0, False)] * 6
    assert stage.looks == 0 and stage.source.unattributed == 0


def test_a_change_waits_ten_seconds_and_looks_stop_when_nothing_new_comes(tmp_path):
    docs, stage = make(tmp_path, 12), Stage(tmp_path)
    encrypt(docs[:2])
    assert stage.step(docs[:2], 10) == [] and stage.looks == 1
    stage.step([], 11)
    assert stage.looks == 2                              # still worth a look
    stage.step([], 13)
    assert stage.looks == 2 and stage.source.waiting() == 2
    stage.step([], 20.5)
    assert stage.source.waiting() == 0                   # given up, and counted
    assert stage.source.unattributed == 2
    # what was shown long ago does not make somebody the writer now
    assert [len(step) for step in run_encryptor(stage, docs[2:], 3, start=30)] == [0, 0, 6]
    stage.open = []
    encrypt(docs[10:])
    assert stage.step(docs[10:], 50) == []


def test_a_file_that_only_looked_encrypted_while_it_was_written(tmp_path):
    """Some programs write the header last. The finished file is an ordinary one."""
    docs, stage = make(tmp_path, 1), Stage(tmp_path)
    encrypt(docs)
    stage.step(docs, 10)
    assert stage.source.waiting() == 1
    with open(docs[0], "wb") as fh:
        fh.write(TEXT)
    assert [e.pid for e in stage.step(docs, 10.2)] == [0]
    assert stage.source.waiting() == 0 and stage.source.unattributed == 0


def test_it_asks_more_often_while_files_wait_for_their_writer(tmp_path):
    docs, stage = make(tmp_path, 12), Stage(tmp_path)
    source = stage.source
    assert source.pause(10) == source.interval == 0.2
    encrypt(docs[:2])
    stage.step(docs[:2], 10)
    assert source.pause(10) == 0.2                       # too few to stop anybody for
    encrypt(docs[2:6])
    stage.step(docs[2:6], 10.1)
    source.look_seconds = 0.001
    assert source.pause(10.1) == S.HOT_INTERVAL
    source.look_seconds = 0.03
    assert source.pause(10.1) == pytest.approx(0.09)     # a quarter of the time at most
    source.look_seconds = 0.4
    assert source.pause(10.1) == 0.4                     # half of it
    source.look_seconds = 1.5                            # this tool was held up: go on soon
    assert source.pause(10.1) == S.LONGEST_PAUSE == 0.5
    assert source.pause(13) == 0.2


def test_a_writer_stopped_at_the_same_moment_is_still_named(tmp_path, monkeypatch):
    """The watcher of program memory (core/fileless.py) stops a process from a thread of its own,
    perhaps just while that process is being named here."""
    docs, stage = make(tmp_path, 3), Stage(tmp_path)
    encrypt(docs)
    stage.open = [(666, "evil", p) for p in docs]
    assert stage.step(docs, 10) == []
    stage.open, proofs = [], S._Process.proofs

    def stopped_meanwhile(process):
        stage.source.forget([666])
        return proofs(process)
    monkeypatch.setattr(S._Process, "proofs", stopped_meanwhile)
    events = stage.step([], 10.2)
    assert [(e.pid, e.process) for e in events] == [(666, "evil")] * 3
    assert stage.source.waiting() == 0


# ------------------------------------------------------------------ the recovery store
SAVE = """import sys
for name in sys.argv[1:]:
    with open(name, "w") as fh:
        fh.write("the second version\\n" * 200)
"""


@pytest.mark.skipif(not S.WATCHDOG_AVAILABLE, reason="watchdog is not installed")
def test_what_an_ordinary_program_saves_reaches_the_recovery_store(tmp_path):
    """CR-51: a program saves and closes its file at once, so no look ever finds it. Its new version
    never got into the store, and a recovery brought back the old one."""
    root = os.path.realpath(str(tmp_path / "docs"))
    os.mkdir(root)
    docs, store = make(root, 10), RecoveryStore(tmp_path / "store")
    store.baseline([root])
    guard = RuntimeGuard(S.WatchdogSource([root]), BehaviourTracker(), lambda v: {})
    guard.recorder = Recorder(store)
    assert guard.start()
    try:
        time.sleep(0.5)                                  # the observer is up
        subprocess.run([sys.executable, "-c", SAVE, *docs], check=True, timeout=60)
        deadline, new = time.monotonic() + 20, 0
        while new < len(docs) and time.monotonic() < deadline:
            time.sleep(0.05)
            new = sum(store.read(store.latest(p)).startswith(b"the second") for p in docs)
        assert new == len(docs)
    finally:
        guard.stop()
