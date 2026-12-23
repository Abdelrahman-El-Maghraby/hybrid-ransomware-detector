"""M6: what a scan worker logs while it scans a file reaches the parent's log
handlers (log file, GUI log, cloud event spool). Before the fix the worker
logger was at WARNING with no handler, so INFO events such as scan_completed
and external_share (THREAT_MODEL section 6) were dropped, and warnings such as
layer_error only reached the worker's stderr."""

import json
import logging
import os
import pickle
import queue
import re

import pytest

import RansomwareScanner as RS
from engine import workers as W
from engine.logs import MAX_MESSAGE, JsonFormatter, TextFormatter
from tests.helpers import make_pdf
from tests.test_scanner_integration import _config

GOOD = "tests.worker_fakes:make"


def _isolated(tmp_path):
    return RS.RansomwareScanner(_config(
        tmp_path, _scanner_factory=GOOD, scan_timeout_seconds=60, scan_workers=1,
        data_dir=str(tmp_path / "data"), outbox_dir=str(tmp_path / "outbox")))


def test_scan_events_from_an_isolated_worker_reach_the_parent_log(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="RansomwareScanner")
    s = _isolated(tmp_path)
    path = tmp_path / "scan" / "invoice.pdf"
    path.write_bytes(make_pdf("hello"))
    result = s.scan_one(str(path))
    assert result["provenance"]["isolation"] == "worker"
    done = [r for r in caplog.records if getattr(r, "event", "") == "scan_completed"]
    assert len(done) == 1
    assert done[0].path.endswith("invoice.pdf") and done[0].verdict == result["verdict"]
    assert done[0].getMessage().startswith("Scan completed for")


def test_worker_start_up_lines_are_not_repeated_in_the_parent(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="RansomwareScanner")
    s = _isolated(tmp_path)
    caplog.clear()
    path = tmp_path / "scan" / "a.pdf"
    path.write_bytes(make_pdf("a"))
    s.scan_one(str(path))
    assert not [r for r in caplog.records if "Scanner initialized" in r.getMessage()]


def test_buffer_limits_records_and_keeps_them_picklable(caplog):
    # set_level also lifts a logging.disable() an earlier test may have left on
    caplog.set_level(logging.INFO, logger="RansomwareScanner.test_worker_logs")
    buf = W._WorkerLogBuffer(limit=3, tail=0)          # the first records only
    log = logging.getLogger("RansomwareScanner.test_worker_logs")
    log.addHandler(buf)
    log.propagate = False
    log.setLevel(logging.INFO)
    try:
        log.info("shared %s", "x", extra={"event": "external_share", "shared": [{"a": "b"}],
                                          "obj": object()})
        for i in range(5):
            log.warning("w%d", i)
    finally:
        log.removeHandler(buf)
    records = buf.take()
    pickle.dumps(records)
    assert [r["msg"] for r in records[:3]] == ["shared x", "w0", "w1"]
    assert records[0]["shared"] == [{"a": "b"}] and records[0]["obj"].startswith("<object")
    assert "3 log record(s)" in records[-1]["msg"]
    assert buf.take() == []


def test_replayed_records_respect_the_parent_level(caplog):
    caplog.set_level(logging.WARNING, logger="RansomwareScanner")
    info = logging.makeLogRecord({"name": "RansomwareScanner", "levelno": logging.INFO,
                                  "levelname": "INFO", "msg": "quiet"}).__dict__
    warn = dict(info, levelno=logging.WARNING, levelname="WARNING", msg="loud")
    W.replay_worker_logs([info, warn, "not a record"])
    assert [r.getMessage() for r in caplog.records] == ["loud"]


def test_the_outer_files_last_events_survive_a_flood_of_member_records():
    """L-E8: with the default limit, an archive whose members log 200 records
    pushed out the outer file's own scan_completed and external_share, which
    come last. The buffer now keeps the first records and the last ones."""
    logger = logging.getLogger("RansomwareScanner")
    buffer = W._WorkerLogBuffer()
    logger.addHandler(buffer)
    try:
        with caplog_level(logger):
            for i in range(300):
                logger.info("member %d", i, extra={"event": "scan_completed"})
            logger.info("outer shared", extra={"event": "external_share"})
            logger.info("outer done", extra={"event": "scan_completed"})
    finally:
        logger.removeHandler(buffer)
    records = buffer.take()
    msgs = [r["msg"] for r in records]
    assert len(records) == W.LOG_RECORDS_PER_FILE + 1
    assert msgs[0] == "member 0" and msgs[-2:] == ["outer shared", "outer done"]
    note = next(m for m in msgs if "dropped" in m)
    assert note.startswith("102 log record(s)")
    assert msgs.index(note) == W.LOG_RECORDS_PER_FILE - W.LOG_TAIL_RECORDS   # between


class caplog_level:
    def __init__(self, logger):
        self.logger, self.old = logger, logger.level

    def __enter__(self):
        self.logger.setLevel(logging.INFO)

    def __exit__(self, *a):
        self.logger.setLevel(self.old)


# ----------------------------------------------------- CR-53: no file content in the log
def _record(msg, *args, name="somelibrary", exc_info=None):
    return logging.LogRecord(name, logging.WARNING, __file__, 1, msg, args, exc_info)


@pytest.mark.parametrize("formatter", [TextFormatter("%(message)s"), JsonFormatter()])
def test_a_message_never_carries_a_whole_file_into_the_log(formatter):
    """A library's warning or the text of an exception may repeat a whole line of the file."""
    line = b"\x00" * 5_000_000
    for record in (_record("Skipping broken line %(line)r: %(error)s", {"line": line, "error": "x"}),
                   _record("Skipping broken line %r: %s", line, "x"),
                   _record("Skipping broken line " + repr(line))):
        before = record.msg, record.args
        text = formatter.format(record)
        message = json.loads(text)["message"] if isinstance(formatter, JsonFormatter) else text
        assert message.startswith("Skipping broken line b'") and "in all]" in message
        assert len(message) < MAX_MESSAGE + 50
        assert (record.msg, record.args) == before      # other handlers still get the record as it is


def test_a_traceback_with_a_huge_message_is_cut_too():
    try:
        raise ValueError("y" * 5_000_000)
    except ValueError as e:
        info = (type(e), e, e.__traceback__)
    text = TextFormatter("%(message)s").format(_record("could not read it", exc_info=info))
    assert "could not read it" in text and "Traceback" in text and len(text) < 50_000
    assert len(json.loads(JsonFormatter().format(_record("no", exc_info=info)))["exception"]) < 50_000


def test_the_log_of_the_window_keeps_its_own_form():
    pytest.importorskip("customtkinter")
    from aegis_gui.state import QueueLogHandler
    lines = queue.Queue()
    handler = QueueLogHandler(lines)
    handler.emit(_record("could not read %s", "z" * 5_000_000))
    line = lines.get_nowait()
    assert re.match(r"\[\d\d:\d\d:\d\d\] WARNING  could not read zzz", line)
    assert len(line) < MAX_MESSAGE


def test_an_ordinary_message_is_not_changed():
    path = "/data/" + "folder/" * 100 + "invoice.pdf"                 # a long path stays whole
    text = TextFormatter("%(message)s").format(_record("Scan completed for %s in %.1fs", path, 2.5))
    assert text == f"Scan completed for {path} in 2.5s"


def test_one_huge_message_does_not_cost_the_other_records_of_the_file():
    """Records over the size limit of a message to the parent are dropped, all of them: a file that
    made one message huge would have left no trace in the log."""
    buffer, sent = W._WorkerLogBuffer(), []
    buffer.emit(_record("could not read %s", "z" * (W.MAX_REPLY_BYTES + 1), name="RansomwareScanner"))
    buffer.emit(_record("Scan completed for %s", "a.pdf", name="RansomwareScanner"))

    class Pipe:
        send_bytes = staticmethod(sent.append)

    assert W.send_reply(Pipe, "log", buffer.take())
    kind, records = W.check_reply(json.loads(sent[0]))
    assert kind == "log" and records[-1]["msg"] == "Scan completed for a.pdf"


def test_the_warnings_of_libraries_are_counted_not_kept():
    """They repeat what the file holds, and the data policy says that no log has that."""
    handler = W._LibraryWarnings()
    log = logging.getLogger("test_worker_logs.library")
    log.addHandler(handler)
    log.propagate = False
    try:
        for number in range(3000):
            log.warning("broken line %d: %r", number, b"SECRET" * 100)
        log.info("not a warning")
        said = handler.take()
        assert said.startswith("test_worker_logs.library:") and said.endswith(" (3,000)")
        assert "SECRET" not in said and handler.take() == ""
        for line in range(100):                             # a library that warns everywhere
            handler.handle(_record("x", name=f"library{line}"))
        assert handler.take().count("library") == handler.PLACES
    finally:
        log.removeHandler(handler)
        log.propagate = True


@pytest.mark.skipif(os.name == "nt", reason="a worker's error channel cannot be read there")
@pytest.mark.parametrize("level", [logging.INFO, logging.DEBUG])
def test_a_noisy_library_in_a_real_worker(tmp_path, capfd, caplog, level):
    caplog.set_level(level, logger="RansomwareScanner")
    s = _isolated(tmp_path)
    for name in ("noisy.pdf", "after.pdf"):
        path = tmp_path / "scan" / name
        path.write_bytes(make_pdf("hello"))
        assert s.scan_one(str(path))["scan_status"] != "failed"
    seen = capfd.readouterr().err + caplog.text
    assert "broken line" not in seen and len(seen) < 20_000
    counted = [r for r in caplog.records if "somelibrary.parser:" in r.getMessage()]
    assert len(counted) == (1 if level == logging.DEBUG else 0)     # not for after.pdf
    assert all(r.getMessage().endswith(" (5,000)") for r in counted)
    done = [r for r in caplog.records if getattr(r, "event", "") == "scan_completed"]
    assert len(done) == 2
