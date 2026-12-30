"""Part 5.3 (A5): the deferred alert-outbox improvements of the findings register,
section 4: permanent errors, a size cap, a clock that moves back, leftover
temporary files, and the permissions of a folder the user chose."""

import json
import logging
import os
import time

import pytest

from core import outbox as OB
from core.intel_client import IntelError
from core.outputs import WebhookError
from engine.metrics import METRICS
from engine.validation import validate_config
from tests.test_alerts import Receiver, _result


@pytest.fixture
def clock():
    return [1_000_000.0]


def _box(tmp_path, clock, hours=24, **kw):
    return OB.Outbox(str(tmp_path / "outbox"), hours, clock=lambda: clock[0], **kw)


def _alert(n=0):
    return OB.verdict_alert(_result(sha=f"{n:064x}"))


def _raiser(exc):
    def send(payload):
        raise exc
    return send


def _metric(name):
    return METRICS.snapshot()["alerts"].get(name, 0)


# ------------------------------------------------------------------ permanent errors
@pytest.mark.parametrize("channel, exc", [
    ("webhook", WebhookError("webhook answered HTTP 404", status=404)),
    ("webhook", WebhookError("webhook answered HTTP 400", status=400)),
    ("webhook", WebhookError("webhook answered HTTP 413", status=413)),
    ("email", IntelError("intel /v1/alert/email: HTTP 403", status=403)),
    ("email", IntelError("intel /v1/alert/email: HTTP 422", status=422)),
])
def test_a_refusal_that_will_not_change_is_removed_logged_and_counted(tmp_path, clock, caplog,
                                                                     channel, exc):
    box = _box(tmp_path, clock)
    box.enqueue(_alert(), [channel])
    before = _metric(f"{channel}_rejected")
    with caplog.at_level(logging.ERROR, logger="RansomwareScanner"):
        counts = box.flush({channel: _raiser(exc)})
    assert counts["retry"] == 0 and counts["rejected"] == 1
    assert not list(box.pending.glob("*.json"))             # not retried for 24 h
    assert any(getattr(r, "event", "") == "alert_rejected" and r.levelno == logging.ERROR
               for r in caplog.records)
    assert str(exc.status) in caplog.text
    assert _metric(f"{channel}_rejected") == before + 1


@pytest.mark.parametrize("channel, exc", [
    ("webhook", WebhookError("webhook answered HTTP 401", status=401)),   # secret fixable
    ("webhook", WebhookError("webhook answered HTTP 403", status=403)),
    ("webhook", WebhookError("webhook answered HTTP 408", status=408)),
    ("webhook", WebhookError("webhook answered HTTP 429", status=429)),
    ("webhook", WebhookError("webhook answered HTTP 503", status=503)),
    ("webhook", RuntimeError("ConnectionError from hooks.example")),
    ("email", IntelError("intel /v1/alert/email: HTTP 401", status=401)),
    ("email", IntelError("intel /v1/alert/email: HTTP 500", status=500)),
    ("email", IntelError("intel service unreachable (OSError)")),
])
def test_a_failure_that_may_pass_stays_queued(tmp_path, clock, channel, exc):
    box = _box(tmp_path, clock)
    box.enqueue(_alert(), [channel])
    assert box.flush({channel: _raiser(exc)})["retry"] == 1
    assert len(list(box.pending.glob("*.json"))) == 1


def test_the_other_channel_of_a_refused_alert_is_still_delivered(tmp_path, clock):
    box, mail = _box(tmp_path, clock), Receiver(up=True)
    box.enqueue(_alert(), ["webhook", "email"])
    counts = box.flush({"webhook": _raiser(WebhookError("HTTP 410", status=410)), "email": mail})
    assert counts["sent"] == 1 and counts["rejected"] == 1 and len(mail.got) == 1
    assert not list(box.pending.glob("*.json"))


def test_intel_rate_limiting_waits_the_short_pause_not_a_growing_one(tmp_path, clock):
    box = _box(tmp_path, clock)
    box.enqueue(_alert(), ["email"])
    busy = _raiser(IntelError("intel /v1/alert/email: HTTP 429", status=429))
    for _ in range(5):
        box.flush({"email": busy})
        entry = json.loads(next(box.pending.glob("*.json")).read_text())
        assert entry["channels"]["email"]["next"] - clock[0] == OB.FIRST_RETRY_SECONDS
        clock[0] = entry["channels"]["email"]["next"] + 0.1


def test_post_alert_reports_the_http_status(monkeypatch):
    from core import outputs

    class Resp:
        status_code = 404

        def close(self):
            pass

    class Session:
        def post(self, *a, **kw):
            return Resp()

    with pytest.raises(WebhookError) as e:
        outputs.post_alert({"alert_id": "x"}, "https://hooks.example/a", session=Session())
    assert e.value.status == 404 and isinstance(e.value, RuntimeError)


# ------------------------------------------------------------------ size cap
def test_a_full_outbox_refuses_new_alerts_and_keeps_the_queued_ones(tmp_path, clock):
    box = _box(tmp_path, clock, max_pending=2)
    assert box.enqueue(_alert(1), ["webhook"]) and box.enqueue(_alert(2), ["webhook"])
    with pytest.raises(OB.OutboxFull):
        box.enqueue(_alert(3), ["webhook"])
    assert len(list(box.pending.glob("*.json"))) == 2
    assert not box.enqueue(_alert(1), ["webhook"])           # a duplicate is still a duplicate
    box.flush({"webhook": Receiver(up=True)})
    assert box.enqueue(_alert(3), ["webhook"])               # room again once delivered


def test_queue_and_send_reports_an_alert_the_full_outbox_refused(tmp_path, caplog):
    cfg = {"outbox_dir": str(tmp_path / "ob"), "outbox_max_pending": 1,
           "webhook_url": "https://hooks.example/a", "webhook_min_verdict": "High"}
    before = _metric("webhook_not_queued")
    import core.outputs as outputs
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(outputs, "post_alert", _raiser(RuntimeError("down")))
        with caplog.at_level(logging.ERROR, logger="RansomwareScanner"):
            OB.queue_and_send([_alert(1), _alert(2)], cfg)
    assert _metric("webhook_not_queued") == before + 1
    assert "outbox is full" in caplog.text


def test_the_cap_is_a_checked_setting():
    from engine.config import CONFIG
    assert CONFIG["outbox_max_pending"] == 10_000
    errors, _ = validate_config(dict(CONFIG, outbox_max_pending=0))
    assert any("OUTBOX_MAX_PENDING" in e for e in errors)


# ------------------------------------------------------------------ the clock moves back
def test_a_clock_set_back_does_not_keep_an_alert_or_its_retry_forever(tmp_path, clock):
    box = _box(tmp_path, clock, hours=24)
    box.enqueue(_alert(), ["webhook"])
    box.flush({"webhook": Receiver()})
    clock[0] -= 12 * 3_600                        # set back 12 h: "created" is in the future
    hook = Receiver(up=True)
    # the retry time is 12 h ahead now; it is due at once instead of then
    assert box.flush({"webhook": hook})["sent"] == 1


def test_an_alert_dated_far_in_the_future_expires(tmp_path, clock):
    box = _box(tmp_path, clock, hours=1)
    box.enqueue(_alert(), ["webhook"])
    clock[0] -= 2 * 3_600                         # more than the maximum age back
    assert box.flush({"webhook": Receiver()})["expired"] == 1


# ------------------------------------------------------------------ leftover temporary files
def test_old_leftover_temporary_files_are_removed(tmp_path, clock):
    box = _box(tmp_path, clock)
    box.enqueue(_alert(), ["webhook"])
    old, fresh = box.pending / ".alert.abc.tmp", box.pending / ".alert.def.tmp"
    old.write_text("{")
    fresh.write_text("{")
    hour_ago = time.time() - 2 * 3_600
    os.utime(old, (hour_ago, hour_ago))
    box.flush({"webhook": Receiver()})
    assert not old.exists() and fresh.exists()               # a write in progress is kept


# ------------------------------------------------------------------ a folder the user chose
@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_an_existing_folder_the_user_chose_keeps_its_permissions(tmp_path, clock):
    chosen = tmp_path / "outbox"
    chosen.mkdir()
    chosen.chmod(0o755)
    box = _box(tmp_path, clock)
    box.enqueue(_alert(), ["webhook"])
    assert chosen.stat().st_mode & 0o777 == 0o755
    assert box.pending.stat().st_mode & 0o777 == 0o700       # the alerts stay private
    assert box.sent.stat().st_mode & 0o777 == 0o700


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_a_folder_the_outbox_creates_is_private(tmp_path, clock):
    box = _box(tmp_path, clock)
    box.enqueue(_alert(), ["webhook"])
    assert box.root.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("code", [204, 301, 302, 303, 307, 308, 404, 503])
def test_webhook_never_reads_reply_bodies_or_follows_redirects(code):
    """Use the actual requests dispatch logic with a local in-memory adapter."""
    import requests

    from core.outputs import post_alert
    sent, read, closed = [], [], []

    class Body:
        def stream(self, *args, **kwargs):
            read.append(True)
            yield b"unneeded"

        def close(self):
            closed.append(True)

        def release_conn(self):
            pass

    class Stub(requests.adapters.BaseAdapter):
        def send(self, request, **kwargs):
            sent.append(request.url)
            reply = requests.Response()
            reply.status_code = code if len(sent) == 1 else 200
            reply.request = request
            reply.url = request.url
            reply.raw = Body()
            if 300 <= reply.status_code < 400:
                reply.headers["Location"] = "https://second.invalid/unexpected"
            return reply

        def close(self):
            pass

    url = "https://first.invalid/receive"
    with requests.Session() as session:
        session.trust_env = False
        session.mount("https://", Stub())
        if code == 204:
            post_alert({"kind": "test"}, url, session=session)
        else:
            with pytest.raises(WebhookError) as error:
                post_alert({"kind": "test"}, url, session=session)
            assert error.value.status == code
    assert sent == [url] and read == [] and closed == [True]


@pytest.mark.parametrize("mix", [False, True])
def test_disabled_channel_is_not_a_delivery_receipt(tmp_path, clock, mix):
    box, alert, mail, hook = _box(tmp_path, clock), _alert(), Receiver(True), Receiver(True)
    channels = ["email", "webhook"] if mix else ["email"]
    assert box.enqueue(alert, channels)
    counts = box.flush({"email": OB.email_disabled, "webhook": hook})
    assert counts["sent"] == int(mix)
    assert box.status()["pending"] == 0
    assert not (box.sent / alert["id"]).exists()
    assert box.enqueue(alert, channels)
    assert box.flush({"email": mail, "webhook": hook})["sent"] == 1
    assert len(mail.got) == 1 and len(hook.got) == int(mix)
    assert not box.enqueue(alert, channels)


def test_pending_file_sync_precedes_replace_and_sync_failure_keeps_previous_copy(
        tmp_path, clock, monkeypatch):
    import os
    import stat

    box, alert = _box(tmp_path, clock), _alert()
    calls = []
    sync, replace = os.fsync, os.replace

    def track_sync(fd):
        if stat.S_ISREG(os.fstat(fd).st_mode):
            assert os.fstat(fd).st_size > 0
            calls.append("file")
        else:
            calls.append("directory")
        sync(fd)

    def track_replace(src, dst):
        calls.append("replace")
        replace(src, dst)

    monkeypatch.setattr(os, "fsync", track_sync)
    monkeypatch.setattr(os, "replace", track_replace)
    assert box.enqueue(alert, ["webhook"])
    assert calls[:2] == ["file", "replace"]
    if os.name == "posix":
        assert calls[-1] == "directory"
    path, = box.pending.glob("*.json")
    original = path.read_bytes()

    def refused(fd):
        raise OSError("sync refused")

    monkeypatch.setattr(os, "fsync", refused)
    with pytest.raises(OSError, match="sync refused"):
        box._write(path, {"incomplete": True})
    assert path.read_bytes() == original and not list(box.pending.glob(".alert.*.tmp"))


@pytest.mark.parametrize("initial", ["rejected", "disabled", "both"])
def test_receipts_after_restart_cover_only_the_channels_that_accepted(
        tmp_path, clock, monkeypatch, initial):
    box, alert = _box(tmp_path, clock), _alert()
    mail, hook = Receiver(True), Receiver(True)
    refused = _raiser(WebhookError("HTTP 410", status=410))
    assert box.enqueue(alert, ["email", "webhook"])
    counts = box.flush({
        "email": mail if initial == "rejected" else OB.email_disabled,
        "webhook": hook if initial == "disabled" else refused,
    })
    assert counts["sent"] == int(initial != "both")
    assert not (box.sent / alert["id"]).exists()
    # Only on-disk receipts survive a restart.
    monkeypatch.setattr(OB, "_DELIVERED", {})
    fresh = _box(tmp_path, clock)
    assert fresh.enqueue(alert, ["email", "webhook"])
    counts = fresh.flush({"email": mail, "webhook": hook})
    assert counts["sent"] == (2 if initial == "both" else 1)
    assert len(mail.got) == len(hook.got) == 1
    assert not fresh.enqueue(alert, ["email", "webhook"])
