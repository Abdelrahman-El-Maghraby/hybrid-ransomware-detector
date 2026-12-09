"""CR-13: an incomplete reason names the real cause.

Before the fix, an LLM request cut by the scan's time limit (a read timeout) read
"Local LLM (Ollama) unreachable", and a ZIP nested deeper than archive_max_depth
read "unpacking stopped at the size limits (zip bomb)" while its own
zip_bomb_reason said "nested deeper than 3 levels"."""

import io
import zipfile
from types import SimpleNamespace

import requests

import RansomwareScanner as RS
from detectors.llm_backends import OllamaBackend, OpenAIBackend
from tests.test_scanner_integration import _config


class _Session:
    def __init__(self, error):
        self.error = error

    def post(self, *a, **k):
        raise self.error

    def get(self, *a, **k):
        return SimpleNamespace(status_code=200)


def test_an_llm_read_timeout_is_a_timeout_not_unreachable():
    cut = OllamaBackend(session=_Session(requests.exceptions.ReadTimeout("read timed out")))
    out = cut.analyze("text", timeout=5)
    assert "did not answer within the time limit" in out["error"]
    assert "unreachable" not in out["error"]
    down = OllamaBackend(session=_Session(requests.exceptions.ConnectionError("refused")))
    assert "unreachable" in down.analyze("text")["error"]
    cloud = OpenAIBackend(api_key="k", api_url="https://llm.example/v1/chat",
                          session=_Session(requests.exceptions.ReadTimeout("x")))
    assert "did not answer within the time limit" in cloud.analyze("text")["error"]


def _nested_zip(path, levels):
    data = b"leaf"
    for level in range(levels):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("n.zip" if level else "leaf.txt", data)
        data = buf.getvalue()
    path.write_bytes(data)
    return path


def _archive_reasons(result):
    return [g["reason"] for g in result.get("incomplete_reasons") or []
            if g.get("layer") == "archive"]


def test_a_too_deep_archive_names_the_depth_limit(tmp_path):
    s = RS.RansomwareScanner(_config(tmp_path, isolate_scans=False, qr_scan_enabled=False))
    deep = _nested_zip(tmp_path / "scan" / "deep.zip", 6)
    reasons = _archive_reasons(s.scan_one(str(deep)))
    assert any("nested deeper than" in r for r in reasons), reasons
    assert not any("size limits" in r for r in reasons), reasons
