"""CR-28: a malformed LLM reply must not become a confident 'suspicious' verdict."""

import json

import pytest

from detectors import llm_backends as lb


def _reply(**fields):
    base = {"is_suspicious": False, "confidence_score": 0.9, "explanation": "ok"}
    base.update(fields)
    return json.dumps(base)


@pytest.mark.parametrize("verdict, expected", [
    (True, True), (False, False), ("true", True), ("false", False),
    ("TRUE", True), (" False ", False),
])
def test_cr28_verdict_accepts_booleans_and_true_false_strings(verdict, expected):
    out = lb._parse_analysis(_reply(is_suspicious=verdict))
    assert out["analyzed"] is True
    assert out["is_malicious"] is expected
    assert "error" not in out


@pytest.mark.parametrize("verdict", ["no", "yes", "maybe", "", 1, 0, None, [], {}])
def test_cr28_any_other_verdict_is_no_opinion_with_an_error(verdict):
    out = lb._parse_analysis(_reply(is_suspicious=verdict))
    assert out["is_malicious"] is False
    assert out["analyzed"] is False
    assert out["confidence"] == 0
    assert "error" in out


def test_cr28_non_finite_confidence_is_refused():
    for raw in ('{"is_suspicious": true, "confidence_score": NaN}',
                '{"is_suspicious": true, "confidence_score": Infinity}',
                '{"is_suspicious": true, "confidence_score": "nan"}'):
        out = lb._parse_analysis(raw)
        assert out["analyzed"] is False and "error" in out
        assert out["is_malicious"] is False and out["confidence"] == 0


def test_cr28_explanation_is_a_bounded_string():
    out = lb._parse_analysis(_reply(explanation={"nested": ["x"] * 3}))
    assert isinstance(out["details"], str)
    out = lb._parse_analysis(_reply(explanation="A" * 50_000))
    assert isinstance(out["details"], str) and len(out["details"]) <= 2000


def test_cr28_ollama_request_sets_an_output_limit():
    sent = {}

    class Resp:
        status_code = 200

        def json(self):
            return {"message": {"content": _reply()}}

    class Session:
        def post(self, url, json=None, timeout=None):
            sent.update(json)
            return Resp()

    lb.OllamaBackend(session=Session()).analyze("x")
    assert sent["options"].get("num_predict") == 1000
