"""L-C6: the report's "LLM posture" line and the window's words for the language model
were decided by class name (Ollama, OpenAI). With AEGIS_INTEL_SOCKET the backend is
IntelLLMBackend, so both said "disabled" even when the intel service sends the
text to a cloud LLM. They now use the backend's own `available` and `is_local`."""

from types import SimpleNamespace

import pytest

from core.intel_client import IntelLLMBackend
from detectors.llm_backends import NullBackend, OllamaBackend, OpenAIBackend
from engine.report import ReportMixin


class StandInIntel:
    def __init__(self, llm):
        self.llm = llm

    def service(self, name):
        return dict(self.llm) if name == "llm" else {"enabled": False}


def _intel(**llm):
    return IntelLLMBackend(StandInIntel(llm))


def _posture(backend):
    return ReportMixin._llm_posture_label(SimpleNamespace(llm_backend=backend))


LOCAL = "llama3.1, on this computer"
CLOUD = ", in the cloud: the text of your documents leaves this computer"

CASES = [
    (_intel(enabled=True, name="openai", model="gpt-4o", is_local=False),
     "CLOUD (gpt-4o - documents leave the machine)", "gpt-4o" + CLOUD),
    (_intel(enabled=True, name="ollama", model="llama3.1", is_local=True), "LOCAL (llama3.1)", LOCAL),
    (_intel(enabled=False), "disabled", ""),
    (_intel(unreachable=True, enabled=False), "disabled", ""),
    (OllamaBackend(model="llama3.1"), "LOCAL (llama3.1)", LOCAL),
    (OpenAIBackend("k", "https://api.example/v1", model="gpt-4"),
     "CLOUD (gpt-4 - documents leave the machine)", "gpt-4" + CLOUD),
    (NullBackend(), "disabled", ""),
]


@pytest.mark.parametrize("backend, report, window", CASES)
def test_report_follows_the_backend_not_its_class(backend, report, window):
    assert _posture(backend) == report


@pytest.mark.parametrize("backend, report, window", CASES)
def test_the_window_follows_the_backend_not_its_class(backend, report, window):
    """The Settings page, "Checks": it says when the text of documents leaves the computer."""
    formatting = pytest.importorskip("aegis_gui.formatting")
    assert formatting.llm_text(backend) == window
    rows = formatting.check_rows({"llm": {"state": "up", "detail": "the engine's words"}}, backend)
    assert rows == [("Language model", window or "the engine's words", "Ready")]


def test_no_backend():
    assert _posture(None) == "none"
    assert pytest.importorskip("aegis_gui.formatting").llm_text(None) == ""


def _layers(**over):
    me = SimpleNamespace(**{"llm_backend": NullBackend(), "intel": None,
                            "config": {"virustotal_api_key": ""}, **over})
    return ReportMixin._active_layers_label(me).split(", ")


def test_layers_used_names_llm_and_virustotal_only_when_they_run():
    """L-C3 (check 14): with no LLM and no VirusTotal key the report still listed
    "llm, virustotal" as layers used."""
    assert "llm" not in _layers() and "virustotal" not in _layers()
    on = _layers(llm_backend=OllamaBackend(), config={"virustotal_api_key": "k"})
    assert "llm" in on and "virustotal" in on
    via_intel = _layers(llm_backend=_intel(enabled=True, name="openai", is_local=False),
                        intel=SimpleNamespace(service=lambda n: {"enabled": n == "virustotal"}))
    assert "llm" in via_intel and "virustotal" in via_intel
