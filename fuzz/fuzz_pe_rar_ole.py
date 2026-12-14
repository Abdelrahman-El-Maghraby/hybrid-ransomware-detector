#!/usr/bin/env python3
"""Coverage-guided fuzzing of the PE, RAR and OLE parsers with atheris.

    python fuzz/seed_corpus.py pe_rar_ole /tmp/corpus
    python fuzz/fuzz_pe_rar_ole.py -max_total_time=300 -rss_limit_mb=2048 /tmp/corpus

The first input byte picks the target, the rest is the file content. Any
exception that escapes a parser is a finding (the parsers return a result with
an error detail for bad input). CI runs this for a few minutes on pull requests
that touch these parsers (.github/workflows/fuzz-smoke.yml); the hour-long
campaigns in fuzz.yml stay manual. Nothing is executed or sent anywhere.
"""

import logging
import os
import sys
import tempfile

import atheris
import oom_trace

with atheris.instrument_imports():
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    from detectors.container_extractor import ContainerExtractor
    from detectors.file_integrity import FileIntegrityAnalyzer
    from detectors.macro_analysis import MacroAnalyzer
    from detectors.pe_analysis import PeAnalyzer

logging.disable(logging.CRITICAL)

WORK = tempfile.mkdtemp(prefix="aegis_fuzz_pro_")


def _archive(path):
    with ContainerExtractor().open(path) as res:
        return res


def _pe_bytes(path):
    with open(path, "rb") as fh:
        return PeAnalyzer().analyze_bytes(fh.read())


# The index of each target is the first byte of its seeds; keep the order in
# step with PE_RAR_OLE_KINDS in seed_corpus.py.
TARGETS = [
    ("f.exe", PeAnalyzer().analyze_file),
    ("f.dll", _pe_bytes),
    ("f.rar", _archive),
    ("f.doc", MacroAnalyzer().analyze_file),
    ("f.xls", MacroAnalyzer().analyze_file),
    ("f.doc", FileIntegrityAnalyzer().analyze_file),
    ("f.ppt", FileIntegrityAnalyzer().analyze_file),
]

COUNTS = [0] * len(TARGETS)
CURRENT = ["none"]   # target of the input in progress, for oom_trace


@atheris.instrument_func
def TestOneInput(data: bytes) -> None:
    if len(data) < 2:
        return
    index = data[0] % len(TARGETS)
    name, fn = TARGETS[index]
    CURRENT[0] = f"{index} {name}"
    path = os.path.join(WORK, name)
    with open(path, "wb") as fh:
        fh.write(data[1:])
    fn(path)
    COUNTS[index] += 1
    if COUNTS[index] == 1:
        print(f"TARGET completed: {index} {name}", flush=True)


if __name__ == "__main__":
    oom_trace.start(lambda: CURRENT[0])
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
