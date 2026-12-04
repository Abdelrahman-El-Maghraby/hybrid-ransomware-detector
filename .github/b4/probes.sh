#!/usr/bin/env bash
# B4 guide steps 6.1 to 6.4, unchanged commands with runner paths.
# Every heavy command runs under prlimit and timeout inside /usr/bin/time -v.
# A failing command is recorded, not retried; the step continues so every
# revision gets its evidence, and the job fails at the end if anything failed.
set -uo pipefail
T=$RUNNER_TEMP; E=$T/b4-evidence; I=$T/b4-inputs
FAILED=0
run() { local log=$1; shift; "$@" > "$log" 2>&1; local rc=$?; echo "exit=$rc" >> "$log"; tail -40 "$log"; return 0; }

# 6.1 repair tests on b4only and head
for N in b4only head; do
  R=$T/b4-$N; cd "$R" || exit 1
  git diff --stat "$BASE" -- requirements.lock fuzz/ > "$E/6.1-$N-dep-diff.txt"
  run "$E/6.1-$N.log" prlimit --as=$((4*1024*1024*1024)) --cpu=900 -- timeout 1200 /usr/bin/time -v \
    .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_ole_limits.py tests/test_prompt_guard.py tests/test_qr.py
  grep -q "^exit=0$" "$E/6.1-$N.log" || FAILED=1
done
[ -s "$E/6.1-b4only-dep-diff.txt" ] && { echo "b4only dependency diff is not empty"; FAILED=1; }

# 6.2 fixtures (from head)
cd "$T/b4-head" || exit 1
prlimit --as=$((2*1024*1024*1024)) --cpu=120 -- timeout 300 .venv/bin/python -c "import sys; sys.path.insert(0,'.'); from tests.test_ole_limits import _with_declared_size as w; open(sys.argv[1]+'/ole-loop-512m.doc','wb').write(w(512*1024*1024, loop=True)); open(sys.argv[1]+'/ole-loop-1m.doc','wb').write(w(1024*1024, loop=True))" "$I" || exit 1
prlimit --as=$((3*1024*1024*1024)) --cpu=600 -- timeout 900 .venv/bin/python -c "import sys; sys.path.insert(0,'.'); from tests.helpers import make_pdf_pages as m; open(sys.argv[1]+'/pdf-12x64m.pdf','wb').write(m([b' '*(64*1024*1024)+b'%d'%i for i in range(12)])); open(sys.argv[1]+'/pdf-2x1m.pdf','wb').write(m([b' '*(1024*1024)+b'%d'%i for i in range(2)]))" "$I" || exit 1
ls -l "$I" | tee "$E/6.2-inputs.txt"; sha256sum "$I"/* | tee "$E/6.2-inputs.sha256"

# 6.3 probes on all three revisions
for N in base b4only head; do
  R=$T/b4-$N; cd "$R" || exit 1
  for f in ole-loop-1m.doc ole-loop-512m.doc; do
    run "$E/6.3-$N-$f.log" prlimit --as=$((2*1024*1024*1024)) --cpu=120 -- timeout 180 /usr/bin/time -v .venv/bin/python -c "import sys; from detectors.macro_analysis import MacroAnalyzer; r=MacroAnalyzer().analyze_file(sys.argv[1]); print('error=', repr(r.error), 'macros=', r.has_macros)" "$I/$f"
  done
  for f in pdf-2x1m.pdf pdf-12x64m.pdf; do
    run "$E/6.3-$N-$f.log" prlimit --as=$((2*1024*1024*1024)) --cpu=120 -- timeout 180 /usr/bin/time -v .venv/bin/python -c "import sys; from pathlib import Path; from detectors.prompt_guard import PromptGuard; r=PromptGuard().inspect_hidden_content(Path(sys.argv[1])); print('reasons=', r.reasons)" "$I/$f"
  done
done
grep -H "Maximum resident\|^exit=" "$E"/6.3-*.log | tee "$E/6.3-summary.txt"
for f in "$E"/6.3-*-1m.doc.log "$E"/6.3-*-2x1m.pdf.log; do grep -q "^exit=0$" "$f" || { echo "control failed: $f"; FAILED=1; }; done

# 6.4 product path (isolated worker). Guide: "if a control fails at 512, use 1024
# for every revision and record it". On the 2026-12-01 run every control failed at
# 512 (RLIMIT_AS: OpenBLAS could not start its threads), so the default is 1024.
WORKER_MB=${WORKER_MB:-1024}
echo "worker_memory_mb=$WORKER_MB" | tee "$E/6.4-calibration.txt"
for N in base b4only head; do
  R=$T/b4-$N; mkdir -p "$T/b4-scan-$N"; cd "$T/b4-scan-$N" || exit 1
  for f in ole-loop-1m.doc ole-loop-512m.doc pdf-2x1m.pdf pdf-12x64m.pdf; do
    ISOLATE_SCANS=true WORKER_MEMORY_MB=$WORKER_MB run "$E/6.4-$N-$f.log" prlimit --as=$((4*1024*1024*1024)) --cpu=600 -- timeout 600 \
      /usr/bin/time -v "$R/.venv/bin/python" "$R/RansomwareScanner.py" --scan-file "$I/$f"
  done
done
grep -H "Maximum resident\|^exit=\|scan_failed\|verdict" "$E"/6.4-*.log | tee "$E/6.4-summary.txt"
exit $FAILED
