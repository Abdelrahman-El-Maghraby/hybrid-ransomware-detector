#!/usr/bin/env bash
# B4 guide step 6.5 (one-hour campaign) for one group and revision; for base
# also step 6.6: classify an OOM input without parsing it and replay it once on
# all three revisions at 512 MB. Only text evidence is kept: inputs stay on the
# runner, which is deleted after the job.
# Usage: campaign.sh GROUP REV
set -uo pipefail
G=$1; N=$2; T=$RUNNER_TEMP; E=$T/b4-evidence
R=$T/b4-$N; W=$T/aegis-$G-$N
mkdir -p "$W/artifacts" "$E"; cd "$R" || exit 1
df -h "$T" | tee "$E/6.5-$G-$N-disk.txt"
prlimit --as=$((2*1024*1024*1024)) --cpu=300 -- timeout 600 .venv/bin/python fuzz/seed_corpus.py "$G" "$W/corpus" || exit 1
(cd "$W/corpus" && find . -type f -exec sha256sum {} + | sort -k2 | sha256sum) | tee "$E/6.5-$G-$N-corpus.sha256"
(prlimit --as=$((10*1024*1024*1024)) --cpu=4200 -- timeout 4000 /usr/bin/time -v .venv/bin/python "fuzz/fuzz_$G.py" \
   -max_total_time=3600 -timeout=90 -rss_limit_mb=4096 -max_len=1048576 -seed=20261030 -print_final_stats=1 \
   -artifact_prefix="$W/artifacts/" "$W/corpus" > "$W/run.log" 2>&1; echo "exit=$?" >> "$W/run.log") &
P=$!
while kill -0 $P 2>/dev/null; do
  echo "$(date +%T) rss_kb=$(ps -eo rss=,args= | grep "[f]uzz/fuzz_$G.py" | sort -n | tail -1 | awk '{print $1}') free_disk=$(df --output=avail -BM "$T" | tail -1)" >> "$W/rss.log"
  sleep 60
done
tail -25 "$W/run.log"; ls -l "$W/artifacts" | tee "$E/6.5-$G-$N-artifacts.txt"
cp "$W/run.log" "$E/6.5-$G-$N-run.log"; cp "$W/rss.log" "$E/6.5-$G-$N-rss.log" 2>/dev/null || true
grep -A60 "^OOM-TRACE" "$W/run.log" > "$E/6.5-$G-$N-oom-trace.txt" || true
sudo dmesg | grep -i "out of memory" > "$E/6.5-$G-$N-kernel-oom.txt" || true

FINDINGS=$(find "$W/artifacts" -type f \( -name 'oom-*' -o -name 'crash-*' -o -name 'timeout-*' \) | head -1)
if [ "$N" = base ] && [ -n "$FINDINGS" ]; then          # step 6.6
  prlimit --as=$((512*1024*1024)) -- timeout 30 python3 -c "import sys,hashlib; d=open(sys.argv[1],'rb').read(); print('file=', sys.argv[1].rsplit('/',1)[-1], 'size=',len(d),'sha256=',hashlib.sha256(d).hexdigest(),'first_byte=',d[0])" "$FINDINGS" | tee "$E/6.6-$G-classify.txt"
  # setup.sh adds worktrees, so it runs from the checkout (the base worktree has no .github/b4)
  (cd "$GITHUB_WORKSPACE" && bash .github/b4/setup.sh "$GITHUB_SHA" b4only head) > "$E/6.6-setup.log" 2>&1 \
    || { echo "6.6 setup failed: replay not run" | tee "$E/6.6-$G-summary.txt"; exit 1; }
  for M in base b4only head; do
    (cd "$T/b4-$M" && prlimit --as=$((6*1024*1024*1024)) --cpu=300 -- timeout 300 /usr/bin/time -v .venv/bin/python "fuzz/fuzz_$G.py" \
       -runs=1 -rss_limit_mb=512 "$FINDINGS" > "$E/6.6-$G-replay-$M.log" 2>&1; echo "exit=$?" >> "$E/6.6-$G-replay-$M.log")
  done
  grep -H "^exit=\|Maximum resident\|out-of-memory" "$E"/6.6-"$G"-replay-*.log | tee "$E/6.6-$G-summary.txt"
fi
# base is a reproduction attempt (step 6.6): an OOM there is the expected result
[ "$N" = base ] && exit 0
grep -q "^exit=0$" "$W/run.log" && [ -z "$FINDINGS" ]
