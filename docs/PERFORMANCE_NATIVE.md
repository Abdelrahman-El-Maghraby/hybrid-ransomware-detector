# Native code (Rust) for the hot paths: decision

Decision (2026-12-15): **no Rust extension now.** The measured hot spot was
byte counting in pure Python, and numpy, already a dependency, fixes it with
identical results. The rest of the scan time is already in C libraries.

## Where scan time goes

`tools/profile_layers.py` on 1,000 files picked at random from the benign
corpus used for the false-positive checks (open source packages, test images
and documents; the smallest is about 1 KiB), in one process, with the LLM,
VirusTotal and the cache off. Linux container, 4 CPUs, Python 3.12. One run
of each is shown per layer; the totals are from 3 runs each.

| Layer | Before | After | What runs |
|---|---|---|---|
| prompt-guard | 3,258 ms | 3,031 ms | Python's `re` (C) |
| yara | 3,046 ms | 2,848 ms | libyara (C) |
| qr | 2,858 ms | 2,998 ms | zbar and Pillow (C) |
| ml | 1,525 ms | 1,114 ms | entropy windows, numpy, scikit-learn |
| integrity | 997 ms | 446 ms | entropy and chi-square of the file head |
| all layers, 1,000 files | 14.1 to 14.7 s (3 runs) | 12.2 to 13.1 s (3 runs) | |

`cProfile` on the "before" run: the largest Python-level cost was
`collections.Counter` byte counting (1.8 s under the profiler), from
`shannon_entropy` below 64 KiB and from `chi_square_uniform` at every size. The next ones were all C code: YARA
matching (3.1 s), zbar (1.5 s), `re` searches (1.3 s).

## The change

`detectors/entropy.py`: `byte_counts()` counts with `numpy.bincount` from
64 bytes up (it was used only from 64 KiB), and `chi_square_uniform` uses it
instead of `Counter`. `shannon_entropy` counts with numpy from 1 KiB, but it
keeps summing the counts in the order it always used (first occurrence below
64 KiB, byte value from 64 KiB): Python before 3.12 adds floats in order, so a
different order can change the last bit of the result. Measured on random data
unless stated:

| Call (microseconds per call, best of 5) | Before | After |
|---|---|---|
| `shannon_entropy`, 256 B / 4 KiB / 64 KiB | 11.5 / 84.5 / 94.9 | 11.6 / 34.8 / 90.2 |
| `chi_square_uniform`, 256 B / 4 KiB / 64 KiB | 28.4 / 100.2 / 1,237 | 17.6 / 24.2 / 90.5 |
| `looks_encrypted`, random 64 KiB (the runtime guard's check of a written file) | 1,342 | 176 |
| `looks_encrypted`, text 64 KiB | 183 | 111 |

Results are unchanged: on 4,210 samples (one block of each size from 64 B to
64 KiB per file of the 1,000, plus random data) both functions return exactly
the same floats as before and sum the counts in the same order, and verdict
and risk are identical for all 1,000 files.
`tests/test_entropy_counts.py` keeps the old code as a reference, with and
without numpy, and also pins the order of the summed counts, which is what
keeps the value identical on Python 3.9 to 3.11 (CI caught a last-bit
difference there in the first version of this change). No weight,
threshold, rule or schema changed.

## Why not Rust

- After the change, about 70 % of the scan time is in C already (YARA, zbar,
  `re`). A Rust rewrite of the remaining Python (entropy loops, format checks)
  would save at most the integrity and ml shares, about 13 % of the total.
- The runtime guard now spends about 0.2 ms judging a written 64 KiB head
  (1.35 ms before), far below the time an encryptor needs per file.
- A native extension means wheels for Windows, macOS and Linux on x86-64 and
  arm64 for each Python from 3.9, a Rust toolchain in CI and in the
  PyInstaller builds, and a second language to review. That cost buys little
  here.

## When to look again

- If `prompt-guard` (many regular expressions over extracted text) becomes
  the main cost on real workloads: first combine its patterns or cap the text
  it reads; a Rust `RegexSet` is the step after that.
- If a new layer adds a byte-level loop in Python over whole files.

Re-measure with:

```
python tools/profile_layers.py --list files.txt --out prof.json
```
