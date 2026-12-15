# Detection report: the file layer against intermittent encryption

`tools/detection_report.py` measures how often the file integrity layer
(`detectors/file_integrity.py` with `detectors/partial_encryption.py`) finds a
file that ransomware encrypted, per format and per encryption pattern, how
often it flags a file it should not, and what a scan costs.

No real malware is used. Every benign file is copied into a private temporary
folder and the copy is XORed with random bytes, which is statistically the same
as ciphertext. The originals are only read.

## Running it

```
python tools/detection_report.py --benign ~/Documents --out report_out
python tools/detection_report.py --generate 40 --out report_out
```

`--benign` may be given more than once. `--generate N` builds N benign files
of each kind (text, CSV, JSON, Office Open XML, ZIP with stored, deflate,
bzip2 and LZMA members, PDF, PNG, JPEG) so the report runs anywhere. `--limit`
and `--max-mb` bound the run. `report_out/summary.md` holds the tables below;
`report_out/results.csv` has one row per file and pattern (format, size,
pattern, flagged, milliseconds, detail).

Patterns (the first 4 KiB are kept, as intermittent ransomware does, so the
format signature survives; `full` keeps nothing):

| Pattern | What is encrypted |
|---|---|
| `full` | every byte |
| `rest_after_4k` | everything after the first 4 KiB |
| `16k_every_64k` | 16 KiB of every 64 KiB (LockBit and BlackCat skip modes) |
| `1m_every_2m` | 1 MiB of every 2 MiB |
| `1pct_x10` | ten chunks of 1 % of the file each |

The untouched copy of every file is scanned too: a flag on it is a false
positive.

## CI

The `detection-report` job in `.github/workflows/quality.yml` runs the report
on 40 generated files per kind with `--fail-on-false-positive` and
`--min-rate` 1.0 for `full`, `rest_after_4k`, `16k_every_64k` and
`1m_every_2m`, and keeps `summary.md` and `results.csv` as an artifact for
90 days. `1pct_x10` is reported but not gated, because small files leave
chunks too small to judge (see below). The seed is fixed, so a failure is
reproducible with the same command.

## Numbers (2026-12-15, on #114 after round 2)

### Real files

2,770 files of 5 KiB or more from the benign corpus used for the false
positive checks (Pillow, matplotlib, pdfminer and other open source test
data, plus documents downloaded for this purpose).

| Format | full | rest_after_4k | 16k_every_64k | 1m_every_2m | 1pct_x10 |
|---|---|---|---|---|---|
| jpeg | 1251/1251 | 1218/1251 | 1216/1251 | 1216/1251 | 883/1251 |
| office | 127/127 | 127/127 | 127/127 | 127/127 | 126/127 |
| ole | 11/11 | 11/11 | 11/11 | 11/11 | 9/11 |
| pdf | 498/498 | 497/498 | 494/498 | 496/498 | 236/498 |
| png | 815/815 | 786/815 | 795/815 | 786/815 | 806/815 |
| text | 67/67 | 67/67 | 67/67 | 67/67 | 65/67 |
| zip | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 |
| **all** | 2770/2770 (100 %) | 2707/2770 (98 %) | 2711/2770 (98 %) | 2704/2770 (98 %) | 2126/2770 (77 %) |

False positives: 0 of 2,770.

Before round 2 (#114's third commit), the same run gave: 1 % pattern
1,563 (56 %), with PNG 256, OLE 0 and Office 122; PNG on the three large-chunk
patterns 812 each (now 786, 795, 786: an encrypted tail under 1 KiB after the
last readable chunk now reads as a cut-off file); OLE `16k_every_64k` 8 (now
11); 1 false positive, Pillow's `broken_data_stream.png`, a test image broken
on purpose, which round 2 now excuses as cut off.

Cost per scan: median 1.1 to 7.3 ms per format, p95 under 16 ms, largest
41 ms (PNG costs more now that every chunk CRC is checked).

Text has few files here; `docs/PARTIAL_ENCRYPTION.md` has text and PDF
numbers on 2,288 more real text files.

### Generated files (the CI run)

40 files per kind, seed 1: 317 of 317 found under `full`, `rest_after_4k`,
`16k_every_64k` and `1m_every_2m`; 316 of 317 under `1pct_x10` (315 before
round 2); 0 false positives.

## What the misses are

- `1pct_x10` on small files: in a file of 30 KiB each chunk is 300 bytes.
  JPEG needs four byte pairs no encoder writes (one per 343 random bytes),
  PDF and ZIP a random 1 KiB window, so these chunks are judged damage, not
  encryption. Large files are found. PNG no longer has this gap: every chunk
  CRC is checked.
- PNG on `rest_after_4k`, `16k_every_64k` and `1m_every_2m` (20 to 29
  misses): when fewer than 1 KiB of encrypted bytes follow the last chunk
  that still reads, the file looks like one that was cut off, which is
  damage, not encryption.
- OLE (`.doc .xls .ppt .msg`): the whole compound file is checked now; the 2
  misses under `1pct_x10` are files where no 1 % chunk reached a structure
  sector or Word's text stream.
- The 33 JPEG misses on `rest_after_4k` are files whose image data starts
  after 4 KiB (large EXIF or XMP headers, scan data from 5,976 to 42,640 bytes
  in the ones checked): the encryption garbles the header segments, the start
  of the image data can no longer be found, and the layer gives no verdict. A
  check of the header segments themselves would close this gap.

## Not measured

GIF, BMP, WebP, 7z and RAR get no verdict from this layer. Only the file layer
is measured: the runtime guard, YARA, the entropy and behaviour layers are not
part of these numbers, and no real ransomware was run.
