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

## Numbers (2026-12-14, on #114's third commit)

### Real files

2,770 files of 5 KiB or more from the benign corpus used for the false
positive checks (Pillow, matplotlib, pdfminer and other open source test
data, plus documents downloaded for this purpose).

| Format | full | rest_after_4k | 16k_every_64k | 1m_every_2m | 1pct_x10 |
|---|---|---|---|---|---|
| jpeg | 1251/1251 | 1218/1251 | 1216/1251 | 1216/1251 | 883/1251 |
| office | 127/127 | 127/127 | 127/127 | 127/127 | 122/127 |
| ole | 11/11 | 11/11 | 8/11 | 11/11 | 0/11 |
| pdf | 498/498 | 497/498 | 494/498 | 496/498 | 236/498 |
| png | 815/815 | 812/815 | 812/815 | 812/815 | 256/815 |
| text | 67/67 | 67/67 | 67/67 | 67/67 | 65/67 |
| zip | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 |
| **all** | 2770/2770 (100 %) | 2733/2770 (99 %) | 2725/2770 (98 %) | 2730/2770 (99 %) | 1563/2770 (56 %) |

False positives: 1 of 2,770, Pillow's `broken_data_stream.png`, a test image
broken on purpose (its IDAT chunk fails its CRC where its bytes are random).

Cost per scan: median 1.2 to 2.6 ms per format, p95 under 10 ms, largest
23 ms. The whole run (2,770 files, 6 scans each) took 64 s.

Text has few files here; `docs/PARTIAL_ENCRYPTION.md` has text and PDF
numbers on 2,288 more real text files.

### Generated files (the CI run)

40 files per kind, seed 1: 317 of 317 found under `full`, `rest_after_4k`,
`16k_every_64k` and `1m_every_2m`; 315 of 317 under `1pct_x10`; 0 false
positives.

## What the misses are

- `1pct_x10` on small files: in a file of 30 KiB each chunk is 300 bytes.
  PNG needs 1 KiB of random bytes in one chunk, JPEG four byte pairs no encoder
  writes (one per 343 random bytes), ZIP a random 1 KiB window in a member, so
  these chunks are judged damage, not encryption. Large files are found.
- OLE (`.doc .xls .ppt .msg`) is judged at sampled blocks and only where its
  structure sectors or Word's text stream are hit; Excel and PowerPoint
  streams can hold pictures, so random bytes there give no verdict.
- The 33 JPEG misses on `rest_after_4k` are files whose image data starts
  after 4 KiB (large EXIF or XMP headers, scan data from 5,976 to 42,640 bytes
  in the ones checked): the encryption garbles the header segments, the start
  of the image data can no longer be found, and the layer gives no verdict. A
  check of the header segments themselves would close this gap.

## Not measured

GIF, BMP, WebP, 7z and RAR get no verdict from this layer. Only the file layer
is measured: the runtime guard, YARA, the entropy and behaviour layers are not
part of these numbers, and no real ransomware was run.
