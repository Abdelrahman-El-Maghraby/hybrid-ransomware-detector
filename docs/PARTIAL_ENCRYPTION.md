# Partial / intermittent encryption with the header kept

Status: built and tested with harmless simulators (Claude Duet test). Not yet
tested against real ransomware.

## The gap

LockBit 3.0, BlackCat, Play and others encrypt only parts of a file to go
faster: every Nth chunk, or everything after the first few kilobytes. When
the encrypted part starts after the header, the format signature (`%PDF-`,
`PK\x03\x04`, JPEG `FF D8 FF`, ...) is still there. `file_integrity` used to
stop at "signature OK" in that case, so such a file read Clean.

## What the check does

`detectors/partial_encryption.py`, called from `FileIntegrityAnalyzer` when
the signature is OK (or an accepted alternate format), and for text files
whose extension is not validated by signature.

1. Sample 4 KiB blocks: all 16 of the first 64 KiB (already read), 32 spread
   evenly over the rest of the file, and the last block.
2. Keep the blocks that are statistically random (`looks_random`, the same
   entropy + chi-square test the integrity layer already uses).
3. Ask the format whether random bytes may sit there:

| Format | Random block is encryption when |
|---|---|
| Text (`.txt .csv .tsv .log .md .json .xml .html .htm .svg .eml .rtf .js .jse .vbs .vbe .wsf .hta .ps1 .bat .cmd .ini .cfg .yaml .yml .sql`) | always: text is never random |
| ZIP, Office Open XML | the member it falls in no longer decompresses or fails its CRC, or the central directory is unreadable and random |
| PDF | it lies outside every stream, or inside a stream whose only filter is FlateDecode that no longer inflates (stream checks skipped for password-encrypted PDFs) |
| PNG | the chunk it falls in fails its CRC (at least 1 KiB of the random block inside that chunk) |
| JPEG | it lies in the image data and holds 4 or more `FF xx` pairs with xx in 01..BF, which real scan data never holds |
| OLE (`.doc .xls .ppt .msg`) | it overlaps a FAT, DIFAT, MiniFAT or directory sector, or Word's WordDocument stream when the FIB does not say Word encrypted or obfuscated it |
| GIF, BMP, WebP, 7z, RAR | no verdict |

A hit sets the existing `encrypted_likely` field with a detail that starts
"Partial/intermittent encryption". It is scored with the existing
`W_ENCRYPTED_CONTENT` weight. No weight, threshold, YARA rule or result field
changed.

One new detection that is not "partial": a text file (extension in the list
above) whose whole content is random now reads `encrypted_likely` too. Before,
text extensions were not validated at all.

## New defaults (module constants, for review)

| Name | Value | Meaning |
|---|---|---|
| `BLOCK` | 4096 | size of a sampled block |
| `SPREAD_BLOCKS` | 32 | blocks spread over the file after the first 64 KiB |
| `MAX_FULL_READ` | 64 MiB | PDF, PNG, OLE and JPEG end-of-image are read whole only up to this size |
| `ZIP_CHECK_BUDGET` | 64 MiB | ZIP member bytes decompressed per file |
| `JPEG_MIN_BAD_MARKERS` | 4 | `FF xx` pairs a random JPEG block must hold |
| `MIN_OVERLAP` | 1024 | random bytes a failing ZIP member or PNG chunk must hold (a ZIP member wholly inside a random block also counts) |

Cost: about 30 s for 35,391 files on the test container (the whole host file
system scan, all formats above).

## Measured

Benign files (no change allowed): the container's whole file system plus the
test data of Pillow, matplotlib, pdfminer.six, pypdf, python-docx,
python-pptx, openpyxl, xlrd, olefile and extract-msg sdists, plus 1,200 JPEGs
encoded from those images (baseline and progressive): 35,391 files in the
formats above. One file is newly flagged: Pillow's
`Tests/images/broken_data_stream.png`, a test image whose compressed data was
deliberately damaged (its IDAT chunk fails its CRC). A PNG damaged that way
cannot be told apart from one encrypted after its header.

Simulator (benign copies in a temp folder, chunks XORed with random bytes,
first 4 KiB kept; 364 files of the supported formats):

| Pattern | Flagged |
|---|---|
| everything after the first 4 KiB | 364 / 364 |
| 16 KiB every 64 KiB | 359 / 364 |
| 1 MiB every 2 MiB | 364 / 364 |
| 10 chunks of 1 % of the file each | 59 / 364 |

GIF, BMP and WebP: 3 of 288 (no verdict by design; the 3 lost enough of their
structure to fall to the older full-file check).

## Limits

- Sampling, not a full read: chunks smaller than about 4 KiB, or few chunks
  that fall between the sampled blocks, are missed (the 1 % pattern above).
- A random block inside a stream or member the check cannot verify (a JPEG
  inside a PDF, an Excel or PowerPoint stream that can hold pictures) gives no
  verdict. Excel and PowerPoint files are flagged only when the encryption
  reaches their FAT or directory sectors.
- GIF, BMP, WebP, 7z and RAR are not covered.
- A file damaged in a way that also breaks a CRC (bit rot in a PNG IDAT or a
  ZIP member) is flagged like an encrypted one.
- Tested only with simulators that XOR chunks with random bytes; ciphertext is
  statistically the same, but no real ransomware was run.
