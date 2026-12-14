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
| ZIP, Office Open XML, OpenDocument | judged by the container's structure, never by randomness (section below): a member it touches no longer inflates to the size and CRC-32 its directory entry records, or that member's local header is garbled, or the directory is gone and its bytes are random |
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

## ZIP, Office Open XML and OpenDocument (structure, not randomness)

Compressed members and stored media (JPEG, PNG, a nested `.xlsx` inside a
`.pptx`) are random by nature, so a random block in a ZIP is never a verdict on
its own. The container is judged by its own records:

1. The central directory must parse, and it must be this file's own: the
   first member it lists must sit at the first local header in the file. When
   the outer directory is encrypted, `zipfile` can settle on the end record of
   a stored nested archive (an embedded chart workbook); that is treated as a
   lost directory, not as a valid one.
2. Every member that a random block touches is checked against its directory
   entry: its local header must still carry the signature and the member's
   name, and its data must inflate (deflate) or read (stored) to exactly the
   recorded size and CRC-32. An intact stored JPEG or nested ZIP always
   passes, because its CRC matches; an encrypted one fails it. Members with
   ZIP's own password flag set are skipped (random by design).
3. When the directory is unreadable, the local headers are walked from the
   start of the file and each member is checked the same way. A member whose
   recorded data runs past the end of the file means the file was cut off,
   which gives no verdict. Otherwise random bytes where the directory and end
   record should be give the verdict "the ZIP central directory is unreadable
   and its bytes are random".

So a broken structure counts only where a random block is, and a random block
counts only where the structure is broken.

## New defaults (module constants, for review)

| Name | Value | Meaning |
|---|---|---|
| `BLOCK` | 4096 | size of a sampled block |
| `SPREAD_BLOCKS` | 32 | blocks spread over the file after the first 64 KiB |
| `MAX_FULL_READ` | 64 MiB | PDF, PNG, OLE and JPEG end-of-image are read whole only up to this size |
| `ZIP_CHECK_BUDGET` | 64 MiB | ZIP member bytes decompressed per file |
| `JPEG_MIN_BAD_MARKERS` | 4 | `FF xx` pairs a random JPEG block must hold |
| `MIN_OVERLAP` | 1024 | random bytes a failing PNG chunk must hold |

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

### ZIP family after the structural check (2026-12-14)

The first version took a random block inside a parsed ZIP directory as
encryption; a `.docx` whose last member is stored random media then gave
about 1 false positive in 70. The structural check replaced that rule.

| Test | Before | Now |
|---|---|---|
| Intact `.docx` with stored random media as last member, 700 builds | 6 / 400 (first version), 0 / 700 (1 KiB patch) | 0 / 700 |
| Intact ZIP/OOXML of mixed layouts (stored media, nested `.xlsx`, deflated XML, comments), 700 builds | 1 / 700 (1 KiB patch) | 0 / 700 |
| Real benign files on the container and in the corpus | 0 ZIP-family files flagged | 0 |
| Real `.docx/.xlsx/.pptx/.zip` (143 files), simulator "rest after 4 KiB" | 143 / 143 | 143 / 143 |
| same, "16 KiB every 64 KiB" | 139 / 143 | 143 / 143 |
| same, "10 chunks of 1 %" | 91 / 143 | 92 / 143 |
| Generated mixed layouts (286 files), all four patterns | 1 miss | 0 misses |

The 4 extra catches are archives whose encrypted end record was replaced, in
`zipfile`'s eyes, by the end record of a stored nested archive (step 1 above).
The "10 chunks of 1 %" misses are sampling: the chunks fall between the
sampled blocks.

## Limits

- Sampling, not a full read: chunks smaller than about 4 KiB, or few chunks
  that fall between the sampled blocks, are missed (the 1 % pattern above).
- A random block inside a stream or member the check cannot verify (a JPEG
  inside a PDF, an Excel or PowerPoint stream that can hold pictures) gives no
  verdict. Excel and PowerPoint files are flagged only when the encryption
  reaches their FAT or directory sectors.
- GIF, BMP, WebP, 7z and RAR are not covered.
- A file damaged in a way that also breaks a CRC where its bytes are random
  (bit rot in a PNG IDAT, or in stored media inside a ZIP) is flagged like an
  encrypted one. A ZIP that only stops early (a cut-off download) is not.
- ZIP members compressed with bzip2, LZMA or another method than deflate or
  stored give no verdict; a ZIP written with data descriptors and no readable
  directory is judged by its end only.
- Tested only with simulators that XOR chunks with random bytes; ciphertext is
  statistically the same, but no real ransomware was run.
