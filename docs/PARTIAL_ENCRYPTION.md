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
| Text (`.txt .csv .tsv .log .md .json .xml .html .htm .svg .eml .rtf .js .jse .vbs .vbe .wsf .hta .ps1 .bat .cmd .ini .cfg .yaml .yml .sql`) | always: text is never random. Files up to 64 MiB are read whole: a random 1 KiB window where control bytes are, or 2 or more clusters of control bytes that are also invalid UTF-8 (random chunks of about 50 bytes) with no other control bytes in the file |
| ZIP, Office Open XML, OpenDocument | judged by the container's structure (section below): any member, sampled or not, no longer decompresses to the size and CRC-32 its directory entry records (or to the CRC-32 in its local header: Adobe AIR leaves one out of the directory; compressed members at any size; stored members where random, or under 1 KiB unless one flipped bit explains it), or its local header is garbled (random, or more than one bit off its signature or name), or the directory breaks off where its bytes are random |
| PDF | it lies outside every stream, or inside a stream whose only filter is FlateDecode that no longer inflates (a colour profile of at most 8 KB that is whole may have a wrong checksum, as Mac OS X 10.6 wrote it; stream checks skipped for password-encrypted PDFs). Files up to 64 MiB are checked whole: every such stream is inflated, the syntax between streams is scanned for random 1 KiB windows, and random bytes where a stream's own `/Length` says it ends count too |
| PNG | read whole: any chunk fails its CRC, unless one flipped bit or a zeroed 512-byte sector explains it, no chunk passes at all, or the file was cut off (section below) |
| JPEG | the image data, walked whole from the first scan to the end of image as a decoder would (sampled blocks above 64 MiB), holds 4 or more byte pairs no encoder writes: `FF xx` with xx in 01..BF, or a marker whose segment does not hold together |
| OLE (`.doc .xls .ppt .msg`) | read whole: a header field, DIFAT, FAT or MiniFAT entry (must be a sector inside the file or a special value), directory entry, Excel record header, PowerPoint record header or Word FIB is garbled, or Word's text holds a random 1 KiB window (unless the FIB says Word encrypted it); a sampled random block over a FAT, DIFAT, MiniFAT, directory or Word text sector still counts too |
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
2. Every member is checked against its directory entry, not only the members
   a sampled block lands in: its local header must still carry the signature
   and the member's name, and its data must decompress (stored, deflate,
   bzip2 or LZMA) to exactly the recorded size and CRC-32. An intact stored
   JPEG or nested ZIP always passes, because its CRC matches. Members with
   ZIP's own password flag set are skipped (random by design).
3. A failing member counts only when a 1 KiB window inside it looks random
   (up to 1,024 windows, half a window apart). Bit rot, compressed zeros or a
   zip bomb with edited sizes fail the CRC without random bytes, so they are
   not taken for encryption. Decompression is capped: at most the recorded
   size per member, 1 MiB per call, and the budgets below per file.
4. When the central directory is unreadable or breaks off partway, the local
   headers are walked from the start of the file and each member is checked
   the same way. A member whose recorded data runs past the end of the file
   means the file was cut off, which gives no verdict. If every member is
   intact up to the directory, the verdict needs random bytes where the
   directory breaks ("the ZIP central directory breaks off where its bytes are
   random"); a directory broken without random bytes (a damaged test archive)
   gives none.

So a broken structure counts only where its bytes are random, and random bytes
count only where the structure is broken.

## New defaults (module constants, for review)

| Name | Value | Meaning |
|---|---|---|
| `BLOCK` | 4096 | size of a sampled block |
| `SPREAD_BLOCKS` | 32 | blocks spread over the file after the first 64 KiB |
| `MAX_FULL_READ` | 64 MiB | PDF, PNG, OLE and JPEG end-of-image are read whole only up to this size |
| `ZIP_CHECK_BUDGET` | 64 MiB | compressed ZIP member bytes checked per file |
| `ZIP_OUTPUT_BUDGET` | 256 MiB | decompressed ZIP member bytes checked per file (zip-bomb cap) |
| `SMALL_WINDOW` | 1024 | bytes tested for randomness where a structure broke |
| `RANDOM_SCAN_WINDOWS` | 1024 | 1 KiB windows tested inside one failing member or PNG chunk |
| `PDF_INFLATE_BUDGET` | 256 MiB | decompressed bytes of PDF Flate streams per file (deflate-bomb cap) |
| `TEXT_CLUSTER_GAP` | 48 | control bytes this close form one cluster in a text file |
| `TEXT_CLUSTER_MIN_CONTROL` | 4 | control bytes a random cluster in text must hold |
| `TEXT_CLUSTER_MIN_INVALID` | 3 | invalid UTF-8 sequences in and around that cluster |
| `TEXT_MIN_CLUSTERS` | 2 | such clusters a text file needs for a verdict |
| `JPEG_MIN_BAD_MARKERS` | 4 | `FF xx` pairs a random JPEG block must hold |
| `PNG_TAIL_MIN` | 1024 | a PNG with no IEND after a failing chunk must hold this many bytes after its last chunk (or exactly one IEND's 12) to be judged |
| `PNG_BITFLIP_MAX_BYTES` | 32 KiB | failing PNG chunks up to this size are tested for one flipped bit |
| `OLE_SECTOR_SLACK` | 4096 | OLE sector numbers may point this far past the end of the file (cut-off files) |
| `OLE_BAD_ENTRIES` | 2 | FAT or MiniFAT entries pointing nowhere that make a sector count as garbled |
| `BIFF_MAX_RECORD` | 8224 | longest Excel record data (BIFF8) |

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

### Every ZIP member, bzip2/LZMA, full PNG and JPEG pass (2026-12-14)

The "10 chunks of 1 %" misses above were sampling: the chunks fell between
the sampled blocks. Every member is now checked, bzip2 and LZMA members are
decompressed like deflate, and PNG chunks and JPEG scan data are checked in
full.

| Test | Before | Now |
|---|---|---|
| Real `.docx/.xlsx/.pptx/.zip` (143), "10 chunks of 1 %" | 51 / 143 (same run, previous commit) | 138 / 143 |
| same, "16 KiB every 64 KiB" and "rest after 4 KiB" | 143 / 143 | 143 / 143 |
| Generated mixed layouts (273 files), all four patterns | 273 / 273 | 273 / 273 |
| Intact generated documents, 700 + 700 builds | 0 false positives | 0 false positives |
| Real benign files (42,329 walked; 37,863 in the checked formats after the PNG/JPEG pass) | only the Pillow test PNG | only the Pillow test PNG |
| Real JPEG (1,251), "10 chunks of 1 %" | 80 / 1,251 | 905 / 1,251 |
| Real JPEG, "16 KiB every 64 KiB" and "rest after 4 KiB" | 1,209 and 1,207 of 1,251 | 1,210 and 1,207 of 1,251 |
| Real PNG (954), "10 chunks of 1 %" | 321 / 954 | 330 / 954 |

The 5 missed documents are files under 33 KiB, where each 1 % chunk is 52 to
320 bytes: the member it breaks fails its CRC, but no 1 KiB window inside it is
random, and a failing member without random bytes is taken for damage, not
encryption (a zip bomb or bit rot fails the same way). The real JPEG and PNG misses are files under
200 KiB, where each 1 % chunk is under 2 KiB (a JPEG chunk needs four
byte pairs no encoder writes, which random bytes hold about once per 343
bytes); PNG needs at least 1 KiB of
random bytes inside one chunk so that a small damaged chunk beside random
image data is not taken for encryption. JPEG and PNG files of 200 KiB or more:
2 of 65 missed (12 before).

Cost: 568 ZIP-family files (187 MB) take 4.98 s per pass instead of 2.91 s
(median 3.6 ms per file instead of 2.9 ms, p95 25 ms, largest 58 MB file
0.8 s). 3,082 JPEG and PNG files: no measurable change (median 1.1 ms).

### Full text and PDF pass (2026-12-14, second commit)

Text and PDF were the formats still judged only at the sampled blocks. Both are
now read whole (up to 64 MiB). Text: a random 1 KiB window where control
bytes are, or, for chunks too small for a 1 KiB window, 2 or more clusters of
control bytes that are also invalid UTF-8, with no other control bytes in the
file (terminal colour codes are valid UTF-8; Latin-1 text has no control
bytes). PDF: every FlateDecode stream is inflated, the syntax between streams
is scanned, and random bytes over `endstream` are found from the stream's own
`/Length`.

"10 chunks of 1 %" on real files, same run, previous commit vs now:

| Files | Before | Now |
|---|---|---|
| `.txt` (445) | 32 | 431 |
| `.csv` (66) | 0 | 66 |
| `.md` (598) | 3 | 572 |
| `.json` (1,179) | 44 | 1,135 |
| `.pdf` (500) | 26 | 239 |

"16 KiB every 64 KiB" and "rest after 4 KiB": `.txt` 443/445, `.pdf` 495 and
498 of 500. The 35 `.json` files missed on every pattern are files whose start
is not detected as text (code-page tables, mostly non-ASCII), the same as
before. Generated mixed files (273), all four patterns: 273/273.

False positives: 0 on 81,010 real text-like files (`.txt .json .md .csv .xml
.svg .yaml .js .html .py .c .log` and others), 0 on the 599 distinct real
PDFs, 0/700 and 0/700 generated, and on the 37,914 corpus files only the
Pillow test PNG that is broken on purpose.

Cost: 23,398 real text files (282 MB) 13.9 s per pass (15.7 s before, median
0.23 ms); 599 PDFs (6 MB) 0.69 s, the same as before (median 0.9 ms instead of
0.7 ms).

JPEG, third commit: random bytes form `FF D9` (end of image) about once per
64 KiB, and when that came before the fourth bad byte pair the walk stopped
there and the rest of the file read as camera metadata (5 of 1,200 generated
photos on "16 KiB every 64 KiB"). An end of image followed by a random 1 KiB
window that is not an appended JPEG, archive, PDF, PNG or video is now walked
past: 0 of 1,200 missed; real JPEG (1,251) 1,216 and 1,215 caught on "16 KiB
every 64 KiB" and "rest after 4 KiB" (1,210 and 1,207 before), 918 on 1 %
(910); 0 of 1,332 real JPEGs flagged; cost unchanged (median 1.15 ms).

The PDF misses on "10 chunks of 1 %" are small PDFs where a chunk falls inside
a stream that is not FlateDecode only (images, fonts) and is under 1 KiB.

### PNG chunk CRCs, OLE structure, small Office files (2026-12-14, round 2)

Three weak points, measured on #128's report (`tools/detection_report.py`,
2,770 real files of 5 KiB or more, seed 1), the same run before and after:

| Format | Pattern | Before | Now |
|---|---|---|---|
| PNG (815) | 10 chunks of 1 % | 256 (31 %) | 806 (99 %) |
| PNG | rest after 4 KiB / 16 KiB every 64 KiB / 1 MiB every 2 MiB | 812 / 812 / 812 | 786 / 795 / 786 |
| OLE (11) | 10 chunks of 1 % | 0 | 9 |
| OLE | 16 KiB every 64 KiB | 8 | 11 |
| Office Open XML (127) | 10 chunks of 1 % | 122 | 126 |
| all (2,770) | 10 chunks of 1 % | 1,563 (56 %) | 2,126 (77 %) |
| all | false positives | 1 (Pillow's broken PNG) | 0 |

JPEG, PDF, text and ZIP are unchanged. On more files with the measurement
script of this work: real PNG of 5 KiB or more (944), "10 chunks of 1 %" 330
before, 935 now; generated `.doc/.xls/.ppt` (144, converted by LibreOffice from
the Office Open XML corpus), "10 chunks of 1 %" 12 before, 117 now, ten
256-byte chunks 1 before, 102 now, ten 64-byte chunks 1 before, 86 now, "16 KiB
every 64 KiB" 94 before, 143 now; real Office Open XML (133), ten 64-byte
chunks 128 before, 132 now.

1. **PNG.** Every chunk's CRC is checked whatever the bytes look like: the
   compressed data of a simple image does not look random, which is why most
   small PNGs were missed before. A failure counts unless it is a known kind of
   damage: one flipped bit (CRC-32 is linear, so the change a single bit makes
   is computed, not guessed; Pillow's `unknown_compression_method.png` is a
   one-bit edit of its iCCP chunk), a zeroed 512-byte sector, a file where no
   chunk passes (Go's `invalid-crc32.png`), or a file that was cut off. Cut off
   means a chunk runs past the end, or IEND is missing and either the image
   data inflates into well-formed rows (valid filter bytes) and just stops, or
   fewer than 1 KiB of odd bytes follow the last chunk. Pillow's
   `broken_data_stream.png` is the last kind: its image data fails its CRC,
   IEND is gone and 578 stray bytes follow. Exactly 12 bytes after the last
   chunk is an encrypted IEND and counts.

   The price: a PNG encrypted to its end whose last chunks leave fewer than
   1 KiB after the last readable chunk looks like that cut-off file, so 17 to
   26 PNGs of 815 that were found on the three "large chunk" patterns are not
   any more (they were found before only because the old rule also flagged
   Pillow's broken file). A one-bit test runs only for chunks up to 32 KiB, so
   a single flipped bit in a larger chunk is still flagged.

2. **OLE.** The whole compound file is read and checked instead of only the
   sampled blocks: header fields, every DIFAT, FAT and MiniFAT entry, every
   directory entry, Excel's record chain (`Workbook`/`Book`, every record
   header from BOF), PowerPoint's record tree (`PowerPoint Document`, every
   container tiled exactly by its children; skipped for password-protected
   decks) and Word's FIB and text between fcMin and fcMac. Random sector
   numbers point far outside any real file, so 64 encrypted bytes in a FAT
   sector are found. Pictures and other stream data (Word's Data stream,
   pictures inside the WordDocument stream, atom contents) can be random and
   give no verdict, which is most of the remaining misses. A file whose header
   fields are garbled counts only when a root directory entry still stands
   on a sector boundary further on; the signature followed by nothing
   readable (zeros, or a body that is random throughout) gives no verdict,
   as before.

3. **Small Office files.** A member that fails its check counted only when a
   1 KiB window inside it looked random. Members under 1 KiB compressed have no
   such window, and compressed XML often does not look random anyway. Now a
   compressed member that no longer inflates or fails its CRC counts at any
   size; compressed data of real content is random by nature, so the window
   never told damage from encryption there. A member that expands past its
   recorded size still needs random bytes (a zip bomb with edited sizes is not
   encryption), a stored member under 1 KiB counts unless one flipped bit or a
   zeroed sector explains it, and a local header counts when its signature or
   name is more than one bit off. The one remaining real miss is a file without
   `[Content_Types].xml`, which the integrity layer already reports as not a
   real Office document.

False positives: 0 of the 2,770 untouched files (1 before), 0 of 37,915 real
files in the benign corpus walk (only the Pillow PNG before), 0 of 2,692 real
PNGs read by the new PNG check directly, 0 of 172 real and generated OLE files,
0 of 1,500 generated mixed ZIP layouts, 0 of 300 stored-media documents.

Cost per scan (milliseconds, the same run): untouched files unchanged (PNG
median 1.78, OLE 2.23, Office 2.96). Partly encrypted PNGs cost more because a
failing chunk up to 32 KiB gets the one-bit test: PNG median 6.6 ms over all
patterns (2.2 before), p95 16 ms, largest 45 ms. OLE median 2.3 ms (2.2), p95
4.1 ms.

## Limits

- ZIP members, PNG chunks, JPEG scan data, text, PDF and the OLE structure
  are checked in full, but chunks under about 1 KiB in PDF streams that are not
  FlateDecode only, in Word's text, or inside pictures and other OLE stream
  data, or a few hundred bytes in JPEG, are still missed. A PNG encrypted to
  its end that leaves under 1 KiB after its last readable chunk reads as a
  cut-off file. Text needs at least 2 garbled
  clusters, so a file with a single tiny chunk is missed.
- A random block inside data the check cannot verify (a JPEG inside a PDF, a
  picture inside an Office file) gives no verdict.
- GIF, BMP, WebP, 7z and RAR are not covered.
- A JPEG with random-looking data appended after its end of image that is not
  another JPEG, an archive, a PDF, a PNG or a video (an encrypted payload
  hidden after a photo) is flagged.
- A file damaged in more than one bit (bit rot in a PNG chunk beyond a single
  flipped bit or a zeroed sector, a damaged compressed ZIP member, random bytes
  in stored media inside a ZIP) is flagged like an encrypted one. A ZIP or PNG
  that only stops early (a cut-off download) is not.
- ZIP members compressed with another method than stored, deflate, bzip2 or
  LZMA (Deflate64, PPMd, Zstandard, ...) give no verdict; a ZIP written with
  data descriptors and no readable directory is judged by its end only.
- Past the budgets (64 MiB compressed, 256 MiB decompressed per file) the
  remaining ZIP members are not checked.
- Tested only with simulators that XOR chunks with random bytes; ciphertext is
  statistically the same, but no real ransomware was run.

### JPEG: a random marker no longer jumps over random bytes (2026-12-15)

CI on #123 found `test_a_small_chunk_anywhere_in_a_jpeg_is_found_by_the_full_walk`
failing about once in 500 runs. Random bytes form an `FF C0`..`FF FE` pair
about 3 times per 4 KiB. The walk took such a pair as a real segment when the
byte its length field pointed to was `FF`, and jumped up to 64 KiB, past the
rest of the random bytes. In entropy data `FF` is common (stuffed `FF 00`
pairs), so that check was weak. A segment now counts only when a marker
follows it (`FF` then `C0`..`FE` except the restart markers `D0`..`D7`, after
any `FF` fill bytes). No weight, threshold, YARA rule or result field changed.

Measured with seeded random bytes, inert inputs only:

| Case | Before | After |
|---|---|---|
| Generated 1024 x 1024 photos, one 4 KiB random chunk in the middle, missed | 44 / 20,000 | 4 / 20,000 |
| Real JPEGs (1,336) flagged with no change | 0 | 0 |
| Real JPEGs, "everything after the first 4 KiB" | 1,245 / 1,336 | 1,245 / 1,336 |
| Real JPEGs, "16 KiB every 64 KiB" | 1,241 / 1,336 | 1,241 / 1,336 |
| Real JPEGs, "10 chunks of 1 %" | 943 / 1,336 | 943 / 1,336 |

The 4 remaining misses are chunks that formed fewer than 4 bad byte pairs
(about 15 are expected in 4 KiB), the floor of `JPEG_MIN_BAD_MARKERS`.
