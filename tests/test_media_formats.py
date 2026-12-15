"""Media containers are known formats (2026-12-15), so a copied clip is not
ransomware output to the runtime guard. Headers are hand-built and inert."""
import random

import pytest

from core.runtime_guard import encrypted_looking
from detectors.file_integrity import detect_format

BODY = random.Random(7).randbytes(64 * 1024)

HEADERS = {
    "isobmff": [
        b"\x00\x00\x00\x20ftypisom\x00\x00\x02\x00isomiso2avc1mp41",      # MP4
        b"\x00\x00\x00\x1cftypM4A \x00\x00\x00\x00M4A isomiso2",           # M4A
        b"\x00\x00\x00\x14ftypqt  \x00\x00\x02\x00qt  ",                   # MOV
        b"\x00\x00\x00\x08wide\x00\x10\x00\x00mdat",                       # old QuickTime
    ],
    "matroska": [
        b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\xf7\x81\x01\x42\xf2\x81\x04"
        b"\x42\xf3\x81\x08\x42\x82\x84webm\x42\x87\x81\x04\x42\x85\x81\x02",
        b"\x1a\x45\xdf\xa3\xa3\x42\x86\x81\x01\x42\xf7\x81\x01\x42\xf2\x81\x04"
        b"\x42\xf3\x81\x08\x42\x82\x88matroska\x42\x87\x81\x04\x42\x85\x81\x02",
    ],
    "ogg": [b"OggS\x00\x02" + bytes(20) + b"\x01\x1eOpusHead"],
    "flac": [b"fLaC\x00\x00\x00\x22" + bytes(34)],
    "id3": [b"ID3\x04\x00\x00\x00\x00\x0f\x76"],
    "riff-media": [b"RIFF\x24\x08\x00\x00WAVEfmt ", b"RIFF\x00\x10\x00\x00AVI LIST"],
}


@pytest.mark.parametrize("fmt, header", [(f, h) for f, hs in HEADERS.items() for h in hs])
def test_a_media_header_is_a_known_format_and_its_body_does_not_count(fmt, header):
    head = header + BODY
    assert detect_format(head) == fmt
    assert not encrypted_looking(head)


@pytest.mark.parametrize("head", [
    b"\x00\x00\x00\x20ftyp\x01\x02\x03\x04" + bytes(20),        # brand not printable
    b"\x00\x00\x00\x04ftypisom" + bytes(20),                    # box smaller than its header
    b"\x00\x10\x00\x00ftypisom" + bytes(20),                    # ftyp of 1 MiB
    b"\x00\x00\x00\x20abcdisom" + bytes(20),                    # unknown first box
    b"\x1a\x45\xdf\xa3\x9f\x42\x82\x84avi1" + bytes(20),        # EBML, not WebM/Matroska
    b"OggS\x00\x00" + bytes(30),                                # not the start of a stream
    b"OggS\x01\x02" + bytes(30),                                # unknown version
    b"fLaC\x01\x00\x00\x22" + bytes(34),                        # first block not STREAMINFO
    b"ID3\x09\x00\x00\x00\x00\x00\x00",                         # no such ID3 version
    b"ID3\x03\x00\x00\x80\x00\x00\x00",                         # size not syncsafe
])
def test_a_near_miss_stays_unknown(head):
    assert detect_format(head) == "unknown"


def test_random_bytes_still_count_as_encrypted():
    rng = random.Random(20261215)
    heads = [rng.randbytes(64 * 1024) for _ in range(200)]
    assert sum(encrypted_looking(h) for h in heads) >= 198
    assert all(detect_format(h[:256]) not in HEADERS for h in heads)


def test_a_truncated_header_is_not_a_media_file():
    for fmt, headers in HEADERS.items():
        for header in headers:
            assert detect_format(header[:5]) != fmt, fmt
