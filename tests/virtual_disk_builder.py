"""Small inert FAT volumes for static reader tests. Never mounted."""

import struct
from uuid import UUID

MIB = 1024 * 1024
PLAIN = b"rem inert directory entry\r\n"


def fat_volume():
    image = bytearray(2880 * 512)
    image[:11] = b"\xeb\x3c\x90MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", image, 11, 512, 1, 1, 2, 224, 2880, 240, 9, 18, 2, 0, 0)
    image[38] = 0x29
    image[43:62] = b"TEST       FAT12   "
    image[510:512] = b"\x55\xaa"
    for table in (512, 10 * 512):
        image[table:table + 6] = bytes.fromhex("f0 ff ff ff 0f 00")
    directory = 19 * 512
    image[directory:directory + 12] = b"READ    CMD\x20"
    struct.pack_into("<HI", image, directory + 26, 2, len(PLAIN))
    image[33 * 512:33 * 512 + len(PLAIN)] = PLAIN
    return bytes(image)


def mbr(volume):
    sector = bytearray(512)
    struct.pack_into("<B3sB3sII", sector, 446, 0, bytes(3), 1, bytes(3), 1, len(volume) // 512)
    sector[510:] = b"\x55\xaa"
    return bytes(sector) + volume


def vhd(volume, kind=2):
    footer = bytearray(512)
    offset = (1 << 64) - 1 if kind == 2 else 512
    struct.pack_into(">8sIIQI4sI4sQQHBBI", footer, 0, b"conectix", 2, 65536, offset, 0, b"TEST", 65536,
                     b"Wi2k", len(volume), len(volume), 80, 2, 18, kind)
    footer[68:84] = bytes(range(16))
    struct.pack_into(">I", footer, 64, ~sum(footer) & 0xffffffff)
    if kind == 2:
        return volume + footer
    header = bytearray(1024)
    struct.pack_into(">8sQQIII", header, 0, b"cxsparse", (1 << 64) - 1, 1536, 65536, 1, 2 * MIB)
    struct.pack_into(">I", header, 36, ~sum(header) & 0xffffffff)
    bat = struct.pack(">I", 4) + b"\xff" * 508
    return bytes(footer + header) + bat + b"\xff" * 512 + volume.ljust(2 * MIB, b"\0") + footer


def _checked(block):
    crc = 0xffffffff
    for octet in block:
        crc ^= octet
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
    struct.pack_into("<I", block, 4, crc ^ 0xffffffff)
    return block


def vhdx(volume, *, has_parent=False, dirty=False, state=6):
    """One block, two valid headers, two matching directory tables and no external metadata."""
    data = bytearray(6 * MIB)
    data[:8] = b"vhdxfile"
    for seq in (1, 2):
        header = bytearray(4096)
        struct.pack_into("<4sIQ", header, 0, b"head", 0, seq)
        header[16:48] = bytes(range(32))
        if dirty:
            header[48:64] = bytes(range(16))
        struct.pack_into("<HHIQ", header, 64, 0, 1, MIB, MIB)
        start = seq * 65536
        data[start:start+4096] = _checked(header)
    regions = bytearray(65536)
    struct.pack_into("<4sII", regions, 0, b"regi", 0, 2)
    for idx, guid in enumerate(["2dc27766-f623-4200-9d64-115e9bfd4a08", "8b7ca206-4790-4b9a-b8fe-575f050f886e"]):
        struct.pack_into("<16sQII", regions, 16 + 32 * idx, UUID(guid).bytes_le, (2 + idx) * MIB, MIB, 1)
    data[3*65536:5*65536] = _checked(regions) * 2
    struct.pack_into("<Q", data, 2 * MIB, 4 * MIB + state)
    props = [
        ("caa16737-fa36-4d43-b3b6-33f0aa44e76b", struct.pack("<II", 2 * MIB, 2 if has_parent else 0)),
        ("2fa54224-cd1b-4876-b211-5dbed83bf4b8", struct.pack("<Q", len(volume))),
        ("beca12ab-b2e6-4523-93ef-c309e000c746", bytes(range(16))),
        ("8141bf1d-a96f-4709-ba47-f233a8faab5f", struct.pack("<I", 512)),
        ("cda348c7-445d-4471-9cc9-e9885251c556", struct.pack("<I", 4096)),
    ]
    meta = 3 * MIB
    struct.pack_into("<8sHH", data, meta, b"metadata", 0, len(props))
    for idx, (guid, value) in enumerate(props):
        rel = 65536 + 32 * idx
        struct.pack_into("<16sIII", data, meta + 32 + 32 * idx, UUID(guid).bytes_le, rel,
                         len(value), 6 if idx else 4)
        data[meta+rel:meta+rel+len(value)] = value
    data[4*MIB:4*MIB+len(volume)] = volume
    return bytes(data)


def gpt(volume):
    """Protective MBR, a primary and backup table and one partition."""
    import zlib

    end = 66 + len(volume) // 512
    image = bytearray((end + 1) * 512)
    image[510:512] = b"\x55\xaa"
    struct.pack_into("<B3sB3sII", image, 446, 0, bytes(3), 0xee, bytes(3), 1, end)
    entries = bytearray(128 * 128)
    kind = UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").bytes_le
    struct.pack_into("<16s16sQQ", entries, 0, kind, bytes(range(16)), 34, end - 33)
    for primary, alternate, loc in [(1, end, 2), (end, 1, end - 32)]:
        start = primary * 512
        header = bytearray(92)
        struct.pack_into("<8sIIIIQQQQ16sQIII", header, 0, b"EFI PART", 65536, 92, 0, 0,
                         primary, alternate, 34, end - 33, bytes(range(16)), loc, 128, 128, zlib.crc32(entries))
        struct.pack_into("<I", header, 16, zlib.crc32(header))
        image[start:start + len(header)] = header
        image[loc*512:loc*512+len(entries)] = entries
    image[34*512:34*512+len(volume)] = volume
    return bytes(image)
