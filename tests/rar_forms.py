"""RAR archives written block by block, so that a test can make one block say what an ordinary program never writes.

Nothing is compressed. `new_*` is the format of RAR 5 and later, `old_*` the one of RAR 1.5 to 4. Every checksum fits
unless a test asks for a wrong one (`crc` for the header, `dcrc` for the content)."""
import struct
import zlib

NEW, OLD = b"Rar!\x1a\x07\x01\x00", b"Rar!\x1a\x07\x00"
MAIN, FILE, SERVICE, LOCK, END = 1, 2, 3, 4, 5


def number(value):
    out = bytearray()
    while value > 127:
        out.append(value & 127 | 128)
        value >>= 7
    return bytes(out + bytes([value]))


def new_block(kind, flags, body, data=None, extra=b"", crc=0):
    head = number(kind) + number(flags | bool(extra) | 2 * (data is not None))
    head += (number(len(extra)) if extra else b"") + (number(len(data)) if data is not None else b"") + body + extra
    head = number(len(head)) + head
    return struct.pack("<I", zlib.crc32(head) ^ crc) + head + (data or b"")


def record(kind, body):
    return number(len(body) + 1) + number(kind) + body


def new_file(name, data, *, kind=FILE, extra=b"", flags=0, fields=4, crc=0, dcrc=0, method=0, real=None, marks=0x20,
             check=None):
    name = name if isinstance(name, bytes) else name.encode()
    body = number(fields) + number(len(data) if real is None else real) + number(marks)
    if fields & 4:
        body += struct.pack("<I", (zlib.crc32(data) if check is None else check) ^ dcrc)
    return new_block(kind, flags, body + number(method) + number(0) + number(len(name)) + name, data, extra, crc)


def new_stream(name, data):
    return new_file("STM", data, kind=SERVICE, extra=record(7, name.encode()), flags=0x20)


def new_archive(*blocks, main=None, end=0):
    return NEW + (main or new_block(MAIN, 0, number(0))) + b"".join(blocks) + new_block(END, 0, number(end))


def old_block(kind, flags, body, crc=0):
    head = struct.pack("<BHH", kind, flags, 7 + len(body)) + body
    return struct.pack("<H", (zlib.crc32(head) ^ crc) & 0xFFFF) + head


def old_file(name, data, *, kind=0x74, flags=0, crc=0, dcrc=0, real=None, tail=b""):
    name = name if isinstance(name, bytes) else name.encode()
    return old_block(kind, flags | 0x8000, struct.pack(
        "<IIBIIBBHI", len(data), len(data) if real is None else real, 2, zlib.crc32(data) ^ dcrc, 0x5A21A000, 20, 0x30,
        len(name), 0x20) + name + tail, crc) + data


def old_stream(name, data):
    return old_file("STM", data, kind=0x7A, tail=name.encode("utf-16-le"))


def oldest_stream(name, data):
    """As RAR 2 wrote it."""
    return old_block(0x77, 0x8000, struct.pack("<IHBIBBIH", len(data), 0x105, 0, len(data), 20, 0x30, zlib.crc32(data),
                                               len(name)) + name.encode()) + data


def old_archive(*blocks, main=None, end=0x4000):
    return OLD + (main or old_block(0x73, 0, bytes(6))) + b"".join(blocks) + old_block(0x7B, end, b"")


def quick_archive(own, shown, data, *, early=0, behind_end=False):
    """The list for quick opening calls the file `shown`, its own header says `own`."""
    file, end = new_file(own, data), new_block(END, 0, number(0))
    copy, back = b"\0" * early + new_file(shown, data)[:-len(data)], len(file) + len(end) * behind_end
    main = b""
    for _ in range(5):                    # the main block says where the list is, and its length depends on that
        main = new_block(MAIN, 0, number(0), extra=record(1, number(1) + number(len(main) + back)))
    piece = number(0) + number(back + early) + number(len(copy)) + copy
    piece = number(len(piece)) + piece
    listing = new_file("QO", struct.pack("<I", zlib.crc32(piece)) + piece, kind=SERVICE, fields=0)
    return NEW + main + file + (end + listing if behind_end else listing + end)
