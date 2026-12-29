"""CR-98. Odd forms of a ZIP file: contradictory, damaged or incomplete. Tried on macOS with a harmless
text file, 40 of the 50 are still unpacked completely by 7-Zip, bsdtar, unzip or ditto. The other ten
come from published attacks and research and need another program, or a loader of the attacker.

`FORMS` change the bytes of an ordinary ZIP file. `BUILT` are complete archives in which a program
finds `invoice.exe` with the content `TEXT`; the names in `BUILT` say where it is."""

import io
import struct
import zipfile
import zlib

LOCAL, ENTRY, END = b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06"


def parts(raw):
    """(position of the directory, positions of its entries, position of the end record)."""
    at = raw.rfind(END)
    total, _, start = struct.unpack("<HII", raw[at + 10:at + 20])
    pos, entries = start, []
    for _ in range(total):
        entries.append(pos)
        pos += 46 + sum(struct.unpack("<3H", raw[pos + 28:pos + 34]))
    return start, entries, at


def edit(raw, change):
    """`change(data, position of the entry, position of the header)` for every member."""
    data = bytearray(raw)
    for entry in parts(raw)[1]:
        change(data, entry, struct.unpack("<I", raw[entry + 42:entry + 46])[0])
    return bytes(data)


def put(where, offset, layout, value):
    """One field of every directory entry ("entry"), of every header ("header") or of both."""
    def change(data, entry, header):
        size = struct.calcsize(layout)
        if where != "header":
            data[entry + offset:entry + offset + size] = struct.pack(layout, value)
        if where != "entry":
            at = header + offset - 2
            data[at:at + size] = struct.pack(layout, value)
    return lambda raw: edit(raw, change)


def comment(raw, text):
    return raw[:-2] + struct.pack("<H", len(text)) + text


def harmless(name="readme.txt", data=b"Thank you for reading.\r\n" * 20):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    return out.getvalue()


def second_directory(raw):
    """The comment holds another directory and end record: one member, with a harmless name."""
    _, entries, at = parts(raw)
    n, = struct.unpack("<H", raw[entries[0] + 28:entries[0] + 30])
    rest, = struct.unpack("<H", raw[entries[0] + 30:entries[0] + 32])
    name = b"readme.txt"
    listed = (raw[entries[0]:entries[0] + 28] + struct.pack("<3H", len(name), rest, 0)
              + raw[entries[0] + 34:entries[0] + 46] + name + raw[entries[0] + 46 + n:entries[0] + 46 + n + rest])
    return comment(raw, listed + struct.pack("<4s4H2IH", END, 0, 0, 1, 1, len(listed), at + 22, 0))


def with_member(raw, name, extra=b""):
    out = io.BytesIO(raw)
    info = zipfile.ZipInfo(name)
    info.extra = extra
    with zipfile.ZipFile(out, "a") as z:
        z.writestr(info, b"x")
    return out.getvalue()


def bad_utf8(raw):
    """One more, harmless member; its name is marked as UTF-8 and is not."""
    return with_member(raw, "n\u00e4mex.txt").replace("n\u00e4mex.txt".encode(), b"n\xff\xfemex.txt")


def bad_extra(raw):
    """One more, harmless member; its extra field promises more bytes than there are."""
    data = bytearray(with_member(raw, "note.txt", struct.pack("<2H", 0x5455, 4) + b"\0\1\2\3"))
    entry = parts(bytes(data))[1][-1]
    data[entry + 46 + 8 + 2:entry + 46 + 8 + 4] = struct.pack("<H", 400)
    return bytes(data)


def three_disks(raw):
    """A ZIP64 locator that speaks of three disks. The end record behind it needs none."""
    at = parts(raw)[2]
    return raw[:at] + b"PK\x06\x07" + struct.pack("<IQI", 0, 0, 3) + raw[at:]


def other_names(data, entry, header):
    data[header + 30:header + 31] = b"_"


def other_endings(data, entry, header):
    """The directory says .txt; the header in front of the data has the real name."""
    n, = struct.unpack("<H", data[entry + 28:entry + 30])
    if n > 4:
        data[entry + 46 + n - 4:entry + 46 + n] = b".txt"


FORMS = {
    "comment with an end signature": lambda raw: comment(raw, b"abc" + END),
    "comment with a second directory": second_directory,
    "70,000 bytes after the end": lambda raw: raw + bytes(70000),
    "no end record": lambda raw: raw[:parts(raw)[2]],
    "no directory": lambda raw: raw[:parts(raw)[0]],
    "the last byte is missing": lambda raw: raw[:-1],
    "the last two bytes are missing": lambda raw: raw[:-2],
    "600 harmless ZIP files in front of it, two bytes missing": lambda raw: harmless() * 600 + raw[:-2],
    "a harmless ZIP behind it": lambda raw: raw + harmless(),
    "a harmless ZIP in front of it": lambda raw: harmless() + raw,
    "text in front of it": lambda raw: b"#!/bin/sh\nexit 0\n" + raw,
    "zeros in front of it, no directory": lambda raw: bytes(4096) + raw[:parts(raw)[0]],
    "version needed 9.9": put("entry", 6, "<H", 99),
    "flag bit 5": put("entry", 8, "<H", 0x20),
    "flag bit 6": put("entry", 8, "<H", 0x40),
    "wrong checksums": put("both", 16, "<I", 0x04030201),
    "real size 1": put("entry", 24, "<I", 1),
    "packed size 1": put("entry", 20, "<I", 1),
    "other names in the headers": lambda raw: edit(raw, other_names),
    "other endings in the directory": lambda raw: edit(raw, other_endings),
    "method stored in the headers": put("header", 10, "<H", 0),
    "method stored in the directory": put("entry", 10, "<H", 0),
    "method stored in both": put("both", 10, "<H", 0),
    "called encrypted in both": put("both", 8, "<H", 1),
    "a name that is no UTF-8": bad_utf8,
    "an extra field that is too long": bad_extra,
    "ZIP64 locator with three disks": three_disks,
}


# ------------------------------------------------------------------ archives built by hand
TEXT = b"This is only a test text, it does nothing.\r\n" * 60
FIRST = b"first\r\n" * 30


def deflated(data):
    pack = zlib.compressobj(9, zlib.DEFLATED, -15)
    return pack.compress(data) + pack.flush()


def header(name, packed, size, crc, method=8, flags=0, extra=b"", given=None):
    return struct.pack("<4s5H3I2H", LOCAL, 20, flags, method, 0, 0x5A21, crc,
                       len(packed) if given is None else given, size, len(name), len(extra)) + name + extra + packed


def entry(name, at, packed, size, crc, method=8, flags=0, extra=b"", given=None, attributes=0):
    return struct.pack("<4s6H3I5H2I", ENTRY, 20, 20, flags, method, 0, 0x5A21, crc,
                       len(packed) if given is None else given, size, len(name), len(extra), 0, 0, 0,
                       attributes, at) + name + extra


def end(count, size, at, text=b""):
    return struct.pack("<4s4H2IH", END, 0, 0, count, count, size, at, len(text)) + text


def build(*members, listed=None):
    """`members`: (name, packed, size, checksum, options for the header and the entry). `listed`: the
    numbers of those that the directory names."""
    body, entries = b"", []
    for n, (name, packed, size, crc, options) in enumerate(members):
        if listed is None or n in listed:
            entries.append(entry(name, len(body), packed, size, crc, **options))
        body += header(name, packed, size, crc, **options)
    directory = b"".join(entries)
    return body + directory + end(len(entries), len(directory), len(body))


def member(name, data, **options):
    stored = options.get("method") == 0
    return (name, data if stored else deflated(data), len(data), zlib.crc32(data), options)


def unicode_name(name, text, version=1):
    return struct.pack("<2HBI", 0x7075, 5 + len(text), version, zlib.crc32(name)) + text


def zip64(*numbers):
    return struct.pack(f"<2H{len(numbers)}Q", 1, 8 * len(numbers), *numbers)


def two_names(in_header, in_directory):
    program, body = member(in_header, TEXT), header(*member(b"first.txt", FIRST)[:4])
    listed = entry(b"first.txt", 0, *member(b"", FIRST)[1:4]) + entry(in_directory, len(body), *program[1:4])
    whole = body + header(*program[:4])
    return whole + listed + end(2, len(listed), len(whole))


def _damaged_behind():
    """All of the text, and then a block that no program can read."""
    pack = zlib.compressobj(9, zlib.DEFLATED, -15)
    return pack.compress(TEXT) + pack.flush(zlib.Z_FULL_FLUSH) + b"\xff" * 5


_FIRST, _LAST = member(b"first.txt", FIRST), member(b"last.txt", FIRST)
_PROGRAM = member(b"invoice.exe", TEXT)
_HIDDEN = header(*_PROGRAM[:4])
_CRC = zlib.crc32(TEXT)
BUILT = {
    "in the slack of a packed member": build((b"first.txt", _FIRST[1] + _HIDDEN, len(FIRST), _FIRST[3], {}), _LAST),
    "in the slack of a stored member": build((b"first.txt", FIRST + _HIDDEN, len(FIRST), _FIRST[3], {"method": 0}), _LAST),
    "between two members, not listed": build(_FIRST, _PROGRAM, _LAST, listed={0, 2}),
    "the size of the first one covers it": build((*_FIRST[:4], {"given": len(_FIRST[1]) + len(_HIDDEN)}),
                                                 _PROGRAM, _LAST, listed={0, 2}),
    "only the unicode name ends in .exe": build(_FIRST, member(b"invoice.txt", TEXT,
                                                extra=unicode_name(b"invoice.txt", b"invoice.exe"))),
    "only the plain name ends in .exe": build(_FIRST, member(b"invoice.exe", TEXT,
                                              extra=unicode_name(b"invoice.exe", b"invoice.txt"))),
    "the unicode name belongs to another name": build(_FIRST, member(b"invoice.txt", TEXT,
                                                      extra=unicode_name(b"old.txt", b"invoice.exe"))),
    "the unicode name has version 2": build(_FIRST, member(b"invoice.txt", TEXT,
                                            extra=unicode_name(b"invoice.txt", b"invoice.exe", 2))),
    "a folder in the directory": two_names(b"invoice.exe", b"invoice.exe/"),
    "a folder in the header": two_names(b"invoice.exe/", b"invoice.exe"),
    "a folder in both": two_names(b"invoice.exe/", b"invoice.exe/"),
    "a folder of Windows in both": two_names(b"invoice.exe\\", b"invoice.exe\\"),
    "no name in the directory": two_names(b"invoice.exe", b""),
    "no name in the header": two_names(b"", b"invoice.exe"),
    "damaged behind the last byte": build(_FIRST, (b"invoice.exe", _damaged_behind(), len(TEXT), _CRC, {})),
    "stored, packed size 1": build(_FIRST, (b"invoice.exe", TEXT, len(TEXT), _CRC, {"method": 0, "given": 1})),
    "stored, real size 1": build(_FIRST, (b"invoice.exe", TEXT, 1, _CRC, {"method": 0})),
    "two ZIP64 fields, the first one with size 1": build(_FIRST, (
        b"invoice.exe", TEXT, 0xFFFFFFFF, _CRC,
        {"method": 0, "given": 0xFFFFFFFF, "extra": zip64(1, 1) + zip64(len(TEXT), len(TEXT))})),
    "called stored, is packed": build(_FIRST, (b"invoice.exe", deflated(TEXT), len(TEXT), _CRC, {"method": 0})),
    "called stored, is packed, with one size": build(
        _FIRST, (b"invoice.exe", deflated(TEXT), len(deflated(TEXT)), _CRC, {"method": 0})),
    "called encrypted, is not": build(_FIRST, member(b"invoice.exe", TEXT, flags=1)),
    "called encrypted, is not, and stored": build(_FIRST, member(b"invoice.exe", TEXT, flags=1, method=0)),
    "size 1 and the checksum of one byte": build(_FIRST, (b"invoice.exe", deflated(TEXT), 1, zlib.crc32(TEXT[:1]), {})),
}
