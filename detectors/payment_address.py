"""Check address candidates locally. No lookup, storage or logging of the matched text."""

from __future__ import annotations

import hashlib

_BASE58 = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32 = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_TAPS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def bitcoin_address(raw: bytes) -> bool:
    """Mainnet Base58Check or witness address, ASCII or YARA wide."""
    address = raw.replace(b"\0", b"")
    if address[:3].lower() == b"bc1":
        return _witness(address)
    if not 25 <= len(address) <= 35:
        return False
    number = 0
    for letter in address:
        digit = _BASE58.find(letter)
        if digit < 0:
            return False
        number = number * 58 + digit
    zeros = len(address) - len(address.lstrip(b"1"))
    value = bytes(zeros) + number.to_bytes((number.bit_length() + 7) // 8, "big")
    if len(value) != 25 or value[0] not in (0, 5):
        return False
    digest = hashlib.sha256(hashlib.sha256(value[:-4]).digest()).digest()
    return value[-4:] == digest[:4]


def _witness(address: bytes) -> bool:
    """BIP 173 and BIP 350. Check version, program length, unused bits and checksum variant."""
    if not 14 <= len(address) <= 74 or not (address.islower() or address.isupper()):
        return False
    words = [_BECH32.find(letter) for letter in address[3:].lower()]
    if -1 in words or words[0] > 16:
        return False
    size, extra = divmod(5 * (len(words) - 7), 8)
    if not 2 <= size <= 40 or extra >= 5 or words[-7] & ((1 << extra) - 1):
        return False
    if words[0] == 0 and size not in (20, 32):
        return False
    checksum = 1
    for word in (3, 3, 0, 2, 3, *words):  # expanded mainnet prefix "bc", then five-bit words
        high = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ word
        for bit, tap in enumerate(_TAPS):
            if high & (1 << bit):
                checksum ^= tap
    return checksum == (1 if words[0] == 0 else 0x2BC830A3)
