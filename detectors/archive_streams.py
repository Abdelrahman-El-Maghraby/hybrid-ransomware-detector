"""Seekable XZ input for single files and tar members, with a decoder memory limit."""

from __future__ import annotations

import io
import lzma
from typing import Any, BinaryIO

_CHUNK = 64 * 1024
# This bounds the decoder's dictionary separately from the archive output budget.
_XZ_MEMORY = 96 * 1024 * 1024


def _decoder() -> lzma.LZMADecompressor:
    return lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=_XZ_MEMORY)


class XZInput(io.RawIOBase):
    """Read concatenated XZ streams. Rewind for tarfile's second pass, never cache the expansion."""

    def __init__(self, raw: BinaryIO):
        super().__init__()
        self.raw = raw
        self.position = 0
        self.finished = False
        self.decoder = _decoder()

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.position

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence not in (io.SEEK_SET, io.SEEK_CUR):
            raise io.UnsupportedOperation("XZ seeks require a known offset")
        target = offset if whence == io.SEEK_SET else self.position + offset
        if target < 0:
            raise ValueError("negative offset")
        if target < self.position:
            self.raw.seek(0)
            self.position = 0
            self.finished = False
            self.decoder = _decoder()
        while self.position < target:
            if not self.readinto(bytearray(min(_CHUNK, target - self.position))):
                break
        return self.position

    def _following(self) -> bytes:
        """Stream padding consists of a multiple of four null bytes."""
        block = self.decoder.unused_data
        zeros = 0
        while True:
            if not block:
                block = self.raw.read(_CHUNK)
            data = block.lstrip(b"\0")
            zeros += len(block) - len(data)
            if data or not block:
                if zeros % 4:
                    raise lzma.LZMAError("invalid XZ padding")
                return data
            block = b""

    def readinto(self, buffer: Any) -> int:
        while len(buffer) and not self.finished:
            if self.decoder.eof:
                data = self._following()
                if not data:
                    self.finished = True
                    return 0
                self.decoder = _decoder()
            elif self.decoder.needs_input:
                data = self.raw.read(_CHUNK)
                if not data:
                    raise EOFError("truncated XZ stream")
            else:
                data = b""
            out = self.decoder.decompress(data, max_length=min(len(buffer), _CHUNK))
            if out:
                buffer[:len(out)] = out
                self.position += len(out)
                return len(out)
        return 0
