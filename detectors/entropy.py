"""Shannon entropy of bytes - one implementation shared by the integrity, ELF and
ML layers (each had its own copy, and it was a hot path: every 1 KB window)."""

import math
from collections import Counter
from typing import List

try:                                    # 5x (256 B) to 20x (64 KiB) faster byte counting
    import numpy as _np
except ImportError:                     # pragma: no cover - numpy is optional
    _np = None  # type: ignore[assignment]

# numpy's bincount beats Counter from about 64 bytes up (measured in
# docs/PERFORMANCE_NATIVE.md: 2.6 us vs 13.5 us at 256 B, 6.5 us vs 108 us at
# 4 KiB); the old limit of 64 KiB left every block-sized sample on Counter.
_NUMPY_FROM = 64
_BYTE_ORDER_FROM = 64 * 1024            # shannon_entropy: the old numpy limit
_UNIQUE_FROM = 1024                     # below this, Counter is as fast

_TABLE_SIZE = 8193
_C_LOG2_C = [0.0] + [c * math.log2(c) for c in range(1, _TABLE_SIZE)]   # c*log2(c)


def byte_counts(data: bytes) -> List[int]:
    """How often each byte value 0-255 occurs in `data` (256 counts)."""
    if _np is not None and len(data) >= _NUMPY_FROM:
        return _np.bincount(_np.frombuffer(data, dtype=_np.uint8), minlength=256).tolist()
    counts = Counter(data)
    return [counts.get(i, 0) for i in range(256)]


def _entropy_counts(data: bytes) -> List[int]:
    """The non-zero byte counts in the order the sum has always used them.

    The float sum in shannon_entropy depends on this order (Python before 3.12
    adds floats naively), so each size keeps the order it always had: byte-value
    order from 64 KiB, Counter's first-occurrence order below."""
    n = len(data)
    if _np is not None and n >= _BYTE_ORDER_FROM:
        return [c for c in byte_counts(data) if c]
    if _np is not None and n >= _UNIQUE_FROM:
        arr = _np.frombuffer(data, dtype=_np.uint8)
        hist = _np.bincount(arr, minlength=256)
        values, first = _np.unique(arr, return_index=True)
        return hist[values[_np.argsort(first)]].tolist()
    return list(Counter(data).values())


def shannon_entropy(data: bytes) -> float:
    """Bits per byte, 0.0 - 8.0. Uses H = log2(n) - sum(c*log2(c)) / n: the same
    value as -sum(p*log2(p)) with one table lookup per distinct byte."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = _entropy_counts(data)
    if len(counts) == 1:
        return 0.0
    table = _C_LOG2_C
    s = sum(table[c] if c < _TABLE_SIZE else c * math.log2(c) for c in counts)
    return min(8.0, max(0.0, math.log2(n) - s / n))
