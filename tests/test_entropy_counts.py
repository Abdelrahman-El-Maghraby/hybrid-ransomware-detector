"""byte_counts / shannon_entropy / chi_square_uniform give exactly the values
of the earlier Counter-based code at every size, with and without numpy
(docs/PERFORMANCE_NATIVE.md). A change here would move detection results."""

import math
import os
import random
from collections import Counter

import pytest

from detectors import entropy as E
from detectors.file_integrity import chi_square_uniform


def _old_entropy(data: bytes) -> float:
    n = len(data)
    if n == 0:
        return 0.0
    counts = list(Counter(data).values())
    if len(counts) == 1:
        return 0.0
    s = sum(E._C_LOG2_C[c] if c < E._TABLE_SIZE else c * math.log2(c) for c in counts)
    return min(8.0, max(0.0, math.log2(n) - s / n))


def _old_chi(data: bytes) -> float:
    n = len(data)
    if n == 0:
        return 0.0
    counts = Counter(data)
    expected = n / 256.0
    return sum((counts.get(i, 0) - expected) ** 2 for i in range(256)) / expected


def _samples():
    rnd = random.Random(5)
    out = [b"", b"a", b"ab" * 40, bytes(range(256)) * 3, b"\x00" * 5000]
    for n in (1, 63, 64, 65, 255, 256, 1024, 4096, 9000, 65536, 70000):
        out.append(os.urandom(n))
        out.append(bytes(rnd.choice(b"etaoin shrdlu\n") for _ in range(n)))
        out.append(bytes(rnd.randrange(16) for _ in range(n)))
    return out


@pytest.mark.parametrize("numpy_on", [True, False])
def test_same_values_as_before(monkeypatch, numpy_on):
    if not numpy_on:
        monkeypatch.setattr(E, "_np", None)
    for data in _samples():
        assert E.shannon_entropy(data) == _old_entropy(data), len(data)
        assert chi_square_uniform(data) == _old_chi(data), len(data)
        counts = E.byte_counts(data)
        assert len(counts) == 256 and sum(counts) == len(data)
        assert all(counts[b] == data.count(bytes([b])) for b in set(data))


def _old_order(data: bytes):
    """The order the earlier code summed the counts in (byte order from 64 KiB,
    Counter's first-occurrence order below). On Python before 3.12 a different
    order can change the last bit of the entropy, so the order itself is pinned
    here, which holds on every Python version."""
    if E._np is not None and len(data) >= 64 * 1024:
        c = Counter(data)
        return [c[b] for b in range(256) if c[b]]
    return list(Counter(data).values())


@pytest.mark.parametrize("numpy_on", [True, False])
def test_counts_are_summed_in_the_same_order_as_before(monkeypatch, numpy_on):
    if not numpy_on:
        monkeypatch.setattr(E, "_np", None)
    for data in _samples():
        assert E._entropy_counts(data) == _old_order(data), len(data)
