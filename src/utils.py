"""Project-wide helpers.

The project intentionally avoids cryptographic libraries.  Helpers here use
basic Python primitives only: byte manipulation, integer arithmetic, timing,
and light CSV/JSON formatting for benchmark output.
"""

from __future__ import annotations

import os
import time
import tracemalloc
from dataclasses import dataclass
from typing import Callable, TypeVar

T = TypeVar("T")


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Return a byte-wise XOR of equal-length byte strings."""
    if len(a) != len(b):
        raise ValueError("xor_bytes requires equal-length inputs")
    return bytes(x ^ y for x, y in zip(a, b))


def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    """Pad data according to PKCS#7."""
    if block_size <= 0 or block_size > 255:
        raise ValueError("block_size must be in 1..255")
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int) -> bytes:
    """Remove and validate PKCS#7 padding."""
    if not data or len(data) % block_size != 0:
        raise ValueError("invalid padded data length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("invalid PKCS#7 padding length")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("invalid PKCS#7 padding bytes")
    return data[:-pad_len]


def int_to_bytes(value: int, length: int) -> bytes:
    return value.to_bytes(length, "big")


def bytes_to_int(value: bytes) -> int:
    return int.from_bytes(value, "big")


def random_bytes(length: int) -> bytes:
    """Use OS randomness for non-algorithmic nonce/key material."""
    return os.urandom(length)


def simple_hash(data: bytes, modulo: int | None = None) -> int:
    """A small FNV-1a style hash for educational signatures and KDF labels.

    This is not a replacement for SHA-2/SHA-3.  It is used to keep the project
    within the "no crypto libraries" rule while still producing deterministic
    integer digests for demonstrations.
    """
    h = 0xCBF29CE484222325
    prime = 0x100000001B3
    for b in data:
        h ^= b
        h = (h * prime) & 0xFFFFFFFFFFFFFFFF
    return h if modulo is None else h % modulo


def derive_key(seed: bytes, length: int) -> bytes:
    """Derive bytes from a seed using repeated simple_hash blocks.

    Educational only.  Production systems should use HKDF or another reviewed
    KDF based on a cryptographic hash.
    """
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = simple_hash(seed + counter.to_bytes(4, "big")).to_bytes(8, "big")
        out.extend(block)
        counter += 1
    return bytes(out[:length])


@dataclass
class BenchmarkResult:
    name: str
    seconds: float
    peak_kib: float
    input_size: int
    output_size: int

    @property
    def throughput_kib_s(self) -> float:
        return (self.input_size / 1024) / self.seconds if self.seconds else 0.0

    @property
    def expansion_ratio(self) -> float:
        return self.output_size / self.input_size if self.input_size else 0.0


def measure(name: str, func: Callable[[], T], input_size: int, output_size_fn: Callable[[T], int]) -> tuple[T, BenchmarkResult]:
    """Measure wall time and peak traced memory for a callable."""
    tracemalloc.start()
    start = time.perf_counter()
    result = func()
    seconds = time.perf_counter() - start
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return result, BenchmarkResult(name, seconds, peak / 1024, input_size, output_size_fn(result))

