"""Educational Blowfish Feistel cipher implementation.

Blowfish uses a 16-round Feistel network, a P-array, four S-boxes and an
expensive key schedule.  For readability in a university defense, this file
keeps the official P-array seeds and derives the large S-box tables with a
deterministic arithmetic generator instead of embedding 1024 constants.

The round structure, F function, key expansion process, padding, and CBC mode
are implemented manually from scratch.  This module is suitable for studying
the design, but interoperability with standard Blowfish test vectors is not
claimed because of the compact S-box derivation.
"""

from __future__ import annotations

from pathlib import Path

from src.utils import bytes_to_int, int_to_bytes, pkcs7_pad, pkcs7_unpad, xor_bytes

MASK32 = 0xFFFFFFFF
BLOCK_SIZE = 8


P_INIT = [
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0,
    0x082EFA98, 0xEC4E6C89, 0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C,
    0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917, 0x9216D5D9, 0x8979FB1B,
]


def _derive_s_boxes() -> list[list[int]]:
    """Derive four 256-entry S-boxes from the same hexadecimal seed family.

    The generator is deliberately simple and transparent, not cryptographic by
    itself.  Blowfish security normally relies on fixed digits-of-pi S-boxes
    plus key-dependent expansion; this compact derivation keeps the educational
    implementation approachable.
    """
    seeds = [0xD1310BA6, 0x98DFB5AC, 0x2FFD72DB, 0xD01ADFB7]
    boxes: list[list[int]] = []
    for seed in seeds:
        x = seed
        box = []
        for i in range(256):
            x ^= (x << 13) & MASK32
            x ^= x >> 17
            x ^= (x << 5) & MASK32
            x = (x + 0x9E3779B9 + i * 0x1000193) & MASK32
            box.append(x)
        boxes.append(box)
    return boxes


class Blowfish:
    """Blowfish-like block cipher with CBC file/text helpers."""

    def __init__(self, key: bytes):
        if not 4 <= len(key) <= 56:
            raise ValueError("Blowfish key length must be 4..56 bytes")
        self.p = P_INIT.copy()
        self.s = _derive_s_boxes()
        self._expand_key(key)

    def _f(self, x: int) -> int:
        a = (x >> 24) & 0xFF
        b = (x >> 16) & 0xFF
        c = (x >> 8) & 0xFF
        d = x & 0xFF
        return (((self.s[0][a] + self.s[1][b]) & MASK32) ^ self.s[2][c]) + self.s[3][d] & MASK32

    def _encrypt_pair(self, left: int, right: int) -> tuple[int, int]:
        for i in range(16):
            left ^= self.p[i]
            right ^= self._f(left)
            left, right = right, left
        left, right = right, left
        right ^= self.p[16]
        left ^= self.p[17]
        return left & MASK32, right & MASK32

    def _decrypt_pair(self, left: int, right: int) -> tuple[int, int]:
        for i in range(17, 1, -1):
            left ^= self.p[i]
            right ^= self._f(left)
            left, right = right, left
        left, right = right, left
        right ^= self.p[1]
        left ^= self.p[0]
        return left & MASK32, right & MASK32

    def _expand_key(self, key: bytes) -> None:
        key_words = []
        j = 0
        for _ in range(18):
            word = 0
            for _ in range(4):
                word = (word << 8) | key[j]
                j = (j + 1) % len(key)
            key_words.append(word)
        self.p = [(p ^ k) & MASK32 for p, k in zip(self.p, key_words)]

        left = right = 0
        for i in range(0, 18, 2):
            left, right = self._encrypt_pair(left, right)
            self.p[i], self.p[i + 1] = left, right
        for box in range(4):
            for i in range(0, 256, 2):
                left, right = self._encrypt_pair(left, right)
                self.s[box][i], self.s[box][i + 1] = left, right

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError("Blowfish block size is 8 bytes")
        left = bytes_to_int(block[:4])
        right = bytes_to_int(block[4:])
        left, right = self._encrypt_pair(left, right)
        return int_to_bytes(left, 4) + int_to_bytes(right, 4)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError("Blowfish block size is 8 bytes")
        left = bytes_to_int(block[:4])
        right = bytes_to_int(block[4:])
        left, right = self._decrypt_pair(left, right)
        return int_to_bytes(left, 4) + int_to_bytes(right, 4)

    def encrypt_cbc(self, data: bytes, iv: bytes) -> bytes:
        if len(iv) != BLOCK_SIZE:
            raise ValueError("CBC IV must be 8 bytes")
        previous = iv
        out = bytearray()
        for offset in range(0, len(pkcs7_pad(data, BLOCK_SIZE)), BLOCK_SIZE):
            block = pkcs7_pad(data, BLOCK_SIZE)[offset : offset + BLOCK_SIZE]
            encrypted = self.encrypt_block(xor_bytes(block, previous))
            out.extend(encrypted)
            previous = encrypted
        return bytes(out)

    def decrypt_cbc(self, ciphertext: bytes, iv: bytes) -> bytes:
        if len(iv) != BLOCK_SIZE:
            raise ValueError("CBC IV must be 8 bytes")
        if len(ciphertext) % BLOCK_SIZE:
            raise ValueError("ciphertext length must be a multiple of 8")
        previous = iv
        out = bytearray()
        for offset in range(0, len(ciphertext), BLOCK_SIZE):
            block = ciphertext[offset : offset + BLOCK_SIZE]
            decrypted = xor_bytes(self.decrypt_block(block), previous)
            out.extend(decrypted)
            previous = block
        return pkcs7_unpad(bytes(out), BLOCK_SIZE)


def encrypt_text(text: str, key: bytes, iv: bytes) -> bytes:
    return Blowfish(key).encrypt_cbc(text.encode("utf-8"), iv)


def decrypt_text(ciphertext: bytes, key: bytes, iv: bytes) -> str:
    return Blowfish(key).decrypt_cbc(ciphertext, iv).decode("utf-8")


def encrypt_file(input_path: str | Path, output_path: str | Path, key: bytes, iv: bytes) -> None:
    data = Path(input_path).read_bytes()
    Path(output_path).write_bytes(Blowfish(key).encrypt_cbc(data, iv))


def decrypt_file(input_path: str | Path, output_path: str | Path, key: bytes, iv: bytes) -> None:
    data = Path(input_path).read_bytes()
    Path(output_path).write_bytes(Blowfish(key).decrypt_cbc(data, iv))


def small_feistel_example(left: int = 0x12345678, right: int = 0x9ABCDEF0, key: bytes = b"demo-key") -> tuple[int, int]:
    """Return one encrypted pair for handwritten tracing."""
    cipher = Blowfish(key)
    return cipher._encrypt_pair(left, right)

