"""ChaCha20 stream cipher implemented from scratch.

This module follows the RFC 8439 structure: 256-bit key, 96-bit nonce,
32-bit block counter, 20 rounds arranged as 10 column/diagonal double rounds.
No cryptographic libraries are used.
"""

from __future__ import annotations

from pathlib import Path


def _rotl32(value: int, shift: int) -> int:
    value &= 0xFFFFFFFF
    return ((value << shift) & 0xFFFFFFFF) | (value >> (32 - shift))


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 7)


def _words(data: bytes) -> list[int]:
    if len(data) % 4:
        raise ValueError("word input length must be divisible by four")
    return [int.from_bytes(data[i : i + 4], "little") for i in range(0, len(data), 4)]


class ChaCha20:
    """ChaCha20 cipher object.

    Encryption and decryption are identical: plaintext/ciphertext is XORed
    with the generated keystream.
    """

    CONSTANT = b"expand 32-byte k"

    def __init__(self, key: bytes, nonce: bytes, counter: int = 1):
        if len(key) != 32:
            raise ValueError("ChaCha20 requires a 32-byte key")
        if len(nonce) != 12:
            raise ValueError("ChaCha20 requires a 12-byte nonce")
        if not 0 <= counter <= 0xFFFFFFFF:
            raise ValueError("counter must fit in 32 bits")
        self.key = key
        self.nonce = nonce
        self.counter = counter

    def _initial_state(self, counter: int) -> list[int]:
        return _words(self.CONSTANT) + _words(self.key) + [counter] + _words(self.nonce)

    def block(self, counter: int) -> bytes:
        """Return one 64-byte ChaCha20 keystream block."""
        state = self._initial_state(counter)
        working = state.copy()
        for _ in range(10):
            _quarter_round(working, 0, 4, 8, 12)
            _quarter_round(working, 1, 5, 9, 13)
            _quarter_round(working, 2, 6, 10, 14)
            _quarter_round(working, 3, 7, 11, 15)
            _quarter_round(working, 0, 5, 10, 15)
            _quarter_round(working, 1, 6, 11, 12)
            _quarter_round(working, 2, 7, 8, 13)
            _quarter_round(working, 3, 4, 9, 14)
        final = [(x + y) & 0xFFFFFFFF for x, y in zip(working, state)]
        return b"".join(word.to_bytes(4, "little") for word in final)

    def keystream(self, length: int) -> bytes:
        out = bytearray()
        counter = self.counter
        while len(out) < length:
            out.extend(self.block(counter))
            counter = (counter + 1) & 0xFFFFFFFF
        return bytes(out[:length])

    def encrypt(self, data: bytes) -> bytes:
        stream = self.keystream(len(data))
        return bytes(d ^ s for d, s in zip(data, stream))

    decrypt = encrypt


def encrypt_text(text: str, key: bytes, nonce: bytes) -> bytes:
    return ChaCha20(key, nonce).encrypt(text.encode("utf-8"))


def decrypt_text(ciphertext: bytes, key: bytes, nonce: bytes) -> str:
    return ChaCha20(key, nonce).decrypt(ciphertext).decode("utf-8")


def encrypt_file(input_path: str | Path, output_path: str | Path, key: bytes, nonce: bytes) -> None:
    data = Path(input_path).read_bytes()
    Path(output_path).write_bytes(ChaCha20(key, nonce).encrypt(data))


def decrypt_file(input_path: str | Path, output_path: str | Path, key: bytes, nonce: bytes) -> None:
    encrypt_file(input_path, output_path, key, nonce)


def reduced_round_demo_state() -> list[int]:
    """Return a small state after one quarter round for handwritten support."""
    state = list(range(16))
    _quarter_round(state, 0, 1, 2, 3)
    return state

