"""JSON-over-TCP protocol helpers for the real network demo.

The protocol intentionally uses only Python's standard socket/JSON/base64
tools.  Application payloads are encrypted with SecureShield's own ElGamal
and ChaCha20 modules before they cross the network.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from src.asymmetric.elgamal import ElGamalPrivateKey, ElGamalPublicKey, decrypt_int, encrypt_int
from src.symmetric.chacha20 import ChaCha20
from src.utils import derive_key, random_bytes


HEADER_SIZE = 8
MAX_MESSAGE_SIZE = 100 * 1024 * 1024


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def send_json(sock, message: dict[str, Any]) -> None:
    raw = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_MESSAGE_SIZE:
        raise ValueError("message is too large for this educational demo")
    sock.sendall(len(raw).to_bytes(HEADER_SIZE, "big") + raw)


def recv_json(sock) -> dict[str, Any]:
    header = _recv_exact(sock, HEADER_SIZE)
    length = int.from_bytes(header, "big")
    if length <= 0 or length > MAX_MESSAGE_SIZE:
        raise ConnectionError("invalid message length")
    raw = _recv_exact(sock, length)
    return json.loads(raw.decode("utf-8"))


def _recv_exact(sock, length: int) -> bytes:
    buffer = bytearray()
    while len(buffer) < length:
        chunk = sock.recv(min(65536, length - len(buffer)))
        if not chunk:
            raise ConnectionError("connection closed")
        buffer.extend(chunk)
    return bytes(buffer)


def public_key_to_json(public: ElGamalPublicKey) -> dict[str, int]:
    return {"p": public.p, "g": public.g, "y": public.y}


def public_key_from_json(data: dict[str, int]) -> ElGamalPublicKey:
    return ElGamalPublicKey(int(data["p"]), int(data["g"]), int(data["y"]))


def private_key_from_json(data: dict[str, int]) -> ElGamalPrivateKey:
    return ElGamalPrivateKey(int(data["p"]), int(data["g"]), int(data["x"]))


def encrypt_payload(payload: dict[str, Any], receiver_public: ElGamalPublicKey) -> dict[str, Any]:
    """Encrypt a JSON payload for a receiver public key."""
    seed = int.from_bytes(random_bytes(8), "big") % receiver_public.p
    wrapped = encrypt_int(seed, receiver_public)
    key = derive_key(seed.to_bytes(16, "big"), 32)
    nonce = random_bytes(12)
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ciphertext = ChaCha20(key, nonce).encrypt(plaintext)
    return {
        "type": "secure_request",
        "wrapped_seed": [wrapped[0], wrapped[1]],
        "nonce": b64(nonce),
        "ciphertext": b64(ciphertext),
    }


def decrypt_payload(envelope: dict[str, Any], receiver_private: ElGamalPrivateKey) -> tuple[dict[str, Any], bytes]:
    """Decrypt a secure envelope and return payload plus response key."""
    c1, c2 = envelope["wrapped_seed"]
    seed = decrypt_int((int(c1), int(c2)), receiver_private)
    key = derive_key(seed.to_bytes(16, "big"), 32)
    nonce = unb64(envelope["nonce"])
    ciphertext = unb64(envelope["ciphertext"])
    plaintext = ChaCha20(key, nonce).decrypt(ciphertext)
    return json.loads(plaintext.decode("utf-8")), key


def encrypt_response(payload: dict[str, Any], key: bytes) -> dict[str, str]:
    nonce = random_bytes(12)
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ciphertext = ChaCha20(key, nonce).encrypt(plaintext)
    return {"type": "secure_response", "nonce": b64(nonce), "ciphertext": b64(ciphertext)}


def decrypt_response(envelope: dict[str, str], key: bytes) -> dict[str, Any]:
    nonce = unb64(envelope["nonce"])
    ciphertext = unb64(envelope["ciphertext"])
    plaintext = ChaCha20(key, nonce).decrypt(ciphertext)
    return json.loads(plaintext.decode("utf-8"))


def response_key_from_envelope(envelope: dict[str, Any], receiver_public: ElGamalPublicKey, seed: int) -> bytes:
    """Helper retained for teaching; clients normally keep the seed locally."""
    return derive_key(seed.to_bytes(16, "big"), 32)
