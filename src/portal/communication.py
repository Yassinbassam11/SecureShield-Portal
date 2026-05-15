"""Secure messaging channel using ElGamal-wrapped ChaCha20 session keys."""

from __future__ import annotations

import time
from dataclasses import dataclass

from src.asymmetric.elgamal import ElGamalPrivateKey, ElGamalPublicKey, decrypt_int, encrypt_int
from src.symmetric.chacha20 import ChaCha20
from src.utils import derive_key, random_bytes, simple_hash


@dataclass
class SecurePacket:
    sender: str
    receiver: str
    wrapped_session_key: tuple[int, int]
    nonce: bytes
    timestamp: float
    sequence: int
    ciphertext: bytes
    tag: int


class SecureChannel:
    def __init__(self):
        self.seen_sequences: set[tuple[str, int]] = set()

    def send(self, sender: str, receiver: str, receiver_public: ElGamalPublicKey, plaintext: bytes, sequence: int) -> SecurePacket:
        seed = int.from_bytes(random_bytes(8), "big") % receiver_public.p
        wrapped = encrypt_int(seed, receiver_public)
        session_key = derive_key(seed.to_bytes(16, "big"), 32)
        nonce = random_bytes(12)
        ciphertext = ChaCha20(session_key, nonce).encrypt(plaintext)
        timestamp = time.time()
        tag = simple_hash(sender.encode() + receiver.encode() + ciphertext + sequence.to_bytes(8, "big"))
        return SecurePacket(sender, receiver, wrapped, nonce, timestamp, sequence, ciphertext, tag)

    def receive(self, packet: SecurePacket, receiver_private: ElGamalPrivateKey, max_age_seconds: int = 60) -> bytes:
        identity = (packet.sender, packet.sequence)
        if identity in self.seen_sequences:
            raise PermissionError("replay attack detected: sequence already accepted")
        if time.time() - packet.timestamp > max_age_seconds:
            raise PermissionError("replay attack detected: packet expired")
        expected_tag = simple_hash(packet.sender.encode() + packet.receiver.encode() + packet.ciphertext + packet.sequence.to_bytes(8, "big"))
        if packet.tag != expected_tag:
            raise PermissionError("message integrity check failed")
        seed = decrypt_int(packet.wrapped_session_key, receiver_private)
        session_key = derive_key(seed.to_bytes(16, "big"), 32)
        plaintext = ChaCha20(session_key, packet.nonce).decrypt(packet.ciphertext)
        self.seen_sequences.add(identity)
        return plaintext


def send_with_derived_session(sender: str, receiver: str, receiver_public: ElGamalPublicKey, plaintext: bytes, sequence: int) -> SecurePacket:
    """Portal helper that uses an ElGamal-wrapped seed and derived session key."""
    seed = int.from_bytes(random_bytes(8), "big") % receiver_public.p
    wrapped = encrypt_int(seed, receiver_public)
    key = derive_key(seed.to_bytes(16, "big"), 32)
    nonce = random_bytes(12)
    ciphertext = ChaCha20(key, nonce).encrypt(plaintext)
    tag = simple_hash(sender.encode() + receiver.encode() + ciphertext + sequence.to_bytes(8, "big"))
    return SecurePacket(sender, receiver, wrapped, nonce, time.time(), sequence, ciphertext, tag)


def receive_derived_session(channel: SecureChannel, packet: SecurePacket, receiver_private: ElGamalPrivateKey) -> bytes:
    identity = (packet.sender, packet.sequence)
    if identity in channel.seen_sequences:
        raise PermissionError("replay attack detected: sequence already accepted")
    seed = decrypt_int(packet.wrapped_session_key, receiver_private)
    expected_tag = simple_hash(packet.sender.encode() + packet.receiver.encode() + packet.ciphertext + packet.sequence.to_bytes(8, "big"))
    if expected_tag != packet.tag:
        raise PermissionError("message integrity check failed")
    channel.seen_sequences.add(identity)
    return ChaCha20(derive_key(seed.to_bytes(16, "big"), 32), packet.nonce).decrypt(packet.ciphertext)
