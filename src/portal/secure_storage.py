"""Encrypted at-rest storage simulation."""

from __future__ import annotations

from dataclasses import dataclass, field

from src.symmetric.blowfish import Blowfish
from src.symmetric.chacha20 import ChaCha20
from src.utils import derive_key, random_bytes


@dataclass
class StoredDocument:
    owner: str
    filename: str
    algorithm: str
    nonce_or_iv: bytes
    ciphertext: bytes
    key_version: int


@dataclass
class SecureStorage:
    documents: dict[str, StoredDocument] = field(default_factory=dict)

    def _doc_id(self, owner: str, filename: str) -> str:
        return f"{owner}/{filename}"

    def store(self, owner: str, filename: str, plaintext: bytes, key: bytes, key_version: int, algorithm: str = "chacha20") -> StoredDocument:
        algorithm = algorithm.lower()
        if algorithm == "chacha20":
            nonce = random_bytes(12)
            ciphertext = ChaCha20(derive_key(key + b"storage", 32), nonce).encrypt(plaintext)
        elif algorithm == "blowfish":
            nonce = random_bytes(8)
            ciphertext = Blowfish(derive_key(key + b"bf", 16)).encrypt_cbc(plaintext, nonce)
        else:
            raise ValueError("algorithm must be chacha20 or blowfish")
        doc = StoredDocument(owner, filename, algorithm, nonce, ciphertext, key_version)
        self.documents[self._doc_id(owner, filename)] = doc
        return doc

    def retrieve(self, owner: str, filename: str, key: bytes) -> bytes:
        doc = self.documents[self._doc_id(owner, filename)]
        if doc.algorithm == "chacha20":
            return ChaCha20(derive_key(key + b"storage", 32), doc.nonce_or_iv).decrypt(doc.ciphertext)
        if doc.algorithm == "blowfish":
            return Blowfish(derive_key(key + b"bf", 16)).decrypt_cbc(doc.ciphertext, doc.nonce_or_iv)
        raise ValueError("unknown document algorithm")

