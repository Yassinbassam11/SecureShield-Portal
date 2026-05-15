"""Key-management helpers for the SecureShield portal."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from src.asymmetric.elgamal import ElGamalKeyPair, generate_keypair
from src.utils import derive_key, random_bytes, simple_hash


@dataclass
class UserAccount:
    username: str
    password_hash: int
    elgamal: ElGamalKeyPair
    storage_key: bytes
    created_at: float = field(default_factory=time.time)
    key_version: int = 1


def password_digest(username: str, password: str) -> int:
    return simple_hash(f"{username}:SecureShield:{password}".encode("utf-8"))


def create_user_account(username: str, password: str, bits: int = 96) -> UserAccount:
    seed = f"{username}:{time.time()}".encode("utf-8") + random_bytes(8)
    return UserAccount(
        username=username,
        password_hash=password_digest(username, password),
        elgamal=generate_keypair(bits),
        storage_key=derive_key(seed, 32),
    )


def rotate_storage_key(account: UserAccount) -> bytes:
    account.key_version += 1
    account.storage_key = derive_key(account.storage_key + account.key_version.to_bytes(4, "big"), 32)
    return account.storage_key
