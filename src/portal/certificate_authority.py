"""Educational certificate authority based on ElGamal signatures."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass

from src.asymmetric.elgamal import ElGamalKeyPair, ElGamalPublicKey, generate_keypair, sign, verify


@dataclass
class Certificate:
    subject: str
    public_key: dict[str, int]
    issuer: str
    issued_at: float
    expires_at: float
    serial: int
    signature: tuple[int, int]

    def unsigned_payload(self) -> bytes:
        payload = {
            "subject": self.subject,
            "public_key": self.public_key,
            "issuer": self.issuer,
            "issued_at": round(self.issued_at, 3),
            "expires_at": round(self.expires_at, 3),
            "serial": self.serial,
        }
        return json.dumps(payload, sort_keys=True).encode("utf-8")


class CertificateAuthority:
    def __init__(self, name: str = "SecureShield Root CA", bits: int = 96):
        self.name = name
        self.keypair: ElGamalKeyPair = generate_keypair(bits)
        self._serial = 1000
        self.revoked: set[int] = set()

    def issue_certificate(self, subject: str, public_key: ElGamalPublicKey, lifetime_seconds: int = 3600) -> Certificate:
        self._serial += 1
        cert = Certificate(
            subject=subject,
            public_key=asdict(public_key),
            issuer=self.name,
            issued_at=time.time(),
            expires_at=time.time() + lifetime_seconds,
            serial=self._serial,
            signature=(0, 0),
        )
        cert.signature = sign(cert.unsigned_payload(), self.keypair.private)
        return cert

    def validate(self, cert: Certificate) -> bool:
        if cert.serial in self.revoked:
            return False
        if time.time() > cert.expires_at:
            return False
        return verify(cert.unsigned_payload(), cert.signature, self.keypair.public)

    def revoke(self, serial: int) -> None:
        self.revoked.add(serial)
