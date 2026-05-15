"""SecureShield authentication server simulation."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field

from src.portal.certificate_authority import Certificate, CertificateAuthority
from src.portal.key_management import UserAccount, create_user_account, password_digest, rotate_storage_key
from src.portal.secure_storage import SecureStorage
from src.utils import random_bytes, simple_hash


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


@dataclass
class LoginSession:
    username: str
    nonce: bytes
    issued_at: float
    authenticated: bool = False


@dataclass
class AuthServer:
    ca: CertificateAuthority
    storage: SecureStorage = field(default_factory=SecureStorage)
    users: dict[str, UserAccount] = field(default_factory=dict)
    certificates: dict[str, Certificate] = field(default_factory=dict)
    sessions: dict[str, LoginSession] = field(default_factory=dict)

    def register(self, username: str, password: str) -> Certificate:
        if username in self.users:
            raise ValueError("username already exists")
        account = create_user_account(username, password)
        cert = self.ca.issue_certificate(username, account.elgamal.public)
        self.users[username] = account
        self.certificates[username] = cert
        logging.info("registered user=%s serial=%s", username, cert.serial)
        return cert

    def begin_login(self, username: str) -> bytes:
        if username not in self.users:
            raise PermissionError("unknown user")
        nonce = random_bytes(16)
        self.sessions[username] = LoginSession(username, nonce, time.time())
        return nonce

    def complete_login(self, username: str, password: str, response: int, cert: Certificate) -> bool:
        if username not in self.users or username not in self.sessions:
            raise PermissionError("login not initialized")
        if not self.ca.validate(cert):
            raise PermissionError("certificate validation failed")
        account = self.users[username]
        session = self.sessions[username]
        expected = simple_hash(session.nonce + str(password_digest(username, password)).encode())
        if response != expected or account.password_hash != password_digest(username, password):
            raise PermissionError("invalid credentials")
        session.authenticated = True
        logging.info("login successful user=%s", username)
        return True

    def store_document(self, username: str, filename: str, data: bytes, algorithm: str = "chacha20"):
        self._require_auth(username)
        account = self.users[username]
        return self.storage.store(username, filename, data, account.storage_key, account.key_version, algorithm)

    def retrieve_document(self, username: str, filename: str) -> bytes:
        self._require_auth(username)
        return self.storage.retrieve(username, filename, self.users[username].storage_key)

    def rotate_keys(self, username: str) -> int:
        self._require_auth(username)
        rotate_storage_key(self.users[username])
        logging.info("rotated storage key user=%s version=%s", username, self.users[username].key_version)
        return self.users[username].key_version

    def _require_auth(self, username: str) -> None:
        session = self.sessions.get(username)
        if not session or not session.authenticated:
            raise PermissionError("operation requires authenticated session")

