"""Client application for SecureShield portal."""

from __future__ import annotations

from src.portal.auth_server import AuthServer
from src.portal.certificate_authority import Certificate
from src.utils import simple_hash


class ClientApplication:
    def __init__(self, username: str, password: str, server: AuthServer):
        self.username = username
        self.password = password
        self.server = server
        self.certificate: Certificate | None = None

    def register(self) -> Certificate:
        self.certificate = self.server.register(self.username, self.password)
        return self.certificate

    def login(self) -> bool:
        if self.certificate is None:
            raise PermissionError("client has no certificate")
        nonce = self.server.begin_login(self.username)
        response = simple_hash(nonce + str(simple_hash(f"{self.username}:SecureShield:{self.password}".encode())).encode())
        return self.server.complete_login(self.username, self.password, response, self.certificate)

    def upload(self, filename: str, data: bytes, algorithm: str = "chacha20"):
        return self.server.store_document(self.username, filename, data, algorithm)

    def download(self, filename: str) -> bytes:
        return self.server.retrieve_document(self.username, filename)

