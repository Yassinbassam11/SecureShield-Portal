"""Functional tests for the integrated SecureShield portal."""

from __future__ import annotations

import base64
import socket
import tempfile
import threading
import time
from pathlib import Path

from src.portal.auth_server import AuthServer
from src.portal.certificate_authority import CertificateAuthority
from src.portal.client import ClientApplication
from src.portal.network_client import SecureShieldTCPClient
from src.portal.network_server import SecureShieldTCPServer


def test_register_login_storage_roundtrip() -> None:
    server = AuthServer(CertificateAuthority(bits=64))
    client = ClientApplication("ahmed", "docs-and-ca", server)
    cert = client.register()
    assert server.ca.validate(cert)
    assert client.login()
    client.upload("memo.txt", b"encrypted at rest", "blowfish")
    assert client.download("memo.txt") == b"encrypted at rest"


def test_network_server_messages_and_real_file_roundtrip() -> None:
    server = SecureShieldTCPServer("127.0.0.1", 0)
    server.dispatch({"action": "register", "username": "alice", "password": "a-pass"})
    server.dispatch({"action": "register", "username": "bob", "password": "b-pass"})

    for username, password in [("alice", "a-pass"), ("bob", "b-pass")]:
        nonce = server.dispatch({"action": "begin_login", "username": username})["nonce_hex"]
        assert server.dispatch({"action": "complete_login", "username": username, "password": password, "nonce_hex": nonce})["ok"]

    assert server.dispatch({"action": "send_message", "sender": "alice", "receiver": "bob", "text": "hello bob"})["ok"]
    inbox = server.dispatch({"action": "inbox", "username": "bob"})["messages"]
    assert inbox[0]["sender"] == "alice"
    assert inbox[0]["text"] == "hello bob"

    original = b"\x00real file bytes\nnot just typed content\xff"
    uploaded = server.dispatch(
        {
            "action": "upload_file",
            "username": "alice",
            "filename": "evidence.bin",
            "content_b64": base64.b64encode(original).decode("ascii"),
            "algorithm": "chacha20",
        }
    )
    assert uploaded["filename"] == "evidence.bin"
    assert server.dispatch({"action": "list_files", "username": "alice"})["files"][0]["filename"] == "evidence.bin"
    downloaded = server.dispatch({"action": "download_file", "username": "alice", "filename": "evidence.bin"})
    assert base64.b64decode(downloaded["content_b64"]) == original


def test_shared_file_appears_for_recipient() -> None:
    server = SecureShieldTCPServer("127.0.0.1", 0)
    server.dispatch({"action": "register", "username": "alice", "password": "a-pass"})
    server.dispatch({"action": "register", "username": "bob", "password": "b-pass"})

    for username, password in [("alice", "a-pass"), ("bob", "b-pass")]:
        nonce = server.dispatch({"action": "begin_login", "username": username})["nonce_hex"]
        assert server.dispatch({"action": "complete_login", "username": username, "password": password, "nonce_hex": nonce})["ok"]

    original = b"shared file bytes"
    uploaded = server.dispatch(
        {
            "action": "upload_file",
            "username": "alice",
            "recipient": "bob",
            "filename": "shared.bin",
            "content_b64": base64.b64encode(original).decode("ascii"),
            "algorithm": "chacha20",
        }
    )
    assert uploaded["recipients"] == ["alice", "bob"]
    bob_files = server.dispatch({"action": "list_files", "username": "bob"})["files"]
    assert bob_files[0]["filename"] == "shared.bin"
    downloaded = server.dispatch({"action": "download_file", "username": "bob", "filename": "shared.bin"})
    assert base64.b64decode(downloaded["content_b64"]) == original


def test_tcp_client_real_file_roundtrip() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    server = SecureShieldTCPServer("127.0.0.1", port)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    time.sleep(0.2)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        source = tmp_path / "real-sample.bin"
        source.write_bytes(bytes(range(256)) * 512)
        download_dir = tmp_path / "downloaded"
        download_dir.mkdir()

        with SecureShieldTCPClient("127.0.0.1", port) as client:
            client.check_gui_server()
            client.register("file_user", "file-pass")
            client.login("file_user", "file-pass")
            uploaded = client.upload_file("file_user", source)
            assert uploaded["filename"] == source.name
            files = client.list_files("file_user")["files"]
            assert files[0]["filename"] == source.name
            saved = client.download_file("file_user", source.name, download_dir)

        assert saved.read_bytes() == source.read_bytes()
