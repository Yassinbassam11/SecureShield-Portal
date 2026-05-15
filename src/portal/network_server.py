"""Real TCP server for SecureShield Portal.

Run on PC/VM 1:

    python -m src.portal.network_server --host 0.0.0.0 --port 8765

Then connect from another PC/VM using `network_client.py`.
"""

from __future__ import annotations

import argparse
import base64
import socket
import threading
import time
import uuid
from dataclasses import asdict

from src.asymmetric.elgamal import generate_keypair
from src.portal.auth_server import AuthServer
from src.portal.certificate_authority import CertificateAuthority
from src.portal.network_protocol import decrypt_payload, encrypt_response, public_key_to_json, recv_json, send_json
from src.utils import simple_hash


class SecureShieldTCPServer:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.server_keypair = generate_keypair(96)
        self.ca = CertificateAuthority(bits=96)
        self.auth = AuthServer(self.ca)
        self.messages: dict[str, list[dict]] = {}
        self.pending_uploads: dict[str, dict] = {}

    def serve_forever(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self.host, self.port))
            listener.listen()
            print(f"SecureShield TCP server listening on {self.host}:{self.port}")
            print("Share this machine's LAN/VM IP with the client.")
            while True:
                client, address = listener.accept()
                thread = threading.Thread(target=self.handle_client, args=(client, address), daemon=True)
                thread.start()

    def handle_client(self, sock: socket.socket, address) -> None:
        with sock:
            send_json(
                sock,
                {
                    "type": "hello",
                    "server_public_key": public_key_to_json(self.server_keypair.public),
                    "message": "SecureShield server ready",
                },
            )
            while True:
                try:
                    envelope = recv_json(sock)
                    payload, response_key = decrypt_payload(envelope, self.server_keypair.private)
                    response = self.dispatch(payload)
                    send_json(sock, encrypt_response(response, response_key))
                except ConnectionError:
                    return
                except Exception as exc:
                    try:
                        send_json(sock, {"type": "error", "error": str(exc)})
                    finally:
                        print(f"client {address} error: {exc}")

    def dispatch(self, payload: dict) -> dict:
        action = payload.get("action")
        if action == "register":
            cert = self.auth.register(payload["username"], payload["password"])
            return {"ok": True, "certificate": asdict(cert)}

        if action == "begin_login":
            nonce = self.auth.begin_login(payload["username"])
            return {"ok": True, "nonce_hex": nonce.hex()}

        if action == "complete_login":
            username = payload["username"]
            password = payload["password"]
            nonce = bytes.fromhex(payload["nonce_hex"])
            response = simple_hash(nonce + str(simple_hash(f"{username}:SecureShield:{password}".encode())).encode())
            cert = self.auth.certificates[username]
            self.auth.complete_login(username, password, response, cert)
            return {"ok": True, "message": "login successful"}

        if action == "upload":
            doc = self.auth.store_document(
                payload["username"],
                payload["filename"],
                payload["content"].encode("utf-8"),
                payload.get("algorithm", "chacha20"),
            )
            return {"ok": True, "algorithm": doc.algorithm, "ciphertext_size": len(doc.ciphertext)}

        if action == "upload_file":
            data = base64.b64decode(payload["content_b64"].encode("ascii"))
            stored = self._store_uploaded_file(
                payload["username"],
                payload.get("recipient", ""),
                payload["filename"],
                data,
                payload.get("algorithm", "chacha20"),
            )
            return stored

        if action == "upload_file_start":
            username = payload["username"]
            self.auth._require_auth(username)
            recipient = payload.get("recipient", "").strip()
            if recipient and recipient not in self.auth.users:
                raise PermissionError("recipient does not exist")
            upload_id = uuid.uuid4().hex
            self.pending_uploads[upload_id] = {
                "username": username,
                "recipient": recipient,
                "filename": payload["filename"],
                "algorithm": payload.get("algorithm", "chacha20"),
                "expected_size": int(payload.get("size", -1)),
                "data": bytearray(),
            }
            return {"ok": True, "upload_id": upload_id}

        if action == "upload_file_chunk":
            upload_id = payload["upload_id"]
            upload = self.pending_uploads[upload_id]
            self.auth._require_auth(upload["username"])
            upload["data"].extend(base64.b64decode(payload["content_b64"].encode("ascii")))
            return {"ok": True, "received_size": len(upload["data"])}

        if action == "upload_file_finish":
            upload_id = payload["upload_id"]
            upload = self.pending_uploads.pop(upload_id)
            self.auth._require_auth(upload["username"])
            data = bytes(upload["data"])
            if upload["expected_size"] >= 0 and len(data) != upload["expected_size"]:
                raise ValueError("uploaded file size does not match the selected file")
            return self._store_uploaded_file(
                upload["username"],
                upload["recipient"],
                upload["filename"],
                data,
                upload["algorithm"],
            )

        if action == "list_files":
            username = payload["username"]
            self.auth._require_auth(username)
            prefix = f"{username}/"
            files = [
                {
                    "filename": doc.filename,
                    "algorithm": doc.algorithm,
                    "ciphertext_size": len(doc.ciphertext),
                    "key_version": doc.key_version,
                }
                for doc_id, doc in sorted(self.auth.storage.documents.items())
                if doc_id.startswith(prefix)
            ]
            return {"ok": True, "files": files}

        if action == "download":
            data = self.auth.retrieve_document(payload["username"], payload["filename"])
            return {"ok": True, "content": data.decode("utf-8")}

        if action == "download_file":
            data = self.auth.retrieve_document(payload["username"], payload["filename"])
            return {
                "ok": True,
                "filename": payload["filename"],
                "content_b64": base64.b64encode(data).decode("ascii"),
            }

        if action == "send_message":
            sender = payload["sender"]
            receiver = payload["receiver"]
            self.auth._require_auth(sender)
            if receiver not in self.auth.users:
                raise PermissionError("receiver does not exist")
            message = {
                "sender": sender,
                "receiver": receiver,
                "text": payload["text"],
                "sent_at": time.time(),
            }
            self.messages.setdefault(receiver, []).append(message)
            return {"ok": True, "message_count": len(self.messages[receiver])}

        if action == "inbox":
            username = payload["username"]
            self.auth._require_auth(username)
            return {"ok": True, "messages": self.messages.get(username, [])}

        if action == "status":
            return {
                "ok": True,
                "users": sorted(self.auth.users),
                "documents": sorted(self.auth.storage.documents),
                "message_boxes": {user: len(items) for user, items in sorted(self.messages.items())},
            }

        raise ValueError(f"unknown action: {action}")

    def _store_uploaded_file(self, username: str, recipient: str, filename: str, data: bytes, algorithm: str) -> dict:
        self.auth._require_auth(username)
        owner_doc = self.auth.store_document(username, filename, data, algorithm)
        recipients = [username]

        recipient = recipient.strip()
        if recipient and recipient != username:
            if recipient not in self.auth.users:
                raise PermissionError("recipient does not exist")
            recipient_account = self.auth.users[recipient]
            self.auth.storage.store(recipient, filename, data, recipient_account.storage_key, recipient_account.key_version, algorithm)
            recipients.append(recipient)
            self.messages.setdefault(recipient, []).append(
                {
                    "sender": username,
                    "receiver": recipient,
                    "text": f"Shared file: {filename}",
                    "sent_at": time.time(),
                }
            )

        return {
            "ok": True,
            "filename": owner_doc.filename,
            "algorithm": owner_doc.algorithm,
            "ciphertext_size": len(owner_doc.ciphertext),
            "recipients": recipients,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="SecureShield real TCP server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    SecureShieldTCPServer(args.host, args.port).serve_forever()


if __name__ == "__main__":
    main()
