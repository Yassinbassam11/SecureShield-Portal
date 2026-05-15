"""Simulated attacks against the SecureShield design."""

from __future__ import annotations

from dataclasses import replace

from src.portal.auth_server import AuthServer
from src.portal.communication import SecureChannel, receive_derived_session, send_with_derived_session


def replay_attack_demo(server: AuthServer, sender: str, receiver: str) -> str:
    channel = SecureChannel()
    receiver_key = server.users[receiver].elgamal
    packet = send_with_derived_session(sender, receiver, receiver_key.public, b"classified memo", 1)
    receive_derived_session(channel, packet, receiver_key.private)
    try:
        receive_derived_session(channel, packet, receiver_key.private)
    except PermissionError as exc:
        return f"blocked replay: {exc}"
    return "replay was not blocked"


def mitm_attack_demo(server: AuthServer, sender: str, receiver: str) -> str:
    channel = SecureChannel()
    receiver_key = server.users[receiver].elgamal
    packet = send_with_derived_session(sender, receiver, receiver_key.public, b"launch window 09:00", 7)
    tampered = replace(packet, ciphertext=packet.ciphertext[:-1] + bytes([packet.ciphertext[-1] ^ 1]))
    try:
        receive_derived_session(channel, tampered, receiver_key.private)
    except PermissionError as exc:
        return f"blocked MITM tampering: {exc}"
    return "tampering was not blocked"


def unauthorized_access_demo(server: AuthServer, username: str) -> str:
    server.sessions.pop(username, None)
    try:
        server.retrieve_document(username, "plans.txt")
    except PermissionError as exc:
        return f"blocked unauthorized access: {exc}"
    return "unauthorized access was not blocked"

