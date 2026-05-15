"""Run the integrated SecureShield portal demonstration."""

from __future__ import annotations

from src.portal.attacks_simulation import mitm_attack_demo, replay_attack_demo, unauthorized_access_demo
from src.portal.auth_server import AuthServer
from src.portal.certificate_authority import CertificateAuthority
from src.portal.client import ClientApplication
from src.portal.communication import SecureChannel, receive_derived_session, send_with_derived_session


def run_demo() -> None:
    ca = CertificateAuthority(bits=96)
    server = AuthServer(ca)

    alice = ClientApplication("yassin", "correct horse battery staple", server)
    bob = ClientApplication("mostafa", "benchmark-master-321", server)
    alice.register()
    bob.register()
    alice.login()
    bob.login()

    stored = alice.upload("plans.txt", b"SecureShield deployment plan: rotate keys weekly.", "chacha20")
    recovered = alice.download("plans.txt")

    channel = SecureChannel()
    packet = send_with_derived_session("yassin", "mostafa", server.users["mostafa"].elgamal.public, b"Encrypted hello from SecureShield.", 42)
    message = receive_derived_session(channel, packet, server.users["mostafa"].elgamal.private)

    print("=== SecureShield Portal Demo ===")
    print(f"CA valid certificate for yassin: {ca.validate(server.certificates['yassin'])}")
    print(f"Stored document ciphertext bytes: {len(stored.ciphertext)} using {stored.algorithm}")
    print(f"Recovered document: {recovered.decode()}")
    print(f"Secure channel message: {message.decode()}")
    print(replay_attack_demo(server, "yassin", "mostafa"))
    print(mitm_attack_demo(server, "yassin", "mostafa"))
    print(unauthorized_access_demo(server, "yassin"))


if __name__ == "__main__":
    run_demo()
