# Video Presentation Script

## Speaking Roles

| Speaker | Sections |
|---|---|
| Yassin | Introduction, ElGamal, system integration, final conclusion |
| Mostafa | ChaCha20, benchmarking, testing results |
| Ahmed | Blowfish, certificate authority, documentation and demo narration |

## Presentation Outline

1. Title and scenario: SecureShield Portal for sensitive organizations.
2. Threat model: stolen storage, intercepted traffic, impersonation, MITM, replay, quantum risk.
3. Architecture overview: client, auth server, CA, secure storage, messaging channel, TCP GUI.
4. Symmetric cryptography: Blowfish-CBC and ChaCha20.
5. Asymmetric cryptography: ElGamal encryption and signatures.
6. Certificates: CA signs identity and public key.
7. Post-quantum bonus: toy NTRU-style polynomial authentication.
8. Demo: registration, login, shared file upload/download, secure message, attacks blocked.
9. Benchmarks: runtime, memory, expansion, tradeoffs.
10. Limitations and ethical use.
11. Conclusion.

## Demo Sequence

```powershell
python -m src.portal.main
python -m src.portal.network_server --host 0.0.0.0 --port 8765
python -m src.portal.network_client --server SERVER_IP_ADDRESS --port 8765 gui
python benchmarks\symmetric_benchmark.py
python benchmarks\asymmetric_benchmark.py
python benchmarks\pqc_benchmark.py
python benchmarks\performance_analysis.py
```

Expected demo points:

- Certificates validate successfully after registration.
- Stored document ciphertext differs from plaintext.
- Document decrypts only during authenticated session.
- Sender can upload a real file to a recipient, and the recipient can refresh and download it.
- Secure message is recovered by the receiver.
- Replay attack is blocked by sequence tracking.
- MITM tampering is blocked by the integrity tag.
- Unauthorized storage access is blocked.

## Yassin Script

"Our project is SecureShield Portal, an end-to-end encrypted authentication and communication system.  We designed it for a sensitive organization where data must be protected at rest, in transit, and during authentication.  I implemented the ElGamal module and integrated the full system: users, server, certificate authority, secure storage, messaging, shared files, logs, and attack simulations."

"For ElGamal, we generate a safe prime p, choose a generator g, select private key x, and compute public key y equals g to the x modulo p.  Encryption is probabilistic because every message uses a fresh k.  We also implemented ElGamal signatures for certificates."

## Mostafa Script

"My part focuses on ChaCha20, benchmarking, and testing.  ChaCha20 is a stream cipher based on addition, rotation, and XOR.  The same operation encrypts and decrypts because plaintext is XORed with a keystream.  I also worked on benchmark scripts that measure encryption time, decryption time, memory usage, ciphertext expansion, and throughput."

"The benchmark results show the difference between block encryption and stream encryption in pure Python.  We discuss why implementation language and data structures affect measured performance."

## Ahmed Script

"My part covers Blowfish, certificate authority, and documentation.  Blowfish is a Feistel block cipher with 16 rounds and an expensive key schedule.  Our module supports text and file encryption, PKCS#7 padding, CBC mode, and binary-safe handling.  The certificate authority issues signed certificates that bind usernames to ElGamal public keys."

"In the demo, the server refuses certificates that are expired, revoked, or not signed correctly.  This shows why cryptography needs identity validation, not only encryption."

## Defense Closing

"SecureShield is educational, transparent, and manually implemented.  It is not a replacement for production cryptographic libraries, but it demonstrates how cryptographic primitives become a realistic secure system when combined with authentication, certificates, key management, benchmarking, and attack analysis."
