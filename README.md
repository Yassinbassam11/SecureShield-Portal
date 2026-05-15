# SecureShield Portal

**CNC 321 - Cryptography and Cryptanalysis Final Project**

SecureShield Portal is an educational secure authentication and communication system for a sensitive organization. It demonstrates manual cryptographic implementation, encrypted storage, encrypted TCP communication, certificate validation, secure file sharing, attack simulations, performance benchmarking, and a toy post-quantum authentication module.

## Team

| Member | Student ID | Main Responsibility |
|---|---:|---|
| Yassin | `320230141` | System integration, ElGamal, secure messaging, report lead |
| Mostafa | `320230129` | ChaCha20, benchmarking, testing |
| Ahmed | `320230055` | Blowfish, CBC mode, Certificate Authority, documentation |

## Academic Notice

This project implements cryptographic algorithms manually for learning and defense. It does **not** use OpenSSL, PyCryptodome, Crypto++, libsodium, or encryption APIs.

The code is not production-ready. Real systems require reviewed cryptographic libraries, authenticated encryption, strong password hashing, secure key storage, constant-time implementations, formal protocol review, and mature certificate handling.

## Project Structure

```text
SecureShield Portal v2/
  main.py                         Convenience demo entry point
  src/
    symmetric/                    ChaCha20 and Blowfish-style CBC
    asymmetric/                   ElGamal, primality, modular arithmetic
    pqc/                          Toy NTRU-style authentication
    portal/                       Auth server, CA, storage, GUI, TCP network demo
    utils.py                      Padding, random bytes, hashing, benchmark helpers
  tests/                          Functional tests
  benchmarks/                     Performance scripts
  results/                        CSV/SVG benchmark evidence
  data/
    input/                        Sample plaintext
    encrypted/                    Sample encrypted outputs
  docs/
    REPORT.md                     Final report draft
    SUBMISSION_CHECKLIST.md       Requirement audit
    TEAM_DISTRIBUTION.md          Team roles
    PRESENTATION_SCRIPT.md        Video script
    VIVA_QUESTIONS.md             Defense questions
    verification/                 Handwritten verification worksheet/examples
    diagrams/                     Mermaid architecture diagrams
```

## Requirements

Python 3.11+ is recommended.

The application itself uses only the Python standard library. `pytest` is optional and only needed for the easiest test command.

## Quick Start

From the project folder:

```powershell
cd "D:\Yassin Bassam\Projects\SecureShield Portal v2"
python -m src.portal.main
```

Expected demo output includes certificate validation, encrypted storage recovery, secure channel messaging, and blocked replay/MITM/unauthorized-access attacks.

## Run Tests

With `pytest`:

```powershell
python -m pytest -q
```

Without `pytest`:

```powershell
python - <<'PY'
from tests.test_crypto import *
from tests.test_portal import *

tests = [
    test_chacha20_roundtrip,
    test_blowfish_roundtrip,
    test_elgamal_encrypt_sign,
    test_toy_ntru_arithmetic,
    test_register_login_storage_roundtrip,
    test_network_server_messages_and_real_file_roundtrip,
    test_shared_file_appears_for_recipient,
    test_tcp_client_real_file_roundtrip,
]

for test in tests:
    test()

print("all tests passed")
PY
```

## GUI Demo

For a one-computer demo:

```powershell
python -m src.portal.network_client local-gui
```

Or open the GUI and start the server from inside it:

```powershell
python -m src.portal.network_client gui
```

In the GUI:

1. Click **Start Server**.
2. Click **Use As Client**.
3. Click **Connect**.
4. Register a user and log in.
5. Open a second GUI instance if you want a two-user demo.
6. Register/log in with another username in the second instance.
7. Use the **Messages** tab to send text to another registered user.
8. Use the **Files** tab to upload, share, list, and download real files.

For file sharing, type the recipient username in the Files tab **To** field before clicking **Upload File**. The uploaded file is stored for the sender and recipient. The recipient should click **Refresh Files** to see it.

The file upload path sends encrypted chunks instead of one large request, which makes the GUI more reliable for coursework-sized files. The protocol still rejects individual encrypted JSON messages above 100 MB.

## Two-PC or VM Demo

On the server machine:

```powershell
python -m src.portal.network_server --host 0.0.0.0 --port 8765
```

On the client machine:

```powershell
python -m src.portal.network_client --server SERVER_IP_ADDRESS --port 8765 gui
```

If Windows Firewall asks for permission on the server machine, allow Python on the private network. Both machines must be on the same LAN/VM network, or the server port must be reachable.

## CLI TCP Demo

Terminal 1:

```powershell
python -m src.portal.network_server --host 127.0.0.1 --port 8765
```

Terminal 2:

```powershell
python -m src.portal.network_client --server 127.0.0.1 --port 8765 demo
```

## Benchmarks

```powershell
python benchmarks\symmetric_benchmark.py
python benchmarks\asymmetric_benchmark.py
python benchmarks\pqc_benchmark.py
python benchmarks\performance_analysis.py
python benchmarks\generate_charts.py
```

Benchmark CSV files, charts, and the summary are stored in `results/`.

## Post-Quantum Bonus Module

The project includes a toy post-quantum authentication module in `src/pqc/pqc_ntru.py`. It is inspired by NTRU/lattice-style polynomial arithmetic and demonstrates:

- Polynomial addition and subtraction.
- Cyclic convolution modulo \(x^N - 1\).
- Small public/private polynomial keys.
- Challenge-response authentication.
- A performance comparison against ElGamal signatures.

This module is intentionally educational only. It uses tiny parameters so the arithmetic can be explained and verified by hand; it is not a secure implementation of NTRU, Kyber, or ML-KEM.

To run only the PQC benchmark:

```powershell
python benchmarks\pqc_benchmark.py
```

To inspect the handwritten verification material:

```text
docs/verification/HANDWRITTEN_WORKSHEET.md
docs/verification/HANDWRITTEN_EXAMPLES.md
```

## Main Files

| File | Purpose |
|---|---|
| `src/symmetric/chacha20.py` | Manual ChaCha20 block function and stream encryption |
| `src/symmetric/blowfish.py` | Educational Blowfish-style Feistel cipher with CBC |
| `src/asymmetric/elgamal.py` | ElGamal encryption, signatures, and shared secret |
| `src/asymmetric/primality.py` | Miller-Rabin and safe-prime generation |
| `src/pqc/pqc_ntru.py` | Toy NTRU-style polynomial authentication |
| `src/portal/auth_server.py` | Registration, login sessions, storage access control |
| `src/portal/certificate_authority.py` | Certificate issuing, signing, validation, revocation |
| `src/portal/secure_storage.py` | Encrypted document storage |
| `src/portal/communication.py` | ElGamal-wrapped ChaCha20 secure packets |
| `src/portal/network_protocol.py` | Encrypted JSON-over-TCP envelope helpers |
| `src/portal/network_server.py` | Real TCP server, messaging, chunked file sharing |
| `src/portal/network_client.py` | TCP client, CLI demo, Tkinter GUI |
| `tests/` | Functional tests for crypto, portal, TCP, and file sharing |
| `docs/` | Report, checklist, diagrams, presentation, viva prep |

## Troubleshooting

If a port is already busy on Windows:

```powershell
netstat -ano | findstr :8765
taskkill /PID PID_NUMBER /F
```

If a port is already busy on Linux/Kali:

```bash
sudo fuser -k 8765/tcp
```

If files do not appear for the second user, check that:

1. Both users are registered and logged in on the same running server.
2. The sender typed the recipient username in the Files tab **To** field.
3. The recipient clicked **Refresh Files**.
4. Any old server process was closed before running the updated code.

## Submission Notes

The `results/` folder is kept because it contains benchmark evidence. The `data/encrypted/` folder is kept because it contains sample encrypted outputs. Python cache folders such as `__pycache__/` are not needed and should not be submitted.

Before final submission, make sure the team has added any required handwritten verification scans and can explain each member's assigned files during the viva/video defense.
