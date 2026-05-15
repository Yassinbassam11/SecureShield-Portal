# Coursework Submission Checklist

Use this before uploading to Google Classroom.

| Requirement | Status | Evidence in Project |
|---|---:|---|
| Real-world cryptographic tool | Done | Secure authentication portal scenario in `README.md`, `docs/REPORT.md`, `src/portal/` |
| Encrypt data at rest | Done | `src/portal/secure_storage.py`, `src/symmetric/blowfish.py`, `src/symmetric/chacha20.py` |
| Encrypt data in transit | Done | `src/portal/communication.py` using ElGamal-wrapped session seed and ChaCha20 |
| No crypto libraries | Done | Code uses Python integer/byte logic only |
| At least two symmetric algorithms | Done | Blowfish-style module and ChaCha20 |
| Symmetric handwritten verification | Needs team scan | Use `docs/verification/HANDWRITTEN_WORKSHEET.md`, then submit scanned image/PDF |
| Public-key algorithm from scratch | Done | ElGamal in `src/asymmetric/elgamal.py` |
| Asymmetric handwritten verification | Needs team scan | Use `docs/verification/HANDWRITTEN_WORKSHEET.md`, then submit scanned image/PDF |
| Secure communication/key exchange/signature | Done | ElGamal wrapping, signatures, certificates |
| Integrated multi-party application | Done | Client, server, users, CA, storage, messaging, shared files |
| Real client/server or P2P deployment | Done | `src/portal/network_server.py`, `src/portal/network_client.py` support two PCs/VMs and GUI file sharing |
| Defined roles | Done | `docs/REPORT.md`, `docs/diagrams/architecture.md` |
| Key generation, exchange, rotation | Done | `src/portal/key_management.py`, `src/portal/auth_server.py`, `src/portal/communication.py` |
| CA issuing and validation | Done | `src/portal/certificate_authority.py` |
| Performance computation cost | Done | CSVs in `results/`, benchmark scripts |
| Performance communication cost | Done | Ciphertext expansion and output sizes in CSVs |
| Performance comparison charts | Done | SVG charts in `results/` |
| Optional post-quantum algorithm | Done as educational bonus | `src/pqc/pqc_ntru.py`, `benchmarks/pqc_benchmark.py` |
| Final report 1500+ words | Done, but must be personalized | `docs/REPORT.md` is 1500+ words |
| At least 10 sources | Done | `docs/REPORT.md` references 12 sources |
| README instructions | Done | `README.md` |
| Collaborative video script | Done | `docs/PRESENTATION_SCRIPT.md` |
| Viva questions | Done | `docs/VIVA_QUESTIONS.md` |
| Team contribution breakdown | Done | `docs/TEAM_DISTRIBUTION.md` |
| Development evidence/logs | Done | `docs/DEVELOPMENT_LOG.md` |
| Names, student IDs, module code | Done | `docs/REPORT.md` and `README.md` |

## Must Do Before Submission

1. Print `docs/verification/HANDWRITTEN_WORKSHEET.md`, solve by hand, and scan as PDF/image.
2. Record a video where all members explain their own sections.
3. Keep `results/` if benchmark evidence is required.
4. Be ready to explain every file you submit.
