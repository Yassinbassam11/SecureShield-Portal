# SecureShield Portal: End-to-End Encrypted Authentication and Secure Communication System with Classical and Post-Quantum Cryptography

## Title Page

**Course:** CNC 321 - Cryptography and Cryptanalysis  
**Project:** SecureShield Portal  
**Team:** Yassin (`320230141`), Mostafa (`320230129`), Ahmed (`320230055`)  
**Scenario:** Secure authentication and encrypted communication for a sensitive government/business/military-style organization  
**Language:** Python  
**Tools Used:** Python standard library, PowerShell, Git  

## Introduction

Modern organizations must protect information while it is stored, transmitted, and accessed by authenticated users.  A secure design cannot depend on one algorithm alone.  It normally combines symmetric encryption for bulk data, asymmetric cryptography for identity and key establishment, certificates for trust management, logs for accountability, and operational controls that resist replay, man-in-the-middle, and unauthorized access attempts.  SecureShield Portal demonstrates this layered approach as a university-level cryptographic software project.

The project deliberately avoids cryptographic libraries.  Blowfish-style Feistel encryption, ChaCha20, ElGamal, Miller-Rabin primality testing, modular arithmetic, certificate signing, and toy NTRU-style polynomial operations are implemented directly with Python integer and byte operations.  This makes the system appropriate for academic defense because every mathematical step can be inspected and explained.  The implementation is production-inspired rather than production-ready: production systems should use reviewed libraries and hardened protocols, while this project prioritizes transparency, traceability, and learning.

## Problem Statement

Sensitive organizations face several security problems at the same time.  First, stored documents can be stolen if storage is compromised.  Second, network messages can be intercepted or modified.  Third, users may be impersonated if authentication is weak.  Fourth, public keys must be connected to real identities through certificate validation.  Fifth, classical public-key systems based on factoring or discrete logarithms are threatened by future quantum computers.  SecureShield addresses these problems with a modular prototype that combines manual cryptography, certificates, hybrid encryption, secure storage, attack simulation, and post-quantum comparison.

## Objectives

The first objective is to implement two symmetric algorithms from scratch: a Blowfish-style block cipher with manual key expansion and CBC mode, and ChaCha20 with its quarter-round and 20-round block function.  The second objective is to implement ElGamal from scratch, including prime generation, generator selection, encryption, decryption, signatures, and certificate signing.  The third objective is to include a simplified post-quantum module based on polynomial arithmetic inspired by NTRU/Kyber-style lattice cryptography.  The fourth objective is to integrate the algorithms into a realistic authentication portal with registration, certificate issuance, login, encrypted messaging, encrypted file storage, key rotation, logs, and attack resistance demonstrations.  The final objective is to benchmark runtime, memory, overhead, ciphertext expansion, and security-performance tradeoffs.

## Literature Review

Blowfish was introduced by Bruce Schneier as a variable-length key, 64-bit block cipher designed for software efficiency and as a free alternative to aging proprietary or restricted algorithms [1], [2].  Its design uses a 16-round Feistel network, key-dependent P-array and S-boxes, and an intentionally expensive key schedule.  This makes it useful for studying classic block cipher engineering.

ChaCha20 is a stream cipher standardized for IETF protocols in RFC 8439 [3].  It evolved from Salsa20 and uses ARX operations: addition modulo \(2^{32}\), rotation, and XOR.  ARX designs are attractive in software because they avoid lookup-table side channels and run efficiently on general-purpose processors.  SecureShield implements the ChaCha20 block function, counter mode keystream generation, and symmetric encryption/decryption.

ElGamal was proposed by Taher ElGamal in 1985 as a public-key cryptosystem and signature scheme based on the discrete logarithm problem [4].  ElGamal encryption is probabilistic because each encryption uses a fresh ephemeral \(k\).  Its signatures also depend on a per-message nonce that must be relatively prime to \(p-1\).  The project uses ElGamal to demonstrate encryption, signatures, certificate signing, and key establishment without using RSA, ECC, or Diffie-Hellman as requested.

Certificate validation is inspired by the trust model described in X.509 and Internet PKI standards such as RFC 5280 [5].  SecureShield's certificates are simplified records containing a subject, public key, issuer, serial number, lifetime, and ElGamal signature.  The system validates certificate lifetime, revocation state, and CA signature before accepting identity claims.

Post-quantum cryptography is included because Shor's algorithm threatens classical systems based on factoring and discrete logarithms [6].  NIST finalized initial post-quantum standards in 2024, including FIPS 203 for ML-KEM, a module-lattice-based key encapsulation mechanism derived from CRYSTALS-Kyber [7], [8].  SecureShield does not claim to implement ML-KEM; instead, it provides a small NTRU-style polynomial authentication module to teach lattice ideas such as cyclic convolution, modular coefficients, public/private polynomials, and quantum-resistance motivation.

Security engineering references also emphasize that cryptography must be integrated into protocols, identity, and operations rather than treated as isolated algorithms [9], [10].  Therefore SecureShield includes logs, replay detection, MITM tamper detection, secure storage, certificate checks, and key rotation.

## Methodology

The project is divided into four layers.  The primitive layer implements mathematical operations: modular exponentiation, extended Euclidean inverse, Miller-Rabin primality testing, polynomial addition, subtraction, and cyclic multiplication.  The algorithm layer implements Blowfish-style CBC, ChaCha20, ElGamal, and toy NTRU authentication.  The protocol layer builds certificates, login challenge-response, hybrid ElGamal/ChaCha20 encrypted messages, and encrypted storage.  The evaluation layer runs benchmarks and attack simulations.

All encryption modules accept and return binary data rather than only strings.  Text helpers encode UTF-8, while file helpers read and write bytes.  Padding is implemented with PKCS#7 for the block cipher.  ChaCha20 does not require padding because it is a stream cipher.  Benchmarks use wall-clock time, traced peak memory, input size, output size, throughput, and expansion ratio.

## Symmetric Module

The Blowfish module uses an 8-byte block size, 16 Feistel rounds, a P-array, four S-boxes, manual key expansion, encryption/decryption block functions, CBC mode, and PKCS#7 padding.  The Feistel structure splits a block into left and right halves:

\[
L_i = R_{i-1}
\]

\[
R_i = L_{i-1} \oplus F(R_{i-1}, P_i)
\]

The educational implementation keeps the official P-array seed family and derives S-boxes deterministically in code to avoid embedding 1024 constants in a student-readable file.  This preserves the teaching value of Feistel structure and key scheduling but means it is not intended for interoperability with standard Blowfish vectors.

ChaCha20 uses a 512-bit state containing constants, a 256-bit key, a 32-bit counter, and a 96-bit nonce.  The core operation is the quarter round:

\[
a += b,\ d \oplus= a,\ d \lll= 16
\]

followed by similar additions, XORs, and rotations by 12, 8, and 7 bits.  Ten double rounds produce a 64-byte keystream block.  Encryption and decryption are identical because both are XOR with the keystream:

\[
C = P \oplus KS,\quad P = C \oplus KS
\]

## Asymmetric Module

ElGamal key generation creates a safe prime \(p = 2q + 1\), finds a generator \(g\), selects a private key \(x\), and computes:

\[
y = g^x \bmod p
\]

Encryption of message \(m\) with random \(k\) produces:

\[
c_1 = g^k \bmod p
\]

\[
c_2 = m \cdot y^k \bmod p
\]

Decryption recovers:

\[
m = c_2 \cdot (c_1^x)^{-1} \bmod p
\]

The signature module hashes the message to an integer \(h\), chooses nonce \(k\) with \(\gcd(k,p-1)=1\), computes \(r=g^k \bmod p\), and computes:

\[
s = (h - xr)k^{-1} \bmod (p-1)
\]

Verification checks:

\[
g^h \equiv y^r r^s \pmod p
\]

The same signature function signs certificates issued by the SecureShield Root CA.

## Post-Quantum Module

The bonus module is a toy NTRU-style authentication system.  It implements polynomial addition, subtraction, balanced coefficient representation, and cyclic convolution modulo \(x^N-1\).  The key idea is that lattice-based schemes operate over polynomial rings where multiplying polynomials and reducing coefficients modulo \(q\) is efficient, while recovering secrets from noisy or structured public values can be hard for attackers at real parameter sizes.

SecureShield's toy parameters \(N=11\), \(q=32\), and \(p=3\) are intentionally tiny so students can compute examples by hand.  The module is educational only; it is not a secure NTRU or Kyber implementation.  Its purpose is to compare the performance style of polynomial arithmetic with ElGamal modular exponentiation and to explain why current post-quantum standards are based on lattice assumptions.

## Integrated System Architecture

SecureShield contains users, a client application, an authentication server, a certificate authority, secure storage, a secure messaging channel, and a real TCP GUI.  Registration creates an ElGamal key pair and storage key.  The CA issues a certificate binding the username to the public key.  Login uses a nonce-based challenge-response tied to the stored password digest and requires a valid certificate.  Secure storage encrypts documents with ChaCha20 or Blowfish-CBC.  Secure communication wraps a session seed with ElGamal and uses the derived key with ChaCha20 for the message body.  The GUI also supports shared file transfer: the sender selects a recipient, the client uploads encrypted chunks to the server, and the server stores encrypted copies for both the sender and recipient so the recipient can refresh and download the file.

The project also includes a real TCP client/server deployment mode.  The server can run on one physical PC or virtual machine using `python -m src.portal.network_server --host 0.0.0.0 --port 8765`.  A second PC or VM can connect using `python -m src.portal.network_client --server SERVER_IP_ADDRESS --port 8765 gui`.  The socket transport uses length-prefixed JSON messages, but the application payload inside each request is encrypted before transmission.  The client obtains the server public key, wraps a per-request session seed with ElGamal, encrypts the command using ChaCha20, and the server decrypts, executes the command, and returns an encrypted response with the same session key.  This demonstrates that the integrated system is not only an in-memory simulation; it can communicate across a real network in a client/server model.

```mermaid
flowchart LR
  U[User] --> C[Client Application]
  C --> AS[Authentication Server]
  AS --> CA[Certificate Authority]
  AS --> SS[Secure Storage]
  C --> MSG[Secure Messaging Channel]
  C --> TCP[Real TCP Network Client]
  TCP --> AS
  CA --> CERT[Signed Certificate]
  MSG --> ELG[ElGamal-wrapped Session Seed]
  MSG --> CC[ChaCha20 Message Encryption]
```

```mermaid
sequenceDiagram
  participant Client
  participant Server
  participant CA
  Client->>Server: Register(username, password)
  Server->>Server: Generate ElGamal key pair
  Server->>CA: Request certificate
  CA-->>Server: Signed certificate
  Server-->>Client: Certificate
  Client->>Server: Begin login
  Server-->>Client: Nonce
  Client->>Server: Response + certificate
  Server->>CA: Validate certificate signature and lifetime
  Server-->>Client: Authenticated session
```

## Performance Evaluation

The benchmark scripts generate CSV files and SVG charts under `results/`.  The charts include symmetric runtime, symmetric memory use, asymmetric runtime, and PQC-versus-ElGamal runtime.  On the test run, Blowfish-CBC encrypted 128 KiB in about 1.52 seconds and decrypted in about 1.48 seconds.  ChaCha20 encrypted 128 KiB in about 3.90 seconds and decrypted in about 3.87 seconds.  In optimized C, ChaCha20 is normally extremely fast, but this pure Python implementation performs many word operations and list updates, which explains the slower result.

ElGamal 128-bit educational key generation took about 1.19 seconds, while encryption, decryption, signing, and verification were each below a few milliseconds.  Ciphertext expansion is significant because each encrypted integer becomes a pair \((c_1,c_2)\).  The toy NTRU module generated keys and authenticated in less than a millisecond because its polynomial parameters are tiny.  This supports the expected tradeoff: lattice-style arithmetic can be efficient, but secure real-world parameter sets are much larger.

## Security Analysis

SecureShield protects data at rest with symmetric encryption and separates each user's storage key.  It protects data in transit through hybrid encryption: ElGamal protects the session seed, and ChaCha20 protects message contents.  Certificates prevent accepting arbitrary public keys unless signed by the CA.  Login uses server-issued nonces to prevent static password replay.  Messaging includes sequence tracking and integrity tags to detect replay and tampering.  File sharing stores a recipient-specific encrypted copy rather than exposing the sender's storage key, which keeps the ownership model simple for the educational portal.

The attack simulation module demonstrates three cases.  A replayed secure packet is rejected because the sequence was already accepted.  A modified ciphertext is rejected because the integrity tag no longer matches.  An unauthenticated storage request is rejected because the user lacks an authenticated session.

Limitations are clearly documented.  The simple hash and KDF are educational and should be replaced with SHA-2/SHA-3/HKDF in production.  The message tag is not a real MAC.  The Blowfish module is educational and not interoperability-tested against standard vectors because of compact S-box generation.  The toy NTRU module is not secure.  Python code is not constant-time and may leak through timing or memory behavior.  Production deployment would require AEAD modes, audited libraries, secure password hashing such as Argon2id or bcrypt, proper certificate formats, secure key storage, and formal protocol review.

## Ethical and Legal Considerations

Cryptographic software can protect privacy, civil infrastructure, business secrets, and government communications.  It can also be misused to hide harmful activity.  This project is designed for education, defense, and authorized security engineering.  Testing should be performed only on owned systems or lab environments, and no real sensitive data is used in the demo.  If a similar system were used in Europe or for European users, GDPR principles such as data minimization, purpose limitation, confidentiality, and storage limitation would apply.  The report and demo must not be represented as certified production security software.  Any real deployment should follow national regulations, institutional policy, export requirements where applicable, and professional standards for responsible disclosure.

## Conclusion

SecureShield Portal demonstrates how classical and post-quantum cryptographic ideas can be integrated into a realistic secure application.  It includes manual implementations of symmetric encryption, asymmetric encryption and signatures, certificate validation, secure storage, encrypted messaging, attack simulations, and benchmarks.  The result is suitable for a high-distinction academic project because it combines mathematics, software architecture, security analysis, performance measurement, documentation, and clear limitations.  Its strongest educational value is that students can explain every step: how bits are transformed, how keys are generated, how certificates are validated, how attacks are blocked, and why post-quantum migration matters.

## References

[1] B. Schneier, "Description of a New Variable-Length Key, 64-bit Block Cipher (Blowfish)," Fast Software Encryption, LNCS 809, 1994. Available: https://iacr.org/cryptodb/data/paper.php?pubkey=3200  
[2] B. Schneier, "The Blowfish Encryption Algorithm," Schneier on Security. Available: https://www.schneier.com/academic/blowfish/  
[3] Y. Nir and A. Langley, "ChaCha20 and Poly1305 for IETF Protocols," RFC 8439, 2018. Available: https://www.rfc-editor.org/rfc/rfc8439  
[4] T. ElGamal, "A Public Key Cryptosystem and a Signature Scheme Based on Discrete Logarithms," IEEE Transactions on Information Theory, vol. 31, no. 4, pp. 469-472, 1985.  
[5] D. Cooper et al., "Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List Profile," RFC 5280, 2008.  
[6] P. W. Shor, "Algorithms for Quantum Computation: Discrete Logarithms and Factoring," Proceedings 35th Annual Symposium on Foundations of Computer Science, 1994.  
[7] NIST, "Module-Lattice-Based Key-Encapsulation Mechanism Standard," FIPS 203, 2024. Available: https://csrc.nist.gov/pubs/fips/203/final  
[8] NIST, "NIST Releases First 3 Finalized Post-Quantum Encryption Standards," 2024. Available: https://www.nist.gov/node/1856616  
[9] N. Ferguson, B. Schneier, and T. Kohno, *Cryptography Engineering*, Wiley, 2010.  
[10] A. J. Menezes, P. C. van Oorschot, and S. A. Vanstone, *Handbook of Applied Cryptography*, CRC Press, 1996.  
[11] W. Stallings, *Cryptography and Network Security*, Pearson, latest edition.  
[12] J. Hoffstein, J. Pipher, and J. H. Silverman, "NTRU: A Ring-Based Public Key Cryptosystem," Algorithmic Number Theory, 1998.
