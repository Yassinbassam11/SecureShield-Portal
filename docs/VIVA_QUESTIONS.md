# Viva and Defense Questions

## Expected Examiner Questions

1. Why did you choose ElGamal instead of RSA?

ElGamal satisfies the project restriction excluding RSA, ECC, and Diffie-Hellman.  It also demonstrates the discrete logarithm problem, probabilistic encryption, signatures, and public-key trust.

2. Why does ElGamal ciphertext have high expansion?

Each encrypted message block becomes two integers, \(c_1\) and \(c_2\).  This doubles the public-key payload before textual representation overhead.

3. Why is a fresh ElGamal nonce \(k\) important?

Reusing \(k\) can reveal relationships between messages and can break ElGamal signatures.  The nonce must be random and relatively prime to \(p-1\) for signatures.

4. Why does ChaCha20 not use padding?

ChaCha20 is a stream cipher.  It generates a keystream of the same length as the plaintext and XORs the two byte strings.

5. Why does Blowfish need padding?

Blowfish is a block cipher with 8-byte blocks.  Plaintext must be a full number of blocks before CBC encryption.

6. What is the role of certificates?

Certificates bind an identity to a public key.  Without certificates, a man-in-the-middle could substitute their own public key.

7. How does the project block replay attacks?

Secure messages contain sequence numbers.  The receiver stores accepted sender/sequence pairs and rejects repeated packets.

8. Is the toy NTRU module secure?

No.  It is educational and uses tiny parameters.  It demonstrates polynomial arithmetic and lattice-style thinking, not deployable security.

9. Why is post-quantum cryptography relevant?

Quantum algorithms such as Shor's algorithm threaten discrete-log and factoring-based systems.  Lattice-based schemes such as ML-KEM are designed to resist known quantum attacks.

10. What would you change for production?

Use audited libraries, AEAD encryption, SHA-2/SHA-3, HKDF, Argon2id or bcrypt, standard X.509 certificates, secure key storage, constant-time implementations, and formal protocol review.

11. Why benchmark memory as well as runtime?

Memory affects scalability and deployment cost.  A secure design must consider performance under many users and large files.

12. What is the main limitation of pure Python cryptography?

Pure Python is slower and not constant-time.  It is excellent for education but unsuitable for high-assurance production cryptographic primitives.

13. How does shared file transfer work in the GUI?

The sender uploads a real file in encrypted chunks and enters the recipient username.  The server verifies the sender session, reconstructs the file, and stores encrypted copies for the sender and recipient using their own storage keys.  The recipient then refreshes the Files tab and downloads the shared file.
