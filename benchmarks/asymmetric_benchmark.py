"""Benchmark ElGamal key generation, encryption, decryption, and signatures."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.asymmetric.elgamal import decrypt_int, encrypt_int, generate_keypair, sign, verify
from src.utils import measure


def run(bits: int = 128) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    kp, keygen = measure("ElGamal key generation", lambda: generate_keypair(bits), 0, lambda _: 0)
    message = 123456789
    ciphertext, enc = measure("ElGamal encrypt int", lambda: encrypt_int(message, kp.public), 8, lambda c: len(str(c)))
    _, dec = measure("ElGamal decrypt int", lambda: decrypt_int(ciphertext, kp.private), len(str(ciphertext)), lambda _: 8)
    sig, siggen = measure("ElGamal sign", lambda: sign(b"SecureShield certificate payload", kp.private), 32, lambda s: len(str(s)))
    _, sigver = measure("ElGamal verify", lambda: verify(b"SecureShield certificate payload", sig, kp.public), len(str(sig)), lambda _: 1)

    for result in [keygen, enc, dec, siggen, sigver]:
        rows.append(
            {
                "operation": result.name,
                "seconds": f"{result.seconds:.6f}",
                "peak_kib": f"{result.peak_kib:.2f}",
                "input_size": str(result.input_size),
                "output_size": str(result.output_size),
                "expansion_ratio": f"{result.expansion_ratio:.3f}",
            }
        )
    return rows


def main() -> None:
    rows = run()
    out = ROOT / "results" / "asymmetric_benchmark.csv"
    out.parent.mkdir(exist_ok=True)
    with out.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    for row in rows:
        print(row)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()

