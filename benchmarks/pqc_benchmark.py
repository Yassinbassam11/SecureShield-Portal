"""Benchmark toy NTRU authentication and compare with ElGamal signatures."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.asymmetric.elgamal import generate_keypair, sign, verify
from src.pqc.pqc_ntru import authenticate, keygen
from src.utils import measure


def run() -> list[dict[str, str]]:
    rows = []
    ntru_kp, ntru_keygen = measure("Toy NTRU key generation", keygen, 0, lambda _: 0)
    _, ntru_auth = measure("Toy NTRU authentication", lambda: authenticate(ntru_kp.public_h, ntru_kp.private_f), 11, lambda r: len(str(r)))
    eg_kp = generate_keypair(128)
    sig, eg_sign = measure("ElGamal signature baseline", lambda: sign(b"authentication challenge", eg_kp.private), 24, lambda s: len(str(s)))
    _, eg_verify = measure("ElGamal verification baseline", lambda: verify(b"authentication challenge", sig, eg_kp.public), len(str(sig)), lambda _: 1)

    for result in [ntru_keygen, ntru_auth, eg_sign, eg_verify]:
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
    out = ROOT / "results" / "pqc_benchmark.csv"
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

