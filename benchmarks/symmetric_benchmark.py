"""Benchmark Blowfish and ChaCha20 implementations."""

from __future__ import annotations

import csv
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.symmetric.blowfish import Blowfish
from src.symmetric.chacha20 import ChaCha20
from src.utils import measure, random_bytes


def run(size: int = 128 * 1024) -> list[dict[str, str]]:
    data = os.urandom(size)
    rows: list[dict[str, str]] = []

    bf_key = b"SecureShield-Blowfish-Key"
    bf_iv = random_bytes(8)
    bf = Blowfish(bf_key)
    bf_cipher, enc = measure("Blowfish-CBC encrypt", lambda: bf.encrypt_cbc(data, bf_iv), len(data), len)
    _, dec = measure("Blowfish-CBC decrypt", lambda: bf.decrypt_cbc(bf_cipher, bf_iv), len(bf_cipher), len)

    cc_key = random_bytes(32)
    cc_nonce = random_bytes(12)
    cc = ChaCha20(cc_key, cc_nonce)
    cc_cipher, cenc = measure("ChaCha20 encrypt", lambda: cc.encrypt(data), len(data), len)
    _, cdec = measure("ChaCha20 decrypt", lambda: ChaCha20(cc_key, cc_nonce).decrypt(cc_cipher), len(cc_cipher), len)

    for result in [enc, dec, cenc, cdec]:
        rows.append(
            {
                "operation": result.name,
                "seconds": f"{result.seconds:.6f}",
                "throughput_kib_s": f"{result.throughput_kib_s:.2f}",
                "peak_kib": f"{result.peak_kib:.2f}",
                "input_size": str(result.input_size),
                "output_size": str(result.output_size),
                "expansion_ratio": f"{result.expansion_ratio:.3f}",
            }
        )
    return rows


def main() -> None:
    rows = run()
    out = ROOT / "results" / "symmetric_benchmark.csv"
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

