"""Educational PIN security demo comparing unsalted SHA-256 vs salted scrypt + lockout.

Replaces the legacy misnamed ``simulate_users.py`` (which looped SHA-256 sequentially
while labeling itself a 'Quantum PIN Cracker'). Clarifies actual Grover's algorithm
query complexity: O(sqrt(N)) vs O(N) classical brute force.
"""

from __future__ import annotations

import argparse
import hashlib
import math
import time

from .config import get_kdf_params
from .security import hash_secret, verify_secret


def crack_unsalted_sha256(target_hash: str, digits: int = 4) -> tuple[str | None, int, float]:
    t0 = time.perf_counter()
    for i in range(10**digits):
        candidate = f"{i:0{digits}d}"
        if hashlib.sha256(candidate.encode("utf-8")).hexdigest() == target_hash:
            return candidate, i + 1, time.perf_counter() - t0
    return None, 10**digits, time.perf_counter() - t0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare unsalted SHA-256 vs salted scrypt for UPI PINs")
    parser.add_argument("--pin", default="4321", help="Demo 4-digit PIN (default: 4321)")
    parser.add_argument("--sample-scrypt", type=int, default=5, help="Number of scrypt guesses to time")
    args = parser.parse_args(argv)

    pin = args.pin.strip()
    if not (pin.isdigit() and len(pin) == 4):
        print("Please provide a 4-digit numeric PIN for this demo.")
        return 1

    print("=== UPI PIN Security Demo (v1 vs v2) ===")
    print("Target 4-digit PIN space: N = 10,000 possibilities")
    print(
        f"Note on quantum search (Grover's algorithm): reduces unstructured search\n"
        f"from O(N) = 10,000 evaluations to O(sqrt(N)) ≈ {int(math.sqrt(10_000))} oracle queries.\n"
        f"Offline hashing alone CANNOT make a 4-digit PIN uncrackable — online rate limiting\n"
        f"and account lockout (5 attempts) + 6-digit PINs + hardware encryption are essential.\n"
    )

    legacy_hash = hashlib.sha256(pin.encode("utf-8")).hexdigest()
    cracked, attempts, elapsed = crack_unsalted_sha256(legacy_hash, digits=4)
    print("[v1 Legacy: Unsalted SHA-256]")
    print(f"  Cracked PIN : {cracked} in {elapsed * 1000:.2f} ms ({attempts} attempts)")

    params = get_kdf_params("standard")
    modern_hash = hash_secret(pin, params)
    t0 = time.perf_counter()
    for i in range(max(1, args.sample_scrypt)):
        verify_secret(f"{i:04d}", modern_hash)
    avg_ms = ((time.perf_counter() - t0) * 1000.0) / max(1, args.sample_scrypt)
    est_full_sec = (avg_ms * 10_000) / 1000.0
    print(f"\n[v2 Modern: Salted {params.label}]")
    print(f"  Avg verify  : {avg_ms:.2f} ms / guess (16 MiB RAM per evaluation)")
    print(f"  Est. 10,000 : ~{est_full_sec:.1f}s single-threaded CPU (vs {elapsed * 1000:.2f} ms SHA-256)")
    print("  Online defense: Locked after 5 consecutive wrong attempts (15 min cooldown).")
    print(f"  6-digit PIN (N=1,000,000) est. single-threaded offline cost: ~{(avg_ms * 1_000_000) / 1000.0 / 3600.0:.1f} hours")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
