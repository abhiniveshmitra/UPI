"""Reproducible sequential vs concurrent load benchmark for the UPI simulator.

Runs an isolated ephemeral bank server with SQLite WAL, double-entry transfers,
salted scrypt PIN hashing, anti-replay nonces, and idempotency keys — auto-registering
its own merchant (no hardcoded VMIDs). Reports latency percentiles (p50/p95/p99),
throughput, outcome breakdown, and post-run ledger + conservation verification.
"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import random
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from .bank_service import BankService
from .config import KDF_PROFILES, BankConfig
from .http_server import create_http_server
from .security import generate_nonce, utc_now_iso


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return sorted_vals[idx]


_thread_local = threading.local()
_open_conns: list[http.client.HTTPConnection] = []
_open_conns_lock = threading.Lock()


def _get_worker_conn(host: str, port: int, timeout: float = 30.0) -> http.client.HTTPConnection:
    conn = getattr(_thread_local, "conn", None)
    key = (host, port)
    if conn is None or getattr(_thread_local, "key", None) != key:
        if conn is not None:
            conn.close()
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        _thread_local.conn = conn
        _thread_local.key = key
        with _open_conns_lock:
            _open_conns.append(conn)
    return conn


def _reset_worker_conn() -> None:
    conn = getattr(_thread_local, "conn", None)
    if conn is not None:
        try:
            conn.close()
        except OSError:
            pass
        _thread_local.conn = None


def _close_all_worker_conns() -> None:
    with _open_conns_lock:
        conns = list(_open_conns)
        _open_conns.clear()
    for conn in conns:
        try:
            conn.close()
        except OSError:
            pass


def _http_post_json(
    host: str,
    port: int,
    path: str,
    payload: dict[str, Any],
    timeout: float = 30.0,
) -> tuple[dict[str, Any], int]:
    """POST JSON reusing a per-thread HTTP/1.1 keep-alive connection (1 retry on stale socket)."""
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
    for attempt in range(2):
        conn = _get_worker_conn(host, port, timeout=timeout)
        try:
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            return json.loads(raw), resp.status
        except (http.client.HTTPException, OSError):
            _reset_worker_conn()
            if attempt == 1:
                raise
    raise RuntimeError("Unreachable")


def _make_user_payload(i: int, rng: random.Random) -> tuple[dict[str, Any], int]:
    mobile = f"9{i:09d}"[-10:]
    balance_paise = rng.randint(50_00, 1000_00)
    return (
        {
            "name": f"User {i}",
            "mobile": mobile,
            "handle": f"benchu{i}",
            "pin": "4321",
            "balance": f"{balance_paise // 100}.{balance_paise % 100:02d}",
        },
        balance_paise,
    )


def _make_tx_payload(
    vpa: str,
    balance_paise: int,
    merchant_vpa: str,
    mode: str,
    i: int,
    rng: random.Random,
) -> dict[str, Any]:
    if mode == "bad_pin":
        pin = "0000"
        amount_paise = rng.randint(100, max(100, balance_paise))
    elif mode == "low_funds":
        pin = "4321"
        amount_paise = balance_paise + 100_00
    else:
        pin = "4321"
        amount_paise = rng.randint(100, max(100, int(balance_paise * 0.8)))

    return {
        "payer_vpa": vpa,
        "payee_vpa": merchant_vpa,
        "pin": pin,
        "amount": f"{amount_paise // 100}.{amount_paise % 100:02d}",
        "reference": f"BENCH{i}",
        "nonce": generate_nonce(),
        "idempotency_key": f"bench-tx-{i}-{generate_nonce()[:8]}",
        "timestamp": utc_now_iso(),
    }


def _summarize(
    *,
    label: str,
    num_users: int,
    reg_ok: int,
    reg_elapsed: float,
    tx_results: list[dict[str, Any]],
    tx_elapsed: float,
    integrity: dict[str, Any],
) -> dict[str, Any]:
    total_elapsed = reg_elapsed + tx_elapsed
    latencies_ms = sorted(r["latency_ms"] for r in tx_results)
    success = sum(1 for r in tx_results if r["code"] == "TRANSACTION_SUCCESS")
    wrong_pin = sum(1 for r in tx_results if r["code"] == "INVALID_CREDENTIALS")
    low_funds = sum(1 for r in tx_results if r["code"] == "INSUFFICIENT_FUNDS")
    other = len(tx_results) - success - wrong_pin - low_funds
    return {
        "mode": label,
        "num_users": num_users,
        "registered_users": reg_ok,
        "registration_success_rate_pct": round((reg_ok / num_users) * 100, 2) if num_users else 0.0,
        "registration_seconds": round(reg_elapsed, 3),
        "transaction_seconds": round(tx_elapsed, 3),
        "total_seconds": round(total_elapsed, 3),
        "tx_throughput_tps": round(len(tx_results) / tx_elapsed, 2) if tx_elapsed > 0 else 0.0,
        "overall_user_ops_per_sec": round((reg_ok + len(tx_results)) / total_elapsed, 2) if total_elapsed > 0 else 0.0,
        "latency_p50_ms": round(_percentile(latencies_ms, 50), 2),
        "latency_p95_ms": round(_percentile(latencies_ms, 95), 2),
        "latency_p99_ms": round(_percentile(latencies_ms, 99), 2),
        "tx_total": len(tx_results),
        "tx_success": success,
        "tx_wrong_pin": wrong_pin,
        "tx_insufficient_funds": low_funds,
        "tx_other_errors": other,
        "chain_valid": bool(integrity["chain"]["valid"]),
        "balances_reconciled": bool(integrity["reconciliation"]["balanced"]),
        "ledger_blocks": int(integrity["chain"]["block_count"]),
    }


def run_sequential(num_users: int, kdf_profile: str, seed: int) -> dict[str, Any]:
    rng = random.Random(seed)
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "seq.db")
        service = BankService(BankConfig(db_path=db_path, kdf_profile=kdf_profile))
        try:
            merc, status = service.register_merchant(
                {
                    "name": "Benchmark Mart",
                    "handle": "benchmart",
                    "password": "bench-password-123",
                    "balance": "0.00",
                }
            )
            assert status == 201
            merchant_vpa = str(merc["vpa"])

            t_reg0 = time.perf_counter()
            users: list[tuple[str, int, int]] = []
            for i in range(num_users):
                payload, bal = _make_user_payload(i, rng)
                resp, st = service.register_user(payload)
                if st == 201:
                    users.append((str(resp["vpa"]), bal, i))
            reg_elapsed = time.perf_counter() - t_reg0

            t_tx0 = time.perf_counter()
            tx_results: list[dict[str, Any]] = []
            for vpa, bal, i in users:
                mode = rng.choice(["ok", "bad_pin", "low_funds"])
                tx_payload = _make_tx_payload(vpa, bal, merchant_vpa, mode, i, rng)
                ts0 = time.perf_counter()
                resp, st = service.process_transaction(tx_payload)
                lat_ms = (time.perf_counter() - ts0) * 1000.0
                tx_results.append(
                    {"status": st, "code": resp.get("code", "ERROR"), "latency_ms": lat_ms}
                )
            tx_elapsed = time.perf_counter() - t_tx0
            integrity, _ = service.verify_integrity()
            return _summarize(
                label="sequential_in_process",
                num_users=num_users,
                reg_ok=len(users),
                reg_elapsed=reg_elapsed,
                tx_results=tx_results,
                tx_elapsed=tx_elapsed,
                integrity=integrity,
            )
        finally:
            service.close()


def run_concurrent_http(num_users: int, kdf_profile: str, workers: int, seed: int) -> dict[str, Any]:
    rng = random.Random(seed)
    user_specs = [_make_user_payload(i, rng) for i in range(num_users)]
    modes = [rng.choice(["ok", "bad_pin", "low_funds"]) for _ in range(num_users)]

    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "conc.db")
        cfg = BankConfig(host="127.0.0.1", port=0, db_path=db_path, kdf_profile=kdf_profile)
        httpd, service = create_http_server(cfg)
        host, port = httpd.server_address[0], httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            merc, status = _http_post_json(
                host,
                port,
                "/api/register/merchant",
                {
                    "name": "Benchmark Mart",
                    "handle": "benchmart",
                    "password": "bench-password-123",
                    "balance": "0.00",
                },
            )
            assert status == 201
            merchant_vpa = str(merc["vpa"])

            def _do_reg(idx: int) -> tuple[str, int, int] | None:
                payload, bal = user_specs[idx]
                resp, st = _http_post_json(host, port, "/api/register/user", payload)
                if st == 201:
                    return (str(resp["vpa"]), bal, idx)
                return None

            t_reg0 = time.perf_counter()
            users: list[tuple[str, int, int]] = []
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(_do_reg, i) for i in range(num_users)]
                for fut in as_completed(futs):
                    res = fut.result()
                    if res is not None:
                        users.append(res)
            reg_elapsed = time.perf_counter() - t_reg0

            tx_payloads = [
                _make_tx_payload(vpa, bal, merchant_vpa, modes[i], i, random.Random(seed + i))
                for vpa, bal, i in users
            ]

            def _do_tx(payload: dict[str, Any]) -> dict[str, Any]:
                ts0 = time.perf_counter()
                try:
                    resp, st = _http_post_json(host, port, "/api/transactions", payload)
                    code = str(resp.get("code", "ERROR"))
                except Exception as exc:
                    st = 0
                    code = f"EXCEPTION:{type(exc).__name__}"
                return {
                    "status": st,
                    "code": code,
                    "latency_ms": (time.perf_counter() - ts0) * 1000.0,
                }

            t_tx0 = time.perf_counter()
            tx_results: list[dict[str, Any]] = []
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(_do_tx, p) for p in tx_payloads]
                for fut in as_completed(futs):
                    tx_results.append(fut.result())
            tx_elapsed = time.perf_counter() - t_tx0
            integrity, _ = service.verify_integrity()
            return _summarize(
                label=f"concurrent_http_{workers}_workers",
                num_users=num_users,
                reg_ok=len(users),
                reg_elapsed=reg_elapsed,
                tx_results=tx_results,
                tx_elapsed=tx_elapsed,
                integrity=integrity,
            )
        finally:
            _close_all_worker_conns()
            httpd.shutdown()
            httpd.server_close()
            service.close()


def _print_summary(summary: dict[str, Any]) -> None:
    print(f"\n=== {summary['mode']} ({summary['num_users']} users) ===")
    print(f"  Registered       : {summary['registered_users']}/{summary['num_users']} ({summary['registration_success_rate_pct']}%) in {summary['registration_seconds']}s")
    print(f"  Transactions     : {summary['tx_total']} in {summary['transaction_seconds']}s ({summary['tx_throughput_tps']} tx/s)")
    print(f"  Total Runtime    : {summary['total_seconds']}s ({summary['overall_user_ops_per_sec']} ops/s)")
    print(f"  Latency p50/95/99: {summary['latency_p50_ms']} / {summary['latency_p95_ms']} / {summary['latency_p99_ms']} ms")
    print(f"  Outcomes         : OK={summary['tx_success']} | WrongPIN={summary['tx_wrong_pin']} | LowFunds={summary['tx_insufficient_funds']} | Other={summary['tx_other_errors']}")
    print(f"  Integrity        : chain_valid={summary['chain_valid']} | reconciled={summary['balances_reconciled']} | blocks={summary['ledger_blocks']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark UPI simulator (sequential vs concurrent HTTP)")
    parser.add_argument("--users", type=int, default=1000, help="Number of simulated users (default: 1000)")
    parser.add_argument("--workers", type=int, default=32, help="Concurrent HTTP worker threads (default: 32)")
    parser.add_argument(
        "--mode",
        choices=("both", "sequential", "concurrent"),
        default="both",
        help="Benchmark mode (default: both)",
    )
    parser.add_argument(
        "--kdf-profile",
        choices=sorted(KDF_PROFILES),
        default="benchmark",
        help="scrypt profile for benchmark run (default: benchmark)",
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducible failure mix")
    parser.add_argument("--output", default="simulation_results.json", help="JSON report output path")
    args = parser.parse_args(argv)

    results: dict[str, Any] = {
        "kdf_profile": args.kdf_profile,
        "kdf_description": KDF_PROFILES[args.kdf_profile].label,
        "num_users": args.users,
        "workers": args.workers,
        "seed": args.seed,
        "runs": {},
    }

    if args.mode in {"both", "sequential"}:
        seq = run_sequential(args.users, args.kdf_profile, args.seed)
        results["runs"]["sequential"] = seq
        _print_summary(seq)

    if args.mode in {"both", "concurrent"}:
        conc = run_concurrent_http(args.users, args.kdf_profile, args.workers, args.seed)
        results["runs"]["concurrent"] = conc
        _print_summary(conc)

    if "sequential" in results["runs"] and "concurrent" in results["runs"]:
        seq_t = results["runs"]["sequential"]["total_seconds"]
        conc_t = results["runs"]["concurrent"]["total_seconds"]
        speedup = round(seq_t / conc_t, 2) if conc_t > 0 else 0.0
        results["speedup_total"] = speedup
        print(f"\nSpeedup (total time): {speedup}x ({seq_t}s -> {conc_t}s)")

    out_path = Path(args.output)
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Saved report to: {out_path.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
