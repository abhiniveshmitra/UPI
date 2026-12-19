# UPI Simulation Performance Comparison (10,000 Users)

This report presents reproducible benchmarks for the **modernized v2.0** UPI simulation (`simulate_10000_users.py`), comparing sequential in-process execution against concurrent live HTTP/1.1 keep-alive execution (32 worker threads) using isolated ephemeral **SQLite WAL** databases, **ACID double-entry transfers**, **salted `scrypt`**, **anti-replay nonces**, **idempotency keys**, and post-run **hash-chain + balance reconciliation verification**.

> **Benchmark KDF note:** Runs below use `--kdf-profile benchmark` (`scrypt N=1024, r=8, p=1`) solely to keep 20,000 password hashes fast for repeatable load testing. Default server operation uses `--kdf-profile standard` (`N=16384, r=8, p=1`, 16 MiB RAM, ~46.95 ms/check on this CPU).

## v2.0 Results: Sequential vs. Concurrent HTTP (10,000 Users)

Reproduce locally:

```bash
python simulate_10000_users.py --users 10000 --workers 32 --mode both
```

| Metric | Sequential (in-process) | Concurrent HTTP (32 workers) | Change |
|---|---:|---:|---|
| **Registration Time (s)** | 71.037 | 13.766 | **5.16× faster** |
| **Transaction Time (s)** | 63.897 | 18.360 | **3.48× faster** |
| **Total Runtime (s)** | 134.934 | 32.126 | **4.20× faster** |
| **Transaction Throughput (tx/s)** | 156.50 | 544.67 | **3.48× higher** |
| **Overall Ops/sec (reg + txn)** | 148.22 | 622.55 | **4.20× higher** |
| **Tx Latency p50 / p95 / p99 (ms)** | 5.75 / 9.70 / 15.86 | 55.13 / 95.59 / 112.84 | Queued concurrency |
| **Registration Success Rate** | 100.00% (10,000 / 10,000) | 100.00% (10,000 / 10,000) | **0 dropped** |
| **Successful Transactions** | 3,339 | 3,339 | ~1/3 target mix |
| **Wrong PIN Failures** | 3,313 | 3,362 | ~1/3 target mix |
| **Insufficient Funds Failures** | 3,348 | 3,299 | ~1/3 target mix |
| **Other Errors** | 0 | 0 | **Zero errors** |
| **Ledger Hash-Chain Verified** | `True` (3,339 blocks) | `True` (3,339 blocks) | Exhaustive audit |
| **Double-Entry Reconciled** | `True` | `True` | Exact paise conservation |

## v2.0 vs. Historical Legacy v1 (July 2025)

| Metric | Legacy v1 Concurrent (July 2025) | Modernized v2.0 Concurrent | Notes |
|---|---:|---:|---|
| **Total Runtime (s)** | 45.55 | **32.126** | **29.5% faster** |
| **Tx Throughput (tx/s)** | 218.25 | **544.67** | **2.50× higher** |
| **Registration Success Rate** | 99.42% (9,942 / 10,000) | **100.00% (10,000 / 10,000)** | Eliminated dropped registrations |
| **Other Errors** | 1 | **0** | Clean error handling + keep-alive |
| **Persistence & ACID** | None (in-memory) | SQLite WAL + `BEGIN IMMEDIATE` | Survives restart |
| **Merchant Credit & Conservation** | Missing (funds vanished) | Double-entry integer paise | Verified post-run |
| **PIN Hashing** | Unsalted SHA-256 | Salted `scrypt` + 5-try lockout | Resistant to rainbow tables |
| **Replay & Idempotency** | None | Nonce + UTC window + idempotency key | Blocks replays & double-debits |

## Methodology Notes

- **Environment:** Local Windows machine, Python 3.13.7, standard library only (`ThreadingHTTPServer` with HTTP/1.1 keep-alive, `http.client` connection reuse, `sqlite3` WAL, `hashlib.scrypt`).
- **Deterministic failure mix:** Seeded with `--seed 42` across three equal-probability modes (`ok`, `bad_pin`, `low_funds`).
- **Why concurrent is 4.20× faster despite a single SQLite write lock:** `hashlib.scrypt` releases Python's GIL in C, allowing multiple worker threads to hash PINs concurrently across CPU cores while serialized SQLite WAL writes complete in microseconds.
- **Note on legacy sequential baseline:** The original July 2025 report recorded 196.77s (50.82 tx/s) for a standalone sequential script with QR PNG saving that is no longer present in the repo; v2.0's `simulate_10000_users.py` provides both modes reproducibly from one command.
- **Caveat:** Numbers reflect single-host loopback benchmarks on one machine; re-run locally with multiple repetitions for rigorous statistical comparisons.
