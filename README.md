# UPI Simulation System v2.0

A modernized, zero-dependency Python simulation of India's **Unified Payments Interface (UPI)** featuring an **HTTP/REST Bank Server**, **ACID double-entry SQLite WAL ledger**, **salted `scrypt` authentication**, **signed `upi://pay` QR URIs**, **anti-replay & idempotency protection**, **HMAC-verified merchant webhooks** (zero PIN exposure to merchants), and a **live privacy-masked web dashboard**.

[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/core%20deps-stdlib%20only-brightgreen)](#quick-start)

---

## Architecture

```mermaid
flowchart LR
    U["User Client (user_client.py)"] -->|"1. Verify QR & pay directly (HTTPS/HTTP + PIN + nonce + idempotency key)"| B["Bank Server (bank_server.py)"]
    M["Merchant POS (upi_machine.py)"] -->|"0. Register & request signed QR"| B
    B -->|"2. HMAC-signed payment.succeeded webhook (NO PIN)"| M
    B --> S[("SQLite WAL\nDouble-Entry + Hash Chain")]
    B --> D["Live Web Dashboard (GET /)"]
```

### What Changed from v1 (2025)

| Area | Legacy v1 | Modernized v2 |
|---|---|---|
| **Money & Settlement** | Binary `float`; merchant never credited; negative amounts allowed | Exact integer **paise** (`1 INR = 100 paise`); atomic debit + credit double-entry; self-transfer/NaN/Inf/limit checks |
| **Ledger Integrity** | In-memory list; `verify_chain()` skipped `txn_id` & final block tampering | Persistent **SQLite WAL**; contiguous `idx` + `prev_hash` + `txn_id` + canonical `block_hash` + balance reconciliation |
| **PIN & Auth Security** | Plain unsalted SHA-256; PIN echoed via `input()`, sent through POS & printed to stdout | Salted **`scrypt`** (`N=16384, r=8, p=1`, constant-time check); `getpass` hidden input; **5-attempt lockout**; merchant POS never sees PIN |
| **Protocol & QR** | Raw unframed TCP `read(4096)`; fake `VMID:PORT` QR with truncated SHA-256 | **HTTP/1.1 JSON REST API** + optional TLS 1.2+; standard **HMAC-signed `upi://pay?...`** URIs; anti-replay nonce + UTC timestamp window + idempotency keys |
| **Observability** | Print statements only | Self-contained **live web dashboard** (`/`), masked public ledger, interactive QR signature verifier |
| **Benchmarks & Hygiene** | Hardcoded `VMID`; misnamed `simulate_users.py` duplicate; no tests or packaging | Auto-setup reproducible benchmark (`simulate_10000_users.py`), accurate `pin_security_demo.py`, `pyproject.toml`, GitHub Actions CI, full `unittest` suite |

---

## Quick Start

Requires **Python 3.11+**. Core features need **no third-party packages**.

```bash
git clone https://github.com/abhiniveshmitra/UPI.git
cd UPI
```

Optional extras (for scannable PNG/ASCII QR rendering or dev checks):

```bash
pip install -e ".[qr]"      # optional: qrcode + Pillow
pip install -e ".[dev]"     # optional: pytest + ruff
```

### 1. Start the Bank Server, Live Dashboard & Synthetic Probers

```bash
python bank_server.py --enable-prober --probe-interval 15
```

- API & Dashboard: `http://127.0.0.1:5000/`
- Prometheus Metrics: `http://127.0.0.1:5000/metrics`
- SQLite DB persists across restarts in `data/upi_bank.db` (override with `--db :memory:`).
- Optional TLS: `python bank_server.py --tls-cert cert.pem --tls-key key.pem`
- KDF profiles: `--kdf-profile standard` (default, 16 MiB scrypt), `high` (32 MiB), or `benchmark` (load-testing only).

#### Continuous Synthetic Probers (8 Golden-Path & Security Canaries)

Rather than waiting for manual traffic, the built-in prober (`--enable-prober`) or standalone CLI (`python prober.py`) continuously executes real blackbox HTTP/HTTPS flows and tracks order traces, uptime %, `p50`/`p95` latencies, webhook delivery latency, and SLO status:

| Probe | Category | What It Verifies |
|---|---|---|
| `p2p_roundtrip` | Money Flow | Self-balancing ₹1.00 ping-pong between canary users |
| `signed_qr_webhook` | Order Flow | Dynamic signed `upi://pay` checkout + HMAC webhook delivery latency + zero PIN leak |
| `collect_flow` | Order Flow | Merchant collect request create + user PIN approval |
| `idempotent_retry` | Reliability | Replaying same `idempotency_key` returns cached receipt with no double-debit |
| `replay_defense` | Security | Reused `nonce` rejected with `HTTP 409 REPLAY_DETECTED` |
| `tampered_qr_block` | Security | Altered signed QR URI rejected with `HTTP 403 INVALID_QR_SIGNATURE` |
| `forged_webhook_block` | Security | Unsigned fake POS webhook rejected with `HTTP 401` |
| `ledger_integrity` | Audit | Full hash-chain & double-entry balance reconciliation passes |

Run standalone (e.g. from CI/cron; exits `0` if all 8 pass, `1` if any fail):

```bash
python prober.py --bank-url http://127.0.0.1:5000 --once
python prober.py --bank-url http://127.0.0.1:5000 --interval 30 --json-log --alert-webhook http://127.0.0.1:9000/alert
```

### 2. Start a Merchant POS & Signed QR Receiver

In a second terminal:

```bash
python upi_machine.py --name "Coffee Shop" --handle coffee --port 6001
```

Prints the HMAC-signed `upi://pay?pa=coffee@upi&...` URI (plus ASCII/PNG QR when `[qr]` is installed) and listens on `http://127.0.0.1:6001/notify` for verified HMAC-signed bank confirmations.

### 3. Run the User Client

In a third terminal:

```bash
python user_client.py
```

Register a user, paste the merchant's `upi://pay?...` URI (verified before prompting for your hidden PIN), send P2P transfers, inspect balances/statements, and verify ledger integrity.

### 4. Run the Reproducible Load Benchmark

```bash
python simulate_10000_users.py --users 1000 --workers 32 --mode both
```

Runs sequential (in-process) vs concurrent (live HTTP) against isolated ephemeral SQLite databases, auto-registering the merchant, measuring `p50/p95/p99` latency and throughput, checking ledger chain integrity + balance conservation, and saving `simulation_results.json`. See [comparison.md](comparison.md) for verified results.

### 5. Run the PIN Security Demo

```bash
python pin_security_demo.py --pin 4321
```

Demonstrates why legacy unsalted SHA-256 is cracked in milliseconds vs salted `scrypt` + 5-attempt lockout, and accurately summarizes Grover's algorithm ($O(\sqrt{N})$ vs $O(N)$ classical search).

---

## REST API Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/` | Public | Live privacy-masked ledger dashboard |
| `GET` | `/api/health` | Public | Health check, currency, KDF profile, TLS status |
| `GET` | `/api/stats` | Public | Aggregate user, merchant, block, and volume counts |
| `GET` | `/api/ledger?limit=25` | Public | Recent hash-linked blocks (VPAs masked) |
| `POST` | `/api/ledger/verify` | Public | Full hash-chain & double-entry reconciliation audit |
| `POST` | `/api/register/user` | Public | Register user account with scrypt PIN hash |
| `POST` | `/api/register/merchant` | Public | Register merchant, optional loopback webhook, signed static QR |
| `POST` | `/api/qr/create` | Merchant password | Generate signed dynamic/static `upi://pay?...` URI |
| `POST` | `/api/qr/verify` | Public | Verify HMAC signature & merchant existence of a UPI URI |
| `POST` | `/api/transactions` | User PIN + nonce + idempotency key | Atomic debit/credit transfer (by `upi_uri` or `payee_vpa`) |
| `POST` | `/api/accounts/balance` | PIN / password | Authenticated account balance check |
| `POST` | `/api/accounts/statement` | PIN / password | Authenticated account transaction statement |
| `POST` | `/api/collect` | Merchant password | Initiate a collect request to a user VPA |
| `POST` | `/api/collect/{id}/approve` | User PIN | Approve and settle a pending collect request |
| `GET` | `/api/probes/status?limit=30` | Public | Per-probe SLI summary, sparkline outcomes, SLO status & recent order traces |
| `POST` | `/api/probes/run` | Public (cooldown) | Trigger one immediate canary cycle (when `--enable-prober` is active) |
| `GET` | `/metrics` | Public | Prometheus exposition metrics for ledger, orders & synthetic probers |

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

Includes exact paise math, scrypt/HMAC/replay/SSRF validation, QR tampering detection, SQLite persistence across restarts, final-block tamper detection, concurrent double-spend prevention, public hosting guards (rate limiting + account cap), continuous synthetic probers, and full live HTTP end-to-end tests with HMAC webhook verification.

---

## Deploy Permanently (24×7 with Live Probers)

Because this app runs a persistent SQLite WAL database and a continuous background prober thread, deploy it on a **container host with a persistent volume** (not serverless functions). Ready-to-use configs are included:

- **Railway** ([railway.json](railway.json)) — Connect this GitHub repo, attach a volume mounted at `/data`, and deploy directly from `Dockerfile`. Set `UPI_SERVER_SECRET` to a random value so signed QRs survive restarts.
- **Render** ([render.yaml](render.yaml)) — Blueprint deploy using `Dockerfile`. Note: Render's free web tier sleeps and resets disk; attach a persistent disk at `/data` on a Starter instance for continuous 24×7 probers.
- **Fly.io** ([fly.toml](fly.toml)) — Run `fly launch --no-deploy`, `fly volumes create upi_data --size 1 --region bom`, then `fly deploy`.
- **Docker** ([Dockerfile](Dockerfile)) — Runs as non-root `appuser` with `/api/health` check, `UPI_ENABLE_PROBER=true`, `UPI_TRUST_PROXY=true`, `UPI_RATE_LIMIT_PER_MINUTE=120`, and `UPI_MAX_ACCOUNTS=500` enabled by default.

> **Security tip:** On public deployments, keep `UPI_RATE_LIMIT_PER_MINUTE`, `UPI_TRUST_PROXY=true`, and `UPI_MAX_ACCOUNTS` enabled to guard against bot registration floods and `scrypt` CPU exhaustion.

---

## Security Notes & Limitations

This project is an educational simulator, not a production payment processor. Key safeguards implemented: salted `scrypt`, constant-time verification, per-account lockout, replay window + nonce deduplication, idempotency keys with payload conflict detection, loopback-only webhook SSRF guard, exact integer paise math, and optional TLS 1.2+. Real UPI additionally requires NPCI-certified HSMs, device binding, SIM authentication, asymmetric PKI (NPCI Common Library PIN encryption), distributed consensus/HA databases, and regulatory compliance.

---

## Project Layout

```text
upi_sim/
  config.py          # BankConfig, env overrides, scrypt KDF profiles
  money.py           # Exact integer paise / Decimal INR math
  security.py        # scrypt, HMAC-SHA256, replay window, validators, SSRF guard, TLS
  qr.py              # Signed upi://pay URI builder/parser/verifier + optional QR rendering
  storage.py         # SQLite WAL persistence, ACID transfers, hash chain & reconciliation
  bank_service.py    # Domain logic, lockout, collect requests, async HMAC webhooks
  dashboard.py       # Self-contained live HTML/CSS/JS dashboard + prober UI
  http_server.py     # Hardened ThreadingHTTPServer REST API + /metrics
  prober.py          # 8 continuous synthetic canary flows + Prometheus metrics
  merchant_pos.py    # Merchant POS & HMAC-verified /notify webhook server
  client.py          # Interactive CLI user client (getpass PIN)
  benchmark.py       # Sequential vs concurrent HTTP benchmark
  pin_demo.py        # SHA-256 vs scrypt & Grover complexity demo
tests/               # Unit + concurrency + prober + live HTTP E2E tests
bank_server.py       # CLI wrapper -> upi_sim.http_server
prober.py            # CLI wrapper -> upi_sim.prober
upi_machine.py       # CLI wrapper -> upi_sim.merchant_pos
user_client.py       # CLI wrapper -> upi_sim.client
simulate_10000_users.py  # CLI wrapper -> upi_sim.benchmark
pin_security_demo.py # CLI wrapper -> upi_sim.pin_demo
```
