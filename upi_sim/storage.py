"""SQLite WAL persistence with ACID double-entry transfers and tamper-evident ledger."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .money import CURRENCY, format_paise
from .security import canonical_json, generate_hex_secret, mask_vpa, sha256_hex

GENESIS_HASH = "GENESIS"
SCHEMA_VERSION = "2"


def compute_txn_id(
    *,
    idx: int,
    payer_id: str,
    payer_vpa: str,
    payee_id: str,
    payee_vpa: str,
    amount_paise: int,
    currency: str,
    reference: str,
    note: str,
    idempotency_key: str,
    timestamp: str,
    prev_hash: str,
) -> str:
    """Derive deterministic transaction ID bound to every transfer field and ``prev_hash``."""
    payload = {
        "amount_paise": amount_paise,
        "currency": currency,
        "idempotency_key": idempotency_key,
        "idx": idx,
        "note": note,
        "payee_id": payee_id,
        "payee_vpa": payee_vpa,
        "payer_id": payer_id,
        "payer_vpa": payer_vpa,
        "prev_hash": prev_hash,
        "reference": reference,
        "timestamp": timestamp,
    }
    return sha256_hex("TXN:" + canonical_json(payload))


def compute_block_hash(block: dict[str, Any]) -> str:
    """Compute SHA-256 hash over the complete canonical block payload."""
    payload = {
        "idx": int(block["idx"]),
        "txn_id": block["txn_id"],
        "payer_id": block["payer_id"],
        "payer_vpa": block["payer_vpa"],
        "payee_id": block["payee_id"],
        "payee_vpa": block["payee_vpa"],
        "amount_paise": int(block["amount_paise"]),
        "currency": block["currency"],
        "reference": block["reference"],
        "note": block["note"],
        "idempotency_key": block["idempotency_key"],
        "timestamp": block["timestamp"],
        "prev_hash": block["prev_hash"],
    }
    return sha256_hex("BLK:" + canonical_json(payload))


class StorageError(RuntimeError):
    """Base error for persistence failures."""


class DuplicateAccountError(StorageError):
    """Raised when VPA or mobile already exists."""


class BankStorage:
    """Thread-safe SQLite WAL repository for accounts, nonces, idempotency, and ledger."""

    def __init__(self, db_path: str = "data/upi_bank.db") -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        # isolation_level=None gives explicit transaction control (BEGIN IMMEDIATE / COMMIT)
        self._conn = sqlite3.connect(
            db_path,
            check_same_thread=False,
            isolation_level=None,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=10000;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS accounts (
                    id TEXT PRIMARY KEY,
                    role TEXT NOT NULL CHECK (role IN ('user', 'merchant')),
                    vpa TEXT UNIQUE NOT NULL,
                    name TEXT NOT NULL,
                    mobile TEXT,
                    mcc TEXT NOT NULL DEFAULT '0000',
                    secret_hash TEXT NOT NULL,
                    webhook_secret TEXT,
                    callback_url TEXT,
                    initial_balance_paise INTEGER NOT NULL CHECK (initial_balance_paise >= 0),
                    balance_paise INTEGER NOT NULL CHECK (balance_paise >= 0),
                    failed_pin_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until REAL NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_mobile_unique
                    ON accounts(mobile) WHERE mobile IS NOT NULL;

                CREATE TABLE IF NOT EXISTS ledger_blocks (
                    idx INTEGER PRIMARY KEY,
                    txn_id TEXT UNIQUE NOT NULL,
                    payer_id TEXT NOT NULL,
                    payer_vpa TEXT NOT NULL,
                    payee_id TEXT NOT NULL,
                    payee_vpa TEXT NOT NULL,
                    amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
                    currency TEXT NOT NULL CHECK (currency = 'INR'),
                    reference TEXT NOT NULL,
                    note TEXT NOT NULL,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    block_hash TEXT UNIQUE NOT NULL
                );

                CREATE TABLE IF NOT EXISTS idempotency_records (
                    key TEXT PRIMARY KEY,
                    request_fingerprint TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    http_status INTEGER NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS used_nonces (
                    nonce TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS collect_requests (
                    collect_id TEXT PRIMARY KEY,
                    merchant_vpa TEXT NOT NULL,
                    payer_vpa TEXT NOT NULL,
                    amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
                    note TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'declined', 'expired')),
                    expires_at REAL NOT NULL,
                    txn_id TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_ledger_payer ON ledger_blocks(payer_vpa);
                CREATE INDEX IF NOT EXISTS idx_ledger_payee ON ledger_blocks(payee_vpa);
                CREATE INDEX IF NOT EXISTS idx_nonces_expiry ON used_nonces(expires_at);
                """
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', ?)",
                (SCHEMA_VERSION,),
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_or_create_server_secret(self, configured_secret: str | None = None) -> str:
        """Return configured secret or lazily persist a generated server signing secret."""
        if configured_secret:
            return configured_secret
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key = 'server_secret'"
            ).fetchone()
            if row:
                return str(row["value"])
            secret = generate_hex_secret(32)
            self._conn.execute(
                "INSERT INTO meta (key, value) VALUES ('server_secret', ?)",
                (secret,),
            )
            return secret

    def create_account(
        self,
        *,
        account_id: str,
        role: str,
        vpa: str,
        name: str,
        mobile: str | None,
        mcc: str,
        secret_hash: str,
        webhook_secret: str | None,
        callback_url: str | None,
        initial_balance_paise: int,
        created_at: str,
    ) -> dict[str, Any]:
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE;")
                self._conn.execute(
                    """
                    INSERT INTO accounts (
                        id, role, vpa, name, mobile, mcc, secret_hash,
                        webhook_secret, callback_url, initial_balance_paise,
                        balance_paise, failed_pin_attempts, locked_until, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)
                    """,
                    (
                        account_id,
                        role,
                        vpa,
                        name,
                        mobile,
                        mcc,
                        secret_hash,
                        webhook_secret,
                        callback_url,
                        initial_balance_paise,
                        initial_balance_paise,
                        created_at,
                    ),
                )
                self._conn.execute("COMMIT;")
            except sqlite3.IntegrityError as exc:
                self._conn.execute("ROLLBACK;")
                raise DuplicateAccountError(
                    "An account with this VPA or mobile number already exists"
                ) from exc
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
            return self.get_account_by_vpa(vpa)  # type: ignore[return-value]

    def get_account_by_vpa(self, vpa: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM accounts WHERE vpa = ?", (vpa,)).fetchone()
            return dict(row) if row else None

    def get_idempotency(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM idempotency_records WHERE key = ?", (key,)
            ).fetchone()
            return dict(row) if row else None

    def claim_nonce(self, nonce: str, ttl_seconds: int, now: float | None = None) -> bool:
        """Atomically record ``nonce``; returns False if already seen and unexpired."""
        ts = time.time() if now is None else now
        expires_at = ts + ttl_seconds
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                # Opportunistically purge expired nonces (lightweight batch)
                self._conn.execute("DELETE FROM used_nonces WHERE expires_at < ?", (ts,))
                cur = self._conn.execute(
                    "INSERT OR IGNORE INTO used_nonces (nonce, expires_at) VALUES (?, ?)",
                    (nonce, expires_at),
                )
                self._conn.execute("COMMIT;")
                return cur.rowcount == 1
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def record_failed_auth(
        self,
        vpa: str,
        *,
        max_attempts: int,
        lockout_seconds: int,
        now: float | None = None,
    ) -> tuple[int, float]:
        """Increment failed PIN/password counter and lock account once threshold is hit."""
        ts = time.time() if now is None else now
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                row = self._conn.execute(
                    "SELECT failed_pin_attempts FROM accounts WHERE vpa = ?", (vpa,)
                ).fetchone()
                if not row:
                    self._conn.execute("ROLLBACK;")
                    return 0, 0.0
                attempts = int(row["failed_pin_attempts"]) + 1
                locked_until = ts + lockout_seconds if attempts >= max_attempts else 0.0
                self._conn.execute(
                    "UPDATE accounts SET failed_pin_attempts = ?, locked_until = ? WHERE vpa = ?",
                    (attempts, locked_until, vpa),
                )
                self._conn.execute("COMMIT;")
                return attempts, locked_until
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def reset_failed_auth(self, vpa: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE accounts SET failed_pin_attempts = 0, locked_until = 0 WHERE vpa = ?",
                (vpa,),
            )

    def execute_transfer(
        self,
        *,
        payer_vpa: str,
        payee_vpa: str,
        amount_paise: int,
        reference: str,
        note: str,
        idempotency_key: str,
        request_fingerprint: str,
        timestamp: str,
        collect_id: str | None = None,
    ) -> tuple[str, dict[str, Any], int]:
        """Atomically debit payer, credit payee, append hash-linked ledger block, and save idempotency.

        Returns ``(outcome, payload, http_status)`` where ``outcome`` is one of:
        ``'success'``, ``'replay_idempotent'``, ``'conflict'``, ``'insufficient_funds'``,
        ``'payee_not_found'``, ``'payer_not_found'``.
        """
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = self._conn.execute(
                    "SELECT request_fingerprint, response_json, http_status "
                    "FROM idempotency_records WHERE key = ?",
                    (idempotency_key,),
                ).fetchone()
                if existing:
                    self._conn.execute("ROLLBACK;")
                    if existing["request_fingerprint"] != request_fingerprint:
                        return (
                            "conflict",
                            {
                                "status": "fail",
                                "code": "IDEMPOTENCY_CONFLICT",
                                "message": "Idempotency key already used with a different request payload",
                            },
                            409,
                        )
                    cached = json.loads(existing["response_json"])
                    cached["idempotent_replay"] = True
                    return "replay_idempotent", cached, int(existing["http_status"])

                payer = self._conn.execute(
                    "SELECT * FROM accounts WHERE vpa = ?", (payer_vpa,)
                ).fetchone()
                if not payer:
                    self._conn.execute("ROLLBACK;")
                    return "payer_not_found", {"status": "fail", "message": "Payer not found"}, 404

                payee = self._conn.execute(
                    "SELECT * FROM accounts WHERE vpa = ?", (payee_vpa,)
                ).fetchone()
                if not payee:
                    self._conn.execute("ROLLBACK;")
                    return "payee_not_found", {"status": "fail", "message": "Payee VPA not found"}, 404

                debit_cur = self._conn.execute(
                    "UPDATE accounts SET balance_paise = balance_paise - ?, "
                    "failed_pin_attempts = 0, locked_until = 0 "
                    "WHERE vpa = ? AND balance_paise >= ?",
                    (amount_paise, payer_vpa, amount_paise),
                )
                if debit_cur.rowcount != 1:
                    self._conn.execute("ROLLBACK;")
                    return (
                        "insufficient_funds",
                        {
                            "status": "fail",
                            "code": "INSUFFICIENT_FUNDS",
                            "message": "Insufficient funds",
                        },
                        422,
                    )

                credit_cur = self._conn.execute(
                    "UPDATE accounts SET balance_paise = balance_paise + ? WHERE vpa = ?",
                    (amount_paise, payee_vpa),
                )
                if credit_cur.rowcount != 1:
                    raise StorageError("Failed to credit payee account")

                last = self._conn.execute(
                    "SELECT idx, block_hash FROM ledger_blocks ORDER BY idx DESC LIMIT 1"
                ).fetchone()
                next_idx = 0 if last is None else int(last["idx"]) + 1
                prev_hash = GENESIS_HASH if last is None else str(last["block_hash"])

                txn_id = compute_txn_id(
                    idx=next_idx,
                    payer_id=str(payer["id"]),
                    payer_vpa=payer_vpa,
                    payee_id=str(payee["id"]),
                    payee_vpa=payee_vpa,
                    amount_paise=amount_paise,
                    currency=CURRENCY,
                    reference=reference,
                    note=note,
                    idempotency_key=idempotency_key,
                    timestamp=timestamp,
                    prev_hash=prev_hash,
                )
                block = {
                    "idx": next_idx,
                    "txn_id": txn_id,
                    "payer_id": str(payer["id"]),
                    "payer_vpa": payer_vpa,
                    "payee_id": str(payee["id"]),
                    "payee_vpa": payee_vpa,
                    "amount_paise": amount_paise,
                    "currency": CURRENCY,
                    "reference": reference,
                    "note": note,
                    "idempotency_key": idempotency_key,
                    "timestamp": timestamp,
                    "prev_hash": prev_hash,
                }
                block_hash = compute_block_hash(block)
                self._conn.execute(
                    """
                    INSERT INTO ledger_blocks (
                        idx, txn_id, payer_id, payer_vpa, payee_id, payee_vpa,
                        amount_paise, currency, reference, note, idempotency_key,
                        timestamp, prev_hash, block_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_idx,
                        txn_id,
                        block["payer_id"],
                        payer_vpa,
                        block["payee_id"],
                        payee_vpa,
                        amount_paise,
                        CURRENCY,
                        reference,
                        note,
                        idempotency_key,
                        timestamp,
                        prev_hash,
                        block_hash,
                    ),
                )

                if collect_id:
                    self._conn.execute(
                        "UPDATE collect_requests SET status = 'approved', txn_id = ? "
                        "WHERE collect_id = ? AND status = 'pending'",
                        (txn_id, collect_id),
                    )

                new_balance_row = self._conn.execute(
                    "SELECT balance_paise FROM accounts WHERE vpa = ?", (payer_vpa,)
                ).fetchone()
                new_balance_paise = int(new_balance_row["balance_paise"])

                response = {
                    "status": "success",
                    "code": "TRANSACTION_SUCCESS",
                    "message": "Transaction successful",
                    "txn_id": txn_id,
                    "block_index": next_idx,
                    "block_hash": block_hash,
                    "prev_hash": prev_hash,
                    "payer_vpa": payer_vpa,
                    "payee_vpa": payee_vpa,
                    "amount": format_paise(amount_paise),
                    "amount_paise": amount_paise,
                    "currency": CURRENCY,
                    "reference": reference,
                    "note": note,
                    "timestamp": timestamp,
                    "payer_balance": format_paise(new_balance_paise),
                    "payer_balance_paise": new_balance_paise,
                    "idempotent_replay": False,
                }
                self._conn.execute(
                    """
                    INSERT INTO idempotency_records (
                        key, request_fingerprint, response_json, http_status, created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        idempotency_key,
                        request_fingerprint,
                        canonical_json(response),
                        200,
                        time.time(),
                    ),
                )
                self._conn.execute("COMMIT;")
                return "success", response, 200
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def create_collect_request(
        self,
        *,
        collect_id: str,
        merchant_vpa: str,
        payer_vpa: str,
        amount_paise: int,
        note: str,
        expires_at: float,
        created_at: str,
    ) -> dict[str, Any]:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO collect_requests (
                    collect_id, merchant_vpa, payer_vpa, amount_paise,
                    note, status, expires_at, txn_id, created_at
                ) VALUES (?, ?, ?, ?, ?, 'pending', ?, NULL, ?)
                """,
                (collect_id, merchant_vpa, payer_vpa, amount_paise, note, expires_at, created_at),
            )
            return self.get_collect_request(collect_id)  # type: ignore[return-value]

    def get_collect_request(self, collect_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM collect_requests WHERE collect_id = ?", (collect_id,)
            ).fetchone()
            return dict(row) if row else None

    def update_collect_status(self, collect_id: str, status: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE collect_requests SET status = ? WHERE collect_id = ?",
                (status, collect_id),
            )

    def get_account_statement(self, vpa: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT idx, txn_id, payer_vpa, payee_vpa, amount_paise,
                       currency, reference, note, timestamp, block_hash
                FROM ledger_blocks
                WHERE payer_vpa = ? OR payee_vpa = ?
                ORDER BY idx DESC
                LIMIT ?
                """,
                (vpa, vpa, safe_limit),
            ).fetchall()
            items = []
            for row in rows:
                direction = "DEBIT" if row["payer_vpa"] == vpa else "CREDIT"
                counterparty = row["payee_vpa"] if direction == "DEBIT" else row["payer_vpa"]
                items.append(
                    {
                        "block_index": int(row["idx"]),
                        "txn_id": row["txn_id"],
                        "direction": direction,
                        "counterparty_vpa": counterparty,
                        "amount": format_paise(int(row["amount_paise"])),
                        "amount_paise": int(row["amount_paise"]),
                        "currency": row["currency"],
                        "reference": row["reference"],
                        "note": row["note"],
                        "timestamp": row["timestamp"],
                        "block_hash": row["block_hash"],
                    }
                )
            return items

    def get_recent_public_ledger(self, limit: int = 25) -> list[dict[str, Any]]:
        """Return privacy-safe masked public ledger entries for dashboard display."""
        safe_limit = max(1, min(int(limit), 200))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT idx, txn_id, payer_vpa, payee_vpa, amount_paise,
                       currency, reference, timestamp, prev_hash, block_hash
                FROM ledger_blocks
                ORDER BY idx DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
            return [
                {
                    "idx": int(row["idx"]),
                    "txn_id": row["txn_id"],
                    "payer_masked": mask_vpa(row["payer_vpa"]),
                    "payee_masked": mask_vpa(row["payee_vpa"]),
                    "amount": format_paise(int(row["amount_paise"])),
                    "amount_paise": int(row["amount_paise"]),
                    "currency": row["currency"],
                    "reference": row["reference"],
                    "timestamp": row["timestamp"],
                    "prev_hash": row["prev_hash"],
                    "block_hash": row["block_hash"],
                }
                for row in rows
            ]

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            role_counts = {
                row["role"]: int(row["cnt"])
                for row in self._conn.execute(
                    "SELECT role, COUNT(*) AS cnt FROM accounts GROUP BY role"
                ).fetchall()
            }
            ledger_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt, COALESCE(SUM(amount_paise), 0) AS vol FROM ledger_blocks"
            ).fetchone()
            pending_collects = int(
                self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM collect_requests WHERE status = 'pending'"
                ).fetchone()["cnt"]
            )
            return {
                "users_count": role_counts.get("user", 0),
                "merchants_count": role_counts.get("merchant", 0),
                "ledger_blocks": int(ledger_row["cnt"]),
                "total_volume_paise": int(ledger_row["vol"]),
                "total_volume": format_paise(int(ledger_row["vol"])),
                "pending_collects": pending_collects,
            }

    def verify_chain(self) -> dict[str, Any]:
        """Exhaustively verify contiguous indices, prev links, txn_id, and block hashes."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM ledger_blocks ORDER BY idx ASC"
            ).fetchall()

        expected_prev = GENESIS_HASH
        total_volume_paise = 0
        for expected_idx, row in enumerate(rows):
            block = dict(row)
            idx = int(block["idx"])
            if idx != expected_idx:
                return {
                    "valid": False,
                    "block_count": len(rows),
                    "total_volume_paise": total_volume_paise,
                    "total_volume": format_paise(total_volume_paise),
                    "failed_index": idx,
                    "error": f"Non-contiguous block index (expected {expected_idx}, got {idx})",
                }
            if int(block["amount_paise"]) <= 0:
                return {
                    "valid": False,
                    "block_count": len(rows),
                    "total_volume_paise": total_volume_paise,
                    "total_volume": format_paise(total_volume_paise),
                    "failed_index": idx,
                    "error": f"Invalid non-positive amount at block {idx}",
                }
            if block["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "block_count": len(rows),
                    "total_volume_paise": total_volume_paise,
                    "total_volume": format_paise(total_volume_paise),
                    "failed_index": idx,
                    "error": f"Broken prev_hash link at block {idx}",
                }
            expected_txn_id = compute_txn_id(
                idx=idx,
                payer_id=block["payer_id"],
                payer_vpa=block["payer_vpa"],
                payee_id=block["payee_id"],
                payee_vpa=block["payee_vpa"],
                amount_paise=int(block["amount_paise"]),
                currency=block["currency"],
                reference=block["reference"],
                note=block["note"],
                idempotency_key=block["idempotency_key"],
                timestamp=block["timestamp"],
                prev_hash=block["prev_hash"],
            )
            if block["txn_id"] != expected_txn_id:
                return {
                    "valid": False,
                    "block_count": len(rows),
                    "total_volume_paise": total_volume_paise,
                    "total_volume": format_paise(total_volume_paise),
                    "failed_index": idx,
                    "error": f"Tampered txn_id or payload at block {idx}",
                }
            expected_hash = compute_block_hash(block)
            if block["block_hash"] != expected_hash:
                return {
                    "valid": False,
                    "block_count": len(rows),
                    "total_volume_paise": total_volume_paise,
                    "total_volume": format_paise(total_volume_paise),
                    "failed_index": idx,
                    "error": f"Tampered block_hash at block {idx}",
                }
            expected_prev = expected_hash
            total_volume_paise += int(block["amount_paise"])

        return {
            "valid": True,
            "block_count": len(rows),
            "total_volume_paise": total_volume_paise,
            "total_volume": format_paise(total_volume_paise),
            "head_hash": expected_prev,
            "failed_index": None,
            "error": None,
        }

    def reconcile_balances(self) -> dict[str, Any]:
        """Verify double-entry conservation of money across all accounts and ledger entries."""
        with self._lock:
            accounts = self._conn.execute(
                "SELECT vpa, initial_balance_paise, balance_paise FROM accounts"
            ).fetchall()
            debits = {
                row["payer_vpa"]: int(row["total"])
                for row in self._conn.execute(
                    "SELECT payer_vpa, COALESCE(SUM(amount_paise), 0) AS total "
                    "FROM ledger_blocks GROUP BY payer_vpa"
                ).fetchall()
            }
            credits = {
                row["payee_vpa"]: int(row["total"])
                for row in self._conn.execute(
                    "SELECT payee_vpa, COALESCE(SUM(amount_paise), 0) AS total "
                    "FROM ledger_blocks GROUP BY payee_vpa"
                ).fetchall()
            }

        mismatches = []
        total_initial = 0
        total_current = 0
        for row in accounts:
            vpa = str(row["vpa"])
            initial = int(row["initial_balance_paise"])
            current = int(row["balance_paise"])
            expected = initial + credits.get(vpa, 0) - debits.get(vpa, 0)
            total_initial += initial
            total_current += current
            if current != expected:
                mismatches.append(
                    {
                        "vpa": mask_vpa(vpa),
                        "expected_paise": expected,
                        "actual_paise": current,
                    }
                )

        return {
            "balanced": len(mismatches) == 0 and total_initial == total_current,
            "total_initial_paise": total_initial,
            "total_current_paise": total_current,
            "total_initial": format_paise(total_initial),
            "total_current": format_paise(total_current),
            "mismatch_count": len(mismatches),
            "mismatches": mismatches,
        }
