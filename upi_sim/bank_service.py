"""Core UPI bank domain service: accounts, auth, atomic payments, collect, and webhooks."""

from __future__ import annotations

import logging
import threading
import time
import urllib.error
import urllib.request
from typing import Any

from .config import BankConfig
from .money import CURRENCY, format_paise, parse_amount_to_paise
from .qr import InvalidUpiUriError, build_upi_uri, verify_upi_uri_signature
from .security import (
    SecurityValidationError,
    canonical_json,
    generate_hex_secret,
    generate_id,
    generate_nonce,
    hash_secret,
    hmac_sign,
    sha256_hex,
    slugify_handle,
    utc_now_iso,
    validate_mcc,
    validate_mobile,
    validate_password,
    validate_pin,
    validate_timestamp_freshness,
    validate_vpa,
    validate_webhook_url,
    verify_secret,
)
from .storage import BankStorage, DuplicateAccountError

logger = logging.getLogger("upi_sim.bank")


class BankService:
    """Thread-safe business logic layer backing both REST API and in-process benchmarks."""

    def __init__(self, config: BankConfig | None = None) -> None:
        self.config = config or BankConfig()
        self.storage = BankStorage(self.config.db_path)
        self.server_secret = self.storage.get_or_create_server_secret(self.config.server_secret)
        self._kdf_params = self.config.kdf_params
        if self.config.kdf_profile == "benchmark":
            logger.warning(
                "Running with KDF profile 'benchmark' (%s). Do NOT use outside load testing.",
                self._kdf_params.label,
            )

    def close(self) -> None:
        self.storage.close()

    def _error(self, message: str, status: int = 400, code: str = "BAD_REQUEST") -> tuple[dict[str, Any], int]:
        return {"status": "fail", "code": code, "message": message}, status

    def _resolve_new_vpa(self, name: str, requested_handle: str | None) -> str:
        local = slugify_handle(requested_handle if requested_handle else name)
        candidate = f"{local}@{self.config.upi_handle}"
        if "@" in (requested_handle or ""):
            candidate = validate_vpa(requested_handle)
        else:
            candidate = validate_vpa(candidate)
        return candidate

    def health(self) -> tuple[dict[str, Any], int]:
        return (
            {
                "status": "ok",
                "service": "upi-bank-simulator",
                "version": "2.0.0",
                "currency": CURRENCY,
                "kdf_profile": self.config.kdf_profile,
                "kdf_description": self._kdf_params.label,
                "tls_enabled": bool(self.config.tls_cert and self.config.tls_key),
                "upi_handle": self.config.upi_handle,
                "timestamp": utc_now_iso(),
            },
            200,
        )

    def register_user(self, data: dict[str, Any]) -> tuple[dict[str, Any], int]:
        if (
            self.config.max_accounts > 0
            and self.storage.count_accounts() >= self.config.max_accounts
        ):
            return self._error(
                "Account limit reached for this public demo instance",
                503,
                "ACCOUNT_LIMIT_REACHED",
            )
        try:
            name = str(data.get("name", "")).strip()
            if len(name) < 2 or len(name) > 80:
                raise SecurityValidationError("Name must be between 2 and 80 characters")
            mobile = validate_mobile(data.get("mobile"))
            pin = validate_pin(data.get("pin"))
            initial_paise = parse_amount_to_paise(
                data.get("balance", "0"), allow_zero=True, max_paise=10_000_000_00
            )
            requested_vpa = data.get("vpa") or data.get("handle")
            if requested_vpa:
                vpa = self._resolve_new_vpa(name, str(requested_vpa))
            else:
                vpa = validate_vpa(f"{slugify_handle(name)}.{mobile[-4:]}@{self.config.upi_handle}")
        except (SecurityValidationError, ValueError) as exc:
            return self._error(str(exc), 400, "VALIDATION_ERROR")

        # Hash outside DB lock so concurrent registrations scale across CPU cores
        secret_hash = hash_secret(pin, self._kdf_params)
        uid = generate_id("USR")
        created_at = utc_now_iso()
        try:
            self.storage.create_account(
                account_id=uid,
                role="user",
                vpa=vpa,
                name=name,
                mobile=mobile,
                mcc="0000",
                secret_hash=secret_hash,
                webhook_secret=None,
                callback_url=None,
                initial_balance_paise=initial_paise,
                created_at=created_at,
            )
        except DuplicateAccountError as exc:
            return self._error(str(exc), 409, "DUPLICATE_ACCOUNT")

        return (
            {
                "status": "success",
                "code": "USER_REGISTERED",
                "uid": uid,
                "vpa": vpa,
                "name": name,
                "balance": format_paise(initial_paise),
                "balance_paise": initial_paise,
                "currency": CURRENCY,
                "created_at": created_at,
            },
            201,
        )

    def register_merchant(self, data: dict[str, Any]) -> tuple[dict[str, Any], int]:
        if (
            self.config.max_accounts > 0
            and self.storage.count_accounts() >= self.config.max_accounts
        ):
            return self._error(
                "Account limit reached for this public demo instance",
                503,
                "ACCOUNT_LIMIT_REACHED",
            )
        try:
            name = str(data.get("name", "")).strip()
            if len(name) < 2 or len(name) > 80:
                raise SecurityValidationError("Merchant name must be between 2 and 80 characters")
            password = validate_password(data.get("password"))
            initial_paise = parse_amount_to_paise(
                data.get("balance", "0"), allow_zero=True, max_paise=100_000_000_00
            )
            mcc = validate_mcc(str(data.get("mcc", "5411")))
            requested_vpa = data.get("vpa") or data.get("handle")
            vpa = self._resolve_new_vpa(name, str(requested_vpa) if requested_vpa else None)
            callback_raw = data.get("callback_url")
            callback_url = (
                validate_webhook_url(
                    callback_raw, allow_external=self.config.allow_external_webhooks
                )
                if callback_raw
                else None
            )
        except (SecurityValidationError, ValueError) as exc:
            return self._error(str(exc), 400, "VALIDATION_ERROR")

        secret_hash = hash_secret(password, self._kdf_params)
        mid = generate_id("MRC")
        webhook_secret = generate_hex_secret(32)
        created_at = utc_now_iso()
        try:
            self.storage.create_account(
                account_id=mid,
                role="merchant",
                vpa=vpa,
                name=name,
                mobile=None,
                mcc=mcc,
                secret_hash=secret_hash,
                webhook_secret=webhook_secret,
                callback_url=callback_url,
                initial_balance_paise=initial_paise,
                created_at=created_at,
            )
        except DuplicateAccountError as exc:
            return self._error(str(exc), 409, "DUPLICATE_ACCOUNT")

        qr_uri = build_upi_uri(
            payee_vpa=vpa,
            payee_name=name,
            merchant_code=mcc,
            signing_secret=self.server_secret,
            transaction_ref=generate_id("QR", 6),
        )
        return (
            {
                "status": "success",
                "code": "MERCHANT_REGISTERED",
                "mid": mid,
                "vpa": vpa,
                "name": name,
                "mcc": mcc,
                "balance": format_paise(initial_paise),
                "balance_paise": initial_paise,
                "currency": CURRENCY,
                "webhook_secret": webhook_secret,
                "callback_url": callback_url,
                "signed_upi_uri": qr_uri,
                "created_at": created_at,
            },
            201,
        )

    def _authenticate(
        self,
        vpa: str,
        secret: object,
        *,
        expected_role: str | None = None,
    ) -> tuple[dict[str, Any] | None, tuple[dict[str, Any], int] | None]:
        account = self.storage.get_account_by_vpa(vpa)
        if not account:
            return None, self._error("Account not found", 404, "ACCOUNT_NOT_FOUND")
        if expected_role and account["role"] != expected_role:
            return None, self._error(
                f"Account must be a {expected_role}", 403, "INVALID_ACCOUNT_ROLE"
            )
        now = time.time()
        locked_until = float(account["locked_until"])
        if locked_until > now:
            retry_in = int(locked_until - now) + 1
            return None, self._error(
                f"Account temporarily locked due to failed attempts (retry in {retry_in}s)",
                423,
                "ACCOUNT_LOCKED",
            )
        if not isinstance(secret, str) or not verify_secret(secret, str(account["secret_hash"])):
            attempts, new_lock = self.storage.record_failed_auth(
                vpa,
                max_attempts=self.config.max_pin_attempts,
                lockout_seconds=self.config.pin_lockout_seconds,
                now=now,
            )
            if new_lock > now:
                return None, self._error(
                    f"Wrong credentials — account locked for {self.config.pin_lockout_seconds}s",
                    423,
                    "ACCOUNT_LOCKED",
                )
            remaining = max(0, self.config.max_pin_attempts - attempts)
            return None, self._error(
                f"Wrong PIN/password ({remaining} attempts remaining)",
                401,
                "INVALID_CREDENTIALS",
            )
        if int(account["failed_pin_attempts"]) > 0 or locked_until > 0:
            self.storage.reset_failed_auth(vpa)
        return account, None

    def create_signed_qr(self, data: dict[str, Any]) -> tuple[dict[str, Any], int]:
        try:
            vpa = validate_vpa(data.get("vpa"))
            amount_raw = data.get("amount")
            amount_paise = (
                parse_amount_to_paise(amount_raw, max_paise=self.config.max_txn_paise)
                if amount_raw not in (None, "")
                else None
            )
            note = str(data.get("note", "")).strip()[:120] or None
            ref = str(data.get("reference", "")).strip()[:48] or generate_id("QR", 6)
        except (SecurityValidationError, ValueError) as exc:
            return self._error(str(exc), 400, "VALIDATION_ERROR")

        account, err = self._authenticate(vpa, data.get("password"), expected_role="merchant")
        if err or not account:
            return err  # type: ignore[return-value]

        uri = build_upi_uri(
            payee_vpa=vpa,
            payee_name=str(account["name"]),
            merchant_code=str(account["mcc"]),
            amount_paise=amount_paise,
            transaction_ref=ref,
            note=note,
            signing_secret=self.server_secret,
        )
        return (
            {
                "status": "success",
                "vpa": vpa,
                "signed_upi_uri": uri,
                "amount": format_paise(amount_paise) if amount_paise is not None else None,
                "reference": ref,
            },
            200,
        )

    def verify_qr(self, data: dict[str, Any]) -> tuple[dict[str, Any], int]:
        uri = str(data.get("upi_uri", "")).strip()
        valid, parsed, reason = verify_upi_uri_signature(uri, self.server_secret)
        if not parsed:
            return self._error(reason, 400, "INVALID_QR_URI")
        merchant = self.storage.get_account_by_vpa(parsed.payee_vpa)
        return (
            {
                "status": "success",
                "signature_valid": valid,
                "reason": reason,
                "payee_exists": merchant is not None,
                "payee_vpa": parsed.payee_vpa,
                "payee_name": parsed.payee_name,
                "currency": parsed.currency,
                "amount": format_paise(parsed.amount_paise) if parsed.amount_paise else None,
                "amount_paise": parsed.amount_paise,
                "merchant_code": parsed.merchant_code,
                "reference": parsed.transaction_ref,
                "note": parsed.note,
            },
            200,
        )

    def _deliver_webhook(
        self,
        callback_url: str,
        webhook_secret: str,
        payload: dict[str, Any],
    ) -> None:
        """Send HMAC-signed payment confirmation to merchant POS (never includes PIN/balance)."""
        body = canonical_json(payload).encode("utf-8")
        signature = hmac_sign(webhook_secret, body)
        req = urllib.request.Request(
            callback_url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-UPI-Signature": signature,
                "X-UPI-Event": "payment.succeeded",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.config.webhook_timeout_seconds) as resp:
                resp.read(1024)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            logger.debug("Merchant webhook failed (%s): %s", callback_url, exc)

    def _notify_payee_if_configured(
        self,
        payee_vpa: str,
        receipt: dict[str, Any],
        *,
        sync: bool = False,
    ) -> str:
        payee = self.storage.get_account_by_vpa(payee_vpa)
        if not payee or not payee.get("callback_url") or not payee.get("webhook_secret"):
            return "none"
        event_payload = {
            "event": "payment.succeeded",
            "txn_id": receipt["txn_id"],
            "block_index": receipt["block_index"],
            "payer_vpa": receipt["payer_vpa"],
            "payee_vpa": receipt["payee_vpa"],
            "amount": receipt["amount"],
            "amount_paise": receipt["amount_paise"],
            "currency": receipt["currency"],
            "reference": receipt["reference"],
            "note": receipt["note"],
            "timestamp": receipt["timestamp"],
        }
        callback_url = str(payee["callback_url"])
        webhook_secret = str(payee["webhook_secret"])
        if sync:
            self._deliver_webhook(callback_url, webhook_secret, event_payload)
            return "sent"
        threading.Thread(
            target=self._deliver_webhook,
            args=(callback_url, webhook_secret, event_payload),
            daemon=True,
        ).start()
        return "queued"

    def process_transaction(
        self,
        data: dict[str, Any],
        *,
        sync_webhook: bool = False,
        collect_id: str | None = None,
    ) -> tuple[dict[str, Any], int]:
        # 1. Validate envelope fields & optional signed UPI URI
        upi_uri_raw = data.get("upi_uri")
        reference = str(data.get("reference", "")).strip()[:64]
        note = str(data.get("note", "")).strip()[:120]
        amount_input = data.get("amount")
        payee_vpa_input = data.get("payee_vpa")

        if upi_uri_raw:
            require_sig = bool(data.get("require_qr_signature", True))
            valid_sig, parsed, reason = verify_upi_uri_signature(
                str(upi_uri_raw), self.server_secret
            )
            if not parsed:
                return self._error(reason, 400, "INVALID_QR_URI")
            if require_sig and not valid_sig:
                return self._error(reason, 403, "INVALID_QR_SIGNATURE")
            payee_vpa_input = parsed.payee_vpa
            if parsed.amount_paise is not None:
                # Dynamic QR locks the amount so a tampered client request cannot alter it
                if amount_input not in (None, ""):
                    try:
                        supplied_paise = parse_amount_to_paise(
                            amount_input, max_paise=self.config.max_txn_paise
                        )
                    except ValueError as exc:
                        return self._error(str(exc), 400, "INVALID_AMOUNT")
                    if supplied_paise != parsed.amount_paise:
                        return self._error(
                            "Amount does not match signed dynamic QR amount",
                            400,
                            "QR_AMOUNT_MISMATCH",
                        )
                amount_input = format_paise(parsed.amount_paise)
            if not reference and parsed.transaction_ref:
                reference = parsed.transaction_ref
            if not note and parsed.note:
                note = parsed.note

        try:
            payer_vpa = validate_vpa(data.get("payer_vpa"))
            payee_vpa = validate_vpa(payee_vpa_input)
            amount_paise = parse_amount_to_paise(
                amount_input, max_paise=self.config.max_txn_paise
            )
        except (SecurityValidationError, InvalidUpiUriError, ValueError) as exc:
            return self._error(str(exc), 400, "VALIDATION_ERROR")

        if payer_vpa == payee_vpa:
            return self._error("Cannot transfer to the same account", 400, "SELF_TRANSFER")

        # 2. Enforce timestamp freshness (replay defense)
        timestamp_raw = data.get("timestamp")
        if timestamp_raw is None:
            return self._error("Missing 'timestamp' for replay protection", 400, "MISSING_TIMESTAMP")
        fresh, ts_reason = validate_timestamp_freshness(
            timestamp_raw, self.config.max_clock_skew_seconds
        )
        if not fresh:
            return self._error(ts_reason, 400, "STALE_TIMESTAMP")

        # 3. Validate nonce & idempotency key presence
        nonce = str(data.get("nonce", "")).strip()
        if len(nonce) < 12 or len(nonce) > 128:
            return self._error(
                "Missing or invalid 'nonce' (12-128 chars required)", 400, "INVALID_NONCE"
            )
        idempotency_key = str(data.get("idempotency_key", "")).strip()
        if len(idempotency_key) < 8 or len(idempotency_key) > 128:
            return self._error(
                "Missing or invalid 'idempotency_key' (8-128 chars required)",
                400,
                "INVALID_IDEMPOTENCY_KEY",
            )

        # 4. Authenticate payer FIRST (never leak cached idempotent receipts without valid PIN)
        _, auth_err = self._authenticate(payer_vpa, data.get("pin"), expected_role="user")
        if auth_err:
            return auth_err

        # 5. Claim nonce atomically (blocks exact packet replays)
        if not self.storage.claim_nonce(nonce, self.config.nonce_ttl_seconds):
            return self._error(
                "Nonce already used — replay attack rejected", 409, "REPLAY_DETECTED"
            )

        # 6. Execute atomic ACID transfer + hash-linked block append
        request_fingerprint = sha256_hex(
            canonical_json(
                {
                    "payer_vpa": payer_vpa,
                    "payee_vpa": payee_vpa,
                    "amount_paise": amount_paise,
                    "reference": reference,
                    "note": note,
                }
            )
        )
        txn_ts = utc_now_iso()
        outcome, payload, http_status = self.storage.execute_transfer(
            payer_vpa=payer_vpa,
            payee_vpa=payee_vpa,
            amount_paise=amount_paise,
            reference=reference or generate_id("REF", 6),
            note=note,
            idempotency_key=idempotency_key,
            request_fingerprint=request_fingerprint,
            timestamp=txn_ts,
            collect_id=collect_id,
        )

        # 7. Notify merchant POS webhook only on fresh success (not retries/failures)
        if outcome == "success":
            payload["webhook_status"] = self._notify_payee_if_configured(
                payee_vpa, payload, sync=sync_webhook
            )

        return payload, http_status

    def get_balance(self, data: dict[str, Any]) -> tuple[dict[str, Any], int]:
        try:
            vpa = validate_vpa(data.get("vpa"))
        except SecurityValidationError as exc:
            return self._error(str(exc), 400, "VALIDATION_ERROR")
        secret = data.get("pin") if "pin" in data else data.get("password")
        account, err = self._authenticate(vpa, secret)
        if err or not account:
            return err  # type: ignore[return-value]
        bal = int(account["balance_paise"])
        return (
            {
                "status": "success",
                "vpa": vpa,
                "role": account["role"],
                "name": account["name"],
                "balance": format_paise(bal),
                "balance_paise": bal,
                "currency": CURRENCY,
            },
            200,
        )

    def get_statement(self, data: dict[str, Any]) -> tuple[dict[str, Any], int]:
        try:
            vpa = validate_vpa(data.get("vpa"))
            limit = int(data.get("limit", 25))
        except (SecurityValidationError, ValueError) as exc:
            return self._error(str(exc), 400, "VALIDATION_ERROR")
        secret = data.get("pin") if "pin" in data else data.get("password")
        account, err = self._authenticate(vpa, secret)
        if err or not account:
            return err  # type: ignore[return-value]
        entries = self.storage.get_account_statement(vpa, limit=limit)
        return (
            {
                "status": "success",
                "vpa": vpa,
                "balance": format_paise(int(account["balance_paise"])),
                "currency": CURRENCY,
                "entries": entries,
            },
            200,
        )

    def create_collect_request(self, data: dict[str, Any]) -> tuple[dict[str, Any], int]:
        try:
            merchant_vpa = validate_vpa(data.get("merchant_vpa"))
            payer_vpa = validate_vpa(data.get("payer_vpa"))
            amount_paise = parse_amount_to_paise(
                data.get("amount"), max_paise=self.config.max_txn_paise
            )
            note = str(data.get("note", "")).strip()[:120]
        except (SecurityValidationError, ValueError) as exc:
            return self._error(str(exc), 400, "VALIDATION_ERROR")

        if merchant_vpa == payer_vpa:
            return self._error("Merchant and payer cannot be identical", 400, "SELF_TRANSFER")

        _, err = self._authenticate(merchant_vpa, data.get("password"), expected_role="merchant")
        if err:
            return err
        if not self.storage.get_account_by_vpa(payer_vpa):
            return self._error("Payer VPA not found", 404, "ACCOUNT_NOT_FOUND")

        collect_id = generate_id("COL", 8)
        expires_at = time.time() + self.config.collect_ttl_seconds
        self.storage.create_collect_request(
            collect_id=collect_id,
            merchant_vpa=merchant_vpa,
            payer_vpa=payer_vpa,
            amount_paise=amount_paise,
            note=note,
            expires_at=expires_at,
            created_at=utc_now_iso(),
        )
        return (
            {
                "status": "success",
                "collect_id": collect_id,
                "merchant_vpa": merchant_vpa,
                "payer_vpa": payer_vpa,
                "amount": format_paise(amount_paise),
                "amount_paise": amount_paise,
                "currency": CURRENCY,
                "note": note,
                "expires_at": expires_at,
            },
            201,
        )

    def approve_collect_request(
        self, collect_id: str, data: dict[str, Any], *, sync_webhook: bool = False
    ) -> tuple[dict[str, Any], int]:
        req = self.storage.get_collect_request(collect_id)
        if not req:
            return self._error("Collect request not found", 404, "NOT_FOUND")
        if req["status"] != "pending":
            return self._error(f"Collect request is already {req['status']}", 409, "INVALID_STATE")
        if time.time() > float(req["expires_at"]):
            self.storage.update_collect_status(collect_id, "expired")
            return self._error("Collect request has expired", 410, "EXPIRED")

        payer_vpa = str(req["payer_vpa"])
        if data.get("payer_vpa"):
            try:
                supplied_payer = validate_vpa(data["payer_vpa"])
            except SecurityValidationError as exc:
                return self._error(str(exc), 400, "VALIDATION_ERROR")
            if supplied_payer != payer_vpa:
                return self._error("Collect request belongs to a different payer", 403, "FORBIDDEN")

        tx_payload = {
            "payer_vpa": payer_vpa,
            "payee_vpa": str(req["merchant_vpa"]),
            "amount": format_paise(int(req["amount_paise"])),
            "pin": data.get("pin"),
            "reference": collect_id,
            "note": str(req["note"]),
            "nonce": data.get("nonce") or generate_nonce(),
            "idempotency_key": data.get("idempotency_key") or f"collect:{collect_id}",
            "timestamp": data.get("timestamp") or utc_now_iso(),
        }
        return self.process_transaction(tx_payload, sync_webhook=sync_webhook, collect_id=collect_id)

    def public_ledger(self, limit: int = 25) -> tuple[dict[str, Any], int]:
        return (
            {
                "status": "success",
                "blocks": self.storage.get_recent_public_ledger(limit=limit),
                "stats": self.storage.get_stats(),
                "kdf_profile": self.config.kdf_profile,
            },
            200,
        )

    def verify_integrity(self) -> tuple[dict[str, Any], int]:
        chain = self.storage.verify_chain()
        reconciliation = self.storage.reconcile_balances()
        all_ok = bool(chain["valid"] and reconciliation["balanced"])
        return (
            {
                "status": "verified" if all_ok else "tampered",
                "valid": all_ok,
                "chain": chain,
                "reconciliation": reconciliation,
                "checked_at": utc_now_iso(),
            },
            200 if all_ok else 409,
        )
