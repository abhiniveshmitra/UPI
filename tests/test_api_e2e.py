"""End-to-end HTTP tests covering QR signing, webhook isolation, replay defense, lockout, and dashboard."""

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from upi_sim.config import BankConfig
from upi_sim.http_server import create_http_server
from upi_sim.merchant_pos import MerchantWebhookHandler, MerchantWebhookServer
from upi_sim.security import generate_nonce, utc_now_iso


def _http_req(url: str, *, method: str = "GET", payload: dict[str, Any] | None = None) -> tuple[Any, int, dict[str, str]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            if "application/json" in hdrs.get("content-type", ""):
                return json.loads(raw), resp.status, hdrs
            return raw, resp.status, hdrs
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        if "application/json" in hdrs.get("content-type", ""):
            return json.loads(raw), exc.code, hdrs
        return raw, exc.code, hdrs


class ApiE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        db_path = str(Path(self._tmp.name) / "e2e.db")
        cfg = BankConfig(
            host="127.0.0.1",
            port=0,
            db_path=db_path,
            kdf_profile="benchmark",
            max_pin_attempts=3,
            pin_lockout_seconds=60,
        )
        self.httpd, self.service = create_http_server(cfg)
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.service.close()
        self._tmp.cleanup()

    def test_full_signed_qr_webhook_replay_idempotency_and_lockout_flow(self) -> None:
        # 1. Dashboard & health
        html, st, hdrs = _http_req(f"{self.base_url}/")
        self.assertEqual(st, 200)
        self.assertIn("UPI Simulation Bank", html)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")

        health, st, _ = _http_req(f"{self.base_url}/api/health")
        self.assertEqual(st, 200)
        self.assertEqual(health["status"], "ok")

        # 2. Spin up Merchant POS webhook listener on ephemeral port
        pos = MerchantWebhookServer(
            ("127.0.0.1", 0),
            MerchantWebhookHandler,
            merchant_vpa="chai@upi",
            webhook_secret="placeholder",
        )
        pos_port = pos.server_address[1]
        pos_thread = threading.Thread(target=pos.serve_forever, daemon=True)
        pos_thread.start()
        try:
            merc, st, _ = _http_req(
                f"{self.base_url}/api/register/merchant",
                method="POST",
                payload={
                    "name": "Chai Corner",
                    "handle": "chai",
                    "password": "merchant-password-1",
                    "balance": "10.00",
                    "mcc": "5814",
                    "callback_url": f"http://127.0.0.1:{pos_port}/notify",
                },
            )
            self.assertEqual(st, 201, merc)
            pos.webhook_secret = merc["webhook_secret"]
            static_qr = merc["signed_upi_uri"]

            # 3. Register User
            user, st, _ = _http_req(
                f"{self.base_url}/api/register/user",
                method="POST",
                payload={
                    "name": "Priya",
                    "handle": "priya",
                    "mobile": "9988776655",
                    "pin": "2468",
                    "balance": "500.00",
                },
            )
            self.assertEqual(st, 201, user)

            # 4. Tampered QR URI must be rejected
            tampered_qr = static_qr.replace("pa=chai%40upi", "pa=evil%40upi")
            resp, st, _ = _http_req(
                f"{self.base_url}/api/transactions",
                method="POST",
                payload={
                    "payer_vpa": "priya@upi",
                    "upi_uri": tampered_qr,
                    "amount": "50.00",
                    "pin": "2468",
                    "nonce": generate_nonce(),
                    "idempotency_key": "tampered-qr-1",
                    "timestamp": utc_now_iso(),
                },
            )
            self.assertEqual(st, 403, resp)

            # 5. Valid signed QR payment succeeds, credits merchant, sends HMAC webhook WITHOUT PIN
            fixed_nonce = generate_nonce()
            tx_payload = {
                "payer_vpa": "priya@upi",
                "upi_uri": static_qr,
                "amount": "75.25",
                "pin": "2468",
                "note": "Masala chai",
                "nonce": fixed_nonce,
                "idempotency_key": "chai-order-001",
                "timestamp": utc_now_iso(),
            }
            tx, st, _ = _http_req(f"{self.base_url}/api/transactions", method="POST", payload=tx_payload)
            self.assertEqual(st, 200, tx)
            self.assertEqual(tx["payer_balance"], "424.75")

            # Wait briefly for async webhook thread
            deadline = time.time() + 3.0
            while not pos.received_events and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(pos.received_events), 1)
            event = pos.received_events[0]
            self.assertEqual(event["amount"], "75.25")
            self.assertNotIn("pin", event)
            self.assertNotIn("2468", json.dumps(event))

            # 6. Exact nonce replay must be rejected (409)
            replay, st, _ = _http_req(f"{self.base_url}/api/transactions", method="POST", payload=tx_payload)
            self.assertEqual(st, 409, replay)
            self.assertEqual(replay["code"], "REPLAY_DETECTED")

            # 7. Idempotent retry with fresh nonce returns cached receipt (NO double debit!)
            retry_payload = dict(tx_payload, nonce=generate_nonce())
            retried, st, _ = _http_req(f"{self.base_url}/api/transactions", method="POST", payload=retry_payload)
            self.assertEqual(st, 200, retried)
            self.assertTrue(retried["idempotent_replay"])
            self.assertEqual(retried["txn_id"], tx["txn_id"])

            # 8. Idempotency key reused with DIFFERENT amount returns 409 conflict
            conflict_payload = dict(tx_payload, nonce=generate_nonce(), amount="99.00")
            conflict, st, _ = _http_req(f"{self.base_url}/api/transactions", method="POST", payload=conflict_payload)
            self.assertEqual(st, 409, conflict)
            self.assertEqual(conflict["code"], "IDEMPOTENCY_CONFLICT")

            # 9. Verify merchant received exact credit & public ledger masks VPAs
            merc_bal, st, _ = _http_req(
                f"{self.base_url}/api/accounts/balance",
                method="POST",
                payload={"vpa": "chai@upi", "password": "merchant-password-1"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(merc_bal["balance"], "85.25")

            ledger, st, _ = _http_req(f"{self.base_url}/api/ledger?limit=5")
            self.assertEqual(st, 200)
            self.assertEqual(ledger["blocks"][0]["payer_masked"], "pr***@upi")
            self.assertNotIn("priya@upi", json.dumps(ledger))

            # 10. Collect request create & approve
            col, st, _ = _http_req(
                f"{self.base_url}/api/collect",
                method="POST",
                payload={
                    "merchant_vpa": "chai@upi",
                    "password": "merchant-password-1",
                    "payer_vpa": "priya@upi",
                    "amount": "24.75",
                    "note": "Samosa",
                },
            )
            self.assertEqual(st, 201, col)
            approved, st, _ = _http_req(
                f"{self.base_url}/api/collect/{col['collect_id']}/approve",
                method="POST",
                payload={"payer_vpa": "priya@upi", "pin": "2468"},
            )
            self.assertEqual(st, 200, approved)
            self.assertEqual(approved["payer_balance"], "400.00")

            # 11. PIN lockout after 3 wrong attempts (even correct PIN blocked during lockout)
            for expected_status in (401, 401, 423):
                _, st, _ = _http_req(
                    f"{self.base_url}/api/accounts/balance",
                    method="POST",
                    payload={"vpa": "priya@upi", "pin": "9999"},
                )
                self.assertEqual(st, expected_status)
            locked, st, _ = _http_req(
                f"{self.base_url}/api/accounts/balance",
                method="POST",
                payload={"vpa": "priya@upi", "pin": "2468"},
            )
            self.assertEqual(st, 423, locked)

            # 12. Integrity verification endpoint passes
            integrity, st, _ = _http_req(f"{self.base_url}/api/ledger/verify", method="POST", payload={})
            self.assertEqual(st, 200, integrity)
            self.assertTrue(integrity["valid"])
            self.assertEqual(integrity["chain"]["block_count"], 2)
            self.assertEqual(integrity["reconciliation"]["total_current"], "510.00")
        finally:
            pos.shutdown()
            pos.server_close()


if __name__ == "__main__":
    unittest.main()
