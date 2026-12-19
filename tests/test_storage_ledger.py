"""Tests for SQLite persistence, double-entry conservation, concurrency, and tamper detection."""

import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from upi_sim.bank_service import BankService
from upi_sim.config import BankConfig
from upi_sim.security import generate_nonce, utc_now_iso


class StorageLedgerTests(unittest.TestCase):
    def _make_service(self, db_path: str) -> BankService:
        return BankService(BankConfig(db_path=db_path, kdf_profile="benchmark"))

    def test_persistence_and_double_entry_conservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "bank.db")
            svc = self._make_service(db)
            _, st = svc.register_user(
                {"name": "Alice", "handle": "alice", "mobile": "9876543210", "pin": "1234", "balance": "1000.00"}
            )
            self.assertEqual(st, 201)
            _, st = svc.register_merchant(
                {"name": "Shop", "handle": "shop", "password": "password123", "balance": "200.00"}
            )
            self.assertEqual(st, 201)

            tx, st = svc.process_transaction(
                {
                    "payer_vpa": "alice@upi",
                    "payee_vpa": "shop@upi",
                    "pin": "1234",
                    "amount": "250.75",
                    "nonce": generate_nonce(),
                    "idempotency_key": "idem-persist-1",
                    "timestamp": utc_now_iso(),
                }
            )
            self.assertEqual(st, 200, tx)
            svc.close()

            # Reopen DB from disk and verify balances + chain + reconciliation survived restart
            svc2 = self._make_service(db)
            alice_bal, _ = svc2.get_balance({"vpa": "alice@upi", "pin": "1234"})
            shop_bal, _ = svc2.get_balance({"vpa": "shop@upi", "password": "password123"})
            self.assertEqual(alice_bal["balance"], "749.25")
            self.assertEqual(shop_bal["balance"], "450.75")
            integrity, st = svc2.verify_integrity()
            self.assertEqual(st, 200)
            self.assertTrue(integrity["chain"]["valid"])
            self.assertTrue(integrity["reconciliation"]["balanced"])
            self.assertEqual(integrity["reconciliation"]["total_initial"], "1200.00")
            self.assertEqual(integrity["reconciliation"]["total_current"], "1200.00")
            svc2.close()

    def test_tamper_detection_catches_last_block_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "tamper.db")
            svc = self._make_service(db)
            svc.register_user({"name": "Alice", "handle": "alice", "mobile": "9876543210", "pin": "1234", "balance": "500.00"})
            svc.register_user({"name": "Bob", "handle": "bob", "mobile": "9876543211", "pin": "5678", "balance": "0.00"})
            svc.process_transaction(
                {
                    "payer_vpa": "alice@upi",
                    "payee_vpa": "bob@upi",
                    "pin": "1234",
                    "amount": "100.00",
                    "nonce": generate_nonce(),
                    "idempotency_key": "idem-tamper-1",
                    "timestamp": utc_now_iso(),
                }
            )
            svc.close()

            # Mutate the FINAL block amount directly in SQLite (legacy v1 verify_chain missed this!)
            conn = sqlite3.connect(db)
            conn.execute("UPDATE ledger_blocks SET amount_paise = 99999 WHERE idx = 0")
            conn.commit()
            conn.close()

            svc2 = self._make_service(db)
            integrity, st = svc2.verify_integrity()
            self.assertEqual(st, 409)
            self.assertFalse(integrity["valid"])
            self.assertFalse(integrity["chain"]["valid"])
            self.assertEqual(integrity["chain"]["failed_index"], 0)
            self.assertFalse(integrity["reconciliation"]["balanced"])
            svc2.close()

    def test_concurrent_debits_never_overdraw(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "race.db")
            svc = self._make_service(db)
            svc.register_user({"name": "Alice", "handle": "alice", "mobile": "9876543210", "pin": "1234", "balance": "100.00"})
            svc.register_user({"name": "Bob", "handle": "bob", "mobile": "9876543211", "pin": "5678", "balance": "0.00"})

            def _attempt(i: int) -> int:
                _, status = svc.process_transaction(
                    {
                        "payer_vpa": "alice@upi",
                        "payee_vpa": "bob@upi",
                        "pin": "1234",
                        "amount": "30.00",
                        "nonce": generate_nonce(),
                        "idempotency_key": f"race-key-{i}",
                        "timestamp": utc_now_iso(),
                    }
                )
                return status

            with ThreadPoolExecutor(max_workers=10) as pool:
                statuses = list(pool.map(_attempt, range(10)))

            # Exactly 3 x ₹30 = ₹90 should succeed out of ₹100; 7 must fail with 422
            self.assertEqual(statuses.count(200), 3)
            self.assertEqual(statuses.count(422), 7)
            alice_bal, _ = svc.get_balance({"vpa": "alice@upi", "pin": "1234"})
            bob_bal, _ = svc.get_balance({"vpa": "bob@upi", "pin": "5678"})
            self.assertEqual(alice_bal["balance"], "10.00")
            self.assertEqual(bob_bal["balance"], "90.00")
            integrity, st = svc.verify_integrity()
            self.assertEqual(st, 200)
            self.assertTrue(integrity["valid"])
            svc.close()


if __name__ == "__main__":
    unittest.main()
