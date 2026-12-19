"""Tests for scrypt hashing, HMAC, replay window, input validation, and SSRF guard."""

import time
import unittest

from upi_sim.config import get_kdf_params
from upi_sim.security import (
    SecurityValidationError,
    hash_secret,
    hmac_sign,
    hmac_verify,
    mask_vpa,
    sanitize_filename,
    validate_mobile,
    validate_password,
    validate_pin,
    validate_timestamp_freshness,
    validate_vpa,
    validate_webhook_url,
    verify_secret,
)


class SecurityTests(unittest.TestCase):
    def test_scrypt_hash_and_verify(self) -> None:
        params = get_kdf_params("benchmark")
        h1 = hash_secret("4321", params)
        h2 = hash_secret("4321", params)
        self.assertNotEqual(h1, h2)  # random salt per hash
        self.assertTrue(h1.startswith("scrypt$"))
        self.assertTrue(verify_secret("4321", h1))
        self.assertFalse(verify_secret("0000", h1))
        self.assertFalse(verify_secret("4321", "not-a-valid-hash"))

    def test_hmac_sign_and_verify(self) -> None:
        sig = hmac_sign("top-secret", "payload=1")
        self.assertTrue(hmac_verify("top-secret", "payload=1", sig))
        self.assertFalse(hmac_verify("wrong-secret", "payload=1", sig))
        self.assertFalse(hmac_verify("top-secret", "payload=2", sig))

    def test_timestamp_freshness(self) -> None:
        now = time.time()
        ok, _ = validate_timestamp_freshness(now, 300, now=now)
        self.assertTrue(ok)
        ok_old, _ = validate_timestamp_freshness(now - 301, 300, now=now)
        self.assertFalse(ok_old)
        ok_future, _ = validate_timestamp_freshness(now + 301, 300, now=now)
        self.assertFalse(ok_future)
        ok_naive, _ = validate_timestamp_freshness("2026-01-01T12:00:00", 300, now=now)
        self.assertFalse(ok_naive)

    def test_validators(self) -> None:
        self.assertEqual(validate_pin("1234"), "1234")
        self.assertEqual(validate_pin("123456"), "123456")
        for bad in ("123", "12345", "abcd", ""):
            with self.assertRaises(SecurityValidationError):
                validate_pin(bad)

        self.assertEqual(validate_mobile("+91 98765-43210"), "9876543210")
        with self.assertRaises(SecurityValidationError):
            validate_mobile("12345")

        self.assertEqual(validate_vpa("Alice.Doe@UPI"), "alice.doe@upi")
        for bad_vpa in ("no-at-sign", "a@upi", "bad space@upi", "@upi"):
            with self.assertRaises(SecurityValidationError):
                validate_vpa(bad_vpa)

        with self.assertRaises(SecurityValidationError):
            validate_password("short")
        self.assertEqual(validate_password("strongpass1"), "strongpass1")

    def test_sanitization_and_ssrf_guard(self) -> None:
        self.assertNotIn("..", sanitize_filename("../../etc/passwd"))
        self.assertNotIn("/", sanitize_filename("../../etc/passwd"))
        self.assertEqual(mask_vpa("alice@upi"), "al***@upi")

        self.assertEqual(
            validate_webhook_url("http://127.0.0.1:6001/notify"),
            "http://127.0.0.1:6001/notify",
        )
        with self.assertRaises(SecurityValidationError):
            validate_webhook_url("http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(SecurityValidationError):
            validate_webhook_url("file:///etc/passwd")
        self.assertEqual(
            validate_webhook_url("https://merchant.example/webhook", allow_external=True),
            "https://merchant.example/webhook",
        )


if __name__ == "__main__":
    unittest.main()
