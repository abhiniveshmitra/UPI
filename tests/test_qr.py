"""Tests for standard upi://pay URI building, parsing, and signature tampering checks."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

from upi_sim.qr import (
    InvalidUpiUriError,
    build_upi_uri,
    format_qr_terminal,
    parse_upi_uri,
    save_qr_png,
    verify_upi_uri_signature,
)


class QrTests(unittest.TestCase):
    def test_signed_uri_roundtrip(self) -> None:
        secret = "server-secret-key"
        uri = build_upi_uri(
            payee_vpa="coffee@upi",
            payee_name="Coffee House",
            merchant_code="5814",
            amount_paise=250_50,
            transaction_ref="ORD123",
            note="Latte",
            signing_secret=secret,
        )
        valid, parsed, _ = verify_upi_uri_signature(uri, secret)
        self.assertTrue(valid)
        assert parsed is not None
        self.assertEqual(parsed.payee_vpa, "coffee@upi")
        self.assertEqual(parsed.payee_name, "Coffee House")
        self.assertEqual(parsed.amount_paise, 250_50)
        self.assertEqual(parsed.merchant_code, "5814")
        self.assertEqual(parsed.transaction_ref, "ORD123")

    def test_detects_tampering_and_duplicate_params(self) -> None:
        secret = "server-secret-key"
        uri = build_upi_uri(
            payee_vpa="coffee@upi",
            payee_name="Coffee House",
            amount_paise=100_00,
            signing_secret=secret,
        )
        tampered = uri.replace("am=100.00", "am=999.00")
        valid, _, reason = verify_upi_uri_signature(tampered, secret)
        self.assertFalse(valid)
        self.assertIn("Invalid QR signature", reason)

        with self.assertRaises(InvalidUpiUriError):
            parse_upi_uri(uri + "&pa=evil@upi")

        with self.assertRaises(InvalidUpiUriError):
            parse_upi_uri("https://evil.example/pay?pa=coffee@upi&pn=Coffee")

        unsigned = build_upi_uri(payee_vpa="coffee@upi", payee_name="Coffee House")
        valid_u, _, reason_u = verify_upi_uri_signature(unsigned, secret)
        self.assertFalse(valid_u)
        self.assertIn("unsigned", reason_u.lower())

    @unittest.skipUnless(importlib.util.find_spec("qrcode") is not None, "optional qrcode extra not installed")
    def test_png_and_ascii_qr_generation(self) -> None:
        uri = build_upi_uri(
            payee_vpa="coffee@upi",
            payee_name="Coffee House",
            amount_paise=125_00,
            signing_secret="secret-key",
        )
        ascii_qr = format_qr_terminal(uri)
        self.assertTrue("█" in ascii_qr or "##" in ascii_qr)
        self.assertIn("upi://pay?", ascii_qr)
        with tempfile.TemporaryDirectory() as tmp:
            saved = save_qr_png(uri, "../../Coffee Shop!!", output_dir=tmp)
            assert saved is not None
            self.assertTrue(saved.exists())
            self.assertEqual(saved.parent.resolve(), Path(tmp).resolve())
            self.assertGreater(saved.stat().st_size, 500)


if __name__ == "__main__":
    unittest.main()
