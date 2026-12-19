"""Tests for exact INR/paise parsing and formatting."""

import unittest
from decimal import Decimal

from upi_sim.money import InvalidAmountError, format_inr, format_paise, parse_amount_to_paise


class MoneyTests(unittest.TestCase):
    def test_valid_amounts(self) -> None:
        self.assertEqual(parse_amount_to_paise("100"), 100_00)
        self.assertEqual(parse_amount_to_paise("12.34"), 12_34)
        self.assertEqual(parse_amount_to_paise(Decimal("0.10")), 10)
        self.assertEqual(parse_amount_to_paise(50), 50_00)
        self.assertEqual(parse_amount_to_paise("0.00", allow_zero=True), 0)
        self.assertEqual(parse_amount_to_paise("0.1") + parse_amount_to_paise("0.2"), 30)

    def test_rejects_invalid_amounts(self) -> None:
        bad_values = [
            "0",
            "0.00",
            "-10",
            "-0.01",
            "NaN",
            "Infinity",
            "-Infinity",
            "12.345",
            "1e3",
            "1_000",
            "",
            "abc",
            None,
            True,
            False,
            float("nan"),
            float("inf"),
        ]
        for val in bad_values:
            with self.subTest(value=val):
                with self.assertRaises(InvalidAmountError):
                    parse_amount_to_paise(val)

    def test_max_limit(self) -> None:
        with self.assertRaises(InvalidAmountError):
            parse_amount_to_paise("100.01", max_paise=100_00)
        self.assertEqual(parse_amount_to_paise("100.00", max_paise=100_00), 100_00)

    def test_formatting(self) -> None:
        self.assertEqual(format_paise(0), "0.00")
        self.assertEqual(format_paise(5), "0.05")
        self.assertEqual(format_paise(123456), "1234.56")
        self.assertEqual(format_inr(123456), "₹1234.56")


if __name__ == "__main__":
    unittest.main()
