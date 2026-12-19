"""Exact INR/paise monetary parsing and formatting utilities.

All balances and transaction amounts are stored internally as integer paise
(1 INR = 100 paise) to avoid binary floating-point rounding bugs.
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation

CURRENCY = "INR"
PAISE_PER_RUPEE = 100


class InvalidAmountError(ValueError):
    """Raised when an amount is malformed, non-finite, out of bounds, or overly precise."""


def parse_amount_to_paise(
    value: object,
    *,
    allow_zero: bool = False,
    max_paise: int | None = None,
) -> int:
    """Parse an INR amount (str, int, Decimal, or finite float) into exact integer paise."""
    if isinstance(value, bool) or value is None:
        raise InvalidAmountError("Amount must be a numeric value")

    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, (str, float)):
        raw = str(value).strip()
        if not raw:
            raise InvalidAmountError("Amount cannot be empty")
        if any(ch in raw for ch in ("_", "e", "E")):
            raise InvalidAmountError("Amount must be a plain decimal number")
        try:
            dec = Decimal(raw)
        except InvalidOperation as exc:
            raise InvalidAmountError(f"Invalid amount: {value!r}") from exc
    else:
        raise InvalidAmountError(f"Unsupported amount type: {type(value).__name__}")

    if not dec.is_finite():
        raise InvalidAmountError("Amount must be finite (NaN/Infinity rejected)")

    if allow_zero:
        if dec < 0:
            raise InvalidAmountError("Amount cannot be negative")
    else:
        if dec <= 0:
            raise InvalidAmountError("Amount must be greater than zero")

    quantized = dec.quantize(Decimal("0.01"))
    if dec != quantized:
        raise InvalidAmountError("Amount supports at most 2 decimal places (paise)")

    paise = int((quantized * PAISE_PER_RUPEE).to_integral_exact())
    if max_paise is not None and paise > max_paise:
        raise InvalidAmountError(
            f"Amount {format_inr(paise)} exceeds limit {format_inr(max_paise)}"
        )
    return paise


def format_paise(paise: int) -> str:
    """Format integer paise as a plain INR decimal string (e.g., ``12345 -> '123.45'``)."""
    sign = "-" if paise < 0 else ""
    abs_paise = abs(int(paise))
    rupees, rem = divmod(abs_paise, PAISE_PER_RUPEE)
    return f"{sign}{rupees}.{rem:02d}"


def format_inr(paise: int) -> str:
    """Format integer paise with the INR symbol (e.g., ``'₹123.45'``)."""
    return f"₹{format_paise(paise)}"
