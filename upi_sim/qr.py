"""Standard NPCI-inspired ``upi://pay`` URI building, signing, verification, and QR rendering."""

from __future__ import annotations

import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse

from .money import CURRENCY, format_paise, parse_amount_to_paise
from .security import (
    SecurityValidationError,
    hmac_sign,
    hmac_verify,
    sanitize_filename,
    validate_mcc,
    validate_vpa,
)


class InvalidUpiUriError(ValueError):
    """Raised when a ``upi://pay`` URI is malformed or fails policy checks."""


@dataclass(frozen=True)
class ParsedUpiUri:
    """Validated fields extracted from a ``upi://pay`` QR/intent URI."""

    raw_uri: str
    payee_vpa: str
    payee_name: str
    currency: str
    amount_paise: int | None
    merchant_code: str | None
    transaction_ref: str | None
    note: str | None
    signature: str | None
    signed_params: dict[str, str]

    @property
    def has_signature(self) -> bool:
        return bool(self.signature)


def _canonical_param_string(params: Mapping[str, str]) -> str:
    """Build deterministic signing input from URI parameters excluding ``sig``."""
    filtered = sorted((k, v) for k, v in params.items() if k != "sig")
    return urlencode(filtered, doseq=False)


def sign_upi_params(params: Mapping[str, str], signing_secret: str) -> str:
    """Compute HMAC-SHA256 signature over canonical UPI URI parameters."""
    return hmac_sign(signing_secret, _canonical_param_string(params))


def build_upi_uri(
    *,
    payee_vpa: str,
    payee_name: str,
    signing_secret: str | None = None,
    amount_paise: int | None = None,
    merchant_code: str | None = None,
    transaction_ref: str | None = None,
    note: str | None = None,
    currency: str = CURRENCY,
) -> str:
    """Construct a standards-inspired ``upi://pay?...`` URI (optionally HMAC-signed)."""
    vpa = validate_vpa(payee_vpa)
    if currency != CURRENCY:
        raise InvalidUpiUriError(f"Only {CURRENCY} currency is supported")
    clean_name = payee_name.strip()
    if not clean_name:
        raise InvalidUpiUriError("Payee name cannot be empty")

    params: dict[str, str] = {
        "pa": vpa,
        "pn": clean_name,
        "cu": currency,
    }
    if amount_paise is not None:
        if amount_paise <= 0:
            raise InvalidUpiUriError("Dynamic QR amount must be positive")
        params["am"] = format_paise(amount_paise)
    if merchant_code:
        params["mc"] = validate_mcc(merchant_code)
    if transaction_ref:
        params["tr"] = transaction_ref.strip()
    if note:
        params["tn"] = note.strip()[:120]

    ordered = sorted(params.items())
    if signing_secret is not None:
        sig = sign_upi_params(params, signing_secret)
        ordered.append(("sig", sig))

    return f"upi://pay?{urlencode(ordered)}"


def parse_upi_uri(uri: str) -> ParsedUpiUri:
    """Parse and validate a ``upi://pay?...`` URI, rejecting duplicate parameters."""
    if not isinstance(uri, str) or not uri.strip():
        raise InvalidUpiUriError("UPI URI cannot be empty")
    raw = uri.strip()
    parsed = urlparse(raw)
    if parsed.scheme.lower() != "upi" or parsed.netloc.lower() != "pay":
        raise InvalidUpiUriError("URI must start with 'upi://pay?'")
    if parsed.path not in {"", "/"} or parsed.fragment:
        raise InvalidUpiUriError("UPI URI must not contain extra path segments or fragments")

    pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True)
    params: dict[str, str] = {}
    for key, value in pairs:
        if key in params:
            raise InvalidUpiUriError(f"Duplicate query parameter '{key}' is not allowed")
        params[key] = value

    if "pa" not in params or "pn" not in params:
        raise InvalidUpiUriError("UPI URI must include 'pa' (VPA) and 'pn' (payee name)")

    try:
        payee_vpa = validate_vpa(params["pa"])
    except SecurityValidationError as exc:
        raise InvalidUpiUriError(str(exc)) from exc

    payee_name = params["pn"].strip()
    if not payee_name:
        raise InvalidUpiUriError("Payee name ('pn') cannot be empty")

    currency = params.get("cu", CURRENCY).upper()
    if currency != CURRENCY:
        raise InvalidUpiUriError(f"Unsupported currency '{currency}' (expected {CURRENCY})")

    amount_paise: int | None = None
    if "am" in params and params["am"] != "":
        try:
            amount_paise = parse_amount_to_paise(params["am"])
        except ValueError as exc:
            raise InvalidUpiUriError(f"Invalid QR amount: {exc}") from exc

    merchant_code: str | None = None
    if "mc" in params and params["mc"] != "":
        try:
            merchant_code = validate_mcc(params["mc"])
        except SecurityValidationError as exc:
            raise InvalidUpiUriError(str(exc)) from exc

    signed_params = {k: v for k, v in params.items() if k != "sig"}
    return ParsedUpiUri(
        raw_uri=raw,
        payee_vpa=payee_vpa,
        payee_name=payee_name,
        currency=currency,
        amount_paise=amount_paise,
        merchant_code=merchant_code,
        transaction_ref=params.get("tr") or None,
        note=params.get("tn") or None,
        signature=params.get("sig") or None,
        signed_params=signed_params,
    )


def verify_upi_uri_signature(uri: str, signing_secret: str) -> tuple[bool, ParsedUpiUri | None, str]:
    """Verify the HMAC-SHA256 signature on a signed ``upi://pay`` URI."""
    try:
        parsed = parse_upi_uri(uri)
    except InvalidUpiUriError as exc:
        return False, None, str(exc)
    if not parsed.signature:
        return False, parsed, "QR URI is unsigned (missing 'sig' parameter)"
    payload = _canonical_param_string(parsed.signed_params)
    if not hmac_verify(signing_secret, payload, parsed.signature):
        return False, parsed, "Invalid QR signature — possible tampering detected"
    return True, parsed, "Signature valid"


def save_qr_png(uri: str, merchant_name: str, output_dir: str | Path = "qr_codes") -> Path | None:
    """Save a scannable QR PNG if ``qrcode`` (with Pillow) is installed.

    Returns the output path, or ``None`` if optional ``qrcode`` is not installed.
    """
    try:
        import qrcode  # type: ignore[import-not-found]
    except ImportError:
        return None

    out_dir = Path(output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_stem = sanitize_filename(merchant_name)
    target = (out_dir / f"{safe_stem}_qr.png").resolve()
    if target.parent != out_dir:
        raise ValueError("Resolved QR filename escaped output directory")

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=4,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    img.save(target)
    return target


def format_qr_terminal(uri: str) -> str:
    """Render a scannable ASCII QR code if ``qrcode`` is installed, else a clean URI box."""
    try:
        import qrcode  # type: ignore[import-not-found]

        qr = qrcode.QRCode(border=2, error_correction=qrcode.constants.ERROR_CORRECT_L)
        qr.add_data(uri)
        qr.make(fit=True)
        matrix = qr.get_matrix()
        enc = getattr(sys.stdout, "encoding", None) or "utf-8"
        try:
            "█▀▄".encode(enc)
            use_unicode = True
        except (LookupError, UnicodeEncodeError):
            use_unicode = False

        lines = []
        if use_unicode:
            # Pair rows with Unicode half-blocks for compact terminal rendering
            for r in range(0, len(matrix), 2):
                top = matrix[r]
                bot = matrix[r + 1] if r + 1 < len(matrix) else [False] * len(top)
                row_chars = []
                for t, b in zip(top, bot, strict=True):
                    if t and b:
                        row_chars.append("█")
                    elif t and not b:
                        row_chars.append("▀")
                    elif not t and b:
                        row_chars.append("▄")
                    else:
                        row_chars.append(" ")
                lines.append("".join(row_chars))
        else:
            for row in matrix:
                lines.append("".join("##" if cell else "  " for cell in row))
        return "\n".join(lines) + f"\n\nURI: {uri}"
    except ImportError:
        border = "─" * min(max(len(uri) + 4, 48), 96)
        return (
            f"┌{border}┐\n"
            f"│ Signed UPI Payment URI (install '.[qr]' for PNG/ASCII QR)  │\n"
            f"└{border}┘\n"
            f"{uri}"
        )
