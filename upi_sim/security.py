"""Security helpers: scrypt hashing, HMAC signing, replay protection, and validation."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import ssl
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from .config import ScryptParams

_PIN_RE = re.compile(r"^\d{4}$|^\d{6}$")
_MCC_RE = re.compile(r"^\d{4}$")
_VPA_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}@[a-z0-9][a-z0-9]{1,31}$")
_MOBILE_CLEAN_RE = re.compile(r"[\s\-()]+")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9._-]+")
_SAFE_FILE_RE = re.compile(r"[^A-Za-z0-9._-]+")


class SecurityValidationError(ValueError):
    """Raised when security-sensitive input fails validation."""


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format ending with ``Z``."""
    return utc_now().isoformat(timespec="microseconds").replace("+00:00", "Z")


def canonical_json(obj: Any) -> str:
    """Serialize data deterministically for hashing and HMAC signatures."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str | bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def generate_token(nbytes: int = 32) -> str:
    """Return a URL-safe cryptographically random token."""
    return secrets.token_urlsafe(nbytes)


def generate_hex_secret(nbytes: int = 32) -> str:
    """Return a hexadecimal cryptographically random secret."""
    return secrets.token_hex(nbytes)


def generate_id(prefix: str, nbytes: int = 8) -> str:
    """Return a short random prefixed identifier (e.g., ``USR_<16hex>``)."""
    return f"{prefix}_{secrets.token_hex(nbytes).upper()}"


def generate_nonce() -> str:
    """Return a cryptographically random request nonce."""
    return secrets.token_hex(16)


def hash_secret(secret: str, params: ScryptParams) -> str:
    """Hash a PIN or password using salted ``hashlib.scrypt``."""
    if not isinstance(secret, str) or not secret:
        raise SecurityValidationError("Secret cannot be empty")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        secret.encode("utf-8"),
        salt=salt,
        n=params.n,
        r=params.r,
        p=params.p,
        dklen=params.dklen,
        maxmem=params.maxmem,
    )
    return f"scrypt$n={params.n}$r={params.r}$p={params.p}${salt.hex()}${derived.hex()}"


def verify_secret(secret: str, encoded: str) -> bool:
    """Verify a PIN or password against an encoded scrypt hash in constant time."""
    if not isinstance(secret, str) or not isinstance(encoded, str):
        return False
    parts = encoded.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1].removeprefix("n="))
        r = int(parts[2].removeprefix("r="))
        p = int(parts[3].removeprefix("p="))
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
        if n <= 1 or r <= 0 or p <= 0 or not salt or not expected:
            return False
        # Compute safe maxmem bound (OpenSSL requires > 128 * n * r + overhead)
        maxmem = max(16 * 1024 * 1024, 128 * n * r * 2)
        if maxmem > 256 * 1024 * 1024:
            return False
        derived = hashlib.scrypt(
            secret.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
            maxmem=maxmem,
        )
    except (ValueError, OverflowError):
        return False
    return hmac.compare_digest(derived, expected)


def hmac_sign(secret: str, payload: str | bytes) -> str:
    """Compute hex-encoded HMAC-SHA256 signature."""
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def hmac_verify(secret: str, payload: str | bytes, signature: str) -> bool:
    """Verify hex-encoded HMAC-SHA256 signature in constant time."""
    if not isinstance(signature, str) or not signature:
        return False
    expected = hmac_sign(secret, payload)
    return hmac.compare_digest(expected, signature.strip().lower())


def parse_timestamp(ts: str | int | float) -> float:
    """Parse a Unix timestamp (seconds) or timezone-aware ISO-8601 string into epoch seconds."""
    if isinstance(ts, bool):
        raise SecurityValidationError("Invalid timestamp")
    if isinstance(ts, (int, float)):
        val = float(ts)
        if not (0 < val < 1e11):
            raise SecurityValidationError("Timestamp out of valid range")
        return val
    if isinstance(ts, str):
        raw = ts.strip()
        if not raw:
            raise SecurityValidationError("Timestamp cannot be empty")
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise SecurityValidationError(f"Invalid ISO-8601 timestamp: {ts!r}") from exc
        if dt.tzinfo is None:
            raise SecurityValidationError("Timestamp must include timezone (e.g. trailing 'Z')")
        return dt.timestamp()
    raise SecurityValidationError(f"Unsupported timestamp type: {type(ts).__name__}")


def validate_timestamp_freshness(
    ts: str | int | float,
    max_skew_seconds: int,
    *,
    now: float | None = None,
) -> tuple[bool, str]:
    """Check whether ``ts`` falls within ``±max_skew_seconds`` of current UTC time."""
    try:
        ts_epoch = parse_timestamp(ts)
    except SecurityValidationError as exc:
        return False, str(exc)
    current = utc_now().timestamp() if now is None else now
    skew = abs(current - ts_epoch)
    if skew > max_skew_seconds:
        return (
            False,
            f"Timestamp outside allowed replay window ({skew:.1f}s > {max_skew_seconds}s)",
        )
    return True, "ok"


def validate_pin(pin: object) -> str:
    """Validate a UPI MPIN (4 or 6 ASCII digits)."""
    if not isinstance(pin, str) or not _PIN_RE.fullmatch(pin):
        raise SecurityValidationError("PIN must be exactly 4 or 6 digits")
    return pin


def validate_password(password: object, min_len: int = 8) -> str:
    """Validate a merchant account password."""
    if not isinstance(password, str) or len(password) < min_len:
        raise SecurityValidationError(f"Password must be at least {min_len} characters")
    if len(password) > 128:
        raise SecurityValidationError("Password exceeds maximum length of 128 characters")
    return password


def validate_mobile(mobile: object) -> str:
    """Normalize and validate an Indian 10-digit mobile number (with optional +91 prefix)."""
    if not isinstance(mobile, str):
        raise SecurityValidationError("Mobile number must be a string")
    cleaned = _MOBILE_CLEAN_RE.sub("", mobile.strip())
    if cleaned.startswith("+91"):
        cleaned = cleaned[3:]
    elif cleaned.startswith("91") and len(cleaned) == 12:
        cleaned = cleaned[2:]
    if len(cleaned) != 10 or not cleaned.isdigit():
        raise SecurityValidationError("Mobile number must be 10 digits (optional +91 prefix)")
    return cleaned


def validate_vpa(vpa: object) -> str:
    """Normalize and validate a Virtual Payment Address (e.g., ``alice@upi``)."""
    if not isinstance(vpa, str):
        raise SecurityValidationError("VPA must be a string")
    normalized = vpa.strip().lower()
    if not _VPA_RE.fullmatch(normalized):
        raise SecurityValidationError(
            "Invalid VPA format (expected e.g. 'name@upi', alphanumeric/._- only)"
        )
    return normalized


def validate_mcc(mcc: object) -> str:
    """Validate a 4-digit Merchant Category Code (default ``0000`` for P2P)."""
    if not isinstance(mcc, str) or not _MCC_RE.fullmatch(mcc.strip()):
        raise SecurityValidationError("Merchant category code (mcc) must be 4 digits")
    return mcc.strip()


def slugify_handle(name: str, fallback: str = "acct") -> str:
    """Convert a display name into a VPA-safe local handle."""
    lowered = name.strip().lower()
    slug = _NON_ALNUM_RE.sub("", lowered.replace(" ", "")).strip("._-")
    if len(slug) < 2:
        return f"{fallback}{secrets.token_hex(2)}"
    return slug[:40]


def sanitize_filename(name: str, fallback: str = "merchant") -> str:
    """Strip path separators and unsafe characters to prevent path traversal."""
    cleaned = _SAFE_FILE_RE.sub("_", name.strip()).strip("._-")
    return (cleaned[:64] if cleaned else fallback)


def mask_vpa(vpa: str) -> str:
    """Mask the local portion of a VPA for privacy-safe public ledger views."""
    if "@" not in vpa:
        return "***"
    local, domain = vpa.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "***"
    else:
        masked_local = local[:2] + "***"
    return f"{masked_local}@{domain}"


def is_loopback_host(host: str) -> bool:
    """Return True if ``host`` resolves statically to localhost or a loopback IP."""
    lowered = host.strip().lower()
    if lowered == "localhost":
        return True
    try:
        return ipaddress.ip_address(lowered).is_loopback
    except ValueError:
        return False


def validate_webhook_url(url: object, *, allow_external: bool = False) -> str:
    """Validate merchant callback URL with SSRF protection (loopback-only by default)."""
    if not isinstance(url, str) or not url.strip():
        raise SecurityValidationError("Callback URL must be a non-empty string")
    raw = url.strip()
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"}:
        raise SecurityValidationError("Callback URL must use http or https scheme")
    if not parsed.hostname:
        raise SecurityValidationError("Callback URL must include a valid hostname")
    if parsed.username or parsed.password:
        raise SecurityValidationError("Callback URL must not include embedded credentials")
    if parsed.fragment:
        raise SecurityValidationError("Callback URL must not include a URL fragment")
    if not allow_external and not is_loopback_host(parsed.hostname):
        raise SecurityValidationError(
            "External webhook hosts are disabled (pass --allow-external-webhooks to enable)"
        )
    return raw


def build_ssl_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    """Create a hardened TLS 1.2+ server SSLContext."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return ctx
