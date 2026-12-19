"""Configuration and KDF profiles for the UPI simulation bank server."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class ScryptParams:
    """Parameters for ``hashlib.scrypt``."""

    n: int
    r: int
    p: int
    dklen: int
    maxmem: int
    label: str


KDF_PROFILES: dict[str, ScryptParams] = {
    "standard": ScryptParams(
        n=16384,
        r=8,
        p=1,
        dklen=32,
        maxmem=64 * 1024 * 1024,
        label="scrypt (N=16384, r=8, p=1, 16 MiB RAM)",
    ),
    "high": ScryptParams(
        n=32768,
        r=8,
        p=1,
        dklen=32,
        maxmem=128 * 1024 * 1024,
        label="scrypt (N=32768, r=8, p=1, 32 MiB RAM)",
    ),
    "benchmark": ScryptParams(
        n=1024,
        r=8,
        p=1,
        dklen=32,
        maxmem=16 * 1024 * 1024,
        label="scrypt benchmark profile (N=1024, r=8, p=1 — testing only)",
    ),
}


def get_kdf_params(profile: str) -> ScryptParams:
    """Return scrypt parameters for the requested profile name."""
    key = profile.strip().lower()
    if key not in KDF_PROFILES:
        valid = ", ".join(sorted(KDF_PROFILES))
        raise ValueError(f"Unknown KDF profile '{profile}'. Expected one of: {valid}")
    return KDF_PROFILES[key]


@dataclass(frozen=True)
class BankConfig:
    """Runtime configuration for the Bank Server."""

    host: str = "127.0.0.1"
    port: int = 5000
    db_path: str = "data/upi_bank.db"
    kdf_profile: str = "standard"
    upi_handle: str = "upi"
    max_txn_paise: int = 100_000_00  # INR 1,00,000.00
    max_pin_attempts: int = 5
    pin_lockout_seconds: int = 900
    max_clock_skew_seconds: int = 300
    nonce_ttl_seconds: int = 600
    collect_ttl_seconds: int = 300
    max_request_bytes: int = 65_536
    allow_external_webhooks: bool = False
    webhook_timeout_seconds: float = 2.0
    tls_cert: str | None = None
    tls_key: str | None = None
    server_secret: str | None = None
    rate_limit_per_minute: int = 0  # 0 disables global IP cap (useful for local load tests)
    trust_proxy: bool = False
    max_accounts: int = 0  # 0 disables total account cap
    enable_prober: bool = False
    probe_interval_seconds: float = 30.0
    probe_alert_webhook: str | None = None
    probe_alert_threshold: int = 3
    probe_slo_target_pct: float = 99.5

    def __post_init__(self) -> None:
        get_kdf_params(self.kdf_profile)
        if not (1 <= self.port <= 65535) and self.port != 0:
            raise ValueError(f"Invalid port: {self.port}")
        if self.max_txn_paise <= 0:
            raise ValueError("max_txn_paise must be positive")
        if self.max_pin_attempts <= 0:
            raise ValueError("max_pin_attempts must be positive")
        if bool(self.tls_cert) != bool(self.tls_key):
            raise ValueError("Both tls_cert and tls_key must be provided together")
        if self.probe_interval_seconds < 1.0:
            raise ValueError("probe_interval_seconds must be >= 1.0")
        if self.rate_limit_per_minute < 0:
            raise ValueError("rate_limit_per_minute must be >= 0")
        if self.max_accounts < 0:
            raise ValueError("max_accounts must be >= 0")
        if self.probe_alert_threshold < 1:
            raise ValueError("probe_alert_threshold must be >= 1")
        if not (0.0 < self.probe_slo_target_pct <= 100.0):
            raise ValueError("probe_slo_target_pct must be between 0 and 100")

    @property
    def kdf_params(self) -> ScryptParams:
        return get_kdf_params(self.kdf_profile)

    @property
    def scheme(self) -> str:
        return "https" if self.tls_cert and self.tls_key else "http"

    @property
    def base_url(self) -> str:
        display_host = "127.0.0.1" if self.host == "0.0.0.0" else self.host
        return f"{self.scheme}://{display_host}:{self.port}"

    @classmethod
    def from_env(cls) -> BankConfig:
        """Build configuration from optional ``UPI_*`` environment variables."""
        return cls(
            host=os.getenv("UPI_HOST", cls.host),
            port=int(os.getenv("UPI_PORT") or os.getenv("PORT") or str(cls.port)),
            db_path=os.getenv("UPI_DB_PATH", cls.db_path),
            kdf_profile=os.getenv("UPI_KDF_PROFILE", cls.kdf_profile),
            upi_handle=os.getenv("UPI_HANDLE", cls.upi_handle),
            max_txn_paise=int(os.getenv("UPI_MAX_TXN_PAISE", str(cls.max_txn_paise))),
            max_pin_attempts=int(os.getenv("UPI_MAX_PIN_ATTEMPTS", str(cls.max_pin_attempts))),
            pin_lockout_seconds=int(
                os.getenv("UPI_PIN_LOCKOUT_SECONDS", str(cls.pin_lockout_seconds))
            ),
            max_clock_skew_seconds=int(
                os.getenv("UPI_MAX_CLOCK_SKEW_SECONDS", str(cls.max_clock_skew_seconds))
            ),
            nonce_ttl_seconds=int(
                os.getenv("UPI_NONCE_TTL_SECONDS", str(cls.nonce_ttl_seconds))
            ),
            allow_external_webhooks=os.getenv("UPI_ALLOW_EXTERNAL_WEBHOOKS", "").lower()
            in {"1", "true", "yes"},
            tls_cert=os.getenv("UPI_TLS_CERT") or None,
            tls_key=os.getenv("UPI_TLS_KEY") or None,
            server_secret=os.getenv("UPI_SERVER_SECRET") or None,
            rate_limit_per_minute=int(
                os.getenv("UPI_RATE_LIMIT_PER_MINUTE", str(cls.rate_limit_per_minute))
            ),
            trust_proxy=os.getenv("UPI_TRUST_PROXY", "").lower() in {"1", "true", "yes"},
            max_accounts=int(os.getenv("UPI_MAX_ACCOUNTS", str(cls.max_accounts))),
            enable_prober=os.getenv("UPI_ENABLE_PROBER", "").lower() in {"1", "true", "yes"},
            probe_interval_seconds=float(
                os.getenv("UPI_PROBE_INTERVAL_SECONDS", str(cls.probe_interval_seconds))
            ),
            probe_alert_webhook=os.getenv("UPI_PROBE_ALERT_WEBHOOK") or None,
            probe_alert_threshold=int(
                os.getenv("UPI_PROBE_ALERT_THRESHOLD", str(cls.probe_alert_threshold))
            ),
            probe_slo_target_pct=float(
                os.getenv("UPI_PROBE_SLO_TARGET_PCT", str(cls.probe_slo_target_pct))
            ),
        )
