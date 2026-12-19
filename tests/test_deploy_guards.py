"""Tests for public hosting guards: PORT env fallback, per-IP rate limiting, and max_accounts cap."""

import json
import os
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from upi_sim.config import BankConfig
from upi_sim.http_server import create_http_server


def _req(url: str, *, method: str = "GET", payload: dict | None = None, headers: dict | None = None) -> tuple[dict, int]:
    hdrs = dict(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8")), resp.status
    except urllib.error.HTTPError as exc:
        return json.loads(exc.read().decode("utf-8")), exc.code


class DeployGuardTests(unittest.TestCase):
    def test_port_env_fallback(self) -> None:
        with mock.patch.dict(os.environ, {"PORT": "8080"}, clear=False):
            os.environ.pop("UPI_PORT", None)
            cfg = BankConfig.from_env()
            self.assertEqual(cfg.port, 8080)
        with mock.patch.dict(os.environ, {"PORT": "8080", "UPI_PORT": "9090"}, clear=False):
            cfg = BankConfig.from_env()
            self.assertEqual(cfg.port, 9090)

    def test_rate_limiter_and_health_exemption(self) -> None:
        cfg = BankConfig(
            host="127.0.0.1",
            port=0,
            db_path=":memory:",
            kdf_profile="benchmark",
            rate_limit_per_minute=2,
            trust_proxy=True,
        )
        httpd, service = create_http_server(cfg)
        port = httpd.server_address[1]
        base = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            ext = {"X-Forwarded-For": "203.0.113.10"}
            _, s1 = _req(f"{base}/api/stats", headers=ext)
            _, s2 = _req(f"{base}/api/stats", headers=ext)
            body3, s3 = _req(f"{base}/api/stats", headers=ext)
            self.assertEqual((s1, s2, s3), (200, 200, 429))
            self.assertEqual(body3["code"], "RATE_LIMITED")

            # Different client IP still allowed
            _, s_other = _req(f"{base}/api/stats", headers={"X-Forwarded-For": "198.51.100.7"})
            self.assertEqual(s_other, 200)

            # /api/health and loopback requests without X-Forwarded-For are exempt
            _, s_health = _req(f"{base}/api/health", headers=ext)
            _, s_local = _req(f"{base}/api/stats")
            self.assertEqual((s_health, s_local), (200, 200))
        finally:
            httpd.shutdown()
            httpd.server_close()
            service.close()

    def test_max_accounts_cap(self) -> None:
        cfg = BankConfig(
            host="127.0.0.1",
            port=0,
            db_path=":memory:",
            kdf_profile="benchmark",
            max_accounts=1,
        )
        httpd, service = create_http_server(cfg)
        port = httpd.server_address[1]
        base = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            _, s1 = _req(
                f"{base}/api/register/user",
                method="POST",
                payload={"name": "One", "mobile": "9876543210", "pin": "1234", "balance": "10.00"},
            )
            body2, s2 = _req(
                f"{base}/api/register/user",
                method="POST",
                payload={"name": "Two", "mobile": "9876543211", "pin": "1234", "balance": "10.00"},
            )
            self.assertEqual(s1, 201)
            self.assertEqual(s2, 503)
            self.assertEqual(body2["code"], "ACCOUNT_LIMIT_REACHED")
        finally:
            httpd.shutdown()
            httpd.server_close()
            service.close()


if __name__ == "__main__":
    unittest.main()
