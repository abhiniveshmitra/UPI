"""Hardened stdlib HTTP/REST JSON server for the UPI simulation bank + live dashboard."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import ssl
import sys
import threading
import time
from collections import deque
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from .bank_service import BankService
from .config import KDF_PROFILES, BankConfig
from .dashboard import DASHBOARD_HTML
from .prober import EmbeddedProberController, format_prometheus_metrics
from .security import build_ssl_context, is_loopback_host

logger = logging.getLogger("upi_sim.http")


class SlidingWindowRateLimiter:
    """Thread-safe per-IP sliding 60-second request limiter."""

    def __init__(self, max_per_minute: int) -> None:
        self.max_per_minute = max(0, int(max_per_minute))
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def allow(self, client_ip: str) -> bool:
        if self.max_per_minute <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            dq = self._hits.setdefault(client_ip, deque())
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.max_per_minute:
                return False
            dq.append(now)
            # Opportunistically drop empty stale keys if map grows
            if len(self._hits) > 2048:
                stale = [k for k, v in self._hits.items() if not v or v[-1] < cutoff]
                for k in stale:
                    del self._hits[k]
            return True


class _UpiThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 512

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        service: BankService,
        prober: EmbeddedProberController | None = None,
    ) -> None:
        self.service = service
        self.prober = prober
        self.rate_limiter = SlidingWindowRateLimiter(service.config.rate_limit_per_minute)
        super().__init__(server_address, handler_cls)


class UpiRequestHandler(BaseHTTPRequestHandler):
    """REST JSON handler with strict payload size bounds and security headers."""

    protocol_version = "HTTP/1.1"
    timeout = 15

    @property
    def service(self) -> BankService:
        return self.server.service  # type: ignore[attr-defined]

    @property
    def prober(self) -> EmbeddedProberController | None:
        return self.server.prober  # type: ignore[attr-defined]

    @property
    def rate_limiter(self) -> SlidingWindowRateLimiter:
        return self.server.rate_limiter  # type: ignore[attr-defined]

    def _client_ip(self) -> str:
        if self.service.config.trust_proxy:
            fwd = self.headers.get("X-Forwarded-For", "").strip()
            if fwd:
                return fwd.split(",")[0].strip()
        return str(self.client_address[0])

    def _check_rate_limit(self, path: str) -> bool:
        if self.rate_limiter.max_per_minute <= 0:
            return True
        if path in {"/api/health", "/metrics"}:
            return True
        # Never throttle internal loopback canary probers when running on a public bind
        if (
            self.service.config.host == "0.0.0.0"
            and not self.service.config.trust_proxy
            and is_loopback_host(str(self.client_address[0]))
        ):
            return True
        if (
            self.service.config.trust_proxy
            and not self.headers.get("X-Forwarded-For")
            and is_loopback_host(str(self.client_address[0]))
        ):
            return True
        if not self.rate_limiter.allow(self._client_ip()):
            self._send_json(
                {
                    "status": "fail",
                    "code": "RATE_LIMITED",
                    "message": "Too many requests; please slow down and retry shortly.",
                },
                429,
            )
            return False
        return True

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("%s - %s", self.client_address[0], format % args)

    def _apply_security_headers(self, *, is_html: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if is_html:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
            )

    def _should_keep_alive(self) -> bool:
        conn_hdr = self.headers.get("Connection", "").lower()
        if conn_hdr == "close":
            return False
        if self.request_version == "HTTP/1.0" and conn_hdr != "keep-alive":
            return False
        return True

    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        keep_alive = self._should_keep_alive()
        self.close_connection = not keep_alive
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._apply_security_headers()
        self.send_header("Connection", "keep-alive" if keep_alive else "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html: str, status: int = 200) -> None:
        body = html.encode("utf-8")
        keep_alive = self._should_keep_alive()
        self.close_connection = not keep_alive
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._apply_security_headers(is_html=True)
        self.send_header("Connection", "keep-alive" if keep_alive else "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text: str, content_type: str, status: int = 200) -> None:
        body = text.encode("utf-8")
        keep_alive = self._should_keep_alive()
        self.close_connection = not keep_alive
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._apply_security_headers()
        self.send_header("Connection", "keep-alive" if keep_alive else "close")
        self.end_headers()
        self.wfile.write(body)

    def _get_probe_status(self, recent_limit: int = 30) -> dict[str, Any]:
        if self.prober is not None:
            return self.prober.get_status(recent_limit=recent_limit)
        summary = self.service.storage.get_probe_summary(recent_limit=recent_limit)
        return {
            "status": "success",
            "enabled": False,
            "interval_seconds": self.service.config.probe_interval_seconds,
            "slo_target_pct": self.service.config.probe_slo_target_pct,
            "slo_status": "IDLE" if not summary["probes"] else "HISTORICAL",
            **summary,
        }

    def _read_json_body(self) -> tuple[dict[str, Any] | None, tuple[dict[str, Any], int] | None]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return {}, None
        try:
            length = int(raw_len)
        except ValueError:
            return None, ({"status": "fail", "message": "Invalid Content-Length header"}, 400)
        if length < 0:
            return None, ({"status": "fail", "message": "Negative Content-Length header"}, 400)
        if length > self.service.config.max_request_bytes:
            return None, ({"status": "fail", "message": "Request payload too large"}, 413)
        if length == 0:
            return {}, None
        raw = self.rfile.read(length)
        if len(raw) != length:
            return None, ({"status": "fail", "message": "Incomplete request body"}, 400)
        try:
            parsed = json.loads(raw.decode("utf-8"), parse_float=Decimal)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, ({"status": "fail", "message": "Malformed JSON request body"}, 400)
        if not isinstance(parsed, dict):
            return None, ({"status": "fail", "message": "JSON root must be an object"}, 400)
        return parsed, None

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._check_rate_limit(path):
            return
        if path in {"/", "/dashboard"}:
            self._send_html(DASHBOARD_HTML)
            return
        if path == "/api/health":
            payload, status = self.service.health()
            self._send_json(payload, status)
            return
        if path == "/api/stats":
            self._send_json({"status": "success", "stats": self.service.storage.get_stats()})
            return
        if path == "/api/ledger":
            qs = parse_qs(parsed.query)
            try:
                limit = int(qs.get("limit", ["25"])[0])
            except ValueError:
                self._send_json({"status": "fail", "message": "Invalid limit parameter"}, 400)
                return
            payload, status = self.service.public_ledger(limit=limit)
            self._send_json(payload, status)
            return
        if path == "/api/probes/status":
            qs = parse_qs(parsed.query)
            try:
                limit = int(qs.get("limit", ["30"])[0])
            except ValueError:
                self._send_json({"status": "fail", "message": "Invalid limit parameter"}, 400)
                return
            self._send_json(self._get_probe_status(recent_limit=limit))
            return
        if path == "/metrics":
            stats = self.service.storage.get_stats()
            integrity, _ = self.service.verify_integrity()
            probe_status = self._get_probe_status(recent_limit=1)
            body = format_prometheus_metrics(
                stats=stats,
                integrity=integrity,
                probe_status=probe_status,
            )
            self._send_text(body, "text/plain; version=0.0.4; charset=utf-8")
            return
        self._send_json({"status": "fail", "message": f"Unknown route: {path}"}, 404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._check_rate_limit(path):
            return
        data, err = self._read_json_body()
        if err:
            self._send_json(err[0], err[1])
            return
        assert data is not None

        try:
            if path == "/api/register/user":
                payload, status = self.service.register_user(data)
            elif path == "/api/register/merchant":
                payload, status = self.service.register_merchant(data)
            elif path == "/api/transactions":
                payload, status = self.service.process_transaction(data)
            elif path == "/api/qr/create":
                payload, status = self.service.create_signed_qr(data)
            elif path == "/api/qr/verify":
                payload, status = self.service.verify_qr(data)
            elif path == "/api/accounts/balance":
                payload, status = self.service.get_balance(data)
            elif path == "/api/accounts/statement":
                payload, status = self.service.get_statement(data)
            elif path == "/api/collect":
                payload, status = self.service.create_collect_request(data)
            elif path.startswith("/api/collect/") and path.endswith("/approve"):
                collect_id = path.removeprefix("/api/collect/").removesuffix("/approve").strip("/")
                if not collect_id or "/" in collect_id:
                    payload, status = {"status": "fail", "message": "Invalid collect request ID"}, 400
                else:
                    payload, status = self.service.approve_collect_request(collect_id, data)
            elif path == "/api/ledger/verify":
                payload, status = self.service.verify_integrity()
            elif path == "/api/probes/run":
                if self.prober is None:
                    payload, status = (
                        {
                            "status": "fail",
                            "code": "PROBER_DISABLED",
                            "message": "Start server with --enable-prober to trigger synthetic probes",
                        },
                        404,
                    )
                else:
                    payload, status = self.prober.trigger_now()
            else:
                payload, status = {"status": "fail", "message": f"Unknown route: {path}"}, 404
        except Exception as exc:
            logger.exception("Unhandled error handling %s", path)
            payload, status = {"status": "error", "message": f"Internal server error: {type(exc).__name__}"}, 500

        self._send_json(payload, status)


def create_http_server(config: BankConfig | None = None) -> tuple[_UpiThreadingHTTPServer, BankService]:
    """Create configured HTTP(S) server, backing ``BankService``, and optional prober."""
    cfg = config or BankConfig()
    service = BankService(cfg)
    httpd = _UpiThreadingHTTPServer((cfg.host, cfg.port), UpiRequestHandler, service)
    client_ssl_ctx: ssl.SSLContext | None = None
    if cfg.tls_cert and cfg.tls_key:
        ctx = build_ssl_context(cfg.tls_cert, cfg.tls_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        client_ssl_ctx = ssl.create_default_context(cafile=cfg.tls_cert)
        client_ssl_ctx.check_hostname = False
    if cfg.enable_prober:
        actual_port = httpd.server_address[1]
        display_host = "127.0.0.1" if cfg.host == "0.0.0.0" else cfg.host
        httpd.prober = EmbeddedProberController(
            bank_url=f"{cfg.scheme}://{display_host}:{actual_port}",
            storage=service.storage,
            interval_seconds=cfg.probe_interval_seconds,
            slo_target_pct=cfg.probe_slo_target_pct,
            alert_webhook=cfg.probe_alert_webhook,
            alert_threshold=cfg.probe_alert_threshold,
            allow_external_webhooks=cfg.allow_external_webhooks,
            ssl_ctx=client_ssl_ctx,
        )
    return httpd, service


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Start the modernized UPI Bank Server & Dashboard")
    base = BankConfig.from_env()
    parser.add_argument("--host", default=base.host, help=f"Bind address (default: {base.host})")
    parser.add_argument("--port", type=int, default=base.port, help=f"Port (default: {base.port})")
    parser.add_argument("--db", default=base.db_path, help=f"SQLite path or ':memory:' (default: {base.db_path})")
    parser.add_argument(
        "--kdf-profile",
        choices=sorted(KDF_PROFILES),
        default=base.kdf_profile,
        help="scrypt security/speed profile (default: standard)",
    )
    parser.add_argument("--upi-handle", default=base.upi_handle, help=f"VPA handle suffix (default: {base.upi_handle})")
    parser.add_argument("--tls-cert", default=base.tls_cert, help="Path to TLS certificate PEM")
    parser.add_argument("--tls-key", default=base.tls_key, help="Path to TLS private key PEM")
    parser.add_argument(
        "--allow-external-webhooks",
        action="store_true",
        default=base.allow_external_webhooks,
        help="Allow non-loopback merchant callback URLs",
    )
    parser.add_argument(
        "--enable-prober",
        action="store_true",
        default=base.enable_prober,
        help="Run built-in continuous synthetic canary probers (8 golden-path & security flows)",
    )
    parser.add_argument(
        "--probe-interval",
        type=float,
        default=base.probe_interval_seconds,
        help=f"Seconds between synthetic probe cycles (default: {base.probe_interval_seconds})",
    )
    parser.add_argument(
        "--probe-alert-webhook",
        default=base.probe_alert_webhook,
        help="Optional webhook URL for consecutive probe failure/recovery alerts",
    )
    parser.add_argument(
        "--probe-alert-threshold",
        type=int,
        default=base.probe_alert_threshold,
        help=f"Consecutive failures before firing alert (default: {base.probe_alert_threshold})",
    )
    parser.add_argument(
        "--probe-slo-target",
        type=float,
        default=base.probe_slo_target_pct,
        help=f"SLO availability target %% (default: {base.probe_slo_target_pct})",
    )
    parser.add_argument(
        "--rate-limit-per-minute",
        type=int,
        default=base.rate_limit_per_minute,
        help=f"Per-IP requests/minute cap (0=disabled, default: {base.rate_limit_per_minute})",
    )
    parser.add_argument(
        "--trust-proxy",
        action="store_true",
        default=base.trust_proxy,
        help="Read client IP from X-Forwarded-For when hosted behind a reverse proxy",
    )
    parser.add_argument(
        "--max-accounts",
        type=int,
        default=base.max_accounts,
        help=f"Maximum registered accounts (0=unlimited, default: {base.max_accounts})",
    )
    parser.add_argument("--verbose", action="store_true", help="Enable debug request logging")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    cfg = BankConfig(
        host=args.host,
        port=args.port,
        db_path=args.db,
        kdf_profile=args.kdf_profile,
        upi_handle=args.upi_handle,
        tls_cert=args.tls_cert,
        tls_key=args.tls_key,
        allow_external_webhooks=args.allow_external_webhooks,
        rate_limit_per_minute=args.rate_limit_per_minute,
        trust_proxy=args.trust_proxy,
        max_accounts=args.max_accounts,
        enable_prober=args.enable_prober,
        probe_interval_seconds=args.probe_interval,
        probe_alert_webhook=args.probe_alert_webhook,
        probe_alert_threshold=args.probe_alert_threshold,
        probe_slo_target_pct=args.probe_slo_target,
    )
    httpd, service = create_http_server(cfg)
    actual_port = httpd.server_address[1]
    display_host = "127.0.0.1" if cfg.host == "0.0.0.0" else cfg.host
    url = f"{cfg.scheme}://{display_host}:{actual_port}"

    logger.info("UPI Bank Server v2.0 running at %s", url)
    logger.info("Live ledger dashboard: %s/", url)
    logger.info("Prometheus metrics:    %s/metrics", url)
    logger.info("Database: %s | KDF: %s", cfg.db_path, cfg.kdf_params.label)
    if httpd.prober is not None:
        httpd.prober.start()

    def _shutdown(signum: int, _frame: Any) -> None:
        logger.info("Received signal %s; shutting down cleanly...", signum)
        httpd.shutdown()

    signal.signal(signal.SIGINT, _shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _shutdown)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if httpd.prober is not None:
            httpd.prober.stop()
        httpd.server_close()
        service.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
