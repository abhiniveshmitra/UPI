"""Hardened stdlib HTTP/REST JSON server for the UPI simulation bank + live dashboard."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from .bank_service import BankService
from .config import KDF_PROFILES, BankConfig
from .dashboard import DASHBOARD_HTML
from .security import build_ssl_context

logger = logging.getLogger("upi_sim.http")


class _UpiThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 512

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler], service: BankService) -> None:
        self.service = service
        super().__init__(server_address, handler_cls)


class UpiRequestHandler(BaseHTTPRequestHandler):
    """REST JSON handler with strict payload size bounds and security headers."""

    protocol_version = "HTTP/1.1"
    timeout = 15

    @property
    def service(self) -> BankService:
        return self.server.service  # type: ignore[attr-defined]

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
        self._send_json({"status": "fail", "message": f"Unknown route: {path}"}, 404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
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
            else:
                payload, status = {"status": "fail", "message": f"Unknown route: {path}"}, 404
        except Exception as exc:
            logger.exception("Unhandled error handling %s", path)
            payload, status = {"status": "error", "message": f"Internal server error: {type(exc).__name__}"}, 500

        self._send_json(payload, status)


def create_http_server(config: BankConfig | None = None) -> tuple[_UpiThreadingHTTPServer, BankService]:
    """Create configured HTTP(S) server and backing ``BankService``."""
    cfg = config or BankConfig()
    service = BankService(cfg)
    httpd = _UpiThreadingHTTPServer((cfg.host, cfg.port), UpiRequestHandler, service)
    if cfg.tls_cert and cfg.tls_key:
        ctx = build_ssl_context(cfg.tls_cert, cfg.tls_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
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
    )
    httpd, service = create_http_server(cfg)
    actual_port = httpd.server_address[1]
    display_host = "127.0.0.1" if cfg.host == "0.0.0.0" else cfg.host
    url = f"{cfg.scheme}://{display_host}:{actual_port}"

    logger.info("UPI Bank Server v2.0 running at %s", url)
    logger.info("Live ledger dashboard: %s/", url)
    logger.info("Database: %s | KDF: %s", cfg.db_path, cfg.kdf_params.label)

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
        httpd.server_close()
        service.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
