"""Merchant POS service: registers merchant, generates signed UPI QR, receives HMAC webhooks.

Security invariant: this POS NEVER handles, transmits, or logs user MPINs.
Users authorize payments directly with the Bank Server; the Bank sends an
HMAC-SHA256-signed confirmation webhook to ``/notify``.
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import signal
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .qr import format_qr_terminal, save_qr_png
from .security import hmac_verify

logger = logging.getLogger("upi_sim.pos")


def _post_json(url: str, payload: dict[str, Any], timeout: float = 10.0) -> tuple[dict[str, Any], int]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8")), resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return json.loads(raw), exc.code
        except json.JSONDecodeError:
            return {"status": "error", "message": raw or str(exc)}, exc.code
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"status": "error", "message": str(exc)}, 0


class MerchantWebhookServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        merchant_vpa: str,
        webhook_secret: str,
    ) -> None:
        self.merchant_vpa = merchant_vpa
        self.webhook_secret = webhook_secret
        self.received_events: list[dict[str, Any]] = []
        super().__init__(server_address, handler_cls)


class MerchantWebhookHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10

    @property
    def pos(self) -> MerchantWebhookServer:
        return self.server  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("%s - %s", self.client_address[0], format % args)

    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(
                {
                    "status": "ok",
                    "merchant_vpa": self.pos.merchant_vpa,
                    "events_received": len(self.pos.received_events),
                }
            )
            return
        self._send_json({"status": "fail", "message": "Not found"}, 404)

    def do_POST(self) -> None:
        if self.path != "/notify":
            self._send_json({"status": "fail", "message": "Not found"}, 404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json({"status": "fail", "message": "Invalid Content-Length"}, 400)
            return
        if length <= 0 or length > 65_536:
            self._send_json({"status": "fail", "message": "Invalid payload size"}, 400)
            return

        raw_body = self.rfile.read(length)
        signature = self.headers.get("X-UPI-Signature", "")
        if not hmac_verify(self.pos.webhook_secret, raw_body, signature):
            logger.warning("Rejected unsigned/invalid webhook notification on /notify")
            self._send_json({"status": "fail", "message": "Invalid webhook signature"}, 401)
            return

        try:
            event = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json({"status": "fail", "message": "Malformed JSON"}, 400)
            return

        self.pos.received_events.append(event)
        logger.info(
            "PAYMENT CONFIRMED (verified HMAC): ₹%s from %s | txn=%s | ref=%s",
            event.get("amount"),
            event.get("payer_vpa"),
            str(event.get("txn_id", ""))[:12],
            event.get("reference"),
        )
        self._send_json({"status": "acknowledged"})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Start a Merchant UPI POS & Webhook Receiver")
    parser.add_argument("--bank-url", default="http://127.0.0.1:5000", help="Bank server URL")
    parser.add_argument("--host", default="127.0.0.1", help="POS webhook bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=6001, help="POS webhook port (default: 6001)")
    parser.add_argument("--name", help="Merchant display name")
    parser.add_argument("--handle", help="Preferred VPA handle (e.g. 'coffee')")
    parser.add_argument("--password", help="Merchant password (omit to prompt securely)")
    parser.add_argument("--balance", default="0.00", help="Opening balance in INR")
    parser.add_argument("--mcc", default="5411", help="4-digit Merchant Category Code (default: 5411)")
    parser.add_argument("--amount", help="Optional fixed amount for dynamic QR (INR)")
    parser.add_argument("--note", help="Optional payment note for QR")
    parser.add_argument("--qr-dir", default="qr_codes", help="Directory for optional PNG QR export")
    parser.add_argument("--no-png", action="store_true", help="Skip saving PNG QR file")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    name = args.name or input("Merchant Name: ").strip()
    handle = args.handle or input("VPA Handle (blank to auto-derive): ").strip() or None
    password = args.password or getpass.getpass("Merchant Password (min 8 chars): ")
    balance = args.balance if args.name else (input(f"Opening Balance INR [{args.balance}]: ").strip() or args.balance)
    bank_url = args.bank_url.rstrip("/")
    callback_url = f"http://127.0.0.1:{args.port}/notify"

    reg_resp, status = _post_json(
        f"{bank_url}/api/register/merchant",
        {
            "name": name,
            "handle": handle,
            "password": password,
            "balance": balance,
            "mcc": args.mcc,
            "callback_url": callback_url,
        },
    )
    if status != 201 or reg_resp.get("status") != "success":
        logger.error("Merchant registration failed (%s): %s", status, reg_resp.get("message", reg_resp))
        return 1

    merchant_vpa = str(reg_resp["vpa"])
    webhook_secret = str(reg_resp["webhook_secret"])
    qr_uri = str(reg_resp["signed_upi_uri"])

    if args.amount:
        qr_resp, qr_status = _post_json(
            f"{bank_url}/api/qr/create",
            {
                "vpa": merchant_vpa,
                "password": password,
                "amount": args.amount,
                "note": args.note or "",
            },
        )
        if qr_status == 200 and qr_resp.get("status") == "success":
            qr_uri = str(qr_resp["signed_upi_uri"])

    print("\n=== Merchant Registered ===")
    print(f"MID      : {reg_resp['mid']}")
    print(f"VPA      : {merchant_vpa}")
    print(f"Webhook  : {callback_url} (HMAC-SHA256 verified, zero PIN exposure)")
    print("\n" + format_qr_terminal(qr_uri) + "\n")

    if not args.no_png:
        saved = save_qr_png(qr_uri, merchant_vpa.split("@")[0], output_dir=args.qr_dir)
        if saved:
            print(f"Saved scannable QR PNG: {saved}")
        else:
            print("Tip: install optional 'qrcode[pil]' (pip install '.[qr]') to save QR PNG files.")

    server = MerchantWebhookServer(
        (args.host, args.port),
        MerchantWebhookHandler,
        merchant_vpa=merchant_vpa,
        webhook_secret=webhook_secret,
    )
    logger.info("POS webhook server listening on http://%s:%s/notify", args.host, args.port)

    def _shutdown(signum: int, _frame: Any) -> None:
        logger.info("Received signal %s; shutting down POS...", signum)
        server.shutdown()

    signal.signal(signal.SIGINT, _shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _shutdown)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
