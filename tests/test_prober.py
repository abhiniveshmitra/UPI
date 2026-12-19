"""Tests for continuous synthetic canary probers, order tracking, alerts, and Prometheus metrics."""

import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from upi_sim.config import BankConfig
from upi_sim.http_server import create_http_server
from upi_sim.prober import SyntheticProber


def _get(url: str) -> tuple[str, int, str]:
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            return resp.read().decode("utf-8"), resp.status, resp.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        return exc.read().decode("utf-8"), exc.code, exc.headers.get("Content-Type", "")


def _post(url: str) -> tuple[dict[str, Any], int]:
    req = urllib.request.Request(url, data=b"{}", method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8")), resp.status
    except urllib.error.HTTPError as exc:
        return json.loads(exc.read().decode("utf-8")), exc.code


class _AlertCaptureHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        self.server.events.append(body)  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


class ProberTests(unittest.TestCase):
    def test_embedded_prober_flows_metrics_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "prober_e2e.db")
            cfg = BankConfig(
                host="127.0.0.1",
                port=0,
                db_path=db_path,
                kdf_profile="benchmark",
                enable_prober=True,
                probe_interval_seconds=60.0,
            )
            httpd, service = create_http_server(cfg)
            port = httpd.server_address[1]
            base = f"http://127.0.0.1:{port}"
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                assert httpd.prober is not None
                # Run two alternating cycles directly through trigger/run_cycle
                r1, st1 = httpd.prober.trigger_now()
                self.assertEqual(st1, 200, r1)
                self.assertEqual(r1["passed"], 8)
                self.assertEqual(r1["total"], 8)

                # Immediate re-trigger is cooldown-protected
                _, st_rl = _post(f"{base}/api/probes/run")
                self.assertEqual(st_rl, 429)

                # Second cycle exercises reversed ping-pong direction (Bob -> Alice)
                r2 = httpd.prober.prober.run_cycle()
                self.assertEqual(len(r2), 8)
                self.assertTrue(all(x["ok"] for x in r2), r2)

                # Verify /api/probes/status
                raw, st, _ = _get(f"{base}/api/probes/status?limit=16")
                self.assertEqual(st, 200)
                status = json.loads(raw)
                self.assertTrue(status["enabled"])
                self.assertEqual(status["slo_status"], "HEALTHY")
                self.assertEqual(status["overall_uptime_pct"], 100.0)
                self.assertEqual(len(status["probes"]), 8)
                self.assertEqual(len(status["recent_runs"]), 16)
                qr_probe = next(p for p in status["probes"] if p["probe_name"] == "signed_qr_webhook")
                self.assertIsNotNone(qr_probe["webhook_p95_ms"])
                self.assertEqual(qr_probe["recent_outcomes"], [True, True])

                # Verify Prometheus /metrics exposition
                metrics_text, m_st, m_ct = _get(f"{base}/metrics")
                self.assertEqual(m_st, 200)
                self.assertIn("text/plain", m_ct)
                self.assertIn("upi_ledger_integrity_ok 1", metrics_text)
                self.assertIn('upi_probe_up{probe="signed_qr_webhook",category="order_flow"} 1', metrics_text)
                self.assertIn("upi_ledger_blocks_total 6", metrics_text)  # 3 money txns x 2 cycles

                # Tamper with ledger directly and confirm ledger_integrity probe catches it
                conn = sqlite3.connect(db_path)
                conn.execute("UPDATE ledger_blocks SET amount_paise = 77777 WHERE idx = 0")
                conn.commit()
                conn.close()

                r3 = httpd.prober.prober.run_cycle()
                audit = next(x for x in r3 if x["probe_name"] == "ledger_integrity")
                self.assertFalse(audit["ok"])
                self.assertEqual(audit["http_status"], 409)

                raw_after, _, _ = _get(f"{base}/api/probes/status")
                status_after = json.loads(raw_after)
                self.assertEqual(status_after["slo_status"], "FAILING")
            finally:
                if httpd.prober is not None:
                    httpd.prober.stop()
                httpd.shutdown()
                httpd.server_close()
                service.close()

    def test_disabled_prober_returns_404_on_trigger(self) -> None:
        cfg = BankConfig(host="127.0.0.1", port=0, db_path=":memory:", kdf_profile="benchmark")
        httpd, service = create_http_server(cfg)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            resp, st = _post(f"http://127.0.0.1:{port}/api/probes/run")
            self.assertEqual(st, 404)
            self.assertEqual(resp["code"], "PROBER_DISABLED")
        finally:
            httpd.shutdown()
            httpd.server_close()
            service.close()

    def test_alert_webhook_fires_on_consecutive_failures_and_recovers(self) -> None:
        alert_srv = ThreadingHTTPServer(("127.0.0.1", 0), _AlertCaptureHandler)
        alert_srv.events = []  # type: ignore[attr-defined]
        alert_port = alert_srv.server_address[1]
        alert_thread = threading.Thread(target=alert_srv.serve_forever, daemon=True)
        alert_thread.start()
        try:
            # Point at an unreachable port to trigger consecutive bootstrap failures
            prober = SyntheticProber(
                "http://127.0.0.1:1",
                alert_webhook=f"http://127.0.0.1:{alert_port}/alert",
                alert_threshold=2,
            )
            try:
                prober.run_cycle()
                self.assertEqual(len(alert_srv.events), 0)  # type: ignore[attr-defined]
                prober.run_cycle()
                self.assertEqual(len(alert_srv.events), 1)  # type: ignore[attr-defined]
                self.assertEqual(alert_srv.events[0]["event"], "probe.failing")  # type: ignore[attr-defined]
                # Synthetic recovery check through helper
                prober._emit_alert_if_needed(
                    [
                        {
                            "probe_name": "canary_bootstrap",
                            "category": "availability",
                            "ok": True,
                            "order_ref": "RECOV-1",
                            "http_status": 200,
                            "detail": "ok",
                        }
                    ]
                )
                self.assertEqual(len(alert_srv.events), 2)  # type: ignore[attr-defined]
                self.assertEqual(alert_srv.events[1]["event"], "probe.recovered")  # type: ignore[attr-defined]
            finally:
                prober.close()
        finally:
            alert_srv.shutdown()
            alert_srv.server_close()


if __name__ == "__main__":
    unittest.main()
