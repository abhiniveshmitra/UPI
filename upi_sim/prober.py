"""Continuous synthetic probers (golden-path & security canaries) + Prometheus metrics.

Executes real blackbox HTTP/HTTPS payment flows against a running UPI Bank Server
so order flow, latency SLIs, HMAC webhook delivery, replay defense, QR integrity,
and double-entry ledger conservation are continuously verified even with zero humans.
"""

from __future__ import annotations

import argparse
import json
import logging
import secrets
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any

from .merchant_pos import MerchantWebhookHandler, MerchantWebhookServer
from .security import generate_id, generate_nonce, utc_now_iso, validate_webhook_url

logger = logging.getLogger("upi_sim.prober")


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[dict[str, Any], int]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
            raw = resp.read().decode("utf-8")
            return (json.loads(raw) if raw else {}), resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return json.loads(raw), exc.code
        except json.JSONDecodeError:
            return {"status": "error", "message": raw or str(exc)}, exc.code
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"status": "error", "message": str(exc)}, 0


def _random_pin() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _random_mobile() -> str:
    return "80" + f"{secrets.randbelow(100_000_000):08d}"


def _prom_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def format_prometheus_metrics(
    *,
    stats: dict[str, Any],
    integrity: dict[str, Any] | None,
    probe_status: dict[str, Any],
) -> str:
    """Render bank, ledger, and synthetic prober SLIs in Prometheus text exposition format."""
    lines = [
        "# HELP upi_users_total Registered user accounts.",
        "# TYPE upi_users_total gauge",
        f"upi_users_total {int(stats.get('users_count', 0))}",
        "# HELP upi_merchants_total Registered merchant accounts.",
        "# TYPE upi_merchants_total gauge",
        f"upi_merchants_total {int(stats.get('merchants_count', 0))}",
        "# HELP upi_ledger_blocks_total Settled double-entry ledger blocks.",
        "# TYPE upi_ledger_blocks_total counter",
        f"upi_ledger_blocks_total {int(stats.get('ledger_blocks', 0))}",
        "# HELP upi_ledger_volume_paise Cumulative settled payment volume in paise.",
        "# TYPE upi_ledger_volume_paise counter",
        f"upi_ledger_volume_paise {int(stats.get('total_volume_paise', 0))}",
        "# HELP upi_collect_pending Current pending collect requests.",
        "# TYPE upi_collect_pending gauge",
        f"upi_collect_pending {int(stats.get('pending_collects', 0))}",
        "# HELP upi_prober_enabled Whether the embedded synthetic prober is active (1/0).",
        "# TYPE upi_prober_enabled gauge",
        f"upi_prober_enabled {1 if probe_status.get('enabled') else 0}",
    ]
    if integrity is not None:
        lines.extend(
            [
                "# HELP upi_ledger_integrity_ok Whether hash chain and balance reconciliation passed (1/0).",
                "# TYPE upi_ledger_integrity_ok gauge",
                f"upi_ledger_integrity_ok {1 if integrity.get('valid') else 0}",
            ]
        )

    lines.extend(
        [
            "# HELP upi_probe_up Last synthetic probe result (1=pass, 0=fail).",
            "# TYPE upi_probe_up gauge",
            "# HELP upi_probe_uptime_ratio Rolling window pass ratio (0..1).",
            "# TYPE upi_probe_uptime_ratio gauge",
            "# HELP upi_probe_runs_total Recorded runs per probe in current summary window.",
            "# TYPE upi_probe_runs_total gauge",
            "# HELP upi_probe_duration_ms Last probe latency in milliseconds.",
            "# TYPE upi_probe_duration_ms gauge",
            "# HELP upi_probe_duration_p95_ms Rolling p95 probe latency in milliseconds.",
            "# TYPE upi_probe_duration_p95_ms gauge",
            "# HELP upi_probe_consecutive_failures Consecutive failed runs for a probe.",
            "# TYPE upi_probe_consecutive_failures gauge",
        ]
    )
    for p in probe_status.get("probes", []):
        name = _prom_escape(str(p["probe_name"]))
        cat = _prom_escape(str(p["category"]))
        labels = f'probe="{name}",category="{cat}"'
        lines.append(f"upi_probe_up{{{labels}}} {1 if p['last_ok'] else 0}")
        lines.append(f"upi_probe_uptime_ratio{{{labels}}} {float(p['uptime_pct']) / 100.0:.4f}")
        lines.append(f'upi_probe_runs_total{{{labels},outcome="ok"}} {int(p["ok_runs"])}')
        lines.append(f'upi_probe_runs_total{{{labels},outcome="fail"}} {int(p["fail_runs"])}')
        lines.append(f"upi_probe_duration_ms{{{labels}}} {float(p['last_latency_ms']):.2f}")
        lines.append(f"upi_probe_duration_p95_ms{{{labels}}} {float(p['latency_p95_ms']):.2f}")
        lines.append(f"upi_probe_consecutive_failures{{{labels}}} {int(p['consecutive_failures'])}")
    return "\n".join(lines) + "\n"


def _make_probe_result(
    *,
    cycle_id: str,
    probe_name: str,
    category: str,
    order_ref: str,
    ok: bool,
    latency_ms: float,
    http_status: int,
    detail: str,
    txn_id: str | None = None,
    webhook_latency_ms: float | None = None,
) -> dict[str, Any]:
    return {
        "cycle_id": cycle_id,
        "probe_name": probe_name,
        "category": category,
        "order_ref": order_ref,
        "ok": ok,
        "latency_ms": round(latency_ms, 2),
        "webhook_latency_ms": round(webhook_latency_ms, 2) if webhook_latency_ms is not None else None,
        "http_status": http_status,
        "txn_id": txn_id,
        "detail": detail[:240],
        "checked_at": utc_now_iso(),
    }


class SyntheticProber:
    """Blackbox UPI canary runner exercising real HTTP money, webhook, and security flows."""

    def __init__(
        self,
        bank_url: str,
        *,
        ssl_ctx: ssl.SSLContext | None = None,
        alert_webhook: str | None = None,
        alert_threshold: int = 3,
        allow_external_webhooks: bool = False,
        on_cycle_complete: Any = None,
    ) -> None:
        self.bank_url = bank_url.rstrip("/")
        self.ssl_ctx = ssl_ctx
        self.alert_webhook = (
            validate_webhook_url(alert_webhook, allow_external=allow_external_webhooks)
            if alert_webhook
            else None
        )
        self.alert_threshold = max(1, int(alert_threshold))
        self.on_cycle_complete = on_cycle_complete

        self._run_lock = threading.Lock()
        self._setup_done = False
        self._cycle_counter = 0
        self._consecutive_fails: dict[str, int] = {}
        self._alerting: set[str] = set()

        # Ephemeral canary identities (fresh cryptographically random secrets per instance)
        self._tag = secrets.token_hex(3)
        self._alice_vpa = f"probe.a.{self._tag}@upi"
        self._alice_pin = _random_pin()
        self._bob_vpa = f"probe.b.{self._tag}@upi"
        self._bob_pin = _random_pin()
        self._merch_vpa = f"probe.mart.{self._tag}@upi"
        self._merch_pw = f"Prb!{secrets.token_urlsafe(12)}"

        self._pos_server: MerchantWebhookServer | None = None
        self._pos_thread: threading.Thread | None = None
        self._pos_port: int = 0

    def close(self) -> None:
        if self._pos_server is not None:
            self._pos_server.shutdown()
            self._pos_server.server_close()
            self._pos_server = None

    def _start_canary_pos(self) -> None:
        if self._pos_server is not None:
            return
        self._pos_server = MerchantWebhookServer(
            ("127.0.0.1", 0),
            MerchantWebhookHandler,
            merchant_vpa=self._merch_vpa,
            webhook_secret="pending",
        )
        self._pos_port = self._pos_server.server_address[1]
        self._pos_thread = threading.Thread(target=self._pos_server.serve_forever, daemon=True)
        self._pos_thread.start()

    def _ensure_bootstrapped(self) -> None:
        if self._setup_done:
            return
        self._start_canary_pos()
        # Register canary users with generous opening balances so ₹1.00 flows last years
        for name, handle, pin in (
            ("Probe Canary Alice", f"probe.a.{self._tag}", self._alice_pin),
            ("Probe Canary Bob", f"probe.b.{self._tag}", self._bob_pin),
        ):
            resp, st = _http_json(
                f"{self.bank_url}/api/register/user",
                method="POST",
                payload={
                    "name": name,
                    "handle": handle,
                    "mobile": _random_mobile(),
                    "pin": pin,
                    "balance": "100000.00",
                },
                ssl_ctx=self.ssl_ctx,
            )
            if st != 201:
                raise RuntimeError(f"Failed to register canary user {handle}: HTTP {st} {resp}")
            # Normalize handle suffix in case bank uses custom --upi-handle
            if handle.startswith("probe.a."):
                self._alice_vpa = str(resp["vpa"])
            else:
                self._bob_vpa = str(resp["vpa"])

        merc, st = _http_json(
            f"{self.bank_url}/api/register/merchant",
            method="POST",
            payload={
                "name": "Probe Canary Mart",
                "handle": f"probe.mart.{self._tag}",
                "password": self._merch_pw,
                "balance": "1000.00",
                "mcc": "5411",
                "callback_url": f"http://127.0.0.1:{self._pos_port}/notify",
            },
            ssl_ctx=self.ssl_ctx,
        )
        if st != 201:
            raise RuntimeError(f"Failed to register canary merchant: HTTP {st} {merc}")
        self._merch_vpa = str(merc["vpa"])
        assert self._pos_server is not None
        self._pos_server.merchant_vpa = self._merch_vpa
        self._pos_server.webhook_secret = str(merc["webhook_secret"])
        self._setup_done = True

    def _emit_alert_if_needed(self, results: list[dict[str, Any]]) -> None:
        if not self.alert_webhook:
            return
        for r in results:
            name = r["probe_name"]
            if r["ok"]:
                self._consecutive_fails[name] = 0
                if name in self._alerting:
                    self._alerting.discard(name)
                    self._post_alert("probe.recovered", r, 0)
            else:
                cnt = self._consecutive_fails.get(name, 0) + 1
                self._consecutive_fails[name] = cnt
                if cnt >= self.alert_threshold and name not in self._alerting:
                    self._alerting.add(name)
                    self._post_alert("probe.failing", r, cnt)

    def _post_alert(self, event: str, result: dict[str, Any], consecutive: int) -> None:
        if not self.alert_webhook:
            return
        payload = {
            "event": event,
            "probe_name": result["probe_name"],
            "category": result["category"],
            "consecutive_failures": consecutive,
            "order_ref": result["order_ref"],
            "http_status": result["http_status"],
            "detail": result["detail"],
            "timestamp": utc_now_iso(),
        }
        try:
            _http_json(self.alert_webhook, method="POST", payload=payload, timeout=3.0)
        except Exception as exc:
            logger.debug("Probe alert webhook failed: %s", exc)

    def run_cycle(self) -> list[dict[str, Any]]:
        """Execute all 8 synthetic golden-path & security probes once."""
        if not self._run_lock.acquire(blocking=False):
            return []
        try:
            cycle_id = generate_id("CYC", 5)
            self._cycle_counter += 1
            results: list[dict[str, Any]] = []

            try:
                self._ensure_bootstrapped()
            except Exception as exc:
                err_res = _make_probe_result(
                    cycle_id=cycle_id,
                    probe_name="canary_bootstrap",
                    category="availability",
                    order_ref=cycle_id,
                    ok=False,
                    latency_ms=0.0,
                    http_status=0,
                    detail=f"Bootstrap failed: {exc}",
                )
                results.append(err_res)
                self._emit_alert_if_needed(results)
                if self.on_cycle_complete:
                    self.on_cycle_complete(results)
                return results

            # Alternate payer/payee so canary accounts self-balance over long uptimes
            if self._cycle_counter % 2 == 1:
                p_vpa, p_pin, r_vpa = self._alice_vpa, self._alice_pin, self._bob_vpa
            else:
                p_vpa, p_pin, r_vpa = self._bob_vpa, self._bob_pin, self._alice_vpa

            # 1. P2P round-trip transfer (₹1.00)
            p2p_ref = f"PRB-P2P-{self._cycle_counter:04d}"
            p2p_nonce = generate_nonce()
            p2p_idem = f"probe-p2p-{cycle_id}"
            p2p_payload = {
                "payer_vpa": p_vpa,
                "payee_vpa": r_vpa,
                "pin": p_pin,
                "amount": "1.00",
                "reference": p2p_ref,
                "note": "Synthetic P2P canary",
                "nonce": p2p_nonce,
                "idempotency_key": p2p_idem,
                "timestamp": utc_now_iso(),
            }
            t0 = time.perf_counter()
            p2p_resp, p2p_st = _http_json(
                f"{self.bank_url}/api/transactions",
                method="POST",
                payload=p2p_payload,
                ssl_ctx=self.ssl_ctx,
            )
            p2p_ms = (time.perf_counter() - t0) * 1000.0
            p2p_txn_id = p2p_resp.get("txn_id")
            p2p_ok = p2p_st == 200 and p2p_resp.get("code") == "TRANSACTION_SUCCESS"
            results.append(
                _make_probe_result(
                    cycle_id=cycle_id,
                    probe_name="p2p_roundtrip",
                    category="money_flow",
                    order_ref=p2p_ref,
                    ok=p2p_ok,
                    latency_ms=p2p_ms,
                    http_status=p2p_st,
                    txn_id=str(p2p_txn_id) if p2p_txn_id else None,
                    detail="₹1.00 settled" if p2p_ok else str(p2p_resp.get("message", p2p_resp)),
                )
            )

            # 2. Idempotent retry (fresh nonce, SAME idempotency_key -> zero double debit)
            idem_ref = f"PRB-IDM-{self._cycle_counter:04d}"
            t0 = time.perf_counter()
            if p2p_ok:
                idem_payload = dict(p2p_payload, nonce=generate_nonce(), timestamp=utc_now_iso())
                idem_resp, idem_st = _http_json(
                    f"{self.bank_url}/api/transactions",
                    method="POST",
                    payload=idem_payload,
                    ssl_ctx=self.ssl_ctx,
                )
                idem_ok = (
                    idem_st == 200
                    and idem_resp.get("idempotent_replay") is True
                    and idem_resp.get("txn_id") == p2p_txn_id
                )
                idem_detail = (
                    "Cached receipt returned (no double-debit)"
                    if idem_ok
                    else f"Unexpected retry response: {idem_resp}"
                )
            else:
                idem_resp, idem_st, idem_ok, idem_detail = {}, 0, False, "Skipped: p2p_roundtrip failed"
            results.append(
                _make_probe_result(
                    cycle_id=cycle_id,
                    probe_name="idempotent_retry",
                    category="reliability",
                    order_ref=idem_ref,
                    ok=idem_ok,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    http_status=idem_st,
                    txn_id=str(p2p_txn_id) if p2p_txn_id else None,
                    detail=idem_detail,
                )
            )

            # 3. Replay defense (exact reused nonce must be rejected with HTTP 409)
            rpl_ref = f"PRB-RPL-{self._cycle_counter:04d}"
            t0 = time.perf_counter()
            if p2p_ok:
                rpl_resp, rpl_st = _http_json(
                    f"{self.bank_url}/api/transactions",
                    method="POST",
                    payload=p2p_payload,
                    ssl_ctx=self.ssl_ctx,
                )
                rpl_ok = rpl_st == 409 and rpl_resp.get("code") == "REPLAY_DETECTED"
                rpl_detail = (
                    "Blocked reused nonce (409 REPLAY_DETECTED)"
                    if rpl_ok
                    else f"Expected 409, got {rpl_st}: {rpl_resp}"
                )
            else:
                rpl_st, rpl_ok, rpl_detail = 0, False, "Skipped: p2p_roundtrip failed"
            results.append(
                _make_probe_result(
                    cycle_id=cycle_id,
                    probe_name="replay_defense",
                    category="security",
                    order_ref=rpl_ref,
                    ok=rpl_ok,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    http_status=rpl_st,
                    detail=rpl_detail,
                )
            )

            # 4. Dynamic signed QR checkout + HMAC webhook delivery latency + zero PIN leak
            qr_ref = f"ORD-PRB-{self._cycle_counter:04d}"
            t0 = time.perf_counter()
            qr_resp, qr_st = _http_json(
                f"{self.bank_url}/api/qr/create",
                method="POST",
                payload={
                    "vpa": self._merch_vpa,
                    "password": self._merch_pw,
                    "amount": "1.00",
                    "reference": qr_ref,
                    "note": "Synthetic QR order canary",
                },
                ssl_ctx=self.ssl_ctx,
            )
            signed_uri = str(qr_resp.get("signed_upi_uri", "")) if qr_st == 200 else ""
            wh_lat_ms: float | None = None
            qr_txn_id: str | None = None
            if signed_uri and self._pos_server is not None:
                before_events = len(self._pos_server.received_events)
                tx_resp, tx_st = _http_json(
                    f"{self.bank_url}/api/transactions",
                    method="POST",
                    payload={
                        "payer_vpa": p_vpa,
                        "upi_uri": signed_uri,
                        "amount": "1.00",
                        "pin": p_pin,
                        "nonce": generate_nonce(),
                        "idempotency_key": f"probe-qr-{cycle_id}",
                        "timestamp": utc_now_iso(),
                    },
                    ssl_ctx=self.ssl_ctx,
                )
                tx_done = time.perf_counter()
                qr_ms = (tx_done - t0) * 1000.0
                qr_txn_id = str(tx_resp["txn_id"]) if tx_resp.get("txn_id") else None
                if tx_st == 200 and qr_txn_id:
                    deadline = time.time() + 2.5
                    matched_event: dict[str, Any] | None = None
                    while time.time() < deadline:
                        for ev in reversed(self._pos_server.received_events[before_events:]):
                            if ev.get("txn_id") == qr_txn_id:
                                matched_event = ev
                                break
                        if matched_event is not None:
                            break
                        time.sleep(0.015)
                    if matched_event is not None:
                        wh_lat_ms = (time.perf_counter() - tx_done) * 1000.0
                        pin_leaked = p_pin in json.dumps(matched_event)
                        qr_ok = not pin_leaked
                        qr_detail = (
                            f"Order settled + HMAC webhook in {wh_lat_ms:.1f}ms (no PIN)"
                            if qr_ok
                            else "CRITICAL: PIN leaked in merchant webhook"
                        )
                    else:
                        qr_ok = False
                        qr_detail = "Order settled but webhook timed out (>2.5s)"
                else:
                    qr_ok = False
                    qr_detail = str(tx_resp.get("message", tx_resp))
            else:
                tx_st = qr_st
                qr_ms = (time.perf_counter() - t0) * 1000.0
                qr_ok = False
                qr_detail = f"QR creation failed: HTTP {qr_st}"
            results.append(
                _make_probe_result(
                    cycle_id=cycle_id,
                    probe_name="signed_qr_webhook",
                    category="order_flow",
                    order_ref=qr_ref,
                    ok=qr_ok,
                    latency_ms=qr_ms,
                    webhook_latency_ms=wh_lat_ms,
                    http_status=tx_st,
                    txn_id=qr_txn_id,
                    detail=qr_detail,
                )
            )

            # 5. Tampered QR block (must reject with HTTP 403 INVALID_QR_SIGNATURE)
            tmp_ref = f"PRB-TQR-{self._cycle_counter:04d}"
            t0 = time.perf_counter()
            if signed_uri:
                encoded_merch = self._merch_vpa.replace("@", "%40")
                tampered_uri = signed_uri.replace(f"pa={encoded_merch}", "pa=attacker%40upi")
                if tampered_uri == signed_uri:
                    tampered_uri = signed_uri.replace("am=1.00", "am=999.00")
                tmp_resp, tmp_st = _http_json(
                    f"{self.bank_url}/api/transactions",
                    method="POST",
                    payload={
                        "payer_vpa": p_vpa,
                        "upi_uri": tampered_uri,
                        "amount": "1.00",
                        "pin": p_pin,
                        "nonce": generate_nonce(),
                        "idempotency_key": f"probe-tqr-{cycle_id}",
                        "timestamp": utc_now_iso(),
                    },
                    ssl_ctx=self.ssl_ctx,
                )
                tmp_ok = tmp_st == 403 and tmp_resp.get("code") == "INVALID_QR_SIGNATURE"
                tmp_detail = (
                    "Blocked tampered QR (403 INVALID_QR_SIGNATURE)"
                    if tmp_ok
                    else f"Expected 403, got {tmp_st}: {tmp_resp}"
                )
            else:
                tmp_st, tmp_ok, tmp_detail = 0, False, "Skipped: no signed URI"
            results.append(
                _make_probe_result(
                    cycle_id=cycle_id,
                    probe_name="tampered_qr_block",
                    category="security",
                    order_ref=tmp_ref,
                    ok=tmp_ok,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    http_status=tmp_st,
                    detail=tmp_detail,
                )
            )

            # 6. Collect Request create -> user approve flow (₹1.00)
            col_ref = f"PRB-COL-{self._cycle_counter:04d}"
            t0 = time.perf_counter()
            col_resp, col_st = _http_json(
                f"{self.bank_url}/api/collect",
                method="POST",
                payload={
                    "merchant_vpa": self._merch_vpa,
                    "password": self._merch_pw,
                    "payer_vpa": r_vpa,
                    "amount": "1.00",
                    "note": "Synthetic collect canary",
                },
                ssl_ctx=self.ssl_ctx,
            )
            col_txn_id: str | None = None
            if col_st == 201 and col_resp.get("collect_id"):
                collect_id = str(col_resp["collect_id"])
                app_resp, app_st = _http_json(
                    f"{self.bank_url}/api/collect/{collect_id}/approve",
                    method="POST",
                    payload={"payer_vpa": r_vpa, "pin": self._bob_pin if r_vpa == self._bob_vpa else self._alice_pin},
                    ssl_ctx=self.ssl_ctx,
                )
                col_txn_id = str(app_resp["txn_id"]) if app_resp.get("txn_id") else None
                col_ok = app_st == 200 and app_resp.get("code") == "TRANSACTION_SUCCESS"
                col_detail = (
                    f"Collect {collect_id} approved & settled"
                    if col_ok
                    else f"Approve failed ({app_st}): {app_resp}"
                )
                col_http = app_st
            else:
                col_ok = False
                col_http = col_st
                col_detail = f"Collect create failed ({col_st}): {col_resp}"
            results.append(
                _make_probe_result(
                    cycle_id=cycle_id,
                    probe_name="collect_flow",
                    category="order_flow",
                    order_ref=col_ref,
                    ok=col_ok,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    http_status=col_http,
                    txn_id=col_txn_id,
                    detail=col_detail,
                )
            )

            # 7. Forged unsigned webhook rejection on canary POS (/notify must return 401)
            fw_ref = f"PRB-FWH-{self._cycle_counter:04d}"
            t0 = time.perf_counter()
            if self._pos_port:
                _, fw_st = _http_json(
                    f"http://127.0.0.1:{self._pos_port}/notify",
                    method="POST",
                    payload={"event": "payment.succeeded", "amount": "99999.00"},
                )
                fw_ok = fw_st == 401
                fw_detail = (
                    "POS rejected unsigned fake webhook (401)"
                    if fw_ok
                    else f"Expected 401, got {fw_st}"
                )
            else:
                fw_st, fw_ok, fw_detail = 0, False, "POS listener unavailable"
            results.append(
                _make_probe_result(
                    cycle_id=cycle_id,
                    probe_name="forged_webhook_block",
                    category="security",
                    order_ref=fw_ref,
                    ok=fw_ok,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    http_status=fw_st,
                    detail=fw_detail,
                )
            )

            # 8. Ledger hash-chain & double-entry reconciliation audit
            led_ref = f"PRB-AUD-{self._cycle_counter:04d}"
            t0 = time.perf_counter()
            aud_resp, aud_st = _http_json(
                f"{self.bank_url}/api/ledger/verify",
                method="POST",
                payload={},
                ssl_ctx=self.ssl_ctx,
            )
            aud_ok = aud_st == 200 and bool(aud_resp.get("valid"))
            if aud_ok:
                blocks = aud_resp.get("chain", {}).get("block_count", 0)
                total_cur = aud_resp.get("reconciliation", {}).get("total_current", "0.00")
                aud_detail = f"Chain OK ({blocks} blocks); ₹{total_cur} conserved"
            else:
                aud_detail = str(aud_resp.get("chain", {}).get("error") or aud_resp.get("message", "Tampered"))
            results.append(
                _make_probe_result(
                    cycle_id=cycle_id,
                    probe_name="ledger_integrity",
                    category="audit",
                    order_ref=led_ref,
                    ok=aud_ok,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    http_status=aud_st,
                    detail=aud_detail,
                )
            )

            self._emit_alert_if_needed(results)
            if self.on_cycle_complete:
                self.on_cycle_complete(results)
            return results
        finally:
            self._run_lock.release()


class EmbeddedProberController:
    """Background daemon scheduler attached to the Bank HTTP Server."""

    def __init__(
        self,
        *,
        bank_url: str,
        storage: Any,
        interval_seconds: float = 30.0,
        slo_target_pct: float = 99.5,
        alert_webhook: str | None = None,
        alert_threshold: int = 3,
        allow_external_webhooks: bool = False,
        ssl_ctx: ssl.SSLContext | None = None,
    ) -> None:
        self.storage = storage
        self.interval_seconds = max(1.0, float(interval_seconds))
        self.slo_target_pct = float(slo_target_pct)
        self.prober = SyntheticProber(
            bank_url,
            ssl_ctx=ssl_ctx,
            alert_webhook=alert_webhook,
            alert_threshold=alert_threshold,
            allow_external_webhooks=allow_external_webhooks,
            on_cycle_complete=self._persist_results,
        )
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = False
        self._last_manual_trigger = 0.0
        self._manual_cooldown = 1.5

    def _persist_results(self, results: list[dict[str, Any]]) -> None:
        self.storage.record_probe_runs(results)
        passed = sum(1 for r in results if r["ok"])
        logger.info(
            "Probe cycle %s completed: %d/%d checks passed",
            results[0]["cycle_id"] if results else "?",
            passed,
            len(results),
        )

    def start(self) -> None:
        if self._started:
            return
        self._started = True
        self._thread = threading.Thread(target=self._loop, daemon=True, name="upi-prober")
        self._thread.start()
        logger.info(
            "Synthetic prober started (interval=%.1fs, SLO target=%.2f%%, 8 canary flows)",
            self.interval_seconds,
            self.slo_target_pct,
        )

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self.prober.close()

    def _loop(self) -> None:
        # Short initial delay lets ThreadingHTTPServer enter serve_forever()
        if self._stop_event.wait(0.6):
            return
        while not self._stop_event.is_set():
            try:
                self.prober.run_cycle()
            except Exception:
                logger.exception("Unexpected error in synthetic prober cycle")
            self._wake_event.wait(self.interval_seconds)
            self._wake_event.clear()

    def trigger_now(self) -> tuple[dict[str, Any], int]:
        """Run one immediate probe cycle (cooldown-protected against abuse)."""
        now = time.monotonic()
        if now - self._last_manual_trigger < self._manual_cooldown:
            return {
                "status": "rate_limited",
                "message": "Probe cycle triggered moments ago; retry shortly.",
            }, 429
        self._last_manual_trigger = now
        results = self.prober.run_cycle()
        if not results:
            return {
                "status": "busy",
                "message": "A probe cycle is already running.",
            }, 409
        passed = sum(1 for r in results if r["ok"])
        return {
            "status": "completed",
            "cycle_id": results[0]["cycle_id"],
            "passed": passed,
            "total": len(results),
            "results": results,
        }, 200 if passed == len(results) else 502

    def get_status(self, recent_limit: int = 30) -> dict[str, Any]:
        summary = self.storage.get_probe_summary(recent_limit=recent_limit)
        uptime = summary["overall_uptime_pct"]
        probes = summary["probes"]
        any_failing_now = any(not p["last_ok"] for p in probes)
        if not probes:
            slo_status = "IDLE"
        elif any_failing_now:
            slo_status = "FAILING"
        elif uptime is not None and uptime < self.slo_target_pct:
            slo_status = "DEGRADED"
        else:
            slo_status = "HEALTHY"
        return {
            "status": "success",
            "enabled": True,
            "interval_seconds": self.interval_seconds,
            "slo_target_pct": self.slo_target_pct,
            "slo_status": slo_status,
            **summary,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run standalone synthetic UPI canary probers against a live bank server"
    )
    parser.add_argument("--bank-url", default="http://127.0.0.1:5000", help="Target Bank Server URL")
    parser.add_argument("--interval", type=float, default=30.0, help="Seconds between probe cycles (default: 30)")
    parser.add_argument("--once", action="store_true", help="Run a single cycle and exit 0/1 (CI/cron canary mode)")
    parser.add_argument("--tls-ca", help="Optional CA certificate path for self-signed HTTPS bank servers")
    parser.add_argument("--alert-webhook", help="Optional URL to POST alert JSON on consecutive failures")
    parser.add_argument("--alert-threshold", type=int, default=3, help="Consecutive failures before alerting")
    parser.add_argument("--allow-external-webhooks", action="store_true", help="Allow non-loopback alert webhooks")
    parser.add_argument("--json-log", action="store_true", help="Emit newline-delimited JSON results")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.WARNING if args.json_log else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    ssl_ctx = None
    if args.tls_ca:
        ssl_ctx = ssl.create_default_context(cafile=args.tls_ca)
        ssl_ctx.check_hostname = False

    prober = SyntheticProber(
        args.bank_url,
        ssl_ctx=ssl_ctx,
        alert_webhook=args.alert_webhook,
        alert_threshold=args.alert_threshold,
        allow_external_webhooks=args.allow_external_webhooks,
    )
    try:
        while True:
            results = prober.run_cycle()
            all_ok = bool(results) and all(r["ok"] for r in results)
            if args.json_log:
                for r in results:
                    print(json.dumps(r), flush=True)
            else:
                passed = sum(1 for r in results if r["ok"])
                print(
                    f"\n=== Probe Cycle {results[0]['cycle_id'] if results else '?'} ({passed}/{len(results)} PASS) ==="
                )
                for r in results:
                    tag = "PASS" if r["ok"] else "FAIL"
                    wh = f" | wh={r['webhook_latency_ms']:.1f}ms" if r["webhook_latency_ms"] is not None else ""
                    print(
                        f"  [{tag}] {r['probe_name']:<22} {r['order_ref']:<14} "
                        f"HTTP {r['http_status']:<3} {r['latency_ms']:>6.1f}ms{wh} | {r['detail']}"
                    )
            if args.once:
                return 0 if all_ok else 1
            time.sleep(max(1.0, args.interval))
    except KeyboardInterrupt:
        return 0
    finally:
        prober.close()


if __name__ == "__main__":
    sys.exit(main())
