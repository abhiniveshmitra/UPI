"""Self-contained live web dashboard with synthetic probers & order flow tracking (zero CDN deps)."""

from __future__ import annotations

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>UPI Simulation Bank, Ledger &amp; Synthetic Probers</title>
  <style>
    :root {
      --bg: #0b1020;
      --panel: #131b31;
      --panel-alt: #18223d;
      --border: #273459;
      --text: #e6ecff;
      --muted: #93a3c7;
      --accent: #38bdf8;
      --ok: #22c55e;
      --bad: #ef4444;
      --warn: #f59e0b;
      --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: radial-gradient(circle at top right, #162347 0%, var(--bg) 52%);
      color: var(--text);
      font-family: var(--sans);
      min-height: 100vh;
    }
    .wrap { max-width: 1240px; margin: 0 auto; padding: 24px 18px 48px; }
    header {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 12px; margin-bottom: 20px;
    }
    .brand h1 { margin: 0; font-size: 1.45rem; letter-spacing: -0.02em; }
    .brand p { margin: 4px 0 0; color: var(--muted); font-size: 0.9rem; }
    .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
    button, a.btn {
      background: var(--panel-alt); color: var(--text); border: 1px solid var(--border);
      padding: 8px 13px; border-radius: 8px; cursor: pointer; font-weight: 600;
      font-size: 0.84rem; text-decoration: none; display: inline-flex; align-items: center;
      transition: border-color 0.15s, background 0.15s;
    }
    button:hover, a.btn:hover { border-color: var(--accent); background: #1e2c4f; }
    button.primary { background: #0284c7; border-color: #38bdf8; color: #fff; }
    button.primary:hover { background: #0369a1; }
    button:disabled { opacity: 0.6; cursor: wait; }
    .pill {
      display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px;
      border-radius: 999px; font-size: 0.76rem; font-weight: 600;
      border: 1px solid var(--border); background: var(--panel); white-space: nowrap;
    }
    .pill.ok { color: #86efac; border-color: rgba(34,197,94,0.45); background: rgba(34,197,94,0.12); }
    .pill.bad { color: #fca5a5; border-color: rgba(239,68,68,0.5); background: rgba(239,68,68,0.14); }
    .pill.warn { color: #fcd34d; border-color: rgba(245,158,11,0.5); background: rgba(245,158,11,0.14); }
    .banner {
      display: none; margin-bottom: 18px; padding: 10px 14px; border-radius: 10px;
      border: 1px solid rgba(245,158,11,0.45); background: rgba(245,158,11,0.12);
      color: #fde68a; font-size: 0.88rem;
    }
    .grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 14px; margin-bottom: 18px;
    }
    .card {
      background: rgba(19, 27, 49, 0.92); border: 1px solid var(--border);
      border-radius: 12px; padding: 15px 16px;
    }
    .card .label { font-size: 0.74rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
    .card .val { margin-top: 8px; font-size: 1.5rem; font-weight: 700; font-variant-numeric: tabular-nums; }
    .section {
      background: rgba(19, 27, 49, 0.92); border: 1px solid var(--border);
      border-radius: 12px; padding: 18px; margin-bottom: 18px;
    }
    .section h2 {
      margin: 0 0 12px; font-size: 1.03rem;
      display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between;
    }
    .section-head-right { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    .integrity-row { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; font-size: 0.9rem; color: var(--muted); }
    .probe-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(255px, 1fr));
      gap: 12px; margin-bottom: 14px;
    }
    .probe-card {
      background: rgba(11, 16, 32, 0.55); border: 1px solid var(--border);
      border-radius: 10px; padding: 12px 13px; display: flex; flex-direction: column; gap: 8px;
      min-width: 0; overflow: hidden;
    }
    .probe-card.fail { border-color: rgba(239,68,68,0.65); background: rgba(127,29,29,0.16); }
    .probe-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; }
    .probe-title { font-weight: 700; font-size: 0.88rem; line-height: 1.25; }
    .probe-cat { font-size: 0.68rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; margin-top: 2px; }
    .probe-metrics {
      display: flex; flex-wrap: wrap; gap: 6px; font-size: 0.73rem; color: #cbd5f5;
      font-family: var(--mono); white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    }
    .probe-detail { font-size: 0.75rem; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .spark-bar {
      display: grid; grid-template-columns: repeat(20, minmax(0, 1fr));
      gap: 3px; width: 100%; height: 8px; overflow: hidden; flex: none;
    }
    .spark-cell { display: block; height: 8px; border-radius: 2px; background: var(--ok); }
    .spark-cell.fail { background: var(--bad); }
    .spark-cell.empty { background: #26314f; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
    th, td { padding: 9px 8px; text-align: left; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.04em; white-space: nowrap; }
    td.mono { font-family: var(--mono); font-size: 0.77rem; color: #cbd5f5; }
    td.nowrap { white-space: nowrap; }
    td.amt { font-weight: 700; font-variant-numeric: tabular-nums; color: #7dd3fc; }
    .badge-ok { color: #86efac; font-weight: 700; }
    .badge-fail { color: #fca5a5; font-weight: 700; }
    .empty { color: var(--muted); text-align: center; padding: 22px 8px; font-size: 0.88rem; }
    .qr-form { display: flex; flex-wrap: wrap; gap: 10px; }
    input[type="text"] {
      flex: 1 1 360px; background: var(--bg); color: var(--text);
      border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
      font-family: var(--mono); font-size: 0.82rem;
    }
    input[type="text"]:focus { outline: none; border-color: var(--accent); }
    #qr-result { margin-top: 12px; font-size: 0.86rem; white-space: pre-wrap; color: var(--muted); }
    #probe-msg { font-size: 0.82rem; color: var(--muted); margin-bottom: 10px; }
    label.toggle { display: inline-flex; align-items: center; gap: 6px; font-size: 0.84rem; color: var(--muted); cursor: pointer; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>UPI Simulation Bank, Ledger &amp; Probers</h1>
        <p>Privacy-masked public view — ACID double-entry SQLite ledger, scrypt auth &amp; continuous synthetic canaries</p>
      </div>
      <div class="actions">
        <span id="slo-pill" class="pill">SLO: ...</span>
        <span id="kdf-pill" class="pill">KDF: ...</span>
        <a class="btn" href="/metrics" target="_blank" rel="noopener">Metrics</a>
        <label class="toggle"><input type="checkbox" id="auto-refresh" checked /> Auto-refresh</label>
        <button id="refresh-btn">Refresh</button>
        <button id="verify-btn" class="primary">Verify Integrity</button>
      </div>
    </header>

    <div id="warn-banner" class="banner"></div>

    <div class="grid">
      <div class="card"><div class="label">Registered Users</div><div class="val" id="stat-users">-</div></div>
      <div class="card"><div class="label">Merchants</div><div class="val" id="stat-merchants">-</div></div>
      <div class="card"><div class="label">Ledger Blocks</div><div class="val" id="stat-blocks">-</div></div>
      <div class="card"><div class="label">Settled Volume</div><div class="val" id="stat-volume">-</div></div>
      <div class="card"><div class="label">Pending Collects</div><div class="val" id="stat-collects">-</div></div>
      <div class="card"><div class="label">Canary Uptime</div><div class="val" id="stat-uptime">-</div></div>
    </div>

    <div class="section">
      <h2>
        <span>Ledger &amp; Double-Entry Integrity</span>
        <span id="integrity-pill" class="pill">Checking...</span>
      </h2>
      <div class="integrity-row" id="integrity-detail">Run verification to validate every block hash, index link, and account balance reconciliation.</div>
    </div>

    <div class="section">
      <h2>
        <span>Synthetic Probers &amp; Canary Flows</span>
        <div class="section-head-right">
          <span id="prober-meta" style="color:var(--muted);font-size:0.78rem;font-weight:400;"></span>
          <button id="run-probes-btn" class="primary">Run Probes Now</button>
        </div>
      </h2>
      <div id="probe-msg"></div>
      <div class="probe-grid" id="probe-grid">
        <div class="empty">Loading prober status...</div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Cycle</th>
              <th>Flow</th>
              <th>Order Ref</th>
              <th>Result</th>
              <th>HTTP</th>
              <th>Latency</th>
              <th>Webhook</th>
              <th>Txn ID</th>
              <th>Detail</th>
              <th>Time (UTC)</th>
            </tr>
          </thead>
          <tbody id="probe-runs-body">
            <tr><td colspan="10" class="empty">No synthetic probe runs yet.</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="section">
      <h2><span>Recent Ledger Transactions (Masked VPAs)</span><span id="last-updated" style="color:var(--muted);font-size:0.78rem;font-weight:400;"></span></h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Txn ID</th>
              <th>Payer → Payee</th>
              <th>Amount</th>
              <th>Ref</th>
              <th>Timestamp (UTC)</th>
              <th>Block Hash</th>
            </tr>
          </thead>
          <tbody id="ledger-body">
            <tr><td colspan="7" class="empty">Loading ledger...</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="section">
      <h2><span>Signed UPI QR Verifier</span></h2>
      <form class="qr-form" id="qr-form">
        <input type="text" id="qr-input" placeholder="upi://pay?pa=merchant@upi&amp;pn=Shop&amp;cu=INR&amp;sig=..." />
        <button type="submit" class="primary">Verify QR Signature</button>
      </form>
      <div id="qr-result"></div>
    </div>
  </div>

  <script>
    const el = (id) => document.getElementById(id);
    let lastBlockCount = null;
    const fmtMs = (ms) => (ms >= 10 ? `${Math.round(ms)}ms` : `${ms.toFixed(1)}ms`);
    const shortHash = (h) => (h && h.length > 14 ? h.slice(0, 12) + "…" : (h || "-"));
    const PROBE_LABELS = {
      p2p_roundtrip: "P2P Ping-Pong (₹1.00)",
      signed_qr_webhook: "Signed QR + Webhook",
      collect_flow: "Collect Request Flow",
      idempotent_retry: "Idempotent Retry",
      replay_defense: "Replay Attack Block",
      tampered_qr_block: "Tampered QR Block",
      forged_webhook_block: "Forged Webhook Block",
      ledger_integrity: "Ledger & Balance Audit",
    };

    function setPill(node, text, cls) {
      node.textContent = text;
      node.className = "pill" + (cls ? " " + cls : "");
    }

    function appendCell(tr, text, cls) {
      const td = document.createElement("td");
      if (cls) td.className = cls;
      td.textContent = text;
      tr.appendChild(td);
    }

    async function loadLedger() {
      try {
        const res = await fetch("/api/ledger?limit=25");
        const data = await res.json();
        const s = data.stats || {};
        el("stat-users").textContent = s.users_count ?? 0;
        el("stat-merchants").textContent = s.merchants_count ?? 0;
        el("stat-blocks").textContent = s.ledger_blocks ?? 0;
        el("stat-volume").textContent = "₹" + (s.total_volume ?? "0.00");
        el("stat-collects").textContent = s.pending_collects ?? 0;

        const kdf = data.kdf_profile || "unknown";
        setPill(el("kdf-pill"), "KDF: " + kdf, kdf === "benchmark" ? "warn" : "ok");
        const warn = el("warn-banner");
        if (kdf === "benchmark") {
          warn.style.display = "block";
          warn.textContent = "Benchmark KDF profile active (reduced scrypt N=1024). Use --kdf-profile standard for normal operation.";
        } else {
          warn.style.display = "none";
        }

        const tbody = el("ledger-body");
        tbody.textContent = "";
        const blocks = data.blocks || [];
        if (blocks.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 7;
          td.className = "empty";
          td.textContent = "No settled transactions yet.";
          tr.appendChild(td);
          tbody.appendChild(tr);
        } else {
          for (const b of blocks) {
            const tr = document.createElement("tr");
            appendCell(tr, String(b.idx), "mono");
            appendCell(tr, shortHash(b.txn_id), "mono");
            appendCell(tr, `${b.payer_masked} → ${b.payee_masked}`, "mono");
            appendCell(tr, `₹${b.amount}`, "amt");
            appendCell(tr, b.reference || "-", "mono");
            appendCell(tr, b.timestamp, "mono");
            appendCell(tr, shortHash(b.block_hash), "mono");
            tbody.appendChild(tr);
          }
        }
        el("last-updated").textContent = "Updated " + new Date().toLocaleTimeString();
        const curBlocks = s.ledger_blocks ?? 0;
        if (lastBlockCount !== null && curBlocks !== lastBlockCount) {
          verifyIntegrity();
        }
        lastBlockCount = curBlocks;
      } catch (err) {
        el("last-updated").textContent = "Connection error";
      }
    }

    async function loadProbes() {
      try {
        const res = await fetch("/api/probes/status?limit=20");
        const data = await res.json();
        const slo = data.slo_status || "IDLE";
        const uptime = data.overall_uptime_pct;
        el("stat-uptime").textContent = uptime !== null && uptime !== undefined ? `${uptime.toFixed(1)}%` : "—";
        const sloCls = slo === "HEALTHY" ? "ok" : (slo === "FAILING" ? "bad" : (slo === "DEGRADED" ? "warn" : ""));
        setPill(el("slo-pill"), `SLO: ${slo}${uptime !== null && uptime !== undefined ? " " + uptime.toFixed(1) + "%" : ""}`, sloCls);

        const runBtn = el("run-probes-btn");
        runBtn.disabled = !data.enabled;
        el("prober-meta").textContent = data.enabled
          ? `Every ${data.interval_seconds}s · Target ${data.slo_target_pct}% · ${data.total_runs_all || 0} checks recorded`
          : "Prober disabled (start with --enable-prober)";

        const grid = el("probe-grid");
        grid.textContent = "";
        const probes = data.probes || [];
        if (probes.length === 0) {
          const empty = document.createElement("div");
          empty.className = "empty";
          empty.textContent = data.enabled
            ? "Waiting for first canary cycle..."
            : "Start bank_server.py with --enable-prober or run python prober.py to stream live synthetic order flows.";
          grid.appendChild(empty);
        } else {
          for (const p of probes) {
            const card = document.createElement("div");
            card.className = "probe-card" + (p.last_ok ? "" : " fail");

            const top = document.createElement("div");
            top.className = "probe-top";
            const left = document.createElement("div");
            const title = document.createElement("div");
            title.className = "probe-title";
            title.textContent = PROBE_LABELS[p.probe_name] || p.probe_name;
            const cat = document.createElement("div");
            cat.className = "probe-cat";
            cat.textContent = p.category.replace("_", " ");
            left.appendChild(title);
            left.appendChild(cat);

            const badge = document.createElement("span");
            badge.className = "pill " + (p.last_ok ? "ok" : "bad");
            badge.textContent = p.last_ok ? "PASS" : `FAIL (${p.consecutive_failures})`;
            top.appendChild(left);
            top.appendChild(badge);
            card.appendChild(top);

            const metrics = document.createElement("div");
            metrics.className = "probe-metrics";
            let mText = `${p.uptime_pct.toFixed(1)}% · ${fmtMs(p.last_latency_ms)} · p95 ${fmtMs(p.latency_p95_ms)}`;
            if (p.webhook_p95_ms !== null && p.webhook_p95_ms !== undefined) {
              mText += ` · wh ${fmtMs(p.webhook_p95_ms)}`;
            }
            metrics.textContent = mText;
            card.appendChild(metrics);

            const spark = document.createElement("div");
            spark.className = "spark-bar";
            const outcomes = p.recent_outcomes || [];
            const pad = Math.max(0, 20 - outcomes.length);
            for (let i = 0; i < pad; i++) {
              const d = document.createElement("span");
              d.className = "spark-cell empty";
              spark.appendChild(d);
            }
            for (const ok of outcomes) {
              const d = document.createElement("span");
              d.className = "spark-cell" + (ok ? "" : " fail");
              spark.appendChild(d);
            }
            card.appendChild(spark);

            const detail = document.createElement("div");
            detail.className = "probe-detail";
            detail.title = p.last_detail;
            detail.textContent = `${p.last_order_ref} · ${p.last_detail}`;
            card.appendChild(detail);

            grid.appendChild(card);
          }
        }

        const tbody = el("probe-runs-body");
        tbody.textContent = "";
        const runs = data.recent_runs || [];
        if (runs.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 10;
          td.className = "empty";
          td.textContent = "No synthetic probe runs recorded yet.";
          tr.appendChild(td);
          tbody.appendChild(tr);
        } else {
          for (const r of runs) {
            const tr = document.createElement("tr");
            appendCell(tr, r.cycle_id.replace("CYC_", ""), "mono nowrap");
            appendCell(tr, r.probe_name, "mono nowrap");
            appendCell(tr, r.order_ref, "mono nowrap");
            appendCell(tr, r.ok ? "PASS" : "FAIL", (r.ok ? "badge-ok" : "badge-fail") + " nowrap");
            appendCell(tr, String(r.http_status), "mono nowrap");
            appendCell(tr, `${r.latency_ms.toFixed(1)}ms`, "mono nowrap");
            appendCell(tr, r.webhook_latency_ms !== null ? `${r.webhook_latency_ms.toFixed(1)}ms` : "—", "mono nowrap");
            appendCell(tr, shortHash(r.txn_id), "mono nowrap");
            appendCell(tr, r.detail, "");
            appendCell(tr, r.checked_at, "mono nowrap");
            tbody.appendChild(tr);
          }
        }
      } catch (err) {
        el("probe-msg").textContent = "Unable to load probe telemetry.";
      }
    }

    async function verifyIntegrity() {
      setPill(el("integrity-pill"), "Verifying...", "");
      try {
        const res = await fetch("/api/ledger/verify", { method: "POST" });
        const data = await res.json();
        if (data.valid) {
          setPill(el("integrity-pill"), "VERIFIED", "ok");
          el("integrity-detail").textContent =
            `Chain intact (${data.chain.block_count} blocks, head ${shortHash(data.chain.head_hash)}). ` +
            `Money conserved: ₹${data.reconciliation.total_initial} opening = ₹${data.reconciliation.total_current} current.`;
        } else {
          setPill(el("integrity-pill"), "TAMPERED", "bad");
          el("integrity-detail").textContent =
            `Chain error: ${data.chain.error || "none"} | Balance mismatches: ${data.reconciliation.mismatch_count}`;
        }
      } catch (err) {
        setPill(el("integrity-pill"), "ERROR", "bad");
      }
    }

    async function runProbesNow() {
      const btn = el("run-probes-btn");
      btn.disabled = true;
      el("probe-msg").textContent = "Running all 8 canary flows...";
      try {
        const res = await fetch("/api/probes/run", { method: "POST" });
        const data = await res.json();
        if (res.ok) {
          el("probe-msg").textContent = `Cycle ${data.cycle_id}: ${data.passed}/${data.total} checks passed.`;
          el("probe-msg").style.color = "#86efac";
        } else {
          el("probe-msg").textContent = data.message || `Probe trigger returned HTTP ${res.status}`;
          el("probe-msg").style.color = "#fcd34d";
        }
      } catch (err) {
        el("probe-msg").textContent = "Probe trigger failed.";
        el("probe-msg").style.color = "#fca5a5";
      } finally {
        await Promise.all([loadProbes(), loadLedger(), verifyIntegrity()]);
      }
    }

    el("refresh-btn").addEventListener("click", () => { loadLedger(); loadProbes(); });
    el("verify-btn").addEventListener("click", verifyIntegrity);
    el("run-probes-btn").addEventListener("click", runProbesNow);
    el("qr-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const uri = el("qr-input").value.trim();
      if (!uri) return;
      el("qr-result").textContent = "Verifying...";
      try {
        const res = await fetch("/api/qr/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ upi_uri: uri }),
        });
        const data = await res.json();
        if (data.status === "success") {
          const badge = data.signature_valid ? "VALID SIGNATURE" : "INVALID / UNSIGNED";
          el("qr-result").textContent =
            `${badge} — ${data.reason}\nPayee: ${data.payee_name} (${data.payee_vpa}) | Exists: ${data.payee_exists} | Amount: ${data.amount ? "₹" + data.amount : "Open (user enters)"}`;
          el("qr-result").style.color = data.signature_valid ? "#86efac" : "#fca5a5";
        } else {
          el("qr-result").textContent = "Error: " + (data.message || "Invalid URI");
          el("qr-result").style.color = "#fca5a5";
        }
      } catch (err) {
        el("qr-result").textContent = "Request failed.";
        el("qr-result").style.color = "#fca5a5";
      }
    });

    loadLedger();
    loadProbes();
    verifyIntegrity();
    setInterval(() => {
      if (el("auto-refresh").checked) {
        loadLedger();
        loadProbes();
      }
    }, 3000);
  </script>
</body>
</html>
"""
