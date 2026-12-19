"""Self-contained live web dashboard for the UPI simulation ledger (zero CDN deps)."""

from __future__ import annotations

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>UPI Simulation Ledger Dashboard</title>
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
    .wrap { max-width: 1180px; margin: 0 auto; padding: 24px 18px 48px; }
    header {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 12px; margin-bottom: 22px;
    }
    .brand h1 { margin: 0; font-size: 1.45rem; letter-spacing: -0.02em; }
    .brand p { margin: 4px 0 0; color: var(--muted); font-size: 0.9rem; }
    .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
    button {
      background: var(--panel-alt); color: var(--text); border: 1px solid var(--border);
      padding: 8px 14px; border-radius: 8px; cursor: pointer; font-weight: 600;
      transition: border-color 0.15s, background 0.15s;
    }
    button:hover { border-color: var(--accent); background: #1e2c4f; }
    button.primary { background: #0284c7; border-color: #38bdf8; color: #fff; }
    button.primary:hover { background: #0369a1; }
    .pill {
      display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px;
      border-radius: 999px; font-size: 0.78rem; font-weight: 600;
      border: 1px solid var(--border); background: var(--panel);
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
      gap: 14px; margin-bottom: 20px;
    }
    .card {
      background: rgba(19, 27, 49, 0.92); border: 1px solid var(--border);
      border-radius: 12px; padding: 16px;
    }
    .card .label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
    .card .val { margin-top: 8px; font-size: 1.55rem; font-weight: 700; font-variant-numeric: tabular-nums; }
    .section {
      background: rgba(19, 27, 49, 0.92); border: 1px solid var(--border);
      border-radius: 12px; padding: 18px; margin-bottom: 18px;
    }
    .section h2 { margin: 0 0 12px; font-size: 1.05rem; display: flex; align-items: center; justify-content: space-between; }
    .integrity-row { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; font-size: 0.9rem; color: var(--muted); }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
    th, td { padding: 10px 8px; text-align: left; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.04em; }
    td.mono { font-family: var(--mono); font-size: 0.8rem; color: #cbd5f5; }
    td.amt { font-weight: 700; font-variant-numeric: tabular-nums; color: #7dd3fc; }
    .empty { color: var(--muted); text-align: center; padding: 26px 8px; }
    .qr-form { display: flex; flex-wrap: wrap; gap: 10px; }
    input[type="text"] {
      flex: 1 1 360px; background: var(--bg); color: var(--text);
      border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
      font-family: var(--mono); font-size: 0.82rem;
    }
    input[type="text"]:focus { outline: none; border-color: var(--accent); }
    #qr-result { margin-top: 12px; font-size: 0.86rem; white-space: pre-wrap; color: var(--muted); }
    label.toggle { display: inline-flex; align-items: center; gap: 6px; font-size: 0.85rem; color: var(--muted); cursor: pointer; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>UPI Simulation Bank &amp; Ledger</h1>
        <p>Privacy-masked public view — ACID double-entry SQLite ledger with scrypt &amp; replay protection</p>
      </div>
      <div class="actions">
        <span id="kdf-pill" class="pill">KDF: ...</span>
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
    </div>

    <div class="section">
      <h2>
        <span>Ledger &amp; Double-Entry Integrity</span>
        <span id="integrity-pill" class="pill">Checking...</span>
      </h2>
      <div class="integrity-row" id="integrity-detail">Run verification to validate every block hash, index link, and account balance reconciliation.</div>
    </div>

    <div class="section">
      <h2><span>Recent Transactions (Masked VPAs)</span><span id="last-updated" style="color:var(--muted);font-size:0.78rem;font-weight:400;"></span></h2>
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
    const shortHash = (h) => (h && h.length > 14 ? h.slice(0, 12) + "…" : (h || "-"));

    function setPill(node, text, cls) {
      node.textContent = text;
      node.className = "pill" + (cls ? " " + cls : "");
    }

    async function loadLedger() {
      try {
        const res = await fetch("/api/ledger?limit=30");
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
            const cells = [
              { text: String(b.idx), cls: "mono" },
              { text: shortHash(b.txn_id), cls: "mono" },
              { text: `${b.payer_masked} → ${b.payee_masked}`, cls: "mono" },
              { text: `₹${b.amount}`, cls: "amt" },
              { text: b.reference || "-", cls: "mono" },
              { text: b.timestamp, cls: "mono" },
              { text: shortHash(b.block_hash), cls: "mono" },
            ];
            for (const c of cells) {
              const td = document.createElement("td");
              td.className = c.cls;
              td.textContent = c.text;
              tr.appendChild(td);
            }
            tbody.appendChild(tr);
          }
        }
        el("last-updated").textContent = "Updated " + new Date().toLocaleTimeString();
      } catch (err) {
        el("last-updated").textContent = "Connection error";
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

    el("refresh-btn").addEventListener("click", loadLedger);
    el("verify-btn").addEventListener("click", verifyIntegrity);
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
    verifyIntegrity();
    setInterval(() => { if (el("auto-refresh").checked) loadLedger(); }, 3000);
  </script>
</body>
</html>
"""
