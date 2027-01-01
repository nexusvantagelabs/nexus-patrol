/* Bespoke zero-dependency SVG charts & consultant-grade infrastructure infographics */
window.OpsCharts = (() => {
  "use strict";

  function esc(val) {
    return String(val ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function fmtBytes(bytes) {
    if (bytes === null || bytes === undefined || Number.isNaN(Number(bytes))) return "—";
    let n = Number(bytes);
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let u = 0;
    while (n >= 1024 && u < units.length - 1) {
      n /= 1024;
      u++;
    }
    return `${n < 10 && u > 0 ? n.toFixed(2) : n.toFixed(1)} ${units[u]}`;
  }

  function fmtShortTime(tsMs) {
    const d = new Date(tsMs);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  }

  // 1. Executive Health Score Gauge + 6-Pillar Breakdown
  function renderHealthGauge(container, health) {
    if (!container || !health) return;
    const score = Number(health.score || 0);
    const r = 52;
    const c = 2 * Math.PI * r;
    const offset = c - (Math.max(0, Math.min(100, score)) / 100) * c;
    const tone = score >= 90 ? "var(--ok)" : score >= 75 ? "var(--accent)" : score >= 55 ? "var(--warn)" : "var(--err)";

    const pillarsHtml = (health.pillars || []).map((p) => {
      const pct = p.max ? Math.round((p.score / p.max) * 100) : 0;
      const barTone = p.status === "ok" ? "var(--ok)" : p.status === "warning" ? "var(--warn)" : "var(--err)";
      return `
        <div class="pillar-row">
          <div class="pillar-top">
            <span class="pillar-name">${esc(p.label)}</span>
            <span class="pillar-meta mono">${esc(p.detail)} · <strong>${p.score}/${p.max}</strong></span>
          </div>
          <div class="meter-track"><div class="meter-bar" style="inline-size:${pct}%;background:${barTone};"></div></div>
        </div>`;
    }).join("");

    container.innerHTML = `
      <div class="health-layout">
        <div class="health-ring-box">
          <svg viewBox="0 0 132 132" class="health-ring-svg" aria-label="Operational Readiness Score ${score} out of 100">
            <circle cx="66" cy="66" r="${r}" fill="none" stroke="var(--rule)" stroke-width="9"></circle>
            <circle cx="66" cy="66" r="${r}" fill="none" stroke="${tone}" stroke-width="9"
              stroke-linecap="round" stroke-dasharray="${c.toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}"
              transform="rotate(-90 66 66)"></circle>
            <text x="66" y="63" text-anchor="middle" class="ring-num">${score}</text>
            <text x="66" y="81" text-anchor="middle" class="ring-sub">/ 100 · ${esc(health.grade)}</text>
          </svg>
          <div class="ring-caption">Composite Readiness Index</div>
        </div>
        <div class="pillar-list">${pillarsHtml}</div>
      </div>`;
  }

  // 2. Interactive Multi-Series Telemetry Chart (CPU % + RAM % with crosshair hover)
  function renderTelemetryChart(container, points, metricMode = "compute") {
    if (!container) return;
    if (!points || points.length < 2) {
      container.innerHTML = '<div class="chart-empty">Collecting telemetry samples (persisted every 15s)…</div>';
      return;
    }

    const W = 720;
    const H = 228;
    const pad = { top: 14, right: 16, bottom: 28, left: 42 };
    const plotW = W - pad.left - pad.right;
    const plotH = H - pad.top - pad.bottom;

    let series = [];
    let yMax = 100;
    let yUnit = "%";
    if (metricMode === "network") {
      const maxBps = Math.max(
        10240,
        ...points.map((p) => Math.max(Number(p.rx_bps || 0), Number(p.tx_bps || 0)))
      );
      yMax = maxBps * 1.15;
      yUnit = "net";
      series = [
        { key: "rx_bps", label: "Inbound (RX)", color: "var(--accent)", fill: true },
        { key: "tx_bps", label: "Outbound (TX)", color: "var(--ok)", fill: false },
      ];
    } else {
      series = [
        { key: "cpu", label: "CPU %", color: "var(--accent)", fill: true },
        { key: "mem", label: "Memory %", color: "var(--indigo)", fill: false },
      ];
    }

    const xOf = (i) => pad.left + (i / (points.length - 1)) * plotW;
    const yOf = (val) => pad.top + plotH - (Math.min(yMax, Math.max(0, val)) / yMax) * plotH;

    // Horizontal gridlines (4 divisions)
    let gridSvg = "";
    for (let g = 0; g <= 4; g++) {
      const frac = g / 4;
      const y = pad.top + plotH - frac * plotH;
      const v = frac * yMax;
      const lbl = yUnit === "%" ? `${Math.round(v)}%` : fmtBytes(v).replace(/\.0 /, " ") + "/s";
      gridSvg += `
        <line x1="${pad.left}" y1="${y.toFixed(1)}" x2="${W - pad.right}" y2="${y.toFixed(1)}" class="chart-grid" />
        <text x="${pad.left - 8}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" class="chart-axis">${esc(lbl)}</text>`;
    }

    // X-axis time ticks (5 evenly spaced)
    let xTicksSvg = "";
    const tickCount = Math.min(5, points.length);
    for (let t = 0; t < tickCount; t++) {
      const idx = Math.round((t / (tickCount - 1)) * (points.length - 1));
      const x = xOf(idx);
      xTicksSvg += `<text x="${x.toFixed(1)}" y="${H - 7}" text-anchor="middle" class="chart-axis">${esc(fmtShortTime(points[idx].ts))}</text>`;
    }

    // Series paths
    let pathsSvg = "";
    series.forEach((s, sIdx) => {
      const coords = points.map((p, i) => [xOf(i), yOf(Number(p[s.key] || 0))]);
      const lineStr = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
      if (s.fill) {
        const areaStr = `${pad.left},${pad.top + plotH} ${lineStr} ${W - pad.right},${pad.top + plotH}`;
        pathsSvg += `<polygon points="${areaStr}" fill="url(#chartGrad-${sIdx})" />`;
      }
      pathsSvg += `<polyline points="${lineStr}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round" />`;
    });

    const latest = points[points.length - 1];
    const legendHtml = series.map((s) => {
      const raw = Number(latest[s.key] || 0);
      const formatted = yUnit === "%" ? `${raw.toFixed(1)}%` : `${fmtBytes(raw)}/s`;
      return `<span class="legend-item"><i style="background:${s.color}"></i>${esc(s.label)}: <strong class="mono">${esc(formatted)}</strong></span>`;
    }).join("");

    container.innerHTML = `
      <div class="chart-legend-row">
        <div class="chart-legend">${legendHtml}</div>
        <div class="chart-hover-readout mono" data-readout>Hover chart to inspect</div>
      </div>
      <div class="chart-canvas-wrap">
        <svg viewBox="0 0 ${W} ${H}" class="telemetry-svg" role="img" aria-label="Time series telemetry chart">
          <defs>
            <linearGradient id="chartGrad-0" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="var(--accent)" stop-opacity="0.22"></stop>
              <stop offset="100%" stop-color="var(--accent)" stop-opacity="0.01"></stop>
            </linearGradient>
          </defs>
          ${gridSvg}
          ${xTicksSvg}
          ${pathsSvg}
          <line class="chart-crosshair" x1="0" y1="${pad.top}" x2="0" y2="${pad.top + plotH}" visibility="hidden" />
          <circle class="chart-dot-0" r="4" fill="${series[0].color}" stroke="var(--surface)" stroke-width="2" visibility="hidden" />
          <circle class="chart-dot-1" r="4" fill="${series[1].color}" stroke="var(--surface)" stroke-width="2" visibility="hidden" />
          <rect class="chart-hit" x="${pad.left}" y="${pad.top}" width="${plotW}" height="${plotH}" fill="transparent" />
        </svg>
      </div>`;

    // Interactive crosshair
    const svg = container.querySelector("svg");
    const hit = svg.querySelector(".chart-hit");
    const cross = svg.querySelector(".chart-crosshair");
    const dot0 = svg.querySelector(".chart-dot-0");
    const dot1 = svg.querySelector(".chart-dot-1");
    const readout = container.querySelector("[data-readout]");

    hit.addEventListener("pointermove", (ev) => {
      const rect = svg.getBoundingClientRect();
      const svgX = ((ev.clientX - rect.left) / rect.width) * W;
      const frac = Math.max(0, Math.min(1, (svgX - pad.left) / plotW));
      const idx = Math.round(frac * (points.length - 1));
      const pt = points[idx];
      const cx = xOf(idx);
      const y0 = yOf(Number(pt[series[0].key] || 0));
      const y1 = yOf(Number(pt[series[1].key] || 0));

      cross.setAttribute("x1", cx);
      cross.setAttribute("x2", cx);
      cross.setAttribute("visibility", "visible");
      dot0.setAttribute("cx", cx);
      dot0.setAttribute("cy", y0);
      dot0.setAttribute("visibility", "visible");
      dot1.setAttribute("cx", cx);
      dot1.setAttribute("cy", y1);
      dot1.setAttribute("visibility", "visible");

      const v0 = yUnit === "%" ? `${Number(pt[series[0].key]).toFixed(1)}%` : `${fmtBytes(pt[series[0].key])}/s`;
      const v1 = yUnit === "%" ? `${Number(pt[series[1].key]).toFixed(1)}%` : `${fmtBytes(pt[series[1].key])}/s`;
      readout.textContent = `${fmtShortTime(pt.ts)} · ${series[0].label} ${v0} · ${series[1].label} ${v1}`;
    });

    hit.addEventListener("pointerleave", () => {
      cross.setAttribute("visibility", "hidden");
      dot0.setAttribute("visibility", "hidden");
      dot1.setAttribute("visibility", "hidden");
      readout.textContent = "Hover chart to inspect";
    });
  }

  // 3. Bespoke Live Backup & DR Architecture Topology Infographic
  function renderArchitectureInfographic(container, overview, onNavigate) {
    if (!container || !overview) return;
    const bs = overview.backups_summary || {};
    const lr = bs.local_restic || {};
    const gd = bs.gdrive_restic || {};
    const cfg = bs.config || {};
    const pathCount = (cfg.candidate_paths || []).length || 7;
    const localSize = lr.exists ? fmtBytes(lr.size_bytes) : "—";
    const localSnaps = lr.snapshot_count ?? 0;
    const gdSize = gd.used_bytes !== null && gd.used_bytes !== undefined ? fmtBytes(gd.used_bytes) : "—";
    const gdSnaps = gd.snapshot_count ?? 0;
    const gdAuth = gd.private_client_id ? "Private OAuth" : "Shared Client";
    const stagedCount = bs.restore_staged_count ?? 0;

    const locTone = lr.error ? "var(--err)" : localSnaps > 0 ? "var(--ok)" : "var(--warn)";
    const gdTone = gd.error ? "var(--err)" : gdSnaps > 0 ? "var(--ok)" : "var(--warn)";
    const parity = localSnaps > 0 && gdSnaps > 0 ? "Local + Off-Site Parity Verified" : "Awaiting Full Parity";

    container.innerHTML = `
      <div class="topo-wrap">
        <svg viewBox="0 0 920 264" class="topo-svg" role="img" aria-label="Live VPS Backup and Disaster Recovery Topology">
          <defs>
            <marker id="arrowHead" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="var(--muted)" />
            </marker>
          </defs>

          <!-- Connectors -->
          <path d="M 196 132 L 246 132" class="topo-edge" marker-end="url(#arrowHead)" />
          <path d="M 432 108 C 464 108, 462 64, 496 64" class="topo-edge" marker-end="url(#arrowHead)" />
          <path d="M 432 156 C 464 156, 462 200, 496 200" class="topo-edge" marker-end="url(#arrowHead)" />
          <path d="M 696 64 C 724 64, 720 116, 744 124" class="topo-edge topo-edge-dashed" marker-end="url(#arrowHead)" />
          <path d="M 696 200 C 724 200, 720 148, 744 140" class="topo-edge topo-edge-dashed" marker-end="url(#arrowHead)" />

          <!-- Node 1: VPS Sources -->
          <g class="topo-node" data-nav="vps" transform="translate(14, 62)">
            <rect width="182" height="140" rx="10" class="topo-box" />
            <circle cx="18" cy="22" r="4.5" fill="var(--accent)" />
            <text x="30" y="26" class="topo-kicker">SOURCE HOST</text>
            <text x="16" y="52" class="topo-title">${esc(overview.vps?.hostname || "VPS")}</text>
            <text x="16" y="72" class="topo-meta">${pathCount} protected trees</text>
            <text x="16" y="92" class="topo-mono">/home · /opt · /etc</text>
            <text x="16" y="108" class="topo-mono">/root · docker volumes</text>
            <text x="16" y="128" class="topo-foot">nice 19 · ionice idle</text>
          </g>

          <!-- Node 2: Restic Engine -->
          <g class="topo-node" data-nav="handbook" transform="translate(248, 62)">
            <rect width="184" height="140" rx="10" class="topo-box topo-box-accent" />
            <circle cx="18" cy="22" r="4.5" fill="var(--ok)" />
            <text x="30" y="26" class="topo-kicker">BACKUP ENGINE</text>
            <text x="16" y="52" class="topo-title">Restic v0.16</text>
            <text x="16" y="72" class="topo-meta">AES-256 + Dedup</text>
            <text x="16" y="94" class="topo-mono">Schedule: 03:00 daily</text>
            <text x="16" y="110" class="topo-mono">Prune: 7d / 4w / 6m</text>
            <text x="16" y="128" class="topo-foot">Lock: /run/vps-backup.lock</text>
          </g>

          <!-- Node 3A: Local Vault -->
          <g class="topo-node" data-nav="local" transform="translate(498, 12)">
            <rect width="198" height="106" rx="10" class="topo-box" />
            <circle cx="18" cy="22" r="4.5" fill="${locTone}" />
            <text x="30" y="26" class="topo-kicker">TIER 1 · LOCAL VAULT</text>
            <text x="16" y="50" class="topo-title">${esc(localSize)}</text>
            <text x="16" y="70" class="topo-meta">${localSnaps} snapshot(s) · Fast rollback</text>
            <text x="16" y="92" class="topo-mono">/var/backups/restic</text>
          </g>

          <!-- Node 3B: Google Drive Vault -->
          <g class="topo-node" data-nav="gdrive" transform="translate(498, 146)">
            <rect width="198" height="106" rx="10" class="topo-box" />
            <circle cx="18" cy="22" r="4.5" fill="${gdTone}" />
            <text x="30" y="26" class="topo-kicker">TIER 2 · OFF-SITE CLOUD</text>
            <text x="16" y="50" class="topo-title">${esc(gdSize)}</text>
            <text x="16" y="70" class="topo-meta">${gdSnaps} snapshot(s) · ${esc(gdAuth)}</text>
            <text x="16" y="92" class="topo-mono">Cap: 900 GiB · rclone:gdrive</text>
          </g>

          <!-- Node 4: Recovery Staging -->
          <g class="topo-node" data-nav="recovery" transform="translate(746, 62)">
            <rect width="160" height="140" rx="10" class="topo-box" />
            <circle cx="18" cy="22" r="4.5" fill="var(--indigo)" />
            <text x="30" y="26" class="topo-kicker">SAFE RECOVERY</text>
            <text x="16" y="52" class="topo-title">Stage Restore</text>
            <text x="16" y="72" class="topo-meta">${stagedCount} staged folder(s)</text>
            <text x="16" y="94" class="topo-mono">Zero live overwrite</text>
            <text x="16" y="110" class="topo-mono">Path filter support</text>
            <text x="16" y="128" class="topo-foot">/var/backups/restore…</text>
          </g>
        </svg>
        <div class="topo-footer">
          <span class="badge ${localSnaps > 0 && gdSnaps > 0 ? "badge-ok" : "badge-warn"}">${esc(parity)}</span>
          <span class="muted">Click any node in the architecture diagram to open its control plane.</span>
        </div>
      </div>`;

    if (onNavigate) {
      container.querySelectorAll(".topo-node[data-nav]").forEach((node) => {
        node.addEventListener("click", () => onNavigate(node.dataset.nav));
      });
    }
  }

  // 4. Donut Chart Renderer (reusable for Storage Breakdown & Docker Fleet)
  function renderDonut(container, segments, centerTop, centerBottom) {
    if (!container) return;
    const total = segments.reduce((a, s) => a + Math.max(0, Number(s.value || 0)), 0) || 1;
    const r = 44;
    const c = 2 * Math.PI * r;
    let accum = 0;

    const arcs = segments.map((s) => {
      const val = Math.max(0, Number(s.value || 0));
      const len = (val / total) * c;
      const dashOffset = c - accum;
      accum += len;
      if (len <= 0.1) return "";
      return `<circle cx="60" cy="60" r="${r}" fill="none" stroke="${s.color}" stroke-width="12"
        stroke-dasharray="${len.toFixed(2)} ${(c - len).toFixed(2)}" stroke-dashoffset="${dashOffset.toFixed(2)}"
        transform="rotate(-90 60 60)"></circle>`;
    }).join("");

    const legend = segments.map((s) => {
      const pct = ((Math.max(0, Number(s.value || 0)) / total) * 100).toFixed(1);
      return `
        <div class="donut-leg-row">
          <span class="donut-leg-label"><i style="background:${s.color}"></i>${esc(s.label)}</span>
          <span class="donut-leg-val mono">${esc(s.display)} <span class="muted">(${pct}%)</span></span>
        </div>`;
    }).join("");

    container.innerHTML = `
      <div class="donut-layout">
        <svg viewBox="0 0 120 120" class="donut-svg" aria-hidden="true">
          <circle cx="60" cy="60" r="${r}" fill="none" stroke="var(--rule)" stroke-width="12"></circle>
          ${arcs}
          <text x="60" y="57" text-anchor="middle" class="donut-center-top">${esc(centerTop)}</text>
          <text x="60" y="72" text-anchor="middle" class="donut-center-sub">${esc(centerBottom)}</text>
        </svg>
        <div class="donut-legend">${legend}</div>
      </div>`;
  }

  // 5. Retention Waterfall Infographic (7 Daily -> 4 Weekly -> 6 Monthly)
  function renderRetentionInfographic(container) {
    if (!container) return;
    const dailyDots = Array.from({ length: 7 }, (_, i) => `<rect x="${24 + i * 24}" y="54" width="16" height="24" rx="4" fill="var(--accent)" opacity="${(0.45 + i * 0.08).toFixed(2)}" />`).join("");
    const weeklyDots = Array.from({ length: 4 }, (_, i) => `<rect x="${254 + i * 32}" y="54" width="22" height="24" rx="4" fill="var(--ok)" opacity="${(0.55 + i * 0.12).toFixed(2)}" />`).join("");
    const monthlyDots = Array.from({ length: 6 }, (_, i) => `<rect x="${444 + i * 32}" y="54" width="22" height="24" rx="4" fill="var(--indigo)" opacity="${(0.5 + i * 0.08).toFixed(2)}" />`).join("");

    container.innerHTML = `
      <svg viewBox="0 0 676 122" class="infographic-svg" role="img" aria-label="Restic retention policy: 7 daily, 4 weekly, 6 monthly snapshots">
        <!-- Tier 1 -->
        <rect x="10" y="10" width="194" height="102" rx="8" class="topo-box" />
        <text x="24" y="30" class="topo-kicker">HOT ROLLBACK</text>
        <text x="24" y="45" class="topo-meta">7 Daily Snapshots</text>
        ${dailyDots}
        <text x="24" y="99" class="topo-foot">Last 7 days · 03:00 daily</text>

        <text x="219" y="66" text-anchor="middle" class="topo-arrow-txt">→</text>

        <!-- Tier 2 -->
        <rect x="236" y="10" width="154" height="102" rx="8" class="topo-box" />
        <text x="252" y="30" class="topo-kicker">MID-TERM</text>
        <text x="252" y="45" class="topo-meta">4 Weekly Snapshots</text>
        ${weeklyDots}
        <text x="252" y="99" class="topo-foot">Last 1 month · Pruned Sun</text>

        <text x="406" y="66" text-anchor="middle" class="topo-arrow-txt">→</text>

        <!-- Tier 3 -->
        <rect x="424" y="10" width="242" height="102" rx="8" class="topo-box" />
        <text x="442" y="30" class="topo-kicker">LONG-TERM ARCHIVE</text>
        <text x="442" y="45" class="topo-meta">6 Monthly Milestones (~17 max)</text>
        ${monthlyDots}
        <text x="442" y="99" class="topo-foot">Deduplicated chunks — only deltas added</text>
      </svg>`;
  }

  // 6. Google Drive 2-Tier Quota Graphic
  function renderGDriveQuotaGraphic(container, gd) {
    if (!container || !gd) return;
    const cap = gd.cap_bytes || 900 * 1024 ** 3;
    const used = gd.used_bytes || 0;
    const capPct = Math.min(100, (used / cap) * 100);

    const qTotal = gd.quota_total_bytes || 1;
    const qVault = Math.min(qTotal, used);
    const qOtherDrive = Math.max(0, (gd.quota_used_bytes || 0) - qVault);
    const qOtherGoogle = Math.max(0, gd.quota_other_bytes || 0);
    const qFree = Math.max(0, gd.quota_free_bytes || 0);

    const segs = [
      { label: "Restic Vault", val: qVault, color: "var(--accent)" },
      { label: "Other Drive Files", val: qOtherDrive, color: "var(--indigo)" },
      { label: "Other Google Storage", val: qOtherGoogle, color: "var(--warn)" },
      { label: "Available", val: qFree, color: "var(--rule-strong)" },
    ];

    const stackedHtml = segs.map((s) => {
      const pct = (s.val / qTotal) * 100;
      return `<div class="stack-seg" style="inline-size:${Math.max(pct > 0 ? 0.6 : 0, pct).toFixed(2)}%;background:${s.color};" title="${esc(s.label)}: ${esc(fmtBytes(s.val))} (${pct.toFixed(1)}%)"></div>`;
    }).join("");

    const legHtml = segs.map((s) => `
      <span class="legend-item"><i style="background:${s.color}"></i>${esc(s.label)}: <strong class="mono">${esc(fmtBytes(s.val))}</strong></span>
    `).join("");

    container.innerHTML = `
      <div class="quota-graphic">
        <div class="quota-tier">
          <div class="quota-tier-head">
            <span>Safety Cap Budget (Hard Stop at 900 GiB)</span>
            <span class="mono"><strong>${esc(fmtBytes(used))}</strong> / 900.0 GiB (${capPct.toFixed(1)}%)</span>
          </div>
          <div class="cap-bar-track">
            <div class="cap-bar-fill" style="inline-size:${Math.max(capPct > 0 ? 1 : 0, capPct).toFixed(2)}%;background:${capPct >= 90 ? "var(--err)" : capPct >= 75 ? "var(--warn)" : "var(--accent)"};"></div>
            <span class="cap-marker" style="inset-inline-start:75%;" title="75% warning threshold"></span>
            <span class="cap-marker cap-marker-crit" style="inset-inline-start:90%;" title="90% critical threshold"></span>
          </div>
        </div>
        <div class="quota-tier">
          <div class="quota-tier-head">
            <span>Google Account Quota Allocation</span>
            <span class="mono"><strong>${esc(fmtBytes(qFree))}</strong> free of ${esc(fmtBytes(qTotal))}</span>
          </div>
          <div class="stacked-bar">${stackedHtml}</div>
          <div class="chart-legend" style="margin-block-start:0.55rem;">${legHtml}</div>
        </div>
      </div>`;
  }

  // 7. 24-Hour Cron Schedule Timeline / Heatmap
  function renderCronHeatmap(container, hourly) {
    if (!container || !hourly || !hourly.length) return;
    const maxCount = Math.max(1, ...hourly.map((h) => h.count || 0));

    const bars = hourly.map((h) => {
      const pct = Math.max(6, Math.round((h.count / maxCount) * 100));
      const hasHighlight = h.highlights && h.highlights.length > 0;
      const isBackupHour = (h.highlights || []).some((x) => x.includes("VPS Backup"));
      const color = isBackupHour ? "var(--ok)" : hasHighlight ? "var(--accent)" : "var(--muted-bar)";
      const tip = `${String(h.hour).padStart(2, "0")}:00 — ${h.count} scheduled firing(s) (${h.user} user, ${h.system} sys)${hasHighlight ? " · " + h.highlights.join(", ") : ""}`;
      return `
        <div class="heat-col" title="${esc(tip)}">
          <div class="heat-bar-area">
            ${isBackupHour ? '<span class="heat-pin">03:00</span>' : ""}
            <div class="heat-bar" style="block-size:${pct}%;background:${color};"></div>
          </div>
          <span class="heat-lbl mono">${String(h.hour).padStart(2, "0")}</span>
        </div>`;
    }).join("");

    const milestones = hourly
      .filter((h) => h.highlights && h.highlights.length)
      .map((h) => `<span class="milestone-chip mono"><strong>${String(h.hour).padStart(2, "0")}:00</strong> ${esc(h.highlights.join(" · "))}</span>`)
      .join("");

    container.innerHTML = `
      <div class="heatmap-wrap">
        <div class="heatmap-grid">${bars}</div>
        <div class="milestone-strip">${milestones}</div>
      </div>`;
  }

  // 8. Backup Run Compression & Performance Infographic
  function renderBackupRunsChart(container, runs) {
    if (!container) return;
    if (!runs || !runs.length) {
      container.innerHTML = '<div class="chart-empty">No completed backup runs logged yet.</div>';
      return;
    }

    const html = runs.slice(0, 6).map((r) => {
      const raw = Number(r.raw_gib || 0);
      const stored = Number(r.stored_gib || 0);
      const ratio = raw > 0 && stored > 0 ? Math.round((1 - stored / raw) * 100) : null;
      const storedPct = raw > 0 ? Math.max(4, Math.min(100, (stored / raw) * 100)) : 0;
      const badgeCls = r.target === "gdrive" ? "badge-info" : "badge-ok";
      return `
        <div class="run-bar-row">
          <div class="run-bar-head">
            <div class="run-bar-left">
              <span class="badge ${badgeCls}">${esc(r.target === "gdrive" ? "Google Drive" : "Local")}</span>
              <span class="mono">${esc(r.snapshot_id || "—")}</span>
              <span class="muted mono">${esc(r.completed_at || r.started_at || "—")}</span>
            </div>
            <div class="run-bar-right mono">
              ${r.duration ? `<strong>${esc(r.duration)}</strong>` : "—"}
              ${ratio !== null ? ` · <span class="ok-text">${ratio}% saved</span>` : ""}
            </div>
          </div>
          <div class="compress-track" title="Raw scanned ${raw.toFixed(1)} GiB → Stored ${stored.toFixed(2)} GiB">
            <div class="compress-stored" style="inline-size:${storedPct.toFixed(1)}%;"></div>
          </div>
          <div class="run-bar-sub mono">
            <span>Scanned: ${raw ? raw.toFixed(1) + " GiB" : "—"} (${r.files ? r.files.toLocaleString() + " files" : "—"})</span>
            <span>Stored: <strong>${stored ? stored.toFixed(2) + " GiB" : "—"}</strong></span>
          </div>
        </div>`;
    }).join("");

    container.innerHTML = `<div class="runs-list">${html}</div>`;
  }

  // 9. Privilege-Separation Security Blueprint SVG (for Operator Handbook)
  function renderSecurityBlueprint(container) {
    if (!container) return;
    container.innerHTML = `
      <svg viewBox="0 0 860 170" class="infographic-svg" role="img" aria-label="Dashboard security and privilege separation architecture">
        <defs>
          <marker id="secArr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
            <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="var(--muted)" />
          </marker>
        </defs>

        <rect x="8" y="16" width="174" height="138" rx="9" class="topo-box" />
        <text x="22" y="38" class="topo-kicker">1. ACCESS LAYER</text>
        <text x="22" y="60" class="topo-title">Tailnet Only</text>
        <text x="22" y="82" class="topo-mono">127.0.0.1:8090</text>
        <text x="22" y="98" class="topo-mono">&lt;tailscale-ip&gt;:8090</text>
        <text x="22" y="122" class="topo-foot">Never bound to 0.0.0.0</text>

        <line x1="184" y1="85" x2="220" y2="85" class="topo-edge" marker-end="url(#secArr)" />

        <rect x="224" y="16" width="194" height="138" rx="9" class="topo-box topo-box-accent" />
        <text x="238" y="38" class="topo-kicker">2. WEB SERVER</text>
        <text x="238" y="60" class="topo-title">FastAPI (Non-Root)</text>
        <text x="238" y="82" class="topo-mono">User: non-root app user</text>
        <text x="238" y="98" class="topo-mono">ProtectSystem=strict</text>
        <text x="238" y="122" class="topo-foot">Cannot read secrets or keys</text>

        <line x1="420" y1="62" x2="458" y2="62" class="topo-edge" marker-end="url(#secArr)" />
        <line x1="458" y1="112" x2="420" y2="112" class="topo-edge topo-edge-dashed" marker-end="url(#secArr)" />

        <rect x="462" y="16" width="184" height="138" rx="9" class="topo-box" />
        <text x="476" y="38" class="topo-kicker">3. GUARDED BRIDGE</text>
        <text x="476" y="60" class="topo-title">7 Fixed Tokens</text>
        <text x="476" y="82" class="topo-mono">collect · collect-remote</text>
        <text x="476" y="98" class="topo-mono">run-backup-{local,gd,all}</text>
        <text x="476" y="114" class="topo-mono">run-restore (staged)</text>
        <text x="476" y="136" class="topo-foot">/etc/sudoers.d/vps-dashboard</text>

        <line x1="648" y1="85" x2="684" y2="85" class="topo-edge" marker-end="url(#secArr)" />

        <rect x="688" y="16" width="164" height="138" rx="9" class="topo-box" />
        <text x="702" y="38" class="topo-kicker">4. ROOT WORKERS</text>
        <text x="702" y="60" class="topo-title">Systemd Units</text>
        <text x="702" y="82" class="topo-mono">5m status collector</text>
        <text x="702" y="98" class="topo-mono">Redacted JSON out</text>
        <text x="702" y="122" class="topo-foot">PID 1 clean namespace</text>
      </svg>`;
  }

  // 10. Horizontal Bar Chart (Attack Scenarios, Top Countries, Top Web Probes, optionally with Ban button)
  function renderHorizontalBars(container, items, valueKey = "count", labelKey = "label", color = "var(--err)", banReason = null) {
    if (!container) return;
    if (!items || !items.length) {
      container.innerHTML = '<div class="chart-empty">No events recorded in the current window.</div>';
      return;
    }
    const maxVal = Math.max(1, ...items.map((x) => Number(x[valueKey] || 0)));
    container.innerHTML = `<div class="hbar-list">${items.map((x) => {
      const v = Number(x[valueKey] || 0);
      const lbl = x[labelKey];
      const pct = Math.max(4, Math.round((v / maxVal) * 100));
      const banBtn = banReason
        ? `<button type="button" class="btn btn-sm btn-danger" style="padding:0.1rem 0.42rem;font-size:0.68rem;" data-ban-target="${esc(lbl)}" data-ban-reason="${esc(banReason)}">Ban</button>`
        : "";
      return `
        <div class="hbar-row">
          <div class="hbar-head">
            <span class="hbar-label mono" title="${esc(lbl)}">${esc(lbl)}</span>
            <span class="hbar-val mono" style="display:inline-flex;align-items:center;gap:0.4rem;"><strong>${v.toLocaleString()}</strong>${banBtn}</span>
          </div>
          <div class="meter-track"><div class="meter-bar" style="inline-size:${pct}%;background:${color};"></div></div>
        </div>`;
    }).join("")}</div>`;
  }

  // 11. 24-Hour Intrusion / SSH Activity Timeline Bars
  function renderThreatTimeline(container, hourly, unitLabel = "CrowdSec alerts") {
    if (!container || !hourly || !hourly.length) return;
    const total = hourly.reduce((a, h) => a + Number(h.count || 0), 0);
    const maxCount = Math.max(1, ...hourly.map((h) => Number(h.count || 0)));
    const bars = hourly.map((h) => {
      const c = Number(h.count || 0);
      const pct = c === 0 ? 4 : Math.max(10, Math.round((c / maxCount) * 100));
      const color = c === 0 ? "var(--rule-strong)" : c >= maxCount * 0.7 ? "var(--err)" : "var(--warn)";
      return `
        <div class="heat-col" title="${String(h.hour).padStart(2, "0")}:00 — ${c} ${esc(unitLabel)}">
          <div class="heat-bar-area">
            <div class="heat-bar" style="block-size:${pct}%;background:${color};"></div>
          </div>
          <span class="heat-lbl mono">${String(h.hour).padStart(2, "0")}</span>
        </div>`;
    }).join("");
    container.innerHTML = `
      <div class="heatmap-wrap">
        <div class="heatmap-grid">${bars}</div>
        <div class="muted mono" style="font-size:0.74rem;">Total ${esc(unitLabel)} in last 24h: <strong>${total}</strong> (server local time)</div>
      </div>`;
  }

  // 12. 7-Day Daily Bar Chart (e.g. Failed SSH Attempts per day)
  function renderDailyBars(container, days, color = "var(--accent)") {
    if (!container || !days || !days.length) {
      if (container) container.innerHTML = '<div class="chart-empty">No 7-day history yet.</div>';
      return;
    }
    const maxVal = Math.max(1, ...days.map((d) => Number(d.count || 0)));
    const total = days.reduce((a, d) => a + Number(d.count || 0), 0);
    const cols = days.map((d) => {
      const c = Number(d.count || 0);
      const pct = c === 0 ? 4 : Math.max(12, Math.round((c / maxVal) * 100));
      const barCol = c === 0 ? "var(--rule-strong)" : c >= maxVal * 0.75 ? "var(--err)" : color;
      return `
        <div class="daily-col" title="${esc(d.date)}: ${c} failed attempt(s)">
          <span class="daily-val mono">${c}</span>
          <div class="daily-bar-area"><div class="heat-bar" style="block-size:${pct}%;background:${barCol};"></div></div>
          <span class="heat-lbl mono">${esc(d.label)}</span>
        </div>`;
    }).join("");
    container.innerHTML = `
      <div class="heatmap-wrap">
        <div class="daily-grid">${cols}</div>
        <div class="muted mono" style="font-size:0.73rem;">7-day total: <strong>${total}</strong> failed SSH attempts</div>
      </div>`;
  }

  return {
    fmtBytes,
    renderHealthGauge,
    renderTelemetryChart,
    renderArchitectureInfographic,
    renderDonut,
    renderRetentionInfographic,
    renderGDriveQuotaGraphic,
    renderCronHeatmap,
    renderBackupRunsChart,
    renderSecurityBlueprint,
    renderHorizontalBars,
    renderThreatTimeline,
    renderDailyBars,
  };
})();
