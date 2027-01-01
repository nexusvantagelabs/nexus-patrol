(() => {
  "use strict";

  const VIEW_META = {
    overview: ["Executive Overview", "Real-time operational posture, backup parity, and scheduled automation"],
    vps: ["Host Telemetry", "Persisted 24-hour CPU, memory, network throughput, disks, and top processes"],
    fleet: ["Fleet & Services", "Systemd daemons, Let's Encrypt TLS certificates, and Docker stacks"],
    local: ["Local Vault", "On-disk restic repository, retention policy, exclusions, and workspace archives"],
    gdrive: ["Off-Site Cloud Vault", "Encrypted off-site rclone snapshots, safety cap governance, and quota allocation"],
    recovery: ["Recovery & Logs", "Safe staged extractions into /var/backups/restore-staging and live operation logs"],
    alerts: ["Alerts Center", "Unified triage for resource thresholds, security events, backups, and OS patches"],
    threats: ["Threat & Intrusion", "Past & active penetration attempts from CrowdSec, Fail2Ban, SSH, and Nginx"],
    updates: ["Security Updates", "Live APT package upgrades cross-referenced with CISA KEV & Ubuntu USN feeds"],
    crons: ["Crons & Timers", "24-hour automation timeline, system cron.d, user crontabs, and systemd timers"],
    handbook: ["Operator Handbook", "Architecture schematics, rollback playbooks, management commands, and FAQ"],
  };

  const state = {
    authenticated: false,
    username: null,
    activeTab: "overview",
    overview: null,
    vps: null,
    backups: null,
    crons: null,
    alertsData: null,
    securityData: null,
    updatesData: null,
    alertCat: "all",
    threatSearch: "",
    sshCat: "all",
    sshSearch: "",
    updFilter: "all",
    telemetryWindow: "1h",
    telemetryMetric: "compute",
    telemetryPoints: [],
    dockerStack: "all",
    dockerSearch: "",
    archiveDir: "all",
    archiveSearch: "",
    logSearch: "",
    cronSource: "all",
    cronSearch: "",
    pendingBackupMode: "all",
    pendingRestoreSource: "local",
    pendingBan: { action: "ban", target: "", reason: "dashboard-manual-ban" },
    bannerTab: null,
    policy: null,
    policyDirty: { local: false, gdrive: false },
    pendingPolicyTarget: "local",
    bannerTimer: null,
    timer: null,
    handbookRendered: false,
  };

  // Fallback for <dialog closedby="any">
  if (typeof HTMLDialogElement !== "undefined" && !("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    document.querySelectorAll('dialog[closedby="any"]').forEach((dialog) => {
      let pressedOutside = false;
      dialog.addEventListener("pointerdown", (e) => { pressedOutside = outside(e, dialog); });
      dialog.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e, dialog)) dialog.close(); });
    });
  }

  const $ = (id) => document.getElementById(id);
  const C = window.OpsCharts;

  function esc(val) {
    return String(val ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  const fmtBytes = (b) => C.fmtBytes(b);
  const fmtRate = (bps) => `${fmtBytes(bps)}/s`;

  function fmtUptime(sec) {
    if (!sec && sec !== 0) return "—";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
  }

  function fmtRelFuture(iso) {
    if (!iso) return "—";
    const ms = new Date(iso).getTime() - Date.now();
    if (Number.isNaN(ms)) return "—";
    if (ms < 0) return "due now";
    const s = Math.floor(ms / 1000);
    if (s < 60) return `in ${s}s`;
    const m = Math.floor(s / 60);
    if (m < 60) return `in ${m}m`;
    const h = Math.floor(m / 60);
    if (h < 48) return `in ${h}h ${m % 60}m`;
    const d = Math.floor(h / 24);
    return `in ${d}d ${h % 24}h`;
  }

  function fmtRelPast(sec) {
    if (sec === null || sec === undefined) return "unavailable";
    if (sec < 60) return `${sec}s ago`;
    const m = Math.floor(sec / 60);
    if (m < 60) return `${m}m ago`;
    const h = Math.floor(m / 60);
    if (h < 48) return `${h}h ago`;
    return `${Math.floor(h / 24)}d ago`;
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString([], { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  }

  function fmtShortTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const day = d.toLocaleDateString([], { day: "2-digit", month: "short" });
    const tm = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
    return `${day} · ${tm}`;
  }

  function setSegCount(groupId, attr, val, count, labelOverride = null) {
    const btn = document.querySelector(`#${groupId} .seg-btn[data-${attr}="${val}"]`);
    if (!btn) return;
    if (!btn.dataset.baseLabel) btn.dataset.baseLabel = labelOverride || btn.textContent.trim();
    const base = btn.dataset.baseLabel;
    btn.innerHTML = `${esc(base)} <span class="seg-cnt">(${Number(count ?? 0).toLocaleString()})</span>`;
  }

  function setPanelCount(id, text, tone = "") {
    const el = $(id);
    if (!el) return;
    el.textContent = String(text);
    el.className = `panel-count-pill mono${tone ? ` is-${tone}` : ""}`;
  }

  function badgeTone(pct) {
    if (pct >= 90) return "badge-err";
    if (pct >= 75) return "badge-warn";
    return "badge-ok";
  }

  function barToneColor(pct) {
    if (pct >= 90) return "var(--err)";
    if (pct >= 75) return "var(--warn)";
    return "var(--ok)";
  }

  function hideBanner() {
    const el = $("status-banner");
    if (el) el.hidden = true;
    state.bannerTab = null;
    if (state.bannerTimer) { clearTimeout(state.bannerTimer); state.bannerTimer = null; }
  }

  function setBanner(message, kind = "info") {
    const el = $("status-banner");
    const txt = $("status-banner-text");
    if (!message) { hideBanner(); return; }
    if (state.bannerTimer) { clearTimeout(state.bannerTimer); state.bannerTimer = null; }
    state.bannerTab = state.activeTab;
    el.hidden = false;
    el.className = "status-banner";
    if (kind === "error") el.classList.add("is-error");
    if (kind === "ok") el.classList.add("is-ok");
    if (txt) txt.textContent = message;
    else el.textContent = message;
    if (kind === "info" || kind === "ok") {
      state.bannerTimer = setTimeout(hideBanner, 12000);
    }
  }

  function openDetail(title, rows, codeBlock = null) {
    $("detail-dialog-title").textContent = title;
    const container = $("detail-dialog-content");
    let html = '<dl class="meta-grid">';
    for (const [k, v] of rows) {
      html += `<div><dt>${esc(k)}</dt><dd>${esc(v ?? "—")}</dd></div>`;
    }
    html += "</dl>";
    if (codeBlock) html += `<pre>${esc(codeBlock)}</pre>`;
    container.innerHTML = html;
    $("detail-dialog").showModal();
  }

  // 3-way Theme switcher: Slate (balanced mid-tone) | Dark | Light
  function applyTheme(theme) {
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (theme === "slate") {
      document.documentElement.dataset.theme = "slate";
      if (meta) meta.content = "dark";
    } else {
      delete document.documentElement.dataset.theme;
      if (meta) meta.content = theme === "light" ? "light" : "dark";
    }
    try { localStorage.setItem("vps-ops-theme", theme); } catch {}
    document.querySelectorAll(".theme-btn").forEach((b) => {
      b.classList.toggle("is-active", b.dataset.theme === theme);
    });
  }

  document.querySelectorAll(".theme-btn").forEach((btn) => {
    btn.addEventListener("click", () => applyTheme(btn.dataset.theme));
  });
  let initialTheme = "slate";
  try { initialTheme = localStorage.getItem("vps-ops-theme") || "slate"; } catch {}
  applyTheme(initialTheme);

  // Header & sidebar counts
  function updateChrome(ov) {
    if (!ov) return;
    if (ov.vps) {
      $("sidebar-host").textContent = ov.vps.hostname;
      $("sidebar-ip").textContent = ov.vps.tailscale_ip || "127.0.0.1";
      $("sidebar-uptime").textContent = fmtUptime(ov.vps.uptime_seconds);
    }
    if (state.username) $("sidebar-user").textContent = state.username;
    if (ov.docker_summary) {
      const dkEl = $("nav-docker-count");
      dkEl.textContent = `${ov.docker_summary.running}/${ov.docker_summary.total}`;
      dkEl.title = `${ov.docker_summary.running} running of ${ov.docker_summary.total} Docker containers`;
    }
    if (ov.backups_summary) {
      const locCnt = ov.backups_summary.local_restic?.snapshot_count ?? 0;
      const gdCnt = ov.backups_summary.gdrive_restic?.snapshot_count ?? 0;
      const locEl = $("nav-local-count");
      const gdEl = $("nav-gdrive-count");
      locEl.textContent = String(locCnt);
      locEl.title = `${locCnt} local restic snapshot(s) in /var/backups/restic`;
      gdEl.textContent = String(gdCnt);
      gdEl.title = `${gdCnt} off-site restic snapshot(s) in Cloud Vault`;
    }
    if (ov.crons_summary) {
      const crCnt = ov.crons_summary.total ?? 0;
      const crEl = $("nav-cron-count");
      crEl.textContent = String(crCnt);
      crEl.title = `${crCnt} active cron jobs & systemd timers`;
    }

    const alCount = (ov.alerts || []).length;
    const alBadge = $("nav-alerts-count");
    if (alBadge) {
      alBadge.textContent = String(alCount);
      alBadge.title = `${alCount} active resource, security & update alert(s)`;
      const hasCrit = (ov.alerts || []).some((a) => a.level === "critical");
      const hasWarn = (ov.alerts || []).some((a) => a.level === "warning");
      alBadge.className = `nav-count mono ${hasCrit ? "nav-count-err" : hasWarn ? "nav-count-warn" : ""}`;
    }
    if (ov.security_summary) {
      const csBans = ov.security_summary.active_bans || 0;
      const f2bBans = ov.security_summary.fail2ban_banned || 0;
      const bans = csBans + f2bBans;
      const banEl = $("nav-bans-count");
      banEl.textContent = String(bans);
      banEl.title = `${bans} active ban(s) (${csBans} CrowdSec + ${f2bBans} Fail2Ban)`;
    }
    if (ov.updates_summary) {
      const uBadge = $("nav-updates-count");
      const uCnt = ov.updates_summary.total_upgradable || 0;
      const uSec = ov.updates_summary.security_count || 0;
      uBadge.textContent = String(uCnt);
      uBadge.title = `${uCnt} upgradable APT package(s) (${uSec} security)`;
      uBadge.className = `nav-count mono ${uSec > 0 ? "nav-count-warn" : ""}`;
    }

    const pill = $("snapshot-pill");
    const pillText = $("snapshot-pill-text");
    const dot = pill.querySelector(".dot");
    if (ov.actions && ov.actions.refresh_running) {
      dot.className = "dot dot-live";
      pillText.textContent = `Refreshing ${ov.actions.refresh_scope || ""}…`;
    } else if (!ov.snapshot_available) {
      dot.className = "dot dot-warn";
      pillText.textContent = "Snapshot missing";
    } else {
      const age = ov.snapshot_age_seconds;
      dot.className = age > 1200 ? "dot dot-warn" : "dot dot-ok";
      pillText.textContent = `Synced ${fmtRelPast(age)}`;
    }
  }

  // ==================== RENDER: EXECUTIVE OVERVIEW ====================
  function renderOverview(data) {
    state.overview = data;
    updateChrome(data);

    $("overview-alerts").innerHTML = (data.alerts || []).map((a) => `
      <div class="alert alert-${esc(a.level)}">
        <strong>${esc(a.title)}</strong>
        <span>${esc(a.detail)}</span>
      </div>
    `).join("");

    const vps = data.vps;
    $("ov-cpu-val").textContent = `${vps.cpu.percent.toFixed(1)}%`;
    $("ov-cpu-badge").textContent = `${vps.cpu.cores_logical} cores`;
    $("ov-cpu-badge").className = `badge ${badgeTone(vps.cpu.percent)}`;
    $("ov-cpu-sub").textContent = `Load ${vps.cpu.load_1m} / ${vps.cpu.load_5m} / ${vps.cpu.load_15m}`;

    $("ov-mem-val").textContent = `${vps.memory.percent.toFixed(1)}%`;
    $("ov-mem-badge").textContent = vps.memory.percent >= 85 ? "High" : "Nominal";
    $("ov-mem-badge").className = `badge ${badgeTone(vps.memory.percent)}`;
    $("ov-mem-sub").textContent = `${fmtBytes(vps.memory.used_bytes)} / ${fmtBytes(vps.memory.total_bytes)}`;

    const rootDisk = (vps.disks || []).find((d) => d.mountpoint === "/") || (vps.disks || [])[0];
    if (rootDisk) {
      $("ov-disk-val").textContent = `${rootDisk.percent.toFixed(1)}%`;
      $("ov-disk-badge").textContent = `${fmtBytes(rootDisk.used_bytes)} used`;
      $("ov-disk-badge").className = `badge ${badgeTone(rootDisk.percent)}`;
      $("ov-disk-sub").textContent = `${fmtBytes(rootDisk.free_bytes)} free of ${fmtBytes(rootDisk.total_bytes)}`;
    }

    const bs = data.backups_summary;
    const lr = bs.local_restic || {};
    $("ov-local-val").textContent = lr.exists ? fmtBytes(lr.size_bytes) : "—";
    $("ov-local-sub").textContent = `${lr.snapshot_count ?? 0} snapshot(s) · /var/backups/restic`;
    const locBadge = $("ov-local-badge");
    if (bs.running) { locBadge.textContent = "Running"; locBadge.className = "badge badge-info"; }
    else if (lr.error) { locBadge.textContent = "Error"; locBadge.className = "badge badge-err"; }
    else if ((lr.snapshot_count || 0) === 0) { locBadge.textContent = "Ready"; locBadge.className = "badge badge-warn"; }
    else { locBadge.textContent = "Verified"; locBadge.className = "badge badge-ok"; }

    const gd = bs.gdrive_restic || {};
    const gdCap = gd.cap_bytes || 900 * 1024 ** 3;
    const gdUsed = gd.used_bytes;
    const gdPct = gdUsed !== null && gdUsed !== undefined ? Math.min(100, (gdUsed / gdCap) * 100) : 0;
    $("ov-gdrive-val").textContent = gdUsed !== null && gdUsed !== undefined ? fmtBytes(gdUsed) : "—";
    $("ov-gdrive-sub").textContent = `${gdPct.toFixed(1)}% of ${(gdCap / 1024 ** 3).toFixed(0)} GiB cap (${gd.snapshot_count ?? 0} snaps)`;
    const gdBadge = $("ov-gdrive-badge");
    if (gd.error && gdUsed === null) { gdBadge.textContent = "Error"; gdBadge.className = "badge badge-err"; }
    else if (gd.private_client_id && (gd.snapshot_count || 0) > 0) { gdBadge.textContent = "Private OAuth"; gdBadge.className = "badge badge-ok"; }
    else if (gd.remote_configured) { gdBadge.textContent = "Connected"; gdBadge.className = "badge badge-info"; }
    else { gdBadge.textContent = "Pending"; gdBadge.className = "badge badge-warn"; }

    // Charts & Infographics
    C.renderHealthGauge($("ov-health-gauge"), data.health_score);
    C.renderArchitectureInfographic($("ov-architecture-svg"), data, switchTab);

    const sb = data.storage_breakdown || {};
    C.renderDonut(
      $("ov-storage-donut"),
      [
        { label: "System & Apps", value: sb.system_apps_bytes || 0, display: fmtBytes(sb.system_apps_bytes), color: "var(--indigo)" },
        { label: "Local Restic Vault", value: sb.local_restic_bytes || 0, display: fmtBytes(sb.local_restic_bytes), color: "var(--ok)" },
        { label: "Workspace Archives", value: sb.local_archives_bytes || 0, display: fmtBytes(sb.local_archives_bytes), color: "var(--warn)" },
        { label: "Free Headroom", value: sb.free_bytes || 0, display: fmtBytes(sb.free_bytes), color: "var(--rule-strong)" },
      ],
      rootDisk ? `${rootDisk.percent.toFixed(0)}%` : "—",
      "allocated"
    );

    const dk = data.docker_summary || {};
    const stackPalette = ["var(--accent)", "var(--ok)", "var(--indigo)", "var(--warn)"];
    const stackMap = dk.stacks || {};
    const stackEntries = Object.entries(stackMap).filter(([, v]) => v > 0);
    const dockerSlices = stackEntries.length
      ? stackEntries.map(([label, count], idx) => ({
          label: label === "Other" ? "Other Containers" : `${label} Stack`,
          value: count,
          display: `${count} units`,
          color: stackPalette[idx % stackPalette.length],
        }))
      : [{ label: "No Containers", value: 1, display: "0 units", color: "var(--rule-strong)" }];
    C.renderDonut(
      $("ov-docker-donut"),
      dockerSlices,
      `${dk.running || 0}/${dk.total || 0}`,
      dk.unhealthy > 0 ? `${dk.unhealthy} unhealthy` : "healthy"
    );

    C.renderBackupRunsChart($("ov-runs-chart"), bs.recent_runs || []);

    const upcoming = (data.crons_summary && data.crons_summary.upcoming) || [];
    $("ov-upcoming-list").innerHTML = upcoming.length
      ? upcoming.map((c) => `
          <li class="upcoming-item">
            <span class="cmd" title="${esc(c.command)}">${esc(c.command)}</span>
            <span class="when">${esc(fmtRelFuture(c.next_run))}</span>
          </li>
        `).join("")
      : '<li class="muted" style="font-size:0.82rem;">No upcoming runs found.</li>';

    const certs = data.ssl_certs || [];
    $("ov-ssl-list").innerHTML = certs.length
      ? certs.map((c) => `
          <div class="ssl-item">
            <span class="mono">${esc(c.domain)}</span>
            <span class="badge ${c.status === "critical" ? "badge-err" : c.status === "warning" ? "badge-warn" : "badge-ok"}">${c.days_left ?? "?"}d left</span>
          </div>
        `).join("")
      : '<div class="muted" style="font-size:0.82rem;">No certificates reported.</div>';

    const cfg = bs.config || {};
    $("ov-backup-meta").innerHTML = `
      <div><dt>Schedule</dt><dd>${esc(cfg.schedule_human || "Daily at 03:00")}</dd></div>
      <div><dt>Next Run</dt><dd>${esc(cfg.next_run ? fmtRelFuture(cfg.next_run) : "—")}</dd></div>
      <div><dt>Last Completed</dt><dd>${esc(bs.last_completed_at || "None yet")}</dd></div>
      <div><dt>Retention</dt><dd>7d / 4w / 6m (Sun prune)</dd></div>
    `;

    renderTelemetryPanels();
  }

  function renderTelemetryPanels() {
    if (state.activeTab === "overview") {
      C.renderTelemetryChart($("ov-telemetry-chart"), state.telemetryPoints, state.telemetryMetric);
    } else if (state.activeTab === "vps") {
      C.renderTelemetryChart($("vps-compute-chart"), state.telemetryPoints, "compute");
      C.renderTelemetryChart($("vps-network-chart"), state.telemetryPoints, "network");
    }
  }

  // ==================== RENDER: HOST TELEMETRY & FLEET ====================
  function renderVps(data) {
    state.vps = data;
    const vps = data.vps;
    $("vps-uptime").textContent = `${vps.os} · uptime ${fmtUptime(vps.uptime_seconds)}`;
    $("vps-net-rate").textContent = `RX ${fmtRate(vps.network.rx_bps)} · TX ${fmtRate(vps.network.tx_bps)}`;

    $("vps-cores-grid").innerHTML = (vps.cpu.per_core || []).map((pct, i) => `
      <div class="core-box">
        <div class="core-head"><span>Core ${i}</span><span>${pct.toFixed(0)}%</span></div>
        <div class="meter-track"><div class="meter-bar" style="inline-size:${Math.min(100, pct)}%;background:${barToneColor(pct)};"></div></div>
      </div>
    `).join("");

    $("vps-load-row").innerHTML = `
      <span>1m: <strong>${vps.cpu.load_1m}</strong></span>
      <span>5m: <strong>${vps.cpu.load_5m}</strong></span>
      <span>15m: <strong>${vps.cpu.load_15m}</strong></span>
      <span>Cores: <strong>${vps.cpu.cores_physical}P / ${vps.cpu.cores_logical}L</strong></span>
    `;

    $("vps-mem-meters").innerHTML = `
      <div class="meter-row">
        <div class="meter-head"><span>RAM Used</span><span class="mono">${fmtBytes(vps.memory.used_bytes)} / ${fmtBytes(vps.memory.total_bytes)} (${vps.memory.percent}%)</span></div>
        <div class="meter-track"><div class="meter-bar" style="inline-size:${vps.memory.percent}%;background:${barToneColor(vps.memory.percent)};"></div></div>
      </div>
      <div class="meter-row">
        <div class="meter-head"><span>Swap Used</span><span class="mono">${fmtBytes(vps.swap.used_bytes)} / ${fmtBytes(vps.swap.total_bytes)} (${vps.swap.percent}%)</span></div>
        <div class="meter-track"><div class="meter-bar" style="inline-size:${vps.swap.percent}%;background:var(--indigo);"></div></div>
      </div>
    `;
    $("vps-net-totals").innerHTML = `
      <span>Total RX: <strong>${fmtBytes(vps.network.bytes_recv)}</strong></span>
      <span>Total TX: <strong>${fmtBytes(vps.network.bytes_sent)}</strong></span>
      <span>Cached: <strong>${fmtBytes(vps.memory.cached_bytes)}</strong></span>
    `;

    $("vps-disks-grid").innerHTML = (vps.disks || []).map((d) => `
      <div class="disk-box">
        <div class="disk-head"><strong>${esc(d.mountpoint)}</strong><span>${d.percent.toFixed(1)}%</span></div>
        <div class="meter-track"><div class="meter-bar" style="inline-size:${Math.min(100, d.percent)}%;background:${barToneColor(d.percent)};"></div></div>
        <div class="disk-sub">${esc(d.device)} (${esc(d.fstype)}) · ${fmtBytes(d.used_bytes)} used · ${fmtBytes(d.free_bytes)} free</div>
      </div>
    `).join("");

    $("procs-tbody").innerHTML = (data.processes || []).map((p) => `
      <tr>
        <th scope="row" title="${esc(p.name)}">${esc(p.name)}</th>
        <td data-label="PID" class="mono">${p.pid}</td>
        <td data-label="User">${esc(p.user)}</td>
        <td data-label="CPU %" class="mono">${p.cpu_percent.toFixed(1)}%</td>
        <td data-label="RAM %" class="mono">${p.mem_percent.toFixed(1)}%</td>
        <td data-label="RSS" class="mono">${fmtBytes(p.mem_rss_bytes)}</td>
      </tr>
    `).join("");

    // Fleet tab elements
    $("vps-services-grid").innerHTML = (data.services || []).map((s) => `
      <div class="service-chip">
        <span class="svc-name" title="${esc(s.unit)}">${esc(s.label)}</span>
        <span class="badge ${s.active ? "badge-ok" : s.tier === "optional" ? "" : "badge-warn"}">${esc(s.state)}</span>
      </div>
    `).join("");

    const certs = data.ssl_certs || [];
    $("vps-ssl-list").innerHTML = certs.length
      ? certs.map((c) => `
          <div class="ssl-item">
            <div>
              <div class="mono">${esc(c.domain)}</div>
              <div class="muted" style="font-size:0.74rem;">Expires ${esc(fmtTime(c.expires_at))}</div>
            </div>
            <span class="badge ${c.status === "critical" ? "badge-err" : c.status === "warning" ? "badge-warn" : "badge-ok"}">${c.days_left ?? "?"}d left</span>
          </div>
        `).join("")
      : '<div class="muted" style="font-size:0.82rem;">No certificate data.</div>';

    renderDockerTable();
    renderTelemetryPanels();
  }

  function renderDockerTable() {
    if (!state.vps) return;
    const all = state.vps.docker || [];
    const runningAll = all.filter((c) => c.state === "running").length;
    setSegCount("docker-stack-filters", "stack", "all", all.length);
    setSegCount("docker-stack-filters", "stack", "Mailcow", all.filter((c) => c.stack === "Mailcow").length);
    setSegCount("docker-stack-filters", "stack", "Supabase", all.filter((c) => c.stack === "Supabase").length);
    setSegCount("docker-stack-filters", "stack", "Other", all.filter((c) => c.stack === "Other").length);

    const q = state.dockerSearch.trim().toLowerCase();
    const list = all.filter((c) => {
      if (state.dockerStack !== "all" && c.stack !== state.dockerStack) return false;
      if (q && !`${c.name} ${c.image} ${c.status}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const isFiltered = state.dockerStack !== "all" || Boolean(q);
    setPanelCount("fleet-panel-count", isFiltered ? `${list.length} of ${all.length}` : `${runningAll}/${all.length}`);

    const tbody = $("docker-tbody");
    if (!list.length) {
      tbody.innerHTML = '<tr class="empty-row"><td colspan="7">No matching containers.</td></tr>';
      return;
    }
    tbody.innerHTML = list.map((c, idx) => {
      const hCls = c.health === "healthy" ? "badge-ok" : c.health === "unhealthy" ? "badge-err" : c.health === "starting" ? "badge-warn" : "";
      const sCls = c.state === "running" ? "badge-ok" : "badge-err";
      return `
        <tr class="is-clickable" data-container="${esc(c.id)}">
          <td data-label="#" class="cell-idx">${idx + 1}</td>
          <th scope="row" title="${esc(c.name)}">${esc(c.name)}</th>
          <td data-label="Stack"><span class="badge badge-info">${esc(c.stack)}</span></td>
          <td data-label="State"><span class="badge ${sCls}">${esc(c.state)}</span></td>
          <td data-label="Health"><span class="badge ${hCls}">${esc(c.health)}</span></td>
          <td data-label="Status" class="mono cell-trunc" title="${esc(c.status)}">${esc(c.status)}</td>
          <td data-label="Image" class="mono cell-trunc" title="${esc(c.image)}">${esc(c.image)}</td>
        </tr>`;
    }).join("");

    tbody.querySelectorAll("tr[data-container]").forEach((tr) => {
      tr.addEventListener("click", () => {
        const c = (state.vps.docker || []).find((x) => x.id === tr.dataset.container);
        if (!c) return;
        openDetail(c.name, [
          ["ID", c.id], ["Stack", c.stack], ["State", c.state],
          ["Health", c.health], ["Status", c.status], ["Image", c.image],
        ], c.ports ? `Published Ports:\n${c.ports}` : "No published host ports.");
      });
    });
  }

  // ==================== RENDER: LOCAL, GDRIVE & RECOVERY ====================
  function renderSnapshotRows(tbodyId, snaps, emptyMsg, source) {
    const tbody = $(tbodyId);
    if (!snaps || !snaps.length) {
      tbody.innerHTML = `<tr class="empty-row"><td colspan="7">${esc(emptyMsg)}</td></tr>`;
      return;
    }
    tbody.innerHTML = snaps.map((s, idx) => `
      <tr>
        <td data-label="#" class="cell-idx">${idx + 1}</td>
        <th scope="row" class="mono">${esc(s.id)}</th>
        <td data-label="Timestamp" class="mono cell-nowrap" title="${esc(fmtTime(s.time))}">${esc(fmtShortTime(s.time))}</td>
        <td data-label="Host" class="mono cell-nowrap">${esc(s.hostname || "—")}</td>
        <td data-label="Tags">${(s.tags || []).map((t) => `<span class="badge badge-info">${esc(t)}</span>`).join(" ") || "—"}</td>
        <td data-label="Paths" class="mono cell-paths" title="${esc((s.paths || []).join(", "))}">${esc((s.paths || []).join(", "))}</td>
        <td data-label="Action" class="cell-action"><button type="button" class="btn btn-sm btn-secondary" data-restore-source="${esc(source)}" data-restore-id="${esc(s.id)}">Stage Restore</button></td>
      </tr>
    `).join("");

    tbody.querySelectorAll("[data-restore-id]").forEach((btn) => {
      btn.addEventListener("click", () => openRestoreDialog(btn.dataset.restoreSource, btn.dataset.restoreId));
    });
  }

  function openRestoreDialog(source, snapshotId) {
    state.pendingRestoreSource = source === "gdrive" ? "gdrive" : "local";
    const idVal = snapshotId || "latest";
    $("restore-source-badge").textContent = state.pendingRestoreSource === "gdrive" ? "Cloud Vault" : "Local";
    $("restore-snap-label").textContent = idVal;
    $("restore-snapshot-input").value = idVal;
    $("restore-include-input").value = "";
    $("restore-dialog").showModal();
  }

  function renderBackups(data) {
    state.backups = data;
    const cfg = data.config || {};
    const blog = data.backup_log || {};
    const lr = data.local_restic || {};
    const gd = data.gdrive_restic || {};

    // Local Vault
    $("loc-repo-size").textContent = lr.exists ? fmtBytes(lr.size_bytes) : "—";
    $("loc-repo-path").textContent = lr.repo || "/var/backups/restic";
    $("loc-repo-badge").textContent = lr.initialized ? "Initialized" : "Missing";
    $("loc-repo-badge").className = `badge ${lr.initialized ? "badge-ok" : "badge-warn"}`;

    $("loc-snap-count").textContent = String(lr.snapshot_count ?? 0);
    setPanelCount("loc-panel-count", lr.snapshot_count ?? 0);
    $("loc-snap-latest").textContent = lr.latest_snapshot ? `Latest: ${fmtTime(lr.latest_snapshot)}` : "Latest: none";
    $("loc-snap-badge").textContent = (lr.snapshot_count || 0) > 0 ? "Active" : "Awaiting run";
    $("loc-snap-badge").className = `badge ${(lr.snapshot_count || 0) > 0 ? "badge-ok" : "badge-warn"}`;

    $("loc-lock-count").textContent = String(lr.lock_count ?? 0);
    $("loc-running-state").textContent = blog.running ? "Backup active…" : "Idle (no flock)";

    const groups = data.local_archives || [];
    const totalFiles = groups.reduce((acc, g) => acc + (g.file_count || 0), 0);
    const totalBytes = groups.reduce((acc, g) => acc + (g.total_bytes || 0), 0);
    $("loc-app-total").textContent = fmtBytes(totalBytes);
    $("loc-app-files").textContent = `${totalFiles} files across ${groups.length} dirs`;

    const locErr = $("loc-restic-error");
    locErr.hidden = !lr.error;
    if (lr.error) locErr.textContent = lr.error;

    renderSnapshotRows("loc-snaps-tbody", lr.snapshots, "No local snapshots yet.", "local");
    C.renderRetentionInfographic($("loc-retention-svg"));

    $("loc-candidate-paths").innerHTML = (cfg.candidate_paths || []).map((p) => `
      <li><span>${esc(p.path)}</span><span class="badge ${p.exists ? "badge-ok" : "badge-warn"}">${p.exists ? "present" : "missing"}</span></li>
    `).join("") || '<li class="muted">No paths parsed.</li>';

    $("loc-excludes-list").innerHTML = (cfg.excludes || []).map((e) => `<span class="tag-item">${esc(e)}</span>`).join("") || '<span class="muted">None</span>';

    const sel = $("archive-dir-select");
    const prevVal = state.archiveDir;
    sel.innerHTML = `<option value="all">All Directories (${totalFiles})</option>` +
      groups.map((g) => `<option value="${esc(g.id)}">${esc(g.label)} (${g.file_count})</option>`).join("");
    sel.value = groups.some((g) => g.id === prevVal) ? prevVal : "all";

    $("archive-group-strip").innerHTML = groups.map((g) => `
      <div class="archive-group-card ${state.archiveDir === g.id ? "is-active" : ""}" data-group="${esc(g.id)}">
        <div class="ag-title">${esc(g.label)}</div>
        <div class="ag-meta">${g.file_count} files · ${fmtBytes(g.total_bytes)}</div>
      </div>
    `).join("");
    $("archive-group-strip").querySelectorAll(".archive-group-card").forEach((el) => {
      el.addEventListener("click", () => {
        state.archiveDir = state.archiveDir === el.dataset.group ? "all" : el.dataset.group;
        $("archive-dir-select").value = state.archiveDir;
        renderArchivesTable();
        renderBackups(state.backups);
      });
    });
    renderArchivesTable();

    // Google Drive Vault
    const cap = gd.cap_bytes || 900 * 1024 ** 3;
    const gdUsed = gd.used_bytes;
    const gdPct = gdUsed !== null && gdUsed !== undefined ? Math.min(100, (gdUsed / cap) * 100) : 0;
    $("gd-used-val").textContent = gdUsed !== null && gdUsed !== undefined ? fmtBytes(gdUsed) : "—";
    $("gd-cap-sub").textContent = `${gdPct.toFixed(1)}% of ${(cap / 1024 ** 3).toFixed(0)} GiB cap`;
    $("gd-status-badge").textContent = gd.error && gdUsed === null ? "Error" : gd.from_cache ? "Cached" : "Live";
    $("gd-status-badge").className = `badge ${gd.error && gdUsed === null ? "badge-err" : "badge-ok"}`;

    const hasSharedClientNotice = (gd.notices || []).some((n) => n.includes("shared Google Drive client_id"));
    const isPrivateClient = Boolean(gd.private_client_id) || (gd.remote_configured && !hasSharedClientNotice && !gd.error);
    $("gd-oauth-badge").textContent = isPrivateClient ? "Dedicated OAuth" : "Shared Client";
    $("gd-oauth-badge").className = `badge ${isPrivateClient ? "badge-ok" : "badge-warn"}`;
    $("gd-api-ok").hidden = !isPrivateClient;
    $("gd-api-reminder").hidden = isPrivateClient;

    $("gd-quota-free").textContent = gd.quota_free_bytes !== null && gd.quota_free_bytes !== undefined ? fmtBytes(gd.quota_free_bytes) : "—";
    $("gd-quota-sub").textContent = gd.quota_total_bytes ? `Free of ${fmtBytes(gd.quota_total_bytes)}` : "Unavailable";
    $("gd-snap-count").textContent = String(gd.snapshot_count ?? 0);
    setPanelCount("gd-panel-count", gd.snapshot_count ?? 0);
    $("gd-snap-latest").textContent = gd.latest_snapshot ? `Latest: ${fmtTime(gd.latest_snapshot)}` : "Latest: none";
    $("gd-obj-count").textContent = gd.object_count !== null && gd.object_count !== undefined ? Number(gd.object_count).toLocaleString() : "—";
    $("gd-cache-sub").textContent = gd.checked_at ? `Checked: ${fmtTime(gd.checked_at)}` : "Checked: —";

    const gdNotices = [];
    if (gd.error) gdNotices.push({ level: "critical", title: "Cloud Vault check issue", detail: gd.error });
    (gd.notices || []).forEach((n) => {
      if (!n.includes("shared Google Drive client_id")) gdNotices.push({ level: "info", title: "rclone notice", detail: n });
    });
    $("gd-notices").innerHTML = gdNotices.map((n) => `
      <div class="alert alert-${esc(n.level)}"><strong>${esc(n.title)}</strong><span>${esc(n.detail)}</span></div>
    `).join("");

    C.renderGDriveQuotaGraphic($("gd-quota-graphic"), gd);
    renderSnapshotRows("gd-snaps-tbody", gd.snapshots, "No off-site cloud snapshots yet.", "gdrive");
    C.renderBackupRunsChart($("gd-runs-chart"), data.backup_runs || []);

    // Recovery & Logs tab
    const rs = data.restore_status || { running: false, staged: [], log_lines: [] };
    $("restore-status-badge").textContent = rs.running ? "Restoring…" : `${(rs.staged || []).length} staged`;
    $("restore-status-badge").className = `badge ${rs.running ? "badge-info" : (rs.staged || []).length ? "badge-ok" : ""}`;
    $("staged-restores-list").innerHTML = (rs.staged || []).length
      ? rs.staged.map((st) => `
          <div class="ssl-item">
            <div>
              <div class="mono">${esc(st.name)}</div>
              <div class="muted" style="font-size:0.74rem;">${esc(st.path)} · ${esc(fmtTime(st.created_at))}</div>
            </div>
            <span class="badge badge-ok">${fmtBytes(st.size_bytes)}</span>
          </div>
        `).join("")
      : '<div class="muted" style="font-size:0.82rem;">No staged restores yet. Click "Stage from Local" or "Stage from Cloud" to safely extract files into /var/backups/restore-staging/.</div>';

    $("restore-log-viewer").textContent = (rs.log_lines || []).length ? rs.log_lines.join("\n") : "No staged restore logs yet.";
    $("log-meta").textContent = blog.exists
      ? `/var/log/vps-backup.log · ${fmtBytes(blog.size_bytes)} · updated ${fmtTime(blog.updated_at)}`
      : "/var/log/vps-backup.log · waiting for first run";
    renderLogViewer();
  }

  function renderArchivesTable() {
    if (!state.backups) return;
    const q = state.archiveSearch.trim().toLowerCase();
    const rows = [];
    for (const g of state.backups.local_archives || []) {
      if (state.archiveDir !== "all" && g.id !== state.archiveDir) continue;
      for (const f of g.files || []) {
        if (q && !`${f.name} ${g.label}`.toLowerCase().includes(q)) continue;
        rows.push({ ...f, group: g.label, path: `${g.path}/${f.name}` });
      }
    }
    rows.sort((a, b) => (b.mtime || "").localeCompare(a.mtime || ""));
    const tbody = $("archives-tbody");
    if (!rows.length) {
      tbody.innerHTML = '<tr class="empty-row"><td colspan="4">No matching archive files.</td></tr>';
      return;
    }
    tbody.innerHTML = rows.slice(0, 120).map((f) => `
      <tr>
        <th scope="row" title="${esc(f.path)}">${esc(f.name)}</th>
        <td data-label="Directory">${esc(f.group)}</td>
        <td data-label="Size" class="mono">${fmtBytes(f.size_bytes)}</td>
        <td data-label="Modified" class="mono">${esc(fmtTime(f.mtime))}</td>
      </tr>
    `).join("");
  }

  function renderLogViewer() {
    if (!state.backups) return;
    const lines = (state.backups.backup_log && state.backups.backup_log.lines) || [];
    const viewer = $("backup-log-viewer");
    if (!lines.length) { viewer.textContent = "No backup log entries yet."; return; }
    const q = state.logSearch.trim().toLowerCase();
    const filtered = q ? lines.filter((l) => l.toLowerCase().includes(q)) : lines;
    viewer.innerHTML = filtered.map((ln) => {
      let cls = "";
      if (/===\s*(Starting|VPS backup completed)/i.test(ln)) cls = "log-line-head";
      else if (/\b(error|fatal|failed)\b/i.test(ln)) cls = "log-line-err";
      else if (/\b(warning|skip:|skipping)\b/i.test(ln)) cls = "log-line-warn";
      else if (/finished\.|saved/i.test(ln)) cls = "log-line-ok";
      return `<div class="${cls}">${esc(ln)}</div>`;
    }).join("") || '<div class="muted">No log lines match your filter.</div>';
  }

  // ==================== RENDER: CRONS ====================
  function renderCrons(data) {
    state.crons = data;
    const jobs = data.jobs || [];
    $("cr-total").textContent = String(jobs.length);
    $("cr-tz").textContent = `Timezone: ${data.server_timezone || "UTC"}`;
    $("cr-user").textContent = String(jobs.filter((j) => j.source === "user").length);
    $("cr-system").textContent = String(jobs.filter((j) => ["cron.d", "crontab", "periodic"].includes(j.source)).length);
    $("cr-timers").textContent = String(jobs.filter((j) => j.source === "systemd-timer").length);
    setSegCount("cron-source-filters", "source", "all", jobs.length);
    setSegCount("cron-source-filters", "source", "user", jobs.filter((j) => j.source === "user").length);
    setSegCount("cron-source-filters", "source", "cron.d", jobs.filter((j) => j.source === "cron.d").length);
    setSegCount("cron-source-filters", "source", "periodic", jobs.filter((j) => j.source === "periodic").length);
    setSegCount("cron-source-filters", "source", "systemd-timer", jobs.filter((j) => j.source === "systemd-timer").length);
    C.renderCronHeatmap($("cron-heatmap"), data.hourly || []);
    renderCronsTable();
  }

  function renderCronsTable() {
    if (!state.crons) return;
    const allJobs = state.crons.jobs || [];
    const q = state.cronSearch.trim().toLowerCase();
    const list = allJobs.filter((j) => {
      if (state.cronSource !== "all" && j.source !== state.cronSource) return false;
      if (q && !`${j.command} ${j.user} ${j.origin} ${j.schedule} ${j.schedule_human}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const isFiltered = state.cronSource !== "all" || Boolean(q);
    setPanelCount("cr-panel-count", isFiltered ? `${list.length} of ${allJobs.length}` : allJobs.length);

    const tbody = $("crons-tbody");
    if (!list.length) {
      tbody.innerHTML = '<tr class="empty-row"><td colspan="7">No matching schedules found.</td></tr>';
      return;
    }
    const sourceBadge = (s) => (s === "user" ? "badge-violet" : s === "cron.d" ? "badge-info" : s === "systemd-timer" ? "badge-ok" : "");
    tbody.innerHTML = list.map((j, idx) => `
      <tr class="is-clickable" data-job="${esc(j.id)}">
        <td data-label="#" class="cell-idx">${idx + 1}</td>
        <th scope="row" title="${esc(j.command)}">${esc(j.command)}</th>
        <td data-label="Source"><span class="badge ${sourceBadge(j.source)}">${esc(j.source)}</span></td>
        <td data-label="User" class="mono">${esc(j.user)}</td>
        <td data-label="Schedule">
          <div>${esc(j.schedule_human)}</div>
          <div class="muted mono" style="font-size:0.72rem;">${esc(j.schedule)}</div>
        </td>
        <td data-label="Next Run" class="mono cell-nowrap">${j.next_run ? esc(fmtRelFuture(j.next_run)) : "—"}</td>
        <td data-label="Origin" class="mono cell-trunc" title="${esc(j.origin)}">${esc(j.origin)}</td>
      </tr>
    `).join("");

    tbody.querySelectorAll("tr[data-job]").forEach((tr) => {
      tr.addEventListener("click", () => {
        const j = (state.crons.jobs || []).find((x) => x.id === tr.dataset.job);
        if (!j) return;
        const meta = [
          ["Source", j.source], ["User", j.user],
          ["Schedule", `${j.schedule_human} (${j.schedule})`],
          ["Origin", j.origin],
          ["Next Run", j.next_run ? `${fmtTime(j.next_run)} (${fmtRelFuture(j.next_run)})` : "—"],
        ];
        if (j.last_run) meta.push(["Last Run", fmtTime(j.last_run)]);
        openDetail("Scheduled Job Details", meta, j.command);
      });
    });
  }

  // ==================== RENDER: ALERTS CENTER ====================
  function renderAlerts(data) {
    state.alertsData = data;
    const cnt = data.counts || {};
    const allAlerts = data.alerts || [];
    const total = cnt.total || 0;
    const crit = cnt.critical || 0;
    const warn = cnt.warning || 0;
    $("al-total").textContent = String(total);
    $("al-crit").textContent = String(crit);
    $("al-warn").textContent = String(warn);
    $("al-info").textContent = String(cnt.info || 0);

    const kpi = $("kpi-al-total");
    const chip = $("chip-al-total");
    if (kpi && chip) {
      const tone = crit > 0 ? "err" : warn > 0 ? "warn" : total === 0 ? "ok" : "";
      kpi.className = `kpi-tile ${tone ? `kpi-linked-${tone}` : "kpi-linked"}`;
      chip.className = `match-chip${tone ? ` ${tone}` : ""}`;
    }

    setSegCount("alerts-cat-filters", "cat", "all", allAlerts.length);
    setSegCount("alerts-cat-filters", "cat", "security", allAlerts.filter((a) => a.category === "security").length);
    setSegCount("alerts-cat-filters", "cat", "resource", allAlerts.filter((a) => a.category === "resource").length);
    setSegCount("alerts-cat-filters", "cat", "updates", allAlerts.filter((a) => a.category === "updates").length);
    setSegCount("alerts-cat-filters", "cat", "backup", allAlerts.filter((a) => a.category === "backup").length);

    renderAlertsList();

    $("alerts-controls-grid").innerHTML = (data.defense_controls || []).map((c) => `
      <div class="service-chip" title="${esc(c.purpose)}">
        <span class="svc-name">${esc(c.label)}</span>
        <span class="badge ${c.active ? "badge-ok" : "badge-warn"}">${esc(c.state)}</span>
      </div>
    `).join("") || '<div class="muted">No defense posture collected yet.</div>';
  }

  function renderAlertsList() {
    if (!state.alertsData) return;
    const allAlerts = state.alertsData.alerts || [];
    const list = allAlerts.filter((a) => state.alertCat === "all" || a.category === state.alertCat);
    const crit = allAlerts.some((a) => a.level === "critical");
    const warn = allAlerts.some((a) => a.level === "warning");
    const tone = crit ? "err" : warn ? "warn" : allAlerts.length === 0 ? "ok" : "";
    setPanelCount("al-panel-count", state.alertCat === "all" ? allAlerts.length : `${list.length} of ${allAlerts.length}`, tone);

    const el = $("alerts-center-list");
    if (!list.length) {
      el.innerHTML = '<div class="callout callout-ok"><strong>All clear</strong> — No alerts in this category.</div>';
      return;
    }
    el.innerHTML = list.map((a, idx) => {
      const adv = a.advice || {};
      const lvlBadge = a.level === "critical" ? "badge-err" : a.level === "warning" ? "badge-warn" : "badge-info";
      const idxTone = a.level === "critical" ? "err" : a.level === "warning" ? "warn" : "";
      return `
        <article class="alert-rich alert-numbered alert-${esc(a.level)}">
          <div class="idx-badge ${idxTone}" aria-label="Alert ${idx + 1} of ${list.length}">#${idx + 1}</div>
          <div class="alert-numbered-body">
            <div class="alert-rich-top">
              <div class="alert-rich-title">
                <span class="badge ${lvlBadge}">${esc(a.category || a.level)}</span>
                <strong>${esc(a.title)}</strong>
                <span class="muted">${esc(a.detail)}</span>
              </div>
              ${adv.jump_tab ? `<button type="button" class="btn btn-sm btn-secondary" data-alert-jump="${esc(adv.jump_tab)}">${esc(adv.jump_label || "Inspect")}</button>` : ""}
            </div>
            ${adv.meaning ? `<p class="advice-meaning"><strong>What this means:</strong> ${esc(adv.meaning)}</p>` : ""}
            ${adv.action ? `<div class="advice-action-box"><strong>Recommended Action:</strong> ${esc(adv.action)}</div>` : ""}
            ${adv.pros || adv.cons ? `
              <div class="advice-pros-cons">
                <div class="pc-box pc-pro"><strong>Pros</strong><span>${esc(adv.pros || "—")}</span></div>
                <div class="pc-box pc-con"><strong>Cons / Tradeoffs</strong><span>${esc(adv.cons || "—")}</span></div>
              </div>` : ""}
            ${adv.risk_if_ignored ? `<div class="advice-risk"><strong>Risk if ignored:</strong> ${esc(adv.risk_if_ignored)}</div>` : ""}
          </div>
        </article>`;
    }).join("");

    el.querySelectorAll("[data-alert-jump]").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.alertJump));
    });
  }

  // ==================== RENDER: THREAT & INTRUSION ====================
  function renderSecurity(data) {
    state.securityData = data;
    const t = data.threats || {};
    const cs = t.crowdsec || {};
    const f2b = t.fail2ban || {};
    const ssh = t.ssh_auth || {};
    const wp = t.web_probes || {};

    const csBansCnt = cs.active_ban_count ?? 0;
    const f2bBansCnt = f2b.total_currently_banned ?? 0;
    $("th-active-bans").textContent = String(csBansCnt);
    $("th-alerts-sub").textContent = `${cs.alert_count ?? 0} recent intrusion alerts`;
    $("th-cs-badge").textContent = cs.installed ? "Active" : "Missing";
    $("th-cs-badge").className = `badge ${cs.installed ? "badge-ok" : "badge-warn"}`;
    const banChip = $("chip-th-bans");
    if (banChip) {
      banChip.textContent = f2bBansCnt > 0 ? `● Sidebar: ${csBansCnt + f2bBansCnt} (+F2B)` : "● Sidebar badge";
    }

    $("th-f2b-banned").textContent = String(f2bBansCnt);
    $("th-f2b-sub").textContent = `${f2b.total_banned_ever ?? 0} total bans across ${(f2b.jails || []).length} jails`;

    const sshTotal = ssh.total_recorded_failed ?? ((ssh.failed_password_count || 0) + (ssh.invalid_user_count || 0));
    $("th-ssh-fails").textContent = Number(sshTotal).toLocaleString();
    $("th-ssh-port-badge").textContent = `Port ${ssh.ssh_port || "22"}${ssh.password_auth_disabled ? " · Key-Only" : ""}`;
    $("th-ssh-sub").textContent = `${ssh.failed_last_24h ?? 0} in 24h · ${ssh.failed_last_7d ?? 0} in 7d (90d ledger)`;
    $("th-web-probes").textContent = Number(wp.total_detected || 0).toLocaleString();

    C.renderThreatTimeline($("th-ssh-24h-chart"), ssh.hourly_24h || [], "failed SSH attempts");
    C.renderDailyBars($("th-ssh-7d-chart"), ssh.daily_7d || [], "var(--warn)");
    const pwKeyCnt = (ssh.failed_password_count || 0) + (ssh.key_failed_count || 0);
    const invCnt = ssh.invalid_user_count || 0;
    const probeCnt = ssh.preauth_probe_count || 0;
    C.renderDonut(
      $("th-ssh-cat-donut"),
      [
        { label: "Password / Key", value: pwKeyCnt, display: `${pwKeyCnt}`, color: "var(--err)" },
        { label: "Invalid User", value: invCnt, display: `${invCnt}`, color: "var(--warn)" },
        { label: "Pre-Auth Probe", value: probeCnt, display: `${probeCnt}`, color: "var(--accent)" },
      ],
      String(sshTotal),
      "total"
    );

    // Distributed Brute-Force & Coordinated Campaign Estimator
    const campaigns = ssh.distributed_campaigns || [];
    const bursts = ssh.cross_subnet_bursts || [];
    const campBadge = $("th-campaign-badge");
    const highCount = campaigns.filter((c) => c.score >= 70).length;
    campBadge.textContent = campaigns.length ? `${campaigns.length} cluster(s) detected` : "No distributed clusters";
    campBadge.className = `badge ${highCount > 0 ? "badge-err" : campaigns.length ? "badge-warn" : "badge-ok"}`;

    let campHtml = campaigns.map((c) => {
      const cls = c.score >= 70 ? "is-high" : c.score >= 45 ? "is-med" : "";
      const bCls = c.score >= 70 ? "badge-err" : c.score >= 45 ? "badge-warn" : "badge-info";
      return `
        <article class="campaign-card ${cls}">
          <div class="campaign-head">
            <span class="campaign-prefix">${esc(c.prefix)}</span>
            <span class="badge ${bCls}">Score ${c.score}/100 · ${esc(c.verdict.split("—")[0].trim())}</span>
          </div>
          <div class="campaign-meta">${c.distinct_ip_count} distinct IP(s) · ${c.total_attempts} attempt(s) · Last seen ${esc(fmtTime(c.last_seen))}</div>
          <div class="tag-cloud">${(c.ips || []).map((ip) => `<span class="tag-item">${esc(ip)}</span>`).join("")}</div>
          <ul class="campaign-factors">${(c.factors || []).map((f) => `<li>${esc(f)}</li>`).join("")}</ul>
          <div class="cmd-block">
            <code title="${esc(c.ban_cmd)}">${esc(c.ban_cmd)}</code>
            <div style="display:flex;gap:0.35rem;flex-shrink:0;">
              <button type="button" class="copy-btn" data-copy="${esc(c.ban_cmd)}">Copy</button>
              <button type="button" class="btn btn-sm btn-danger" data-ban-target="${esc(c.prefix)}" data-ban-reason="distributed-ssh-probe">Ban Subnet</button>
            </div>
          </div>
        </article>`;
    }).join("");

    if (bursts.length) {
      campHtml += bursts.map((b) => `
        <article class="campaign-card is-med">
          <div class="campaign-head">
            <span class="campaign-prefix">Cross-Subnet Synchronized Sweep</span>
            <span class="badge badge-warn">Botnet Window</span>
          </div>
          <div class="campaign-meta">${b.distinct_subnets} different subnets · ${b.distinct_ips} IPs · ${b.attempts} attempts within 10 min</div>
          <div class="muted" style="font-size:0.76rem;">Window: ${esc(fmtTime(b.started_at))} → ${esc(fmtTime(b.ended_at))}</div>
        </article>
      `).join("");
    }

    $("th-campaigns-grid").innerHTML = campHtml || '<div class="callout callout-ok"><strong>No coordinated distributed brute-force clusters detected</strong> in the last 7 days.</div>';
    $("th-campaigns-grid").querySelectorAll(".copy-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(btn.dataset.copy || "");
          const o = btn.textContent;
          btn.textContent = "Copied";
          setTimeout(() => { btn.textContent = o; }, 1400);
        } catch {}
      });
    });
    wireBanButtons($("th-campaigns-grid"));

    C.renderHorizontalBars($("th-ssh-ips-chart"), ssh.top_failed_ips || [], "count", "ip", "var(--err)", "top-ssh-attacker");
    wireBanButtons($("th-ssh-ips-chart"));
    C.renderHorizontalBars($("th-ssh-users-chart"), ssh.top_targeted_users || [], "count", "user", "var(--warn)");
    renderSshFailedTable();

    C.renderThreatTimeline($("th-timeline-chart"), cs.hourly_24h || []);

    // Plain-English Threat Response Advisor
    const adviceCards = data.response_advice || [];
    $("th-advice-grid").innerHTML = adviceCards.map((c) => `
      <article class="advice-card">
        <div class="advice-card-head">
          <h3>${esc(c.threat)}</h3>
          <span class="badge ${c.severity === "warning" ? "badge-warn" : "badge-info"}">${c.severity === "warning" ? "Review" : "Guidance"}</span>
        </div>
        <p class="advice-meaning"><strong>What's happening:</strong> ${esc(c.whats_happening)}</p>
        <div class="advice-action-box"><strong>Recommended Action:</strong> ${esc(c.action)}</div>
        <div class="advice-pros-cons">
          <div class="pc-box pc-pro"><strong>Pros</strong><span>${esc(c.pros)}</span></div>
          <div class="pc-box pc-con"><strong>Cons</strong><span>${esc(c.cons)}</span></div>
        </div>
        <div class="advice-risk"><strong>Risk if ignored:</strong> ${esc(c.risk_if_ignored)}</div>
      </article>
    `).join("") || '<div class="muted">No active threats require action.</div>';

    C.renderHorizontalBars($("th-scenarios-chart"), cs.top_scenarios || [], "count", "label", "var(--err)");
    C.renderHorizontalBars($("th-countries-chart"), cs.top_countries || [], "count", "label", "var(--warn)");
    C.renderHorizontalBars($("th-paths-chart"), wp.top_paths || [], "count", "path", "var(--accent)");

    // Active Bans table
    const bans = cs.active_bans || [];
    setPanelCount("th-bans-panel-count", bans.length, bans.length > 0 ? "" : "ok");
    $("th-bans-tbody").innerHTML = bans.length
      ? bans.map((b, idx) => `
          <tr>
            <td data-label="#" class="cell-idx">${idx + 1}</td>
            <th scope="row" class="mono">${esc(b.ip)}</th>
            <td data-label="Country"><span class="badge">${esc(b.country)}</span></td>
            <td data-label="Scenario"><span class="badge badge-err">${esc(b.scenario)}</span></td>
            <td data-label="Remaining" class="mono cell-nowrap">${esc(b.duration)}</td>
            <td data-label="ASN / Org" class="cell-trunc" title="${esc(b.asn_org)}">${esc(b.asn_org)}</td>
            <td data-label="Action" class="cell-action"><button type="button" class="btn btn-sm btn-secondary" data-unban-target="${esc(b.ip)}">Unban</button></td>
          </tr>
        `).join("")
      : '<tr class="empty-row"><td colspan="7">No active temporary bans right now.</td></tr>';
    wireBanButtons($("th-bans-tbody"));

    // Fail2Ban jails strip
    $("th-f2b-list").innerHTML = (f2b.jails || []).map((j) => `
      <div class="ssl-item">
        <span class="mono"><strong>${esc(j.name)}</strong> · ${j.total_failed} failed attempts</span>
        <span class="badge ${j.currently_banned > 0 ? "badge-warn" : "badge-ok"}">${j.currently_banned} active / ${j.total_banned} total banned</span>
      </div>
    `).join("") || '<div class="muted" style="font-size:0.8rem;">No Fail2Ban jails reported.</div>';

    // Accepted SSH logins
    const acc = ssh.recent_accepted || [];
    $("th-ssh-tbody").innerHTML = acc.length
      ? acc.map((s) => `
          <tr>
            <th scope="row" class="mono">${esc(s.user)}</th>
            <td data-label="Source IP" class="mono">${esc(s.ip)}</td>
            <td data-label="Method"><span class="badge badge-ok">${esc(s.method)}</span></td>
            <td data-label="Timestamp" class="mono">${esc(fmtTime(s.time))}</td>
          </tr>
        `).join("")
      : '<tr class="empty-row"><td colspan="4">No recent accepted SSH sessions in auth.log window.</td></tr>';

    renderThreatAlertsTable();

    // Nginx Web Probes
    const probes = wp.recent || [];
    const totalProbes = wp.total_detected ?? probes.length;
    setPanelCount("th-probes-panel-count", totalProbes > probes.length ? `${probes.length} of ${Number(totalProbes).toLocaleString()}` : probes.length);
    $("th-probes-tbody").innerHTML = probes.length
      ? probes.map((p, idx) => `
          <tr>
            <td data-label="#" class="cell-idx">${idx + 1}</td>
            <th scope="row" class="mono" title="${esc(p.path)}">${esc(p.path)}</th>
            <td data-label="Source IP" class="mono">${esc(p.ip)}</td>
            <td data-label="Status"><span class="badge ${p.status >= 400 ? "badge-warn" : "badge-err"}">${p.status}</span></td>
            <td data-label="Log" class="mono">${esc(p.log)}</td>
            <td data-label="Time" class="mono cell-nowrap">${esc(p.time)}</td>
            <td data-label="Action" class="cell-action"><button type="button" class="btn btn-sm btn-danger" data-ban-target="${esc(p.ip)}" data-ban-reason="nginx-exploit-probe">Ban IP</button></td>
          </tr>
        `).join("")
      : '<tr class="empty-row"><td colspan="7">No exploit probes detected in current Nginx logs.</td></tr>';
    wireBanButtons($("th-probes-tbody"));
  }

  function openBanDialog(action, target, reason = "dashboard-manual-ban") {
    state.pendingBan = { action, target, reason };
    $("ban-target-display").textContent = target;
    const isUnban = action === "unban";
    $("ban-dialog-title").textContent = isUnban ? "Remove CrowdSec Ban?" : (target.includes("/") ? "Ban Subnet via CrowdSec?" : "Ban IP via CrowdSec?");
    $("ban-dialog-body").textContent = isUnban
      ? "Removes the active CrowdSec firewall decision for this IP/range immediately."
      : "Adds an active firewall block decision in CrowdSec (dropped immediately by crowdsec-firewall-bouncer).";
    $("ban-duration-wrap").hidden = isUnban;
    const btn = $("ban-confirm-btn");
    btn.textContent = isUnban ? "Unban Now" : "Ban Now";
    btn.className = isUnban ? "btn btn-primary" : "btn btn-danger";
    $("ban-confirm-dialog").showModal();
  }

  function wireBanButtons(root) {
    if (!root) return;
    root.querySelectorAll("[data-ban-target]").forEach((b) => {
      b.addEventListener("click", () => openBanDialog("ban", b.dataset.banTarget, b.dataset.banReason || "dashboard-manual-ban"));
    });
    root.querySelectorAll("[data-unban-target]").forEach((b) => {
      b.addEventListener("click", () => openBanDialog("unban", b.dataset.unbanTarget, "dashboard-unban"));
    });
  }

  function renderSshFailedTable() {
    if (!state.securityData) return;
    const ssh = (state.securityData.threats || {}).ssh_auth || {};
    const allFailed = ssh.recent_failed || [];
    const pwRows = allFailed.filter((e) => ["password", "publickey"].includes(e.category));
    const invRows = allFailed.filter((e) => e.category === "invalid_user");
    const prbRows = allFailed.filter((e) => ["probe", "preauth"].includes(e.category));
    setSegCount("ssh-cat-filters", "sshcat", "all", allFailed.length);
    setSegCount("ssh-cat-filters", "sshcat", "password", pwRows.length);
    setSegCount("ssh-cat-filters", "sshcat", "invalid_user", invRows.length);
    setSegCount("ssh-cat-filters", "sshcat", "probe", prbRows.length);

    const q = state.sshSearch.trim().toLowerCase();
    const list = allFailed.filter((e) => {
      if (state.sshCat === "password" && !["password", "publickey"].includes(e.category)) return false;
      if (state.sshCat === "invalid_user" && e.category !== "invalid_user") return false;
      if (state.sshCat === "probe" && !["probe", "preauth"].includes(e.category)) return false;
      if (q && !`${e.ip} ${e.user} ${e.category} ${e.reason}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const isFiltered = state.sshCat !== "all" || Boolean(q);
    const totalRec = ssh.total_recorded_failed ?? allFailed.length;
    setPanelCount("th-ssh-panel-count", isFiltered ? `${list.length} of ${allFailed.length} recent` : (totalRec > allFailed.length ? `${allFailed.length} of ${Number(totalRec).toLocaleString()}` : allFailed.length));

    const catBadge = (c) => {
      if (c === "password" || c === "publickey") return "badge-err";
      if (c === "invalid_user") return "badge-warn";
      return "badge-info";
    };
    $("th-ssh-fail-tbody").innerHTML = list.length
      ? list.map((e, idx) => `
          <tr>
            <td data-label="#" class="cell-idx">${idx + 1}</td>
            <th scope="row" class="mono">${esc(e.ip)}${e.port ? `<span class="muted">:${esc(e.port)}</span>` : ""}</th>
            <td data-label="Category"><span class="badge ${catBadge(e.category)}">${esc(e.category)}</span></td>
            <td data-label="Username" class="mono">${esc(e.user || "—")}</td>
            <td data-label="Reason" class="cell-trunc" title="${esc(e.reason)}">${esc(e.reason)}</td>
            <td data-label="Timestamp" class="mono cell-nowrap" title="${esc(fmtTime(e.time))}">${esc(fmtShortTime(e.time))}</td>
            <td data-label="Action" class="cell-action"><button type="button" class="btn btn-sm btn-danger" data-ban-target="${esc(e.ip)}" data-ban-reason="ssh-failed-attempt">Ban IP</button></td>
          </tr>
        `).join("")
      : '<tr class="empty-row"><td colspan="7">No matching failed SSH attempts recorded.</td></tr>';
    wireBanButtons($("th-ssh-fail-tbody"));
  }

  function renderThreatAlertsTable() {
    if (!state.securityData) return;
    const cs = (state.securityData.threats || {}).crowdsec || {};
    const allAlerts = cs.recent_alerts || [];
    const q = state.threatSearch.trim().toLowerCase();
    const list = allAlerts.filter((a) => !q || `${a.ip} ${a.scenario} ${a.country} ${a.asn_org}`.toLowerCase().includes(q));
    setPanelCount("th-alerts-panel-count", q ? `${list.length} of ${allAlerts.length}` : allAlerts.length);
    $("th-alerts-tbody").innerHTML = list.length
      ? list.map((a, idx) => `
          <tr>
            <td data-label="#" class="cell-idx">${idx + 1}</td>
            <th scope="row" class="mono">${esc(a.ip)}</th>
            <td data-label="Scenario"><span class="badge badge-warn">${esc(a.scenario)}</span></td>
            <td data-label="Country"><span class="badge">${esc(a.country)}</span></td>
            <td data-label="ASN / Org" class="cell-trunc" title="${esc(a.asn_org)}">${esc(a.asn_org)}</td>
            <td data-label="Events" class="mono">${a.events_count}</td>
            <td data-label="Timestamp" class="mono cell-nowrap" title="${esc(fmtTime(a.created_at))}">${esc(fmtShortTime(a.created_at))}</td>
            <td data-label="Action" class="cell-action"><button type="button" class="btn btn-sm btn-danger" data-ban-target="${esc(a.ip)}" data-ban-reason="${esc(a.scenario || "crowdsec-alert")}">Ban IP</button></td>
          </tr>
        `).join("")
      : '<tr class="empty-row"><td colspan="8">No matching intrusion alerts.</td></tr>';
    wireBanButtons($("th-alerts-tbody"));
  }

  // ==================== RENDER: SECURITY UPDATES & ADVISORIES ====================
  function renderUpdates(data) {
    state.updatesData = data;
    const u = data.updates || {};
    $("upd-reboot-callout").hidden = !u.reboot_required;
    const totalUpd = u.total_upgradable ?? 0;
    const secUpd = u.security_count ?? 0;
    $("upd-total").textContent = String(totalUpd);
    $("upd-sec").textContent = String(secUpd);
    $("upd-sec-badge").textContent = secUpd > 0 ? "Action" : "Clean";
    $("upd-sec-badge").className = `badge ${secUpd > 0 ? "badge-warn" : "badge-ok"}`;
    $("upd-crit").textContent = String(u.critical_stack_count ?? 0);
    $("upd-kev-count").textContent = `${(u.cisa_kev || []).length} KEV · ${(u.ubuntu_usn || []).length} USN`;
    $("upd-adv-age").textContent = u.advisories_checked_at ? `Updated ${fmtTime(u.advisories_checked_at)}` : "Cached 6h";

    const updKpi = $("kpi-upd-total");
    const updChip = $("chip-upd-total");
    if (updKpi && updChip) {
      const tone = secUpd > 0 ? "warn" : totalUpd === 0 ? "ok" : "";
      updKpi.className = `kpi-tile ${tone ? `kpi-linked-${tone}` : "kpi-linked"}`;
      updChip.className = `match-chip${tone ? ` ${tone}` : ""}`;
    }

    renderUpgradablePkgs();

    // Update execution log
    const runBadge = $("upd-run-badge");
    runBadge.textContent = u.update_running ? "Updating…" : u.update_log_exists ? "Ready" : "Idle";
    runBadge.className = `badge ${u.update_running ? "badge-info" : u.update_log_exists ? "badge-ok" : ""}`;
    const uBtn = $("btn-open-update-modal");
    if (uBtn) uBtn.disabled = Boolean(u.update_running);
    $("upd-log-viewer").textContent = (u.update_log_lines || []).length
      ? u.update_log_lines.join("\n")
      : "No dashboard-triggered system updates run yet. Click 'Run Safe Update Now' or run 'sudo apt update && sudo apt upgrade -y' via SSH.";

    // CISA KEV list
    const kevs = u.cisa_kev || [];
    $("upd-kev-list").innerHTML = kevs.length
      ? kevs.map((k) => `
          <div class="advisory-item">
            <div class="advisory-head">
              <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(k.cve || "")}" target="_blank" rel="noopener noreferrer">${esc(k.cve)} — ${esc(k.vendor)} ${esc(k.product)}</a>
              <span class="badge ${k.ransomware === "Known" ? "badge-err" : "badge-warn"}">Added ${esc(k.date_added)}</span>
            </div>
            <p class="advisory-desc"><strong>${esc(k.name)}</strong> — ${esc(k.action || "")}</p>
          </div>
        `).join("")
      : '<div class="muted" style="font-size:0.82rem;">Click "Refresh Feeds" to fetch live CISA KEV entries.</div>';

    // Ubuntu USN list
    const usns = u.ubuntu_usn || [];
    $("upd-usn-list").innerHTML = usns.length
      ? usns.map((n) => `
          <div class="advisory-item">
            <div class="advisory-head">
              <a href="${esc(n.link)}" target="_blank" rel="noopener noreferrer">${esc(n.title)}</a>
              ${n.stack_relevant ? '<span class="badge badge-warn">Stack Match</span>' : '<span class="badge">Ubuntu</span>'}
            </div>
            <p class="advisory-desc">${esc(n.summary)}</p>
          </div>
        `).join("")
      : '<div class="muted" style="font-size:0.82rem;">Click "Refresh Feeds" to fetch live Ubuntu Security Notices.</div>';
  }

  function renderUpgradablePkgs() {
    if (!state.updatesData) return;
    const pkgs = (state.updatesData.updates || {}).packages || [];
    const prioPkgs = pkgs.filter((p) => p.priority !== "standard");
    setSegCount("upd-pkg-filters", "filter", "all", pkgs.length);
    setSegCount("upd-pkg-filters", "filter", "priority", prioPkgs.length);
    const list = state.updFilter === "priority" ? prioPkgs : pkgs;
    const secCount = (state.updatesData.updates || {}).security_count || 0;
    setPanelCount("upd-panel-count", state.updFilter === "all" ? pkgs.length : `${list.length} of ${pkgs.length}`, secCount > 0 ? "warn" : pkgs.length === 0 ? "ok" : "");
    $("upd-pkgs-tbody").innerHTML = list.length
      ? list.map((p) => {
          const bCls = p.priority === "critical" ? "badge-err" : p.priority === "high" ? "badge-warn" : "";
          const links = p.links || {};
          return `
            <tr>
              <th scope="row" class="mono">
                <div>${esc(p.name)}</div>
                <div class="muted" style="font-family:var(--font-sans);font-size:0.71rem;font-weight:400;">${esc(p.role || "")}</div>
              </th>
              <td data-label="Priority"><span class="badge ${bCls}">${esc(p.priority)}</span></td>
              <td data-label="Version" class="mono">
                <div class="muted" style="font-size:0.73rem;">${esc(p.current)}</div>
                <div>→ <strong>${esc(p.candidate)}</strong></div>
              </td>
              <td data-label="What Could Happen" class="pkg-risk-cell">${esc(p.risk_if_unpatched || "")}</td>
              <td data-label="Advisories &amp; News">
                <div class="pkg-links">
                  ${links.ubuntu_cve ? `<a class="pkg-link" href="${esc(links.ubuntu_cve)}" target="_blank" rel="noopener noreferrer">Ubuntu CVEs</a>` : ""}
                  ${links.ubuntu_usn ? `<a class="pkg-link" href="${esc(links.ubuntu_usn)}" target="_blank" rel="noopener noreferrer">USN</a>` : ""}
                  ${links.nvd ? `<a class="pkg-link" href="${esc(links.nvd)}" target="_blank" rel="noopener noreferrer">NVD</a>` : ""}
                  ${links.news ? `<a class="pkg-link" href="${esc(links.news)}" target="_blank" rel="noopener noreferrer">News</a>` : ""}
                </div>
              </td>
            </tr>`;
        }).join("")
      : '<tr class="empty-row"><td colspan="5">System packages are up to date for this filter.</td></tr>';
  }


  // ==================== BACKUP POLICY (SPLIT LOCAL & CLOUD) ====================
  const FREQ_RUNS = { daily: 1, twice_daily: 2, every_6h: 4, every_4h: 6 };
  const POLICY_PRESETS = {
    local: { frequency: "every_6h", start: "03:00", keep_hourly: 12, keep_daily: 7, keep_weekly: 2, keep_monthly: 0 },
    gdrive: { frequency: "daily", start: "03:15", keep_hourly: 0, keep_daily: 7, keep_weekly: 4, keep_monthly: 12 },
  };
  const pad2 = (n) => String(n).padStart(2, "0");

  function policyFormValues(target) {
    const [hh, mm] = ($(`pol-${target}-start`).value || "03:00").split(":").map((x) => parseInt(x, 10));
    const num = (id, d) => { const v = parseInt($(id).value, 10); return Number.isNaN(v) ? d : v; };
    return {
      target,
      frequency: $(`pol-${target}-frequency`).value,
      start_hour: Number.isNaN(hh) ? 3 : hh,
      minute: Number.isNaN(mm) ? 0 : mm,
      keep_hourly: num(`pol-${target}-keep-hourly`, 0),
      keep_daily: num(`pol-${target}-keep-daily`, 7),
      keep_weekly: num(`pol-${target}-keep-weekly`, 4),
      keep_monthly: num(`pol-${target}-keep-monthly`, 6),
    };
  }

  function policyRunTimes(v) {
    const runs = FREQ_RUNS[v.frequency] || 1;
    const step = 24 / runs;
    const hours = [...new Set(Array.from({ length: runs }, (_, i) => (v.start_hour + i * step) % 24))].sort((a, b) => a - b);
    return hours.map((h) => `${pad2(h)}:${pad2(v.minute)}`);
  }

  function policyRangeError(v) {
    if (v.keep_daily < 1 || v.keep_daily > 60) return "Daily must be 1–60.";
    if (v.keep_hourly < 0 || v.keep_hourly > 48) return "Hourly must be 0–48.";
    if (v.keep_weekly < 0 || v.keep_weekly > 26) return "Weekly must be 0–26.";
    if (v.keep_monthly < 0 || v.keep_monthly > 36) return "Monthly must be 0–36.";
    return "";
  }

  function updatePolicyPreview(target) {
    const v = policyFormValues(target);
    const times = policyRunTimes(v);
    let hint = `Runs at <strong>${esc(times.join(" · "))}</strong> every day (server time).`;

    if (state.policy) {
      const otherKey = target === "local" ? "gdrive" : "local";
      const otherLabel = otherKey === "local" ? "Local" : "Cloud";
      const otherPol = state.policy[otherKey];
      if (otherPol) {
        const otherTimes = (otherPol.hours || []).map((h) => `${pad2(h)}:${pad2(otherPol.minute)}`);
        const exactSame = times.length === otherTimes.length && times.every((t, i) => t === otherTimes[i]);
        const partialOverlap = !exactSame && times.some((t) => otherTimes.includes(t));
        if (exactSame) {
          hint += ` <span class="muted">(Same schedule as ${otherLabel} — runs Local first, then Cloud.)</span>`;
        } else if (partialOverlap) {
          hint += ` <span style="color:var(--warn)">(Shares a start minute with ${otherLabel}; consider offsetting by ~15m to avoid lock skips.)</span>`;
        }
      }
    }
    $(`pol-${target}-runs-preview`).innerHTML = hint;

    const err = policyRangeError(v);
    const sum = v.keep_hourly + v.keep_daily + v.keep_weekly + v.keep_monthly;
    const upperBound = Math.max(1, sum - 1);
    $(`pol-${target}-keep-preview`).innerHTML = err
      ? `<span style="color:var(--err)">${esc(err)}</span>`
      : `Raw sum: <strong>${sum}</strong> (typically fewer after Sunday prune because overlapping rules share snapshots; max ~${upperBound} post-prune).`;

    const cur = state.policy ? state.policy[target] : null;
    const changed = !cur || v.frequency !== cur.frequency || v.start_hour !== cur.start_hour || v.minute !== cur.minute
      || v.keep_hourly !== cur.keep_hourly || v.keep_daily !== cur.keep_daily
      || v.keep_weekly !== cur.keep_weekly || v.keep_monthly !== cur.keep_monthly;
    state.policyDirty[target] = changed;
    $(`btn-save-policy-${target}`).disabled = !changed || Boolean(err);
  }

  function renderPolicyVault(target, pol, sameSchedule) {
    if (!pol) return;
    const pill = $(`pol-${target}-next-pill`);
    if (pill) pill.textContent = pol.next_run ? `Next: ${fmtRelFuture(pol.next_run)}` : "Next: —";
    const badge = $(`pol-${target}-mode-badge`);
    if (badge) {
      badge.textContent = sameSchedule ? "Synced Schedule" : "Independent";
      badge.className = `badge ${sameSchedule ? "badge-info" : "badge-ok"}`;
    }
    if (state.policyDirty[target]) {
      updatePolicyPreview(target);
      return;
    }
    const freq = pol.frequency === "custom" ? "daily" : pol.frequency;
    $(`pol-${target}-frequency`).value = freq;
    $(`pol-${target}-start`).value = `${pad2(pol.start_hour)}:${pad2(pol.minute)}`;
    $(`pol-${target}-keep-hourly`).value = pol.keep_hourly;
    $(`pol-${target}-keep-daily`).value = pol.keep_daily;
    $(`pol-${target}-keep-weekly`).value = pol.keep_weekly;
    $(`pol-${target}-keep-monthly`).value = pol.keep_monthly;
    updatePolicyPreview(target);
  }

  function renderPolicy(data) {
    state.policy = data;
    renderPolicyVault("local", data.local, data.same_schedule);
    renderPolicyVault("gdrive", data.gdrive, data.same_schedule);
  }

  async function loadPolicy() {
    try { renderPolicy(await fetchJson("/api/backup-policy")); } catch {}
  }

  // ==================== HANDBOOK ====================
  function ensureHandbookVisuals() {
    if (state.handbookRendered) return;
    C.renderSecurityBlueprint($("hb-security-svg"));
    C.renderRetentionInfographic($("hb-retention-svg"));
    state.handbookRendered = true;
  }

  // ==================== API & POLLING ====================
  function showLoginGate(msg = "") {
    state.authenticated = false;
    state.username = null;
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
    $("workspace").hidden = true;
    $("auth-screen").hidden = false;
    const errEl = $("auth-error");
    if (msg) { errEl.textContent = msg; errEl.hidden = false; } else { errEl.hidden = true; }
    $("login-username").focus();
  }

  function showWorkspace(username) {
    state.authenticated = true;
    state.username = username;
    $("auth-screen").hidden = true;
    $("workspace").hidden = false;
    $("sidebar-user").textContent = username;
    loadTabData(state.activeTab);
    resetPolling();
  }

  async function fetchJson(url, opts) {
    const res = await fetch(url, opts);
    if (res.status === 401 && !url.startsWith("/api/auth/")) {
      showLoginGate("Session expired — please sign in again.");
      throw new Error("Authentication required");
    }
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try { const body = await res.json(); if (body.detail) msg = body.detail; } catch {}
      throw new Error(msg);
    }
    return res.json();
  }

  async function loadTelemetry() {
    if (!state.authenticated) return;
    try {
      const t = await fetchJson(`/api/telemetry?window=${encodeURIComponent(state.telemetryWindow)}`);
      state.telemetryPoints = t.points || [];
      renderTelemetryPanels();
    } catch {}
  }

  async function loadTabData(tab = state.activeTab) {
    if (!state.authenticated) return;
    try {
      if (tab === "overview") {
        const [ov, tel] = await Promise.all([
          fetchJson("/api/overview"),
          fetchJson(`/api/telemetry?window=${encodeURIComponent(state.telemetryWindow)}`),
        ]);
        state.telemetryPoints = tel.points || [];
        renderOverview(ov);
      } else if (tab === "vps" || tab === "fleet") {
        const [v, tel, ov] = await Promise.all([
          fetchJson("/api/vps"),
          fetchJson(`/api/telemetry?window=${encodeURIComponent(state.telemetryWindow)}`),
          fetchJson("/api/overview"),
        ]);
        state.telemetryPoints = tel.points || [];
        renderVps(v);
        updateChrome(ov);
      } else if (tab === "local" || tab === "gdrive" || tab === "recovery") {
        const [b, ov] = await Promise.all([fetchJson("/api/backups"), fetchJson("/api/overview")]);
        renderBackups(b);
        updateChrome(ov);
        if (tab !== "recovery") loadPolicy();
      } else if (tab === "alerts") {
        const [al, ov] = await Promise.all([fetchJson("/api/alerts"), fetchJson("/api/overview")]);
        renderAlerts(al);
        updateChrome(ov);
      } else if (tab === "threats") {
        const [sec, ov] = await Promise.all([fetchJson("/api/security"), fetchJson("/api/overview")]);
        renderSecurity(sec);
        updateChrome(ov);
      } else if (tab === "updates") {
        const [upd, ov] = await Promise.all([fetchJson("/api/updates"), fetchJson("/api/overview")]);
        renderUpdates(upd);
        updateChrome(ov);
      } else if (tab === "crons") {
        const [c, ov] = await Promise.all([fetchJson("/api/crons"), fetchJson("/api/overview")]);
        renderCrons(c);
        updateChrome(ov);
      } else if (tab === "handbook") {
        ensureHandbookVisuals();
        const ov = await fetchJson("/api/overview");
        updateChrome(ov);
      }
    } catch (err) {
      if (state.authenticated) setBanner(`Failed to load ${tab} data: ${err.message}`, "error");
    }
  }

  async function triggerRefresh(scope = "local") {
    const btn = scope === "remote" ? $("btn-refresh-gdrive") : $("btn-refresh-local");
    if (btn) btn.disabled = true;
    setBanner(scope === "remote" ? "Refreshing Cloud Vault & local status…" : "Refreshing local snapshot…", "info");
    try {
      const res = await fetchJson("/api/actions/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scope }),
      });
      setBanner(res.message || "Refresh complete.", res.status === "completed" ? "ok" : "info");
      await loadTabData();
      if (scope === "remote" && res.status === "started") {
        const pollId = setInterval(async () => {
          try {
            const ov = await fetchJson("/api/overview");
            updateChrome(ov);
            if (!ov.actions.refresh_running) {
              clearInterval(pollId);
              if (btn) btn.disabled = false;
              setBanner(ov.actions.last_action_message || "Cloud Vault refreshed.", "ok");
              await loadTabData();
            }
          } catch {
            clearInterval(pollId);
            if (btn) btn.disabled = false;
          }
        }, 3500);
        return;
      }
    } catch (err) {
      setBanner(err.message, "error");
    }
    if (btn) btn.disabled = false;
  }

  function switchTab(tab) {
    if (!VIEW_META[tab]) tab = "overview";
    if (state.bannerTab && state.bannerTab !== tab) hideBanner();
    state.activeTab = tab;
    const [title, sub] = VIEW_META[tab];
    $("view-title").textContent = title;
    $("view-subtitle").textContent = sub;

    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("is-active", b.dataset.tab === tab));
    document.querySelectorAll(".tab-panel").forEach((p) => {
      const active = p.dataset.panel === tab;
      p.classList.toggle("is-active", active);
      p.hidden = !active;
    });
    $("sidebar").classList.remove("is-open");
    loadTabData(tab);
  }

  function resetPolling() {
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
    if ($("auto-refresh-toggle").checked) {
      state.timer = setInterval(() => {
        if (document.visibilityState === "visible" && state.activeTab !== "handbook") {
          loadTabData();
        }
      }, 10000);
    }
  }

  // ==================== EVENT WIRING ====================
  document.querySelectorAll(".nav-item").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  document.querySelectorAll("[data-jump]").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.jump)));
  $("btn-dismiss-banner").addEventListener("click", hideBanner);
  $("btn-quick-help").addEventListener("click", () => switchTab("handbook"));
  $("btn-open-nav").addEventListener("click", () => $("sidebar").classList.add("is-open"));
  $("btn-close-nav").addEventListener("click", () => $("sidebar").classList.remove("is-open"));

  // Keyboard shortcut: ? opens Operator Handbook when not typing in an input
  document.addEventListener("keydown", (e) => {
    if (e.key === "?" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName || "")) {
      e.preventDefault();
      switchTab("handbook");
    }
  });

  $("auto-refresh-toggle").addEventListener("change", resetPolling);
  $("btn-refresh-local").addEventListener("click", () => triggerRefresh("local"));
  $("btn-refresh-local-2").addEventListener("click", () => triggerRefresh("local"));
  $("btn-refresh-gdrive").addEventListener("click", () => triggerRefresh("remote"));

  // Telemetry window & metric toggles (kept in sync across Overview & Telemetry tabs)
  function setTelemetryWindow(win) {
    state.telemetryWindow = win;
    document.querySelectorAll("#ov-window-toggle .seg-btn, #vps-window-toggle .seg-btn").forEach((b) => {
      b.classList.toggle("is-active", b.dataset.window === win);
    });
    loadTelemetry();
  }
  document.querySelectorAll("#ov-window-toggle .seg-btn, #vps-window-toggle .seg-btn").forEach((b) => {
    b.addEventListener("click", () => setTelemetryWindow(b.dataset.window));
  });
  document.querySelectorAll("#ov-metric-toggle .seg-btn").forEach((b) => {
    b.addEventListener("click", () => {
      state.telemetryMetric = b.dataset.metric;
      document.querySelectorAll("#ov-metric-toggle .seg-btn").forEach((x) => x.classList.toggle("is-active", x === b));
      renderTelemetryPanels();
    });
  });

  // Backup 3-mode confirmation modal
  const BACKUP_MODES = {
    local: {
      title: "Start Local-Only Backup?",
      body: "Backs up all protected VPS trees to your local restic repo only. Your off-site Cloud Vault is not touched.",
      note: "Tag: manual-local · Low priority (nice 19 / ionice idle) · Protected by /run/vps-backup.lock",
      btn: "Start Local Backup",
    },
    gdrive: {
      title: "Start Off-Site Cloud Backup?",
      body: "Checks your 900 GiB safety cap and uploads an encrypted snapshot to rclone:gdrive:restic only.",
      note: "Tag: manual-gdrive · Dedicated Private OAuth · Protected by /run/vps-backup.lock",
      btn: "Start Cloud Backup",
    },
    all: {
      title: "Start Full Backup (Local + Cloud)?",
      body: "Runs the local vault backup first, then your off-site Cloud Vault immediately after if under your configured quota cap.",
      note: "Tag: auto · Low priority (nice 19 / ionice idle) · Protected by /run/vps-backup.lock",
      btn: "Start All Backups",
    },
  };

  const backupDialog = $("backup-confirm-dialog");
  document.querySelectorAll("[data-backup-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.dataset.backupMode || "all";
      const meta = BACKUP_MODES[mode] || BACKUP_MODES.all;
      state.pendingBackupMode = mode;
      $("backup-dialog-title").textContent = meta.title;
      $("backup-dialog-body").textContent = meta.body;
      $("backup-dialog-note").textContent = meta.note;
      $("backup-dialog-confirm-btn").textContent = meta.btn;
      backupDialog.showModal();
    });
  });

  backupDialog.addEventListener("close", async () => {
    const action = backupDialog.returnValue;
    backupDialog.returnValue = "";
    if (action !== "run") return;
    const mode = state.pendingBackupMode || "all";
    setBanner(`Starting ${mode.toUpperCase()} VPS backup…`, "info");
    try {
      const res = await fetchJson("/api/actions/backup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirm: true, mode }),
      });
      setBanner(res.message || "Backup triggered.", res.status === "already_running" ? "info" : "ok");
      await loadTabData();
    } catch (err) {
      setBanner(err.message, "error");
    }
  });

  // Stage Restore dialog
  document.querySelectorAll("[data-restore-source]").forEach((btn) => {
    btn.addEventListener("click", () => openRestoreDialog(btn.dataset.restoreSource, btn.dataset.restoreId));
  });
  const restoreDialog = $("restore-dialog");
  $("restore-cancel-btn").addEventListener("click", () => restoreDialog.close());
  $("restore-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const snapshot_id = $("restore-snapshot-input").value.trim().toLowerCase();
    const include_path = $("restore-include-input").value.trim();
    restoreDialog.close();
    setBanner(`Starting staged restore (${state.pendingRestoreSource}:${snapshot_id})…`, "info");
    try {
      const res = await fetchJson("/api/actions/restore", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirm: true, source: state.pendingRestoreSource, snapshot_id, include_path }),
      });
      setBanner(res.message || "Staged restore started.", res.status === "already_running" ? "info" : "ok");
      await loadTabData();
    } catch (err) {
      setBanner(err.message, "error");
    }
  });

  // Filters
  document.querySelectorAll("#docker-stack-filters .seg-btn").forEach((c) => {
    c.addEventListener("click", () => {
      document.querySelectorAll("#docker-stack-filters .seg-btn").forEach((x) => x.classList.remove("is-active"));
      c.classList.add("is-active");
      state.dockerStack = c.dataset.stack;
      renderDockerTable();
    });
  });
  $("docker-search").addEventListener("input", (e) => { state.dockerSearch = e.target.value; renderDockerTable(); });

  $("archive-dir-select").addEventListener("change", (e) => {
    state.archiveDir = e.target.value;
    renderArchivesTable();
    document.querySelectorAll(".archive-group-card").forEach((el) => {
      el.classList.toggle("is-active", el.dataset.group === state.archiveDir);
    });
  });
  $("archive-search").addEventListener("input", (e) => { state.archiveSearch = e.target.value; renderArchivesTable(); });
  $("log-search").addEventListener("input", (e) => { state.logSearch = e.target.value; renderLogViewer(); });

  document.querySelectorAll("#cron-source-filters .seg-btn").forEach((c) => {
    c.addEventListener("click", () => {
      document.querySelectorAll("#cron-source-filters .seg-btn").forEach((x) => x.classList.remove("is-active"));
      c.classList.add("is-active");
      state.cronSource = c.dataset.source;
      renderCronsTable();
    });
  });
  $("cron-search").addEventListener("input", (e) => { state.cronSearch = e.target.value; renderCronsTable(); });

  // Alerts, Threats, Updates filters
  document.querySelectorAll("#alerts-cat-filters .seg-btn").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("#alerts-cat-filters .seg-btn").forEach((x) => x.classList.remove("is-active"));
      b.classList.add("is-active");
      state.alertCat = b.dataset.cat;
      renderAlertsList();
    });
  });
  $("th-alert-search").addEventListener("input", (e) => { state.threatSearch = e.target.value; renderThreatAlertsTable(); });
  document.querySelectorAll("#ssh-cat-filters .seg-btn").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("#ssh-cat-filters .seg-btn").forEach((x) => x.classList.remove("is-active"));
      b.classList.add("is-active");
      state.sshCat = b.dataset.sshcat;
      renderSshFailedTable();
    });
  });
  $("ssh-fail-search").addEventListener("input", (e) => { state.sshSearch = e.target.value; renderSshFailedTable(); });
  document.querySelectorAll("#upd-pkg-filters .seg-btn").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("#upd-pkg-filters .seg-btn").forEach((x) => x.classList.remove("is-active"));
      b.classList.add("is-active");
      state.updFilter = b.dataset.filter;
      renderUpgradablePkgs();
    });
  });
  $("btn-refresh-advisories").addEventListener("click", () => triggerRefresh("remote"));

  // Quick Manual Ban form
  $("quick-ban-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const val = $("quick-ban-input").value.trim();
    if (!val) return;
    openBanDialog("ban", val, "dashboard-quick-ban");
  });

  // CrowdSec Ban / Unban modal wiring
  const banDialog = $("ban-confirm-dialog");
  $("ban-cancel-btn").addEventListener("click", () => banDialog.close());
  $("ban-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const { action, target, reason } = state.pendingBan;
    const duration = $("ban-duration-select").value;
    banDialog.close();
    setBanner(`${action === "unban" ? "Unbanning" : "Banning"} ${target} via CrowdSec…`, "info");
    try {
      const res = await fetchJson("/api/actions/ban", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirm: true, action, target, duration, reason }),
      });
      setBanner(res.message || "CrowdSec updated.", "ok");
      await loadTabData();
    } catch (err) {
      setBanner(err.message, "error");
    }
  });

  // Split Backup Policy form wiring (Local & Cloud)
  const policyDialog = $("policy-confirm-dialog");
  for (const target of ["local", "gdrive"]) {
    ["frequency", "start", "keep-hourly", "keep-daily", "keep-weekly", "keep-monthly"].forEach((field) => {
      const el = $(`pol-${target}-${field}`);
      if (!el) return;
      el.addEventListener("input", () => updatePolicyPreview(target));
      el.addEventListener("change", () => updatePolicyPreview(target));
    });
    const saveBtn = $(`btn-save-policy-${target}`);
    if (saveBtn) {
      saveBtn.addEventListener("click", () => {
        state.pendingPolicyTarget = target;
        const v = policyFormValues(target);
        const label = target === "local" ? "Local Vault" : "Cloud Vault";
        const sum = v.keep_hourly + v.keep_daily + v.keep_weekly + v.keep_monthly;
        $("policy-dialog-title").textContent = `Apply ${label} Policy?`;
        $("policy-dialog-body").textContent = `${label} will run at ${policyRunTimes(v).join(", ")} (server time) and keep ${v.keep_hourly} hourly / ${v.keep_daily} daily / ${v.keep_weekly} weekly / ${v.keep_monthly} monthly (raw sum ${sum}; actual post-prune count is lower due to overlap). The other vault's settings will NOT be changed.`;
        policyDialog.showModal();
      });
    }
  }
  document.querySelectorAll("[data-pol-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.polPreset;
      const pre = POLICY_PRESETS[target];
      if (!pre) return;
      $(`pol-${target}-frequency`).value = pre.frequency;
      $(`pol-${target}-start`).value = pre.start;
      $(`pol-${target}-keep-hourly`).value = pre.keep_hourly;
      $(`pol-${target}-keep-daily`).value = pre.keep_daily;
      $(`pol-${target}-keep-weekly`).value = pre.keep_weekly;
      $(`pol-${target}-keep-monthly`).value = pre.keep_monthly;
      updatePolicyPreview(target);
    });
  });
  policyDialog.addEventListener("close", async () => {
    const action = policyDialog.returnValue;
    policyDialog.returnValue = "";
    if (action !== "run") return;
    const target = state.pendingPolicyTarget || "local";
    const v = policyFormValues(target);
    setBanner(`Applying ${target === "local" ? "Local" : "Cloud"} backup policy…`, "info");
    try {
      const res = await fetchJson("/api/actions/backup-policy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirm: true, ...v }),
      });
      state.policyDirty[target] = false;
      setBanner(res.message || "Backup policy saved.", "ok");
      if (res.policy) renderPolicy(res.policy);
      else await loadPolicy();
      await loadTabData();
    } catch (err) {
      setBanner(err.message, "error");
    }
  });

  // Safe 1-Click System Update modal wiring
  const updateDialog = $("update-confirm-dialog");
  $("btn-open-update-modal").addEventListener("click", () => updateDialog.showModal());
  updateDialog.addEventListener("close", async () => {
    const action = updateDialog.returnValue;
    updateDialog.returnValue = "";
    if (action !== "run") return;
    setBanner("Starting safe APT system update in background…", "info");
    try {
      const res = await fetchJson("/api/actions/update", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirm: true }),
      });
      setBanner(res.message || "System update started.", res.status === "already_running" ? "info" : "ok");
      await loadTabData();
    } catch (err) {
      setBanner(err.message, "error");
    }
  });

  // Password reveal eye icon toggle
  const pwInput = $("login-password");
  const pwToggle = $("btn-toggle-pw");
  function setPasswordVisible(visible) {
    pwInput.type = visible ? "text" : "password";
    pwToggle.setAttribute("aria-pressed", visible ? "true" : "false");
    pwToggle.setAttribute("aria-label", visible ? "Hide password" : "Show password");
    pwToggle.title = visible ? "Hide password" : "Show password";
    pwToggle.querySelector(".icon-eye").hidden = visible;
    pwToggle.querySelector(".icon-eye-off").hidden = !visible;
  }
  pwToggle.addEventListener("click", () => {
    setPasswordVisible(pwInput.type === "password");
    pwInput.focus();
  });

  // WhatsApp OTP alternate login flow
  let otpCooldownTimer = null;
  function stopOtpCooldown() {
    if (otpCooldownTimer) { clearInterval(otpCooldownTimer); otpCooldownTimer = null; }
  }
  function startOtpCooldown(seconds = 60) {
    stopOtpCooldown();
    let remaining = seconds;
    const btn = $("btn-resend-otp");
    const render = () => {
      if (remaining > 0) {
        btn.disabled = true;
        btn.textContent = `Resend code (${remaining}s)`;
      } else {
        btn.disabled = false;
        btn.textContent = "Resend code";
        stopOtpCooldown();
      }
    };
    render();
    otpCooldownTimer = setInterval(() => { remaining -= 1; render(); }, 1000);
  }

  function showAuthMode(mode) {
    const isOtp = mode === "otp";
    $("login-form").hidden = isOtp;
    $("otp-form").hidden = !isOtp;
    $("auth-error").hidden = true;
    if (!isOtp) {
      $("auth-note").hidden = true;
      stopOtpCooldown();
      setPasswordVisible(false);
      $("login-username").focus();
    } else {
      $("otp-code").value = "";
      $("otp-code").focus();
    }
  }

  async function requestWhatsappOtp() {
    const errEl = $("auth-error");
    const noteEl = $("auth-note");
    const startBtn = $("btn-start-otp");
    const resendBtn = $("btn-resend-otp");
    errEl.hidden = true;
    startBtn.disabled = true;
    resendBtn.disabled = true;
    try {
      const res = await fetchJson("/api/auth/otp/request", { method: "POST" });
      showAuthMode("otp");
      noteEl.textContent = "6-digit code sent to your verified WhatsApp number. Valid for 5 minutes.";
      noteEl.hidden = false;
      startOtpCooldown(res.cooldown || 60);
    } catch (err) {
      errEl.textContent = err.message || "Could not send WhatsApp OTP.";
      errEl.hidden = false;
    } finally {
      startBtn.disabled = false;
    }
  }

  $("btn-start-otp").addEventListener("click", requestWhatsappOtp);
  $("btn-resend-otp").addEventListener("click", requestWhatsappOtp);
  $("btn-back-pw").addEventListener("click", () => showAuthMode("password"));

  $("otp-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("otp-submit-btn");
    const errEl = $("auth-error");
    errEl.hidden = true;
    btn.disabled = true;
    try {
      const code = $("otp-code").value.replace(/\D/g, "").slice(0, 6);
      const res = await fetchJson("/api/auth/otp/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code, remember: $("otp-remember").checked }),
      });
      $("otp-code").value = "";
      $("auth-note").hidden = true;
      stopOtpCooldown();
      showAuthMode("password");
      showWorkspace(res.username);
    } catch (err) {
      errEl.textContent = err.message || "Invalid or expired OTP code.";
      errEl.hidden = false;
    } finally {
      btn.disabled = false;
    }
  });

  // Login / Logout wiring
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("login-submit-btn");
    const errEl = $("auth-error");
    errEl.hidden = true;
    btn.disabled = true;
    try {
      const res = await fetchJson("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: $("login-username").value.trim(),
          password: $("login-password").value,
          remember: $("login-remember").checked,
        }),
      });
      $("login-password").value = "";
      setPasswordVisible(false);
      showWorkspace(res.username);
    } catch (err) {
      errEl.textContent = err.message || "Sign-in failed.";
      errEl.hidden = false;
    } finally {
      btn.disabled = false;
    }
  });

  $("btn-logout").addEventListener("click", async () => {
    try { await fetch("/api/auth/logout", { method: "POST" }); } catch {}
    showAuthMode("password");
    showLoginGate();
  });

  // Handbook search filter + copy buttons
  $("handbook-search").addEventListener("input", (e) => {
    const q = e.target.value.trim().toLowerCase();
    document.querySelectorAll("[data-hb-item]").forEach((el) => {
      const match = !q || el.textContent.toLowerCase().includes(q);
      el.hidden = !match;
    });
  });

  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const text = btn.dataset.copy || "";
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = orig; }, 1400);
      } catch {
        setBanner("Copy failed — select command text manually.", "error");
      }
    });
  });

  // Boot: verify auth session first
  (async () => {
    try {
      const me = await fetchJson("/api/auth/me");
      if (me.authenticated) {
        showWorkspace(me.username);
        const tabParam = new URLSearchParams(window.location.search).get("tab");
        if (tabParam && document.querySelector(`.nav-item[data-tab="${tabParam}"]`)) {
          switchTab(tabParam);
        }
      } else {
        showLoginGate();
      }
    } catch {
      showLoginGate();
    }
  })();
})();
