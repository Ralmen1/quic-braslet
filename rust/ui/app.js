"use strict";

(function () {
  const ICONS = {
    sun: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4.2"/><line x1="12" y1="2.5" x2="12" y2="5"/><line x1="12" y1="19" x2="12" y2="21.5"/><line x1="2.5" y1="12" x2="5" y2="12"/><line x1="19" y1="12" x2="21.5" y2="12"/><line x1="5.3" y1="5.3" x2="7.1" y2="7.1"/><line x1="16.9" y1="16.9" x2="18.7" y2="18.7"/><line x1="18.7" y1="5.3" x2="16.9" y2="7.1"/><line x1="7.1" y1="16.9" x2="5.3" y2="18.7"/></svg>',
    moon: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M20.2 14.5A8.5 8.5 0 0 1 9.5 3.8a8.5 8.5 0 1 0 10.7 10.7z"/></svg>',
    terminal: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
    sliders: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><line x1="5" y1="4" x2="5" y2="12"/><line x1="5" y1="17" x2="5" y2="20"/><line x1="2.5" y1="14.5" x2="7.5" y2="14.5"/><line x1="12" y1="4" x2="12" y2="7"/><line x1="12" y1="12" x2="12" y2="20"/><line x1="9.5" y1="9.5" x2="14.5" y2="9.5"/><line x1="19" y1="4" x2="19" y2="14"/><line x1="19" y1="19" x2="19" y2="20"/><line x1="16.5" y1="16.5" x2="21.5" y2="16.5"/></svg>',
    back: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"/></svg>',
    close: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="5" y1="5" x2="19" y2="19"/><line x1="19" y1="5" x2="5" y2="19"/></svg>',
    chevronRight: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 6 15 12 9 18"/></svg>',
    chevronDown: '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>',
    chevronUp: '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 15 12 9 18 15"/></svg>',
    bars: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="4" y1="20" x2="4" y2="14"/><line x1="9.5" y1="20" x2="9.5" y2="10"/><line x1="15" y1="20" x2="15" y2="6"/><line x1="20.5" y1="20" x2="20.5" y2="3"/></svg>',
    plus: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>',
    edit: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>',
    trash: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg>',
    eye: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>',
    eyeOff: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/><line x1="3" y1="21" x2="21" y2="3"/></svg>',
    server: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="3" y="4" width="18" height="6.5" rx="2"/><rect x="3" y="13.5" width="18" height="6.5" rx="2"/><circle cx="7" cy="7.2" r="0.8" fill="currentColor"/><circle cx="7" cy="16.7" r="0.8" fill="currentColor"/></svg>',
    services: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="8.5" y="2.5" width="7" height="5.5" rx="1.5"/><rect x="2.5" y="15.5" width="6" height="5.5" rx="1.5"/><rect x="15.5" y="15.5" width="6" height="5.5" rx="1.5"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="5.5" y1="12" x2="18.5" y2="12"/><line x1="5.5" y1="12" x2="5.5" y2="15.5"/><line x1="18.5" y1="12" x2="18.5" y2="15.5"/></svg>',
    ring: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="2" fill="currentColor"/></svg>',
    display: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="3" y="4" width="18" height="16" rx="2.5"/><line x1="3" y1="9.5" x2="21" y2="9.5"/><line x1="10" y1="9.5" x2="10" y2="20"/></svg>',
    bell: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/></svg>',
    bellLg: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/></svg>',
    bolt: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 4 14 11 14 10 22 20 10 13 10 13 2"/></svg>',
    info: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="11" x2="12" y2="16"/><circle cx="12" cy="7.5" r="0.8" fill="currentColor"/></svg>'
  };

  const RING_PALETTES = [
    { key: "emerald", label: "Изумруд", dark: "#00DF9A", light: "#00845E" },
    { key: "azure", label: "Лазурь", dark: "#38BDF8", light: "#0284C7" },
    { key: "lilac", label: "Сирень", dark: "#A78BFA", light: "#7C3AED" },
    { key: "rose", label: "Роза", dark: "#FB7185", light: "#E11D48" },
    { key: "amber", label: "Янтарь", dark: "#FBBF24", light: "#D97706" }
  ];

  const EVO_FAMILIES = [
    { key: "youtube", title: "YouTube", sub: "www.youtube.com" },
    { key: "meta", title: "Instagram / Meta", sub: "www.instagram.com" },
    { key: "discord", title: "Discord", sub: "discord.com" },
    { key: "ech", title: "ECH / RuTracker", sub: "rutracker.org" }
  ];

  const CAT_LABELS = {
    all: "Все",
    info: "Инфо",
    success: "Успех",
    warn: "Внимание",
    error: "Ошибки"
  };

  function post(payload) {
    if (window.ipc && typeof window.ipc.postMessage === "function") {
      window.ipc.postMessage(JSON.stringify(payload));
    }
  }

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtSpeed(val) {
    if (val == null || !Number.isFinite(val)) return "-";
    if (val >= 100) return `${Math.round(val)} МБ/с`;
    return `${val.toFixed(1).replace(".", ",")} МБ/с`;
  }

  function fmtBytes(b) {
    if (b == null || !Number.isFinite(b)) return "-";
    const v = Math.max(0, Math.floor(b));
    if (v >= 1073741824) return `${(v / 1073741824).toFixed(2).replace(".", ",")} ГБ`;
    if (v >= 1048576) return `${(v / 1048576).toFixed(2).replace(".", ",")} МБ`;
    if (v >= 1024) return `${Math.round(v / 1024)} КБ`;
    return `${v} Б`;
  }

  function fmtLat(ms) {
    if (ms == null || ms < 0) return "-";
    return `${Math.round(ms)} мс`;
  }

  // Monotonic RingPhaseController in JS synchronized with Rust config (30 FPS max, zero jump on hide/speed change)
  const ringPhase = {
    angle: 0,
    periodS: 50,
    lastMs: null,
    paused: false,
    rafId: null,
    lastPaintMs: 0,
    tick(nowMs) {
      if (this.paused) {
        this.lastMs = nowMs;
        return this.angle;
      }
      if (this.lastMs == null) {
        this.lastMs = nowMs;
        return this.angle;
      }
      const dt = (nowMs - this.lastMs) / 1000.0;
      this.lastMs = nowMs;
      if (dt > 0 && dt <= 5.0) {
        this.angle = (this.angle + (360.0 * dt) / this.periodS) % 360.0;
      }
      return this.angle;
    },
    setPeriod(newPeriodS) {
      this.tick(performance.now());
      this.periodS = Math.max(10, Math.min(100, Number(newPeriodS) || 50));
    },
    pause() {
      if (!this.paused) {
        this.tick(performance.now());
        this.paused = true;
      }
    },
    resume() {
      this.paused = false;
      this.lastMs = performance.now();
    }
  };

  const state = {
    cfg: {
      mode: "local",
      theme: "dark",
      ring_color: "emerald",
      ring_width: 3,
      ring_period_s: 50,
      ring_animate: true,
      ring_glow: true,
      show_timer: true,
      show_metrics: true,
      notify_connect: true,
      notify_disconnect: true,
      notify_mode_change: true,
      autostart: false,
      debug_mode: false,
      active_profile_id: "builtin_eu",
      profiles: [],
      evo_recipes: {},
      dns_ignition_enabled: true,
      cf_geo_sticky_enabled: true
    },
    conn: {
      state: "off",
      active_mode: "local",
      running_profile_id: null,
      running_profile_name: "",
      status_word: "Отключено",
      status_target: "Локально",
      tooltip: "",
      uptime_text: "00:00:00",
      rx_mbps: null,
      tx_mbps: null,
      latency_ms: null,
      samples: [],
      bypass_count: 0,
      bridge_label: "EU-мост",
      bridge_bytes: null,
      scope_label: "Не подключено",
      traffic_scope: "",
      local_quic_drops: 0,
      voice_bypassed: 0,
      dns_ignition_used: 0,
      stall_breaks: 0
    },
    app_version: "2.0.0",
    reduced_motion: false,
    pending_update: null,
    diag_in_flight: false,
    diag_report: null,
    diag_expanded: false,
    logs: [],
    log_filter: "all",
    log_query: "",
    sheet_stack: [],
    selected_server_id: "builtin_eu",
    probe_state: { running: false, ok: null, msg: "" },
    evo: {
      family: "youtube",
      running: false,
      progress: [],
      result: null,
      conflicts: [],
      dns_probes: [],
      dns_probing: false
    },
    stats_hover_idx: null,
    editor_draft: null,
    toast_timer: null,
    modal_open: false
  };

  // DOM shortcuts
  const $ = (id) => document.getElementById(id);

  function initStaticIcons() {
    $("btn-console").innerHTML = ICONS.terminal;
    $("btn-settings").innerHTML = ICONS.sliders;
    $("status-chev").innerHTML = ICONS.chevronDown;
    $("ico-bars").innerHTML = ICONS.bars;
    $("ico-up").innerHTML = ICONS.chevronUp;
    $("ico-up-compact").innerHTML = ICONS.chevronUp;
    $("sheet-back").innerHTML = ICONS.back;
    $("sheet-close").innerHTML = ICONS.close;
    $("toast-ico").innerHTML = ICONS.bell;
    $("toast-close").innerHTML = ICONS.close;
  }

  function currentColors() {
    const dark = state.cfg.theme !== "light";
    const pal = RING_PALETTES.find((p) => p.key === state.cfg.ring_color) || RING_PALETTES[0];
    const accent = dark ? pal.dark : pal.light;
    return {
      dark,
      accent,
      accentName: pal.label,
      warn: dark ? "#FBBF24" : "#D97706",
      danger: dark ? "#F87171" : "#DC2626",
      muted: dark ? "#B6BCCB" : "#5A657A",
      track: dark ? "#252A36" : "#E2E8F0",
      info: dark ? "#60A5FA" : "#2563EB",
      divider: dark ? "#222734" : "#E6ECF5"
    };
  }

  function isMotionReduced() {
    return state.reduced_motion || window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  function applyThemeAndMainUI() {
    const html = document.documentElement;
    html.setAttribute("data-theme", state.cfg.theme === "light" ? "light" : "dark");
    html.setAttribute("data-accent", state.cfg.ring_color || "emerald");
    html.classList.toggle("reduced-motion", isMotionReduced());

    const cols = currentColors();
    $("dev-badge").classList.toggle("hidden", !state.cfg.debug_mode);
    $("btn-theme").innerHTML = cols.dark ? ICONS.sun : ICONS.moon;

    const topPage = state.sheet_stack[state.sheet_stack.length - 1];
    const sheetVisible = !$("sheet-overlay").classList.contains("hidden");
    $("btn-console").classList.toggle("active", sheetVisible && topPage && topPage.type === "console");
    $("btn-settings").classList.toggle(
      "active",
      sheetVisible && topPage && topPage.type !== "console" && topPage.type !== "stats"
    );

    // Update Banner
    if (state.pending_update) {
      const prefix = state.pending_update.is_prerelease ? "Доступна бета v" : "Доступна v";
      $("lbl-update").textContent = `${prefix}${state.pending_update.version}`;
      $("update-banner").classList.remove("hidden");
    } else {
      $("update-banner").classList.add("hidden");
    }

    // Status Pill
    const st = state.conn.state;
    const dotCol =
      st === "connected" ? cols.accent :
      st === "connecting" || st === "reconnecting" ? cols.warn :
      st === "error" ? cols.danger : cols.muted;
    $("status-dot").style.background = dotCol;
    $("status-text").textContent = `${state.conn.status_word} | ${state.conn.status_target}`;
    $("btn-status-pill").title = state.conn.tooltip || "";

    // Ring appearance
    const ringCol =
      st === "connected" ? cols.accent :
      st === "connecting" || st === "reconnecting" ? cols.warn :
      st === "error" ? cols.danger : cols.track;
    const glyphCol =
      st === "connected" ? cols.accent :
      st === "connecting" || st === "reconnecting" ? cols.warn :
      st === "error" ? cols.danger : cols.muted;

    html.style.setProperty("--ring-color", ringCol);
    html.style.setProperty("--ring-glyph", glyphCol);
    html.style.setProperty("--ring-stroke-w", `${state.cfg.ring_width}px`);

    const pwrBtn = $("btn-power");
    pwrBtn.classList.remove("off", "connecting", "reconnecting", "connected", "error", "glow-on");
    pwrBtn.classList.add(st);
    if (state.cfg.ring_glow && st !== "off") {
      pwrBtn.classList.add("glow-on");
    }
    const showDot = st !== "off";
    $("ring-orbit-group").classList.toggle("hidden", !showDot);

    // Timer & visibility
    const tmr = $("lbl-timer");
    tmr.textContent = state.conn.uptime_text || "00:00:00";
    tmr.className = `session-timer ${st}`;
    tmr.classList.toggle("hidden", !state.cfg.show_timer);

    // Mode switcher
    const msw = $("mode-switch");
    const isOnline = state.cfg.mode === "online";
    msw.classList.toggle("online", isOnline);
    $("btn-mode-local").classList.toggle("active", !isOnline);
    $("btn-mode-online").classList.toggle("active", isOnline);
    $("btn-mode-local").setAttribute("aria-selected", String(!isOnline));
    $("btn-mode-online").setAttribute("aria-selected", String(isOnline));

    // Metrics row
    $("lbl-rx").textContent = `\u2193 ${fmtSpeed(state.conn.rx_mbps)}`;
    $("lbl-tx").textContent = `\u2191 ${fmtSpeed(state.conn.tx_mbps)}`;
    $("lbl-lat").textContent = fmtLat(state.conn.latency_ms);
    $("btn-metrics").classList.toggle("hidden", !state.cfg.show_metrics);
    $("btn-stats-compact").classList.toggle("hidden", state.cfg.show_metrics);

    syncRingTicker();
  }

  function syncRingTicker() {
    const topPage = state.sheet_stack[state.sheet_stack.length - 1];
    const inRingPreview = !$("sheet-overlay").classList.contains("hidden") && topPage && topPage.type === "ring";
    const shouldRun =
      !document.hidden &&
      state.cfg.ring_animate &&
      !isMotionReduced() &&
      (state.conn.state !== "off" || inRingPreview);

    if (shouldRun) {
      if (ringPhase.paused) ringPhase.resume();
      if (!ringPhase.rafId) {
        ringPhase.lastPaintMs = 0;
        ringPhase.rafId = requestAnimationFrame(onRingFrame);
      }
    } else {
      if (ringPhase.rafId) {
        cancelAnimationFrame(ringPhase.rafId);
        ringPhase.rafId = null;
      }
      ringPhase.pause();
    }
  }

  function onRingFrame(nowMs) {
    ringPhase.rafId = null;
    if (nowMs - ringPhase.lastPaintMs >= 32) {
      ringPhase.lastPaintMs = nowMs;
      const deg = ringPhase.tick(nowMs);
      const grp = $("ring-orbit-group");
      if (grp) {
        grp.style.transform = `rotate(${deg.toFixed(2)}deg)`;
      }
      const prevGrp = document.getElementById("preview-orbit-group");
      if (prevGrp) {
        prevGrp.style.transform = `rotate(${deg.toFixed(2)}deg)`;
      }
    }
    const topPage = state.sheet_stack[state.sheet_stack.length - 1];
    const inRingPreview = !$("sheet-overlay").classList.contains("hidden") && topPage && topPage.type === "ring";
    if (!document.hidden && state.cfg.ring_animate && !isMotionReduced() && (state.conn.state !== "off" || inRingPreview)) {
      ringPhase.rafId = requestAnimationFrame(onRingFrame);
    }
  }

  // Toast
  function showToast(msg) {
    const clean = String(msg || "").trim();
    if (!clean) return;
    const el = $("toast-overlay");
    $("toast-text").textContent = clean;
    el.classList.remove("hidden");
    requestAnimationFrame(() => el.classList.add("open"));
    clearTimeout(state.toast_timer);
    state.toast_timer = setTimeout(hideToast, 2350);
  }

  function hideToast() {
    clearTimeout(state.toast_timer);
    const el = $("toast-overlay");
    el.classList.remove("open");
    setTimeout(() => {
      if (!el.classList.contains("open")) {
        el.classList.add("hidden");
      }
    }, 220);
  }

  // Modal Dialogs
  function showModal(htmlContent, opts = {}) {
    const ov = $("modal-overlay");
    const card = $("modal-card");
    card.innerHTML = htmlContent;
    ov.classList.remove("hidden");
    ov.setAttribute("aria-hidden", "false");
    state.modal_open = true;
    state._modalCloseable = opts.closeable !== false;
  }

  function closeModal() {
    const ov = $("modal-overlay");
    ov.classList.add("hidden");
    ov.setAttribute("aria-hidden", "true");
    $("modal-card").innerHTML = "";
    state.modal_open = false;
  }

  function showConfirmModal(title, message, confirmLabel, onConfirm, cancelLabel = "Отмена") {
    showModal(`
      <div style="font-size:15px;font-weight:800;color:var(--text)">${esc(title)}</div>
      <div style="font-size:12.5px;color:var(--muted);line-height:1.45;white-space:pre-line">${esc(message)}</div>
      <div class="row-flex" style="margin-top:4px">
        <button id="mdl-cancel" class="btn-secondary grow" type="button">${esc(cancelLabel)}</button>
        <button id="mdl-ok" class="btn-primary grow" type="button">${esc(confirmLabel)}</button>
      </div>
    `);
    $("mdl-cancel").onclick = closeModal;
    $("mdl-ok").onclick = () => {
      closeModal();
      onConfirm();
    };
  }

  // Sheet navigation
  function openRootSheet(page) {
    state.sheet_stack = [page];
    const ov = $("sheet-overlay");
    ov.classList.remove("hidden");
    ov.setAttribute("aria-hidden", "false");
    renderSheetTop("replace");
    requestAnimationFrame(() => ov.classList.add("open"));
    applyThemeAndMainUI();
  }

  function pushSheetPage(page) {
    state.sheet_stack.push(page);
    renderSheetTop("forward");
    applyThemeAndMainUI();
  }

  function popOrCloseSheet() {
    const top = state.sheet_stack[state.sheet_stack.length - 1];
    if (top && hasUnsavedEdits(top)) {
      showConfirmModal(
        "Несохраненные изменения",
        "Есть несохраненные изменения. Закрыть без сохранения?",
        "Закрыть",
        () => {
          state.editor_draft = null;
          doPopOrClose();
        }
      );
      return;
    }
    doPopOrClose();
  }

  function doPopOrClose() {
    if (state.probe_state.running) {
      post({ cmd: "probe_cancel" });
      state.probe_state.running = false;
    }
    if (state.sheet_stack.length > 1) {
      state.sheet_stack.pop();
      renderSheetTop("back");
      applyThemeAndMainUI();
    } else {
      closeSheet();
    }
  }

  function closeSheet() {
    const ov = $("sheet-overlay");
    ov.classList.remove("open");
    ov.setAttribute("aria-hidden", "true");
    state.sheet_stack = [];
    state.editor_draft = null;
    setTimeout(() => {
      if (!ov.classList.contains("open")) {
        ov.classList.add("hidden");
        $("sheet-body").innerHTML = "";
      }
    }, 220);
    applyThemeAndMainUI();
  }

  function hasUnsavedEdits(page) {
    if (page.type === "profile_editor" && state.editor_draft) {
      return state.editor_draft.dirty;
    }
    if (page.type === "services" && state.services_dirty) {
      return true;
    }
    return false;
  }

  function renderSheetTop(dir) {
    const top = state.sheet_stack[state.sheet_stack.length - 1];
    if (!top) return;
    $("sheet-title").textContent = top.title || "";
    const showBack = state.sheet_stack.length > 1 || !!top.showBack;
    $("sheet-back").classList.toggle("hidden", !showBack);

    const body = $("sheet-body");
    const stage = document.createElement("div");
    stage.className = "page-stage " + (
      dir === "forward" ? "page-enter-forward" :
      dir === "back" ? "page-enter-back" : "page-enter-replace"
    );
    body.innerHTML = "";
    body.appendChild(stage);

    if (top.type === "settings") renderSettingsMenu(stage);
    else if (top.type === "servers") renderServersPage(stage);
    else if (top.type === "profile_editor") renderProfileEditorPage(stage, top.profileId);
    else if (top.type === "services") renderServicesPage(stage);
    else if (top.type === "custom_domains") renderCustomDomainsPage(stage);
    else if (top.type === "custom_apps") renderCustomAppsPage(stage);
    else if (top.type === "ring") renderRingPage(stage);
    else if (top.type === "display") renderDisplayPage(stage);
    else if (top.type === "alerts") renderAlertsPage(stage);
    else if (top.type === "evo") renderEvoPage(stage);
    else if (top.type === "about") renderAboutPage(stage);
    else if (top.type === "console") renderConsolePage(stage);
    else if (top.type === "stats") renderStatsPage(stage);
  }

  function activeProfile() {
    const list = state.cfg.profiles || [];
    return list.find((p) => p.id === state.cfg.active_profile_id) || list[0] || {
      id: "builtin_eu",
      name: "Встроенный EU",
      builtin: true,
      use_tls: true,
      eu_endpoint: "95.182.96.140:8443",
      route_all_apps: false,
      extra_tcp_domains: [],
      extra_apps: []
    };
  }

  function servicesSummaryText() {
    const p = activeProfile();
    if (p.builtin) return `${p.name} | фиксированный список`;
    if (p.route_all_apps) return `${p.name} | Все сайты и приложения`;
    const cnt = [
      p.enable_chatgpt, p.enable_claude, p.enable_instagram,
      p.enable_telegram, p.enable_discord_tcp, p.enable_books_forums, p.enable_supercell
    ].filter(Boolean).length;
    const appsCnt = (p.extra_apps || []).length;
    const appsPart = appsCnt > 0 ? ` | Приложения ${appsCnt}` : "";
    return `${p.name} | Группы ${cnt} из 7 | Домены ${(p.extra_tcp_domains || []).length}${appsPart}`;
  }

  // 1) Settings Menu
  function renderSettingsMenu(el) {
    const p = activeProfile();
    const tlsLbl = p.effective_use_tls ? "TLS" : "TCP";
    const evoCnt = Object.keys(state.cfg.evo_recipes || {}).length;
    const items = [
      { key: "servers", ico: "server", title: "Серверы", sub: `${p.name} | ${tlsLbl}` },
      { key: "services", ico: "services", title: "Сервисы и домены", sub: servicesSummaryText() },
      { key: "evo", ico: "bolt", title: "Автоподбор Evo", sub: evoCnt > 0 ? `Сохранено рецептов: ${evoCnt}` : "Evo-Engine, DNS-Ignition, Geo-Sticky" },
      { key: "ring", ico: "ring", title: "Кольцо", sub: "Цвет, толщина, скорость" },
      { key: "display", ico: "display", title: "Главный экран", sub: "Тема, таймер, запуск" },
      { key: "alerts", ico: "bellLg", title: "Уведомления", sub: "Сеанс и смена режима" },
      { key: "about", ico: "info", title: "О приложении", sub: `v${state.app_version} | Проверка обновлений` }
    ];

    items.forEach((it, idx) => {
      if (idx > 0) {
        const d = document.createElement("div");
        d.className = "divider";
        el.appendChild(d);
      }
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "menu-row";
      btn.innerHTML = `
        <span class="menu-ico">${ICONS[it.ico]}</span>
        <span class="menu-txt">
          <span class="menu-title">${esc(it.title)}</span>
          <span class="menu-sub">${esc(it.sub)}</span>
        </span>
        <span class="menu-chev">${ICONS.chevronRight}</span>
      `;
      btn.onclick = () => openSettingsSection(it.key);
      el.appendChild(btn);
    });
  }

  function openSettingsSection(key) {
    if (key === "servers") pushSheetPage({ type: "servers", title: "Серверы", showBack: true });
    else if (key === "services") {
      state.services_dirty = false;
      pushSheetPage({ type: "services", title: "Сервисы", showBack: true });
    }
    else if (key === "evo") {
      post({ cmd: "evo_check_conflicts" });
      pushSheetPage({ type: "evo", title: "Автоподбор Evo", showBack: true });
    }
    else if (key === "ring") pushSheetPage({ type: "ring", title: "Кольцо", showBack: true });
    else if (key === "display") pushSheetPage({ type: "display", title: "Главный экран", showBack: true });
    else if (key === "alerts") pushSheetPage({ type: "alerts", title: "Уведомления", showBack: true });
    else if (key === "about") pushSheetPage({ type: "about", title: "О приложении", showBack: true });
  }

  // 2) Servers Page
  function renderServersPage(el) {
    const profiles = state.cfg.profiles || [];
    if (!profiles.some((p) => p.id === state.selected_server_id)) {
      state.selected_server_id = state.cfg.active_profile_id;
    }

    el.innerHTML = `
      <div class="row-flex">
        <span class="grow" style="font-size:13px;font-weight:700">Профили для «Онлайн»</span>
        <button id="srv-paste" class="btn-secondary btn-sm" type="button" title="Вставить ссылку quicbraslet:// из буфера обмена">Вставить</button>
        <button id="srv-add" class="icon-box sm" type="button" aria-label="Добавить сервер">${ICONS.plus}</button>
      </div>
      <div id="srv-list" style="display:flex;flex-direction:column;gap:8px"></div>
      <div id="srv-status" class="hint-txt"></div>
      <div class="row-flex">
        <button id="srv-probe" class="btn-secondary grow" type="button">${state.probe_state.running ? "Отмена" : "Проверить"}</button>
        <button id="srv-apply" class="btn-primary grow" type="button">Применить</button>
      </div>
    `;

    const listEl = el.querySelector("#srv-list");
    profiles.forEach((prof) => {
      const sel = prof.id === state.selected_server_id;
      const card = document.createElement("div");
      card.className = `srv-card${sel ? " selected" : ""}`;
      const badges = [];
      if (state.conn.running_profile_id === prof.id) badges.push("В сеансе");
      else if (state.cfg.active_profile_id === prof.id) badges.push("Выбран");
      badges.push(prof.effective_use_tls ? "TLS" : "TCP");
      badges.push(prof.builtin ? "Публичный" : (prof.eu_endpoint || "не задан"));

      card.innerHTML = `
        <span class="radio-dot"></span>
        <div class="srv-info">
          <div class="srv-name">${esc(prof.name)}</div>
          <div class="srv-meta">${esc(badges.join(" | "))}</div>
        </div>
        ${prof.builtin ? "" : `<button class="icon-box xs srv-edit-btn" type="button" aria-label="Редактировать">${ICONS.edit}</button>`}
      `;
      card.onclick = (ev) => {
        if (ev.target.closest(".srv-edit-btn")) return;
        if (state.probe_state.running) {
          post({ cmd: "probe_cancel" });
          state.probe_state.running = false;
        }
        state.selected_server_id = prof.id;
        state.probe_state = { running: false, ok: null, msg: "" };
        renderServersPage(el);
      };
      const editBtn = card.querySelector(".srv-edit-btn");
      if (editBtn) {
        editBtn.onclick = (ev) => {
          ev.stopPropagation();
          state.editor_draft = null;
          pushSheetPage({ type: "profile_editor", title: "Профиль", showBack: true, profileId: prof.id });
        };
      }
      listEl.appendChild(card);
    });

    const selProf = profiles.find((p) => p.id === state.selected_server_id);
    const statusEl = el.querySelector("#srv-status");
    if (state.probe_state.msg) {
      statusEl.textContent = state.probe_state.msg;
      statusEl.style.color =
        state.probe_state.running ? "var(--warn)" :
        state.probe_state.ok === true ? "var(--accent)" :
        state.probe_state.ok === false ? "var(--danger)" : "var(--muted)";
      statusEl.style.fontWeight = state.probe_state.ok != null ? "600" : "400";
    } else if (selProf && selProf.builtin) {
      statusEl.textContent = "Встроенный EU-профиль защищен SPKI-пиннингом TLS.";
      statusEl.style.color = "var(--muted)";
    }

    const applyBtn = el.querySelector("#srv-apply");
    const sameSaved = state.selected_server_id === state.cfg.active_profile_id;
    const sameRun = !state.conn.running_profile_id || state.conn.running_profile_id === state.selected_server_id;
    if (!selProf || !selProf.is_valid) {
      applyBtn.disabled = true;
      applyBtn.textContent = "Применить";
    } else if (sameSaved && sameRun) {
      applyBtn.disabled = true;
      applyBtn.textContent = "Выбран";
    } else {
      applyBtn.disabled = false;
      applyBtn.textContent = "Применить";
    }

    el.querySelector("#srv-paste").onclick = () => post({ cmd: "import_uri_clipboard" });
    el.querySelector("#srv-add").onclick = () => {
      state.editor_draft = null;
      pushSheetPage({ type: "profile_editor", title: "Добавить сервер", showBack: true, profileId: null });
    };
    el.querySelector("#srv-probe").onclick = () => {
      if (state.probe_state.running) {
        post({ cmd: "probe_cancel" });
        state.probe_state = { running: false, ok: null, msg: "Проверка отменена." };
        renderServersPage(el);
        return;
      }
      if (!selProf || !selProf.is_valid) {
        state.probe_state = { running: false, ok: false, msg: "Профиль заполнен некорректно: открой редактирование." };
        renderServersPage(el);
        return;
      }
      state.probe_state = { running: true, ok: null, msg: `Проверяю ${selProf.name}...` };
      renderServersPage(el);
      post({ cmd: "probe_profile", id: selProf.id });
    };
    applyBtn.onclick = () => {
      if (!selProf) return;
      if (state.conn.state === "connected" && state.conn.active_mode === "online" && state.conn.running_profile_id !== selProf.id) {
        showConfirmModal(
          "Смена сервера",
          `Сейчас активен онлайн-сеанс («${state.conn.running_profile_name}»).\nПереподключиться к профилю «${selProf.name}»?`,
          "Переподключиться",
          () => {
            post({ cmd: "select_profile", id: selProf.id, force_reconnect: true });
            closeSheet();
          }
        );
      } else {
        post({ cmd: "select_profile", id: selProf.id, force_reconnect: false });
        closeSheet();
      }
    };
  }

  // 3) Profile Editor Page
  function renderProfileEditorPage(el, profileId) {
    const editing = profileId ? (state.cfg.profiles || []).find((p) => p.id === profileId) : null;
    if (!state.editor_draft || state.editor_draft.id !== (profileId || "__new__")) {
      state.editor_draft = {
        id: profileId || "__new__",
        name: editing ? editing.name : "",
        uri: "",
        uriVisible: false,
        dirty: false,
        errUri: "",
        errName: ""
      };
      if (!editing) {
        post({ cmd: "read_clipboard_for_new_profile" });
      }
    }
    const d = state.editor_draft;
    const summaryText = editing ? (
      `Адрес: ${editing.eu_endpoint}` +
      (editing.msk_endpoint ? `\nДоп. сервер: ${editing.msk_endpoint}` : "") +
      `\nЗащита: ${editing.effective_use_tls ? "TLS" : "TCP"}${editing.has_spki_pin ? " + SPKI-пин" : ""}`
    ) : "";

    el.innerHTML = `
      ${summaryText ? `<div class="summary-box" style="white-space:pre-line">${esc(summaryText)}</div>` : ""}
      <div class="field-label">${editing ? "Обновить ссылку-подписку" : "Ссылка-подписка от сервера"}</div>
      <div class="row-flex">
        <input id="ed-uri" class="text-input grow${d.errUri ? " error" : ""}" type="${d.uriVisible ? "text" : "password"}"
          placeholder="${editing ? "Оставь пустым, чтобы сохранить текущую" : "quicbraslet://v1?eu=...&token=..."}" value="${esc(d.uri)}" />
        <button id="ed-paste" class="btn-secondary btn-sm" type="button">Вставить</button>
        <button id="ed-eye" class="icon-box sm" type="button" aria-label="Показать или скрыть ссылку">${d.uriVisible ? ICONS.eyeOff : ICONS.eye}</button>
      </div>
      ${d.errUri ? `<div class="field-err">${esc(d.errUri)}</div>` : ""}
      <div class="field-label">Название профиля</div>
      <input id="ed-name" class="text-input${d.errName ? " error" : ""}" type="text" maxlength="40"
        placeholder="${editing ? "Название сервера" : "Из ссылки (можно изменить)"}" value="${esc(d.name)}" />
      ${d.errName ? `<div class="field-err">${esc(d.errName)}</div>` : ""}
      <div class="hint-txt">Ссылку выдает сервер (helper_server.py --print-uri). На телефоне можно просто отсканировать QR-код.</div>
      <div id="ed-probe-msg" class="hint-txt"></div>
      <div class="row-flex">
        ${editing ? `<button id="ed-del" class="icon-box sm danger" type="button" aria-label="Удалить профиль">${ICONS.trash}</button>` : ""}
        <button id="ed-probe" class="btn-secondary grow" type="button">${state.probe_state.running ? "Отмена" : "Проверить"}</button>
        <button id="ed-save" class="btn-primary grow" type="button">Сохранить</button>
      </div>
      ${editing && editing.is_valid ? `<button id="ed-qr" class="btn-secondary" type="button">Поделиться: QR-код / ссылка</button>` : ""}
    `;

    const probeEl = el.querySelector("#ed-probe-msg");
    if (state.probe_state.msg) {
      probeEl.textContent = state.probe_state.msg;
      probeEl.style.color =
        state.probe_state.running ? "var(--warn)" :
        state.probe_state.ok === true ? "var(--accent)" :
        state.probe_state.ok === false ? "var(--danger)" : "var(--muted)";
      probeEl.style.fontWeight = state.probe_state.ok != null ? "600" : "400";
    }

    const inUri = el.querySelector("#ed-uri");
    const inName = el.querySelector("#ed-name");
    inUri.oninput = () => {
      d.uri = inUri.value;
      d.dirty = true;
      d.errUri = "";
    };
    inName.oninput = () => {
      d.name = inName.value;
      d.dirty = true;
      d.errName = "";
    };
    el.querySelector("#ed-paste").onclick = () => post({ cmd: "read_clipboard_into_editor" });
    el.querySelector("#ed-eye").onclick = () => {
      d.uriVisible = !d.uriVisible;
      renderProfileEditorPage(el, profileId);
    };
    el.querySelector("#ed-probe").onclick = () => {
      if (state.probe_state.running) {
        post({ cmd: "probe_cancel" });
        state.probe_state = { running: false, ok: null, msg: "Проверка отменена." };
        renderProfileEditorPage(el, profileId);
        return;
      }
      state.probe_state = { running: true, ok: null, msg: "Проверяю соединение..." };
      renderProfileEditorPage(el, profileId);
      post({ cmd: "probe_profile", id: editing ? editing.id : null, uri: d.uri.trim() });
    };
    el.querySelector("#ed-save").onclick = () => {
      d.errUri = "";
      d.errName = "";
      post({ cmd: "save_profile", id: editing ? editing.id : null, uri: d.uri.trim(), name: d.name.trim() });
    };
    const delBtn = el.querySelector("#ed-del");
    if (delBtn && editing) {
      delBtn.onclick = () => {
        const extra = state.cfg.active_profile_id === editing.id
          ? "\nАктивный профиль будет переключен на «Встроенный EU»."
          : "";
        showConfirmModal(
          "Удалить профиль",
          `Удалить профиль «${editing.name}»?${extra}`,
          "Удалить",
          () => {
            state.editor_draft = null;
            post({ cmd: "delete_profile", id: editing.id });
          }
        );
      };
    }
    const qrBtn = el.querySelector("#ed-qr");
    if (qrBtn && editing) {
      qrBtn.onclick = () => post({ cmd: "get_profile_qr", id: editing.id });
    }
  }

  // 4) Services Page
  function renderServicesPage(el) {
    const prof = activeProfile();
    const ro = !!prof.builtin;
    if (!state.services_draft || state.services_draft.profileId !== prof.id) {
      state.services_draft = {
        profileId: prof.id,
        route_all_apps: ro ? false : !!prof.route_all_apps,
        enable_chatgpt: ro ? true : !!prof.enable_chatgpt,
        enable_claude: ro ? true : !!prof.enable_claude,
        enable_instagram: ro ? true : !!prof.enable_instagram,
        enable_telegram: ro ? true : !!prof.enable_telegram,
        enable_discord_tcp: ro ? true : !!prof.enable_discord_tcp,
        enable_books_forums: ro ? true : !!prof.enable_books_forums,
        enable_supercell: ro ? false : !!prof.enable_supercell,
        extra_text: ro ? "" : (prof.extra_tcp_domains || []).join("\n"),
        extra_apps: ro ? [] : [...(prof.extra_apps || [])],
        err: ""
      };
      state.services_dirty = false;
    }
    const sd = state.services_draft;

    const groups = [
      ["enable_chatgpt", "ChatGPT / OpenAI"],
      ["enable_claude", "Claude / Anthropic"],
      ["enable_instagram", "Instagram"],
      ["enable_telegram", "Telegram"],
      ["enable_discord_tcp", "Discord"],
      ["enable_books_forums", "Книги и форумы"]
    ];
    if (!ro) groups.push(["enable_supercell", "Игры Supercell (Brawl Stars)"]);

    const domList = parseDraftDomains(sd.extra_text);
    const domPreview = domList.length
      ? domList.slice(0, 2).join(", ") + (domList.length > 2 ? ` +${domList.length - 2}` : "")
      : "Не добавлены";
    const appList = sd.extra_apps || [];
    const appPreview = appList.length
      ? appList.slice(0, 2).join(", ") + (appList.length > 2 ? ` +${appList.length - 2}` : "")
      : "Не выбраны";

    el.innerHTML = `
      <div class="summary-box">
        <div style="font-size:13px;font-weight:700;color:var(--text)">Профиль: ${esc(prof.name)}</div>
        <div style="font-size:11px;color:var(--muted)">${ro ? "Встроенный сервер | только просмотр" : "Личный сервер | отдельные настройки"}</div>
      </div>
      ${ro ? "" : `
        <div class="toggle-row">
          <span class="toggle-lbl bold">Все сайты и приложения</span>
          <button id="svc-all" class="switch${sd.route_all_apps ? " on" : ""}" type="button" role="switch" aria-checked="${sd.route_all_apps}"></button>
        </div>
        <div class="hint-txt">Зарубежные сайты и приложения идут через ваш сервер автоматически. РФ-сайты, банки и игры работают напрямую.</div>
        <div class="divider"></div>
      `}
      <div id="svc-manual" class="${!ro && sd.route_all_apps ? "hidden" : ""}" style="display:flex;flex-direction:column;gap:4px">
        ${ro ? "" : `
          <div class="svc-nav-group">
            <button id="svc-open-domains" class="svc-nav-row" type="button">
              <span class="svc-nav-ico">${domainIconSvg(16)}</span>
              <div class="svc-nav-info">
                <div class="svc-nav-title"><span>Свои домены</span><span class="svc-nav-cnt">${domList.length}</span></div>
                <div class="svc-nav-sub">${esc(domPreview)}</div>
              </div>
              <svg class="svc-nav-chev" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 18l6-6-6-6"/></svg>
            </button>
            <button id="svc-open-apps" class="svc-nav-row" type="button">
              <span class="svc-nav-ico">${appFallbackSvg(16)}</span>
              <div class="svc-nav-info">
                <div class="svc-nav-title"><span>Свои приложения</span><span class="svc-nav-cnt">${appList.length}</span></div>
                <div class="svc-nav-sub">${esc(appPreview)}</div>
              </div>
              <svg class="svc-nav-chev" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 18l6-6-6-6"/></svg>
            </button>
          </div>
          ${sd.err ? `<div class="field-err">${esc(sd.err)}</div>` : ""}
        `}
        ${groups.map(([k, lbl], idx) => `
          ${idx > 0 ? '<div class="divider"></div>' : ""}
          <div class="toggle-row">
            <span class="toggle-lbl${ro ? " disabled" : ""}">${esc(lbl)}</span>
            <button class="switch svc-sw${sd[k] ? " on" : ""}" data-key="${k}" type="button" ${ro ? "disabled" : ""}></button>
          </div>
        `).join("")}
      </div>
      <div class="hint-txt">${ro
        ? "Настройки встроенного EU-сервера фиксированы (только просмотр). Чтобы включить режим «Все сайты» или добавить свои домены, выберите свой сервер."
        : "Настройки сохраняются отдельно для этого сервера и применяются в режиме «Онлайн»."}</div>
      ${ro ? "" : `<button id="svc-save" class="btn-primary" type="button">Сохранить</button>`}
    `;

    if (!ro) {
      const swAll = el.querySelector("#svc-all");
      swAll.onclick = () => {
        sd.route_all_apps = !sd.route_all_apps;
        state.services_dirty = true;
        renderServicesPage(el);
      };
      el.querySelectorAll(".svc-sw").forEach((btn) => {
        btn.onclick = () => {
          const k = btn.getAttribute("data-key");
          sd[k] = !sd[k];
          state.services_dirty = true;
          renderServicesPage(el);
        };
      });
      const btnDom = el.querySelector("#svc-open-domains");
      if (btnDom) {
        btnDom.onclick = () => pushSheetPage({ type: "custom_domains", title: "Свои домены", showBack: true });
      }
      const btnApps = el.querySelector("#svc-open-apps");
      if (btnApps) {
        btnApps.onclick = () => {
          state._appsSub = {
            loading: true,
            filter: "all",
            query: "",
            apps: (state._appsSub && state._appsSub.apps) ? state._appsSub.apps : []
          };
          pushSheetPage({ type: "custom_apps", title: "Свои приложения", showBack: true });
          post({ cmd: "list_running_apps" });
        };
      }
      el.querySelector("#svc-save").onclick = () => {
        post({
          cmd: "save_services",
          patch: {
            route_all_apps: sd.route_all_apps,
            enable_chatgpt: sd.enable_chatgpt,
            enable_claude: sd.enable_claude,
            enable_instagram: sd.enable_instagram,
            enable_telegram: sd.enable_telegram,
            enable_discord_tcp: sd.enable_discord_tcp,
            enable_books_forums: sd.enable_books_forums,
            enable_supercell: sd.enable_supercell,
            extra_tcp_domains_raw: sd.extra_text,
            extra_apps: sd.extra_apps
          }
        });
      };
    }
  }

  const DOMAIN_BADGE_COLORS = ["#10B981", "#3B82F6", "#8B5CF6", "#F59E0B", "#EC4899", "#06B6D4", "#6366F1"];
  function domainBadgeColor(dom) {
    let h = 0;
    for (let i = 0; i < dom.length; i++) h = ((h * 31) + dom.charCodeAt(i)) >>> 0;
    return DOMAIN_BADGE_COLORS[h % DOMAIN_BADGE_COLORS.length];
  }

  function parseDraftDomains(raw) {
    const out = [];
    const seen = new Set();
    for (const chunk of String(raw || "").split(/[,;\s]+/)) {
      let item = chunk.trim().toLowerCase();
      if (!item) continue;
      const idxProto = item.indexOf("://");
      if (idxProto >= 0) item = item.slice(idxProto + 3);
      const idxSlash = item.indexOf("/");
      if (idxSlash >= 0) item = item.slice(0, idxSlash);
      const idxPort = item.lastIndexOf(":");
      if (idxPort > 0 && /^\d+$/.test(item.slice(idxPort + 1))) {
        item = item.slice(0, idxPort);
      }
      item = item.replace(/^\.+|\.+$/g, "");
      if (item.startsWith("*.")) item = item.slice(2);
      if (item && item.includes(".") && !seen.has(item)) {
        seen.add(item);
        out.push(item);
      }
    }
    return out;
  }

  function domainIconSvg(size = 14) {
    return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>`;
  }

  function appFallbackSvg(size = 14) {
    return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="3"/><path d="M3 9h18"/></svg>`;
  }

  function appIconHtml(exe, cls, iconUrl) {
    const key = String(exe || "").toLowerCase();
    const src = iconUrl || (state.app_icons && state.app_icons[key]) || "";
    if (src) {
      return `<img class="${cls}" src="${src}" alt="" />`;
    }
    return `<span class="${cls}">${appFallbackSvg(15)}</span>`;
  }

  function renderCustomDomainsPage(el) {
    const sd = state.services_draft;
    if (!sd) {
      doPopOrClose();
      return;
    }
    const doms = parseDraftDomains(sd.extra_text);
    el.innerHTML = `
      <div class="row-flex">
        <input id="dom-input" class="text-input grow" type="text" placeholder="ubisoft.com, x.com или пачкой..." />
        <button id="dom-add" class="btn-primary btn-sm" type="button">Добавить</button>
      </div>
      <div class="row-flex" style="justify-content:space-between">
        <span class="hint-txt">Через запятую, пробел или вставкой пачкой</span>
        ${doms.length ? `<button id="dom-clear" class="link-btn danger" type="button">Очистить</button>` : ""}
      </div>
      <div class="domain-list subpage-scroll" id="dom-list">
        ${doms.length ? doms.map((d) => `
          <div class="domain-row">
            <span class="domain-badge" style="background:${domainBadgeColor(d)}">${esc(d[0].toUpperCase())}</span>
            <span class="domain-name">${esc(d)}</span>
            <button class="app-chip-del domain-del" data-dom="${esc(d)}" type="button" aria-label="Удалить">&times;</button>
          </div>
        `).join("") : `<div class="hint-txt" style="text-align:center;padding:28px 8px">Список пуст. Введите домены выше и нажмите Enter.</div>`}
      </div>
      <button id="dom-done" class="btn-primary" type="button" style="margin-top:4px">Готово (${doms.length})</button>
    `;

    const inp = el.querySelector("#dom-input");
    const addFn = () => {
      const added = parseDraftDomains(inp.value);
      if (!added.length) return;
      const cur = parseDraftDomains(sd.extra_text);
      for (const d of added) {
        if (!cur.includes(d)) cur.unshift(d);
      }
      sd.extra_text = cur.join("\n");
      sd.err = "";
      state.services_dirty = true;
      renderCustomDomainsPage(el);
      const inp2 = el.querySelector("#dom-input");
      if (inp2) inp2.focus();
    };
    el.querySelector("#dom-add").onclick = addFn;
    inp.onkeydown = (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        addFn();
      }
    };
    const btnClr = el.querySelector("#dom-clear");
    if (btnClr) {
      btnClr.onclick = () => {
        sd.extra_text = "";
        sd.err = "";
        state.services_dirty = true;
        renderCustomDomainsPage(el);
      };
    }
    el.querySelectorAll(".domain-del").forEach((btn) => {
      btn.onclick = () => {
        const target = (btn.getAttribute("data-dom") || "").toLowerCase();
        const kept = parseDraftDomains(sd.extra_text).filter((d) => d !== target);
        sd.extra_text = kept.join("\n");
        state.services_dirty = true;
        renderCustomDomainsPage(el);
      };
    });
    el.querySelector("#dom-done").onclick = () => doPopOrClose();
  }

  function renderCustomAppsPage(el) {
    const sd = state.services_draft;
    if (!sd) {
      doPopOrClose();
      return;
    }
    if (!state._appsSub) {
      state._appsSub = { loading: true, filter: "all", query: "", apps: [] };
    }
    const sub = state._appsSub;
    const selSet = new Set((sd.extra_apps || []).map((x) => x.toLowerCase()));
    el.innerHTML = `
      <div class="row-flex">
        <input id="app-search" class="text-input grow" type="text" placeholder="Поиск приложения..." value="${esc(sub.query || "")}" />
        <button id="app-pick-exe" class="btn-secondary btn-sm" type="button">+ .exe</button>
      </div>
      <div class="row-flex" style="justify-content:space-between">
        <div class="seg-tabs">
          <button id="app-flt-all" class="seg-tab${sub.filter === "all" ? " active" : ""}" type="button">Все (${(sub.apps || []).length})</button>
          <button id="app-flt-sel" class="seg-tab${sub.filter === "selected" ? " active" : ""}" type="button">Выбранные (${selSet.size})</button>
        </div>
        <button id="app-refresh" class="link-btn" type="button">Обновить</button>
      </div>
      <div class="proc-list subpage-scroll" id="proc-list"></div>
      <button id="app-done" class="btn-primary" type="button" style="margin-top:4px">Готово (${selSet.size})</button>
    `;

    const inp = el.querySelector("#app-search");
    inp.oninput = () => {
      sub.query = inp.value;
      updateCustomAppsList();
    };
    el.querySelector("#app-pick-exe").onclick = () => post({ cmd: "pick_exe_file" });
    el.querySelector("#app-flt-all").onclick = () => {
      sub.filter = "all";
      renderCustomAppsPage(el);
    };
    el.querySelector("#app-flt-sel").onclick = () => {
      sub.filter = "selected";
      renderCustomAppsPage(el);
    };
    el.querySelector("#app-refresh").onclick = () => {
      sub.loading = true;
      updateCustomAppsList();
      post({ cmd: "list_running_apps" });
    };
    el.querySelector("#app-done").onclick = () => doPopOrClose();
    updateCustomAppsList();
  }

  function updateCustomAppsList() {
    const sd = state.services_draft;
    const sub = state._appsSub;
    const listEl = $("proc-list");
    if (!sd || !sub || !listEl) return;
    const selSet = new Set((sd.extra_apps || []).map((x) => x.toLowerCase()));
    const byKey = new Map();
    for (const a of (sub.apps || [])) {
      const k = String(a.exe || "").toLowerCase();
      if (k && !byKey.has(k)) byKey.set(k, a);
    }
    for (const k of selSet) {
      if (!byKey.has(k)) {
        byKey.set(k, { exe: k, path: "Добавлено вручную", pid: 0, icon: (state.app_icons && state.app_icons[k]) || "" });
      }
    }
    const allItems = Array.from(byKey.values());
    const q = (sub.query || "").trim().toLowerCase();
    const filtered = allItems.filter((a) => {
      const k = String(a.exe || "").toLowerCase();
      if (sub.filter === "selected" && !selSet.has(k)) return false;
      if (!q) return true;
      return k.includes(q) || String(a.path || "").toLowerCase().includes(q);
    });

    const btnAll = $("app-flt-all");
    const btnSel = $("app-flt-sel");
    const btnDone = $("app-done");
    if (btnAll) btnAll.textContent = `Все (${allItems.length})`;
    if (btnSel) btnSel.textContent = `Выбранные (${selSet.size})`;
    if (btnDone) btnDone.textContent = `Готово (${selSet.size})`;

    if (sub.loading && !allItems.length) {
      listEl.innerHTML = `<div class="hint-txt" style="text-align:center;padding:24px 8px">Загрузка списка процессов...</div>`;
      return;
    }
    if (!filtered.length) {
      listEl.innerHTML = `<div class="hint-txt" style="text-align:center;padding:24px 8px">Ничего не найдено</div>`;
      return;
    }
    listEl.innerHTML = filtered.map((a) => {
      const key = String(a.exe || "").toLowerCase();
      const on = selSet.has(key);
      return `
        <div class="proc-row${on ? " checked" : ""}" data-exe="${esc(key)}">
          ${appIconHtml(a.exe, "proc-ico", a.icon)}
          <div class="proc-info">
            <div class="proc-exe">${esc(a.exe)}</div>
            <div class="proc-path">${esc(a.path || `PID ${a.pid}`)}</div>
          </div>
          <span class="switch${on ? " on" : ""}" style="pointer-events:none"></span>
        </div>
      `;
    }).join("");
    listEl.querySelectorAll(".proc-row").forEach((row) => {
      row.onclick = () => {
        const key = row.getAttribute("data-exe") || "";
        if (!key) return;
        const set = new Set((sd.extra_apps || []).map((x) => x.toLowerCase()));
        if (set.has(key)) set.delete(key);
        else set.add(key);
        sd.extra_apps = Array.from(set).sort();
        state.services_dirty = true;
        updateCustomAppsList();
      };
    });
  }

  // 5) Evo-Engine Page
  function renderEvoPage(el) {
    const fam = state.evo.family || "youtube";
    const recipes = state.cfg.evo_recipes || {};
    const curRecipe = findEvoRecipeForFamily(recipes, fam);

    el.innerHTML = `
      <div class="hint-txt">Evo-Engine за 2-5 с подбирает стратегию обхода под вашего провайдера без перезапуска службы.</div>
      <div class="evo-fam-grid">
        ${EVO_FAMILIES.map((f) => `
          <button class="evo-fam-btn${f.key === fam ? " active" : ""}" data-fam="${f.key}" type="button">
            <span style="font-size:12.5px;font-weight:700">${esc(f.title)}</span>
            <span style="font-size:11px;color:var(--muted)">${esc(f.sub)}</span>
          </button>
        `).join("")}
      </div>

      ${state.evo.conflicts && state.evo.conflicts.length ? `
        <div class="evo-warn-box">${state.evo.conflicts.map((c) => esc(c)).join("<br/>")}</div>
      ` : ""}

      <div class="summary-box">
        <div class="row-flex" style="justify-content:space-between">
          <span style="font-weight:700;color:var(--text)">Текущий рецепт (${esc(fam)})</span>
          <div class="row-flex">
            ${curRecipe ? `<button id="evo-copy" class="btn-secondary btn-sm" type="button">Копировать</button>` : ""}
            ${curRecipe ? `<button id="evo-clear" class="btn-secondary btn-sm" type="button">Сброс</button>` : ""}
          </div>
        </div>
        <div class="mono selectable" style="margin-top:4px;font-size:11.5px;color:var(--accent);word-break:break-all">${esc(curRecipe || "Авто (SPLIT_0300_0304)")}</div>
      </div>

      <div class="row-flex">
        <button id="evo-run" class="btn-primary grow" type="button">${state.evo.running ? "Остановить" : "Запустить автоподбор"}</button>
      </div>

      <div class="row-flex">
        <input id="evo-recipe-in" class="text-input grow mono" style="font-size:11.5px" type="text" placeholder="Вставить рецепт evo1:0300/0304:tls_1w:..." value="" />
        <button id="evo-apply-code" class="btn-secondary btn-sm" type="button">Применить</button>
      </div>

      ${state.evo.progress.length ? `
        <div class="summary-box mono" style="max-height:110px;overflow-y:auto;font-size:11px">
          ${state.evo.progress.slice(-8).map((l) => `<div>${esc(l)}</div>`).join("")}
        </div>
      ` : ""}

      ${state.evo.result ? `
        <div class="summary-box">
          <div style="font-weight:700;color:${state.evo.result.verified_2_of_2 ? "var(--accent)" : "var(--text)"}">
            Итог: ${esc(state.evo.result.status)} | ${esc(state.evo.result.best_code || "-")} (${state.evo.result.ms} мс)
          </div>
          ${(state.evo.result.candidates || []).slice(0, 5).map((c) => `
            <div class="evo-cand-row mono">
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:190px">${esc(c.code)}</span>
              <span>${esc(c.stage)} ${c.score} (${c.ms} мс)</span>
            </div>
          `).join("")}
        </div>
      ` : ""}

      <div class="divider"></div>
      <div class="toggle-row">
        <span class="toggle-lbl">Аварийный DNS-Ignition</span>
        <button id="evo-dns-ign" class="switch${state.cfg.dns_ignition_enabled ? " on" : ""}" type="button"></button>
      </div>
      <div class="toggle-row">
        <span class="toggle-lbl">Cloudflare Geo-Sticky (HTTP/3)</span>
        <button id="evo-geo-sticky" class="switch${state.cfg.cf_geo_sticky_enabled ? " on" : ""}" type="button"></button>
      </div>
      <div class="row-flex">
        <button id="evo-probe-dns" class="btn-secondary grow" type="button" ${state.evo.dns_probing ? "disabled" : ""}>
          ${state.evo.dns_probing ? "Проверка резолверов..." : "Проверить DNS-резолверы"}
        </button>
      </div>
      ${state.evo.dns_probes && state.evo.dns_probes.length ? `
        <div class="summary-box mono" style="font-size:11.5px">
          ${state.evo.dns_probes.map(([ip, ms]) => `<div>${esc(ip)}: ${ms != null ? `${ms} мс (ОК)` : "не отвечает"}</div>`).join("")}
        </div>
      ` : ""}
    `;

    el.querySelectorAll(".evo-fam-btn").forEach((b) => {
      b.onclick = () => {
        state.evo.family = b.getAttribute("data-fam");
        renderEvoPage(el);
      };
    });
    const copyBtn = el.querySelector("#evo-copy");
    if (copyBtn) {
      copyBtn.onclick = () => post({ cmd: "copy_text", text: curRecipe, toast: "Рецепт Evo скопирован" });
    }
    const clrBtn = el.querySelector("#evo-clear");
    if (clrBtn) {
      clrBtn.onclick = () => post({ cmd: "evo_clear_recipe", family: fam });
    }
    el.querySelector("#evo-run").onclick = () => {
      if (state.evo.running) {
        state.evo.running = false;
        state.evo.progress.push("Автоподбор отменен.");
        renderEvoPage(el);
        post({ cmd: "evo_cancel", family: fam });
      } else {
        state.evo.running = true;
        state.evo.progress = ["Запуск автоподбора..."];
        state.evo.result = null;
        renderEvoPage(el);
        post({ cmd: "evo_run", family: fam });
      }
    };
    el.querySelector("#evo-apply-code").onclick = () => {
      const code = el.querySelector("#evo-recipe-in").value.trim();
      if (code) post({ cmd: "evo_save_recipe", family: fam, code });
    };
    el.querySelector("#evo-dns-ign").onclick = () => {
      post({ cmd: "update_evo_flags", dns_ignition_enabled: !state.cfg.dns_ignition_enabled });
    };
    el.querySelector("#evo-geo-sticky").onclick = () => {
      post({ cmd: "update_evo_flags", cf_geo_sticky_enabled: !state.cfg.cf_geo_sticky_enabled });
    };
    el.querySelector("#evo-probe-dns").onclick = () => {
      state.evo.dns_probing = true;
      renderEvoPage(el);
      post({ cmd: "evo_probe_dns" });
    };
  }

  function findEvoRecipeForFamily(recipes, fam) {
    if (!recipes) return "";
    if (recipes[fam]) return recipes[fam];
    const suffix = `:${fam}`;
    for (const [k, v] of Object.entries(recipes)) {
      if (k.endsWith(suffix)) return v;
    }
    return "";
  }

  // 6) Ring Settings Page
  function renderRingPage(el) {
    const cols = currentColors();
    el.innerHTML = `
      <div class="preview-row">
        <svg viewBox="0 0 92 92" width="92" height="92" style="overflow:visible">
          <circle cx="46" cy="46" r="37" fill="var(--bg)" />
          <circle cx="46" cy="46" r="31.6" fill="var(--ring-inner)" />
          <circle cx="46" cy="46" r="37" fill="none" stroke="${cols.accent}" stroke-width="${Math.max(1.5, state.cfg.ring_width * 0.72)}" stroke-linecap="round" />
          <g id="preview-orbit-group" style="transform-origin:46px 46px;transform:rotate(${ringPhase.angle.toFixed(2)}deg)">
            <circle cx="46" cy="9" r="3.4" fill="#FFFFFF" stroke="${cols.accent}" stroke-width="1.8" />
          </g>
          <g style="color:${cols.accent}">
            <path d="M 39.7 39.3 A 9 9 0 1 0 52.3 39.3" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" />
            <line x1="46" y1="35" x2="46" y2="44.5" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" />
          </g>
        </svg>
        <div>
          <div style="font-size:14px;font-weight:700">${esc(cols.accentName)}</div>
          <div style="font-size:11.5px;color:var(--muted)">Цвет кольца</div>
        </div>
      </div>

      <div class="swatch-row">
        ${RING_PALETTES.map((p) => {
          const hex = cols.dark ? p.dark : p.light;
          const sel = p.key === state.cfg.ring_color;
          return `<button class="swatch${sel ? " selected" : ""}" data-col="${p.key}" style="background:${hex}" title="${esc(p.label)}" aria-label="Цвет кольца ${esc(p.label)}" type="button"></button>`;
        }).join("")}
      </div>

      <div class="slider-hdr">
        <span style="color:var(--muted)">Толщина</span>
        <span id="rng-w-val" class="mono" style="font-weight:700">${state.cfg.ring_width} px</span>
      </div>
      <input id="rng-width" class="range-slider" type="range" min="1" max="6" value="${state.cfg.ring_width}" />

      <div class="slider-hdr">
        <span style="color:var(--muted)">Скорость</span>
        <span id="rng-s-val" class="mono" style="font-weight:700">Оборот за ${state.cfg.ring_period_s} с</span>
      </div>
      <input id="rng-speed" class="range-slider" type="range" min="10" max="100" value="${state.cfg.ring_period_s}" />

      <div class="divider"></div>
      <div class="toggle-row">
        <span class="toggle-lbl">Анимация кольца</span>
        <button id="rng-anim" class="switch${state.cfg.ring_animate ? " on" : ""}" type="button"></button>
      </div>
      <div class="divider"></div>
      <div class="toggle-row">
        <span class="toggle-lbl">Свечение кольца</span>
        <button id="rng-glow" class="switch${state.cfg.ring_glow ? " on" : ""}" type="button"></button>
      </div>
    `;

    el.querySelectorAll(".swatch").forEach((b) => {
      b.onclick = () => post({ cmd: "update_ring", ring_color: b.getAttribute("data-col") });
    });
    const slW = el.querySelector("#rng-width");
    slW.oninput = () => {
      const v = Number(slW.value);
      el.querySelector("#rng-w-val").textContent = `${v} px`;
      state.cfg.ring_width = v;
      document.documentElement.style.setProperty("--ring-stroke-w", `${v}px`);
    };
    slW.onchange = () => post({ cmd: "update_ring", ring_width: Number(slW.value) });

    const slS = el.querySelector("#rng-speed");
    slS.oninput = () => {
      const v = Number(slS.value);
      el.querySelector("#rng-s-val").textContent = `Оборот за ${v} с`;
      ringPhase.setPeriod(v);
    };
    slS.onchange = () => post({ cmd: "update_ring", ring_period_s: Number(slS.value) });

    el.querySelector("#rng-anim").onclick = () => post({ cmd: "update_ring", ring_animate: !state.cfg.ring_animate });
    el.querySelector("#rng-glow").onclick = () => post({ cmd: "update_ring", ring_glow: !state.cfg.ring_glow });
  }

  // 7) Display Settings Page
  function renderDisplayPage(el) {
    const isLight = state.cfg.theme === "light";
    el.innerHTML = `
      <div class="toggle-row">
        <span class="toggle-lbl">Светлая тема</span>
        <button id="dsp-theme" class="switch${isLight ? " on" : ""}" type="button"></button>
      </div>
      <div class="divider"></div>
      <div class="toggle-row">
        <span class="toggle-lbl">Таймер сеанса</span>
        <button id="dsp-timer" class="switch${state.cfg.show_timer ? " on" : ""}" type="button"></button>
      </div>
      <div class="divider"></div>
      <div class="toggle-row">
        <span class="toggle-lbl">Скорость и задержка</span>
        <button id="dsp-metrics" class="switch${state.cfg.show_metrics ? " on" : ""}" type="button"></button>
      </div>
      <div class="divider"></div>
      <div class="toggle-row">
        <span class="toggle-lbl">Запускать с Windows (в трей)</span>
        <button id="dsp-auto" class="switch${state.cfg.autostart ? " on" : ""}" type="button"></button>
      </div>
      <div class="hint-txt">Запускает приложение в трее при входе в Windows через Планировщик задач без окна UAC.</div>
    `;
    el.querySelector("#dsp-theme").onclick = () => post({ cmd: "update_display", theme: isLight ? "dark" : "light" });
    el.querySelector("#dsp-timer").onclick = () => post({ cmd: "update_display", show_timer: !state.cfg.show_timer });
    el.querySelector("#dsp-metrics").onclick = () => post({ cmd: "update_display", show_metrics: !state.cfg.show_metrics });
    el.querySelector("#dsp-auto").onclick = () => post({ cmd: "update_display", autostart: !state.cfg.autostart });
  }

  // 8) Alerts Settings Page
  function renderAlertsPage(el) {
    el.innerHTML = `
      <div class="toggle-row">
        <span class="toggle-lbl">Подключение</span>
        <button id="al-conn" class="switch${state.cfg.notify_connect ? " on" : ""}" type="button"></button>
      </div>
      <div class="divider"></div>
      <div class="toggle-row">
        <span class="toggle-lbl">Отключение и отмена</span>
        <button id="al-disc" class="switch${state.cfg.notify_disconnect ? " on" : ""}" type="button"></button>
      </div>
      <div class="divider"></div>
      <div class="toggle-row">
        <span class="toggle-lbl">Смена режима</span>
        <button id="al-mode" class="switch${state.cfg.notify_mode_change ? " on" : ""}" type="button"></button>
      </div>
      <button id="al-test" class="btn-primary" style="margin-top:6px" type="button">Проверить уведомление</button>
    `;
    el.querySelector("#al-conn").onclick = () => post({ cmd: "update_notifications", notify_connect: !state.cfg.notify_connect });
    el.querySelector("#al-disc").onclick = () => post({ cmd: "update_notifications", notify_disconnect: !state.cfg.notify_disconnect });
    el.querySelector("#al-mode").onclick = () => post({ cmd: "update_notifications", notify_mode_change: !state.cfg.notify_mode_change });
    el.querySelector("#al-test").onclick = () => post({ cmd: "test_toast" });
  }

  // 9) About Page
  function renderAboutPage(el) {
    el.innerHTML = `
      <div class="row-flex" style="justify-content:space-between">
        <span style="font-size:13.5px;font-weight:600">QUIC-Браслет</span>
        <span class="mono" style="font-size:12.5px;font-weight:700">v${esc(state.app_version)} | GitHub Releases</span>
      </div>
      <div class="hint-txt">Обновление проверяет SHA-256 архива по SHA256SUMS.txt перед установкой. Сборка 100% нативный Rust + WebView2.</div>
      <div class="divider"></div>
      <div class="toggle-row">
        <span class="toggle-lbl">Тестовые обновления (Beta)</span>
        <button id="ab-beta" class="switch${state.cfg.beta_updates ? " on" : ""}" type="button"></button>
      </div>
      <div class="hint-txt">Ранний доступ к тестовым сборкам перед общим релизом.</div>
      <div class="divider"></div>
      <div class="toggle-row">
        <span class="toggle-lbl">Режим разработки (DEV)</span>
        <button id="ab-dev" class="switch${state.cfg.debug_mode ? " on" : ""}" type="button"></button>
      </div>
      <button id="ab-upd" class="btn-primary" type="button">${state.cfg.beta_updates ? "Проверить тестовые обновления" : "Проверить обновления"}</button>
    `;
    el.querySelector("#ab-beta").onclick = () => post({ cmd: "update_about", beta_updates: !state.cfg.beta_updates });
    el.querySelector("#ab-dev").onclick = () => post({ cmd: "update_about", debug_mode: !state.cfg.debug_mode });
    el.querySelector("#ab-upd").onclick = () => post({ cmd: "check_updates", manual: true });
  }

  // 10) Console Page
  function renderConsolePage(el) {
    el.innerHTML = `
      <input id="con-search" class="text-input" type="text" placeholder="Поиск по журналу" value="${esc(state.log_query)}" />
      <div class="filter-pills">
        ${["all", "info", "success", "warn", "error"].map((c) => `
          <button class="pill-btn${state.log_filter === c ? " active" : ""}" data-cat="${c}" type="button">${CAT_LABELS[c]}</button>
        `).join("")}
      </div>
      <div id="con-list" class="log-list"></div>
      <div class="row-flex">
        <span id="con-count" class="mono grow" style="font-size:11px;color:var(--muted)"></span>
        <button id="con-copy" class="btn-secondary btn-sm" type="button">Копировать</button>
        <button id="con-clear" class="btn-secondary btn-sm" type="button">Очистить</button>
      </div>
    `;
    const inSearch = el.querySelector("#con-search");
    inSearch.oninput = () => {
      state.log_query = inSearch.value;
      updateConsoleList(el);
    };
    el.querySelectorAll(".pill-btn").forEach((b) => {
      b.onclick = () => {
        state.log_filter = b.getAttribute("data-cat");
        el.querySelectorAll(".pill-btn").forEach((x) => x.classList.toggle("active", x === b));
        updateConsoleList(el);
      };
    });
    el.querySelector("#con-copy").onclick = () => post({ cmd: "copy_logs", category: state.log_filter, query: state.log_query });
    el.querySelector("#con-clear").onclick = () => {
      state.logs = [];
      post({ cmd: "clear_logs" });
      updateConsoleList(el);
    };
    updateConsoleList(el);
  }

  function updateConsoleList(rootEl) {
    const listEl = rootEl.querySelector("#con-list");
    const cntEl = rootEl.querySelector("#con-count");
    if (!listEl) return;
    const prevTop = listEl.scrollTop;
    const q = (state.log_query || "").trim().toLowerCase();
    const filtered = state.logs.filter((e) => {
      if (state.log_filter !== "all" && e.category !== state.log_filter) return false;
      if (q && !e.text.toLowerCase().includes(q) && !e.ts.toLowerCase().includes(q)) return false;
      return true;
    });
    const visible = filtered.slice(-120).reverse();
    if (!visible.length) {
      listEl.innerHTML = `<div style="text-align:center;color:var(--muted);padding:28px 0">Событий нет</div>`;
    } else {
      listEl.innerHTML = visible.map((e) => `
        <div class="log-item">
          <div class="log-head">
            <span class="log-ts">${esc(e.ts)}</span>
            <span class="log-cat ${esc(e.category)}">${esc(CAT_LABELS[e.category] || e.category)}</span>
          </div>
          <div class="log-msg selectable">${esc(e.text)}</div>
        </div>
      `).join("");
    }
    if (cntEl) cntEl.textContent = `Показано ${visible.length} из ${filtered.length}`;
    if (prevTop > 0) listEl.scrollTop = prevTop;
  }

  // 11) Diagnostics Page (replaces old empty session stats)
  function renderStatsPage(el) {
    el.innerHTML = `
      <div class="stats-card" style="padding:11px 12px;margin-bottom:10px">
        <div class="stats-kv" style="padding:3px 0"><span style="color:var(--muted)">Состояние</span><span id="dg-mode" class="mono" style="font-weight:700">-</span></div>
        <div class="divider"></div>
        <div class="stats-kv" style="padding:3px 0"><span style="color:var(--muted)">Движок</span><span id="dg-engine" class="mono" style="font-weight:700">-</span></div>
        <div class="divider"></div>
        <div class="stats-kv" style="padding:3px 0"><span style="color:var(--muted)">Обход (split / stall / stun)</span><span id="dg-bypass" class="mono" style="font-weight:700">-</span></div>
        <div class="divider"></div>
        <div class="stats-kv" style="padding:3px 0"><span style="color:var(--muted)">Сеанс / Задержка</span><span id="dg-uptime" class="mono" style="font-weight:700">-</span></div>
      </div>

      <div class="row-flex" style="gap:8px;margin-bottom:10px">
        <button id="dg-run" class="btn-primary" style="flex:1" type="button">Запустить диагностику</button>
        <button id="dg-copy" class="btn-secondary hidden" type="button">Скопировать отчёт</button>
      </div>

      <div id="dg-results"></div>
      <div id="dg-advice"></div>

      <div class="divider" style="margin-top:8px"></div>
      <div class="row-flex" style="justify-content:space-between;padding-top:4px">
        <span class="mono" style="font-size:11.5px;color:var(--muted)">Версия v${esc(state.app_version)}</span>
        <button id="st-upd" class="btn-secondary btn-sm" style="color:var(--accent);border:none;background:transparent" type="button">Проверить обновления</button>
      </div>
    `;

    el.querySelector("#st-upd").onclick = () => post({ cmd: "check_updates", manual: true });
    el.querySelector("#dg-run").onclick = () => post({ cmd: "run_diagnostics" });
    el.querySelector("#dg-copy").onclick = () => {
      if (state.diag_report && state.diag_report.copy_text) {
        post({ cmd: "copy_text", text: state.diag_report.copy_text, toast: "Отчёт диагностики скопирован" });
      }
    };
    updateStatsValues(el);
  }

  function diagColor(level) {
    if (level === "ok") return "var(--accent)";
    if (level === "fail") return "var(--danger)";
    return "var(--warn, #e5a93c)";
  }

  function updateStatsValues(rootEl) {
    const modeEl = rootEl.querySelector("#dg-mode");
    if (!modeEl) return;
    const c = state.conn;
    const isConn = c.state === "connected";
    modeEl.textContent = isConn
      ? (c.active_mode === "online" ? "Онлайн (активно)" : "Локальный (активно)")
      : "Не подключено";
    modeEl.style.color = isConn ? "var(--accent)" : "var(--muted)";

    const evoCnt = Object.keys(state.cfg.evo_recipes || {}).length;
    rootEl.querySelector("#dg-engine").textContent = isConn
      ? (evoCnt > 0 ? `WinDivert + Evo (${evoCnt})` : "WinDivert + SPLIT_0300_0304")
      : "Остановлен";
    rootEl.querySelector("#dg-bypass").textContent = `${c.bypass_count || 0} / ${c.stall_breaks || 0} / ${c.voice_bypassed || 0}`;
    rootEl.querySelector("#dg-uptime").textContent = `${c.uptime_text || "00:00:00"} | ${fmtLat(c.latency_ms)}`;

    const btnRun = rootEl.querySelector("#dg-run");
    const btnCopy = rootEl.querySelector("#dg-copy");
    if (btnRun) {
      btnRun.disabled = !!state.diag_in_flight;
      btnRun.textContent = state.diag_in_flight ? "Проверяю провайдера..." : "Запустить диагностику";
    }
    if (btnCopy) {
      btnCopy.classList.toggle("hidden", !(state.diag_report && state.diag_report.copy_text));
    }

    const resBox = rootEl.querySelector("#dg-results");
    const advBox = rootEl.querySelector("#dg-advice");
    const rep = state.diag_report;
    if (!rep) {
      resBox.innerHTML = `<div class="hint-txt" style="text-align:center;padding:8px 4px">Нажмите «Запустить диагностику», чтобы проверить DNS, YouTube, Discord, Telegram, Instagram и системные конфликты (прокси, другие обходы).</div>`;
      advBox.innerHTML = "";
      return;
    }

    const allItems = rep.items || [];
    const primaryCount = 6;
    const shownItems = state.diag_expanded ? allItems : allItems.slice(0, primaryCount);
    const hiddenItems = allItems.slice(primaryCount);
    const hiddenFails = hiddenItems.filter((x) => x.status === "fail").length;
    const moreLabel = state.diag_expanded
      ? "Скрыть дополнительные"
      : hiddenFails > 0
        ? `Ещё сервисы (${hiddenItems.length}, ошибок: ${hiddenFails})`
        : `Ещё сервисы (${hiddenItems.length})`;

    const rows = shownItems.map((it, idx) => `
      ${idx > 0 ? `<div class="divider"></div>` : ""}
      <div class="stats-kv" style="padding:5px 0">
        <span style="font-size:12.5px">${esc(it.label)}</span>
        <span class="mono" style="font-size:12px;font-weight:700;color:${diagColor(it.status)}">${esc(it.detail)}</span>
      </div>
    `).join("");
    const moreBtnHtml = hiddenItems.length > 0
      ? `<div class="divider"></div><button id="dg-more" class="btn-secondary btn-sm" style="width:100%;margin-top:6px;border:none;background:transparent;color:var(--accent)" type="button">${esc(moreLabel)}</button>`
      : "";
    resBox.innerHTML = `
      <div class="stats-card" style="padding:9px 12px;margin-bottom:8px">
        <div class="row-flex" style="justify-content:space-between;margin-bottom:4px">
          <span style="font-size:11px;font-weight:700;color:var(--muted)">ПРОВЕРКА СЕРВИСОВ</span>
          <span class="mono" style="font-size:11px;color:var(--muted)">${esc(rep.checked_at || "")}</span>
        </div>
        ${rows}
        ${moreBtnHtml}
      </div>
    `;
    const btnMore = resBox.querySelector("#dg-more");
    if (btnMore) {
      btnMore.onclick = () => {
        state.diag_expanded = !state.diag_expanded;
        updateStatsValues(rootEl);
      };
    }

    const advHtml = (rep.advice || []).map((a) => `
      <div style="font-size:12px;line-height:1.4;padding:7px 10px;border-radius:10px;border:1px solid var(--border);margin-bottom:6px;border-left:3px solid ${diagColor(a.level)}">
        ${esc(a.text)}
      </div>
    `).join("");
    advBox.innerHTML = advHtml;
  }

  function drawStatsChart(canvas, samples) {
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth || 330;
    const h = canvas.clientHeight || 140;
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const cols = currentColors();
    const left = 34, top = 14, right = w - 38, bottom = h - 22;
    const pw = Math.max(10, right - left);
    const ph = Math.max(10, bottom - top);

    ctx.strokeStyle = cols.divider;
    ctx.lineWidth = 1;
    [top, top + ph * 0.5, bottom].forEach((y) => {
      ctx.beginPath();
      ctx.moveTo(left, y);
      ctx.lineTo(right, y);
      ctx.stroke();
    });

    const validSpd = samples.map((s) => s.total_mbps).filter((v) => v != null);
    const validVol = samples.map((s) => (s.window_bytes != null ? s.window_bytes / 1048576 : null)).filter((v) => v != null);
    const maxSpd = Math.max(1, Math.ceil((validSpd.length ? Math.max(...validSpd) : 0) * 1.25));
    const maxVol = Math.max(1, Math.ceil((validVol.length ? Math.max(...validVol) : 0) * 1.25));

    ctx.font = '10px "Cascadia Code", Consolas, monospace';
    ctx.textBaseline = "middle";
    ctx.fillStyle = cols.accent;
    ctx.textAlign = "right";
    ctx.fillText(String(maxSpd), left - 4, top);
    ctx.fillText("0", left - 4, bottom);

    ctx.fillStyle = cols.info;
    ctx.textAlign = "left";
    ctx.fillText(String(maxVol), right + 4, top);
    ctx.fillText("0", right + 4, bottom);

    ctx.fillStyle = cols.muted;
    ctx.textAlign = "left";
    ctx.fillText("-30 с", left, bottom + 11);
    ctx.textAlign = "right";
    ctx.fillText("Сейчас", right, bottom + 11);

    if (!validSpd.length) {
      ctx.textAlign = "center";
      ctx.font = '12px "Segoe UI", sans-serif';
      ctx.fillText("Нет данных за 30 с", left + pw * 0.5, top + ph * 0.5);
      return;
    }

    const n = samples.length;
    const ptsSpd = [];
    const ptsVol = [];
    for (let i = 0; i < n; i++) {
      const s = samples[i];
      const x = left + pw * (i / Math.max(1, n - 1));
      ptsSpd.push(s.total_mbps != null ? { x, y: bottom - ph * Math.min(1, s.total_mbps / maxSpd) } : null);
      ptsVol.push(s.window_bytes != null ? { x, y: bottom - ph * Math.min(1, (s.window_bytes / 1048576) / maxVol) } : null);
    }

    const realSpd = ptsSpd.filter(Boolean);
    if (realSpd.length >= 2) {
      ctx.beginPath();
      ctx.moveTo(realSpd[0].x, realSpd[0].y);
      for (let i = 1; i < realSpd.length; i++) ctx.lineTo(realSpd[i].x, realSpd[i].y);
      ctx.lineTo(realSpd[realSpd.length - 1].x, bottom);
      ctx.lineTo(realSpd[0].x, bottom);
      ctx.closePath();
      ctx.fillStyle = cols.accent + (cols.dark ? "20" : "1A");
      ctx.fill();
    }

    // Dashed volume curve
    ctx.save();
    ctx.setLineDash([4, 3]);
    ctx.strokeStyle = cols.info;
    ctx.lineWidth = 1.8;
    ctx.beginPath();
    let startedV = false;
    ptsVol.forEach((pt) => {
      if (!pt) return;
      if (!startedV) { ctx.moveTo(pt.x, pt.y); startedV = true; } else ctx.lineTo(pt.x, pt.y);
    });
    ctx.stroke();
    ctx.restore();

    // Solid speed curve
    ctx.strokeStyle = cols.accent;
    ctx.lineWidth = 2.2;
    ctx.lineJoin = "round";
    ctx.lineCap = "round";
    ctx.beginPath();
    let startedS = false;
    ptsSpd.forEach((pt) => {
      if (!pt) return;
      if (!startedS) { ctx.moveTo(pt.x, pt.y); startedS = true; } else ctx.lineTo(pt.x, pt.y);
    });
    ctx.stroke();

    const idx = state.stats_hover_idx != null ? state.stats_hover_idx : n - 1;
    if (idx >= 0 && idx < n) {
      const cx = left + pw * (idx / Math.max(1, n - 1));
      ctx.strokeStyle = cols.muted;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(cx, top);
      ctx.lineTo(cx, bottom);
      ctx.stroke();
      if (ptsVol[idx]) {
        ctx.fillStyle = cols.info;
        ctx.beginPath();
        ctx.arc(ptsVol[idx].x, ptsVol[idx].y, 3.8, 0, Math.PI * 2);
        ctx.fill();
      }
      if (ptsSpd[idx]) {
        ctx.fillStyle = cols.accent;
        ctx.beginPath();
        ctx.arc(ptsSpd[idx].x, ptsSpd[idx].y, 4.2, 0, Math.PI * 2);
        ctx.fill();
      }
    }
  }

  // Handle pushes from Rust
  window.__qbPush = function (msg) {
    if (!msg || !msg.type) return;

    if (msg.type === "state_sync") {
      if (msg.cfg) {
        const oldPeriod = state.cfg.ring_period_s;
        state.cfg = msg.cfg;
        if (oldPeriod !== state.cfg.ring_period_s) {
          ringPhase.setPeriod(state.cfg.ring_period_s);
        }
      }
      if (typeof msg.phase_angle === "number" && ringPhase.lastMs == null) {
        ringPhase.angle = msg.phase_angle;
      }
      if (msg.conn) state.conn = msg.conn;
      if (msg.app_version) state.app_version = msg.app_version;
      if (typeof msg.reduced_motion === "boolean") state.reduced_motion = msg.reduced_motion;
      if (msg.pending_update !== undefined) state.pending_update = msg.pending_update;
      if (typeof msg.diag_in_flight === "boolean") state.diag_in_flight = msg.diag_in_flight;
      if (msg.diag_report !== undefined) state.diag_report = msg.diag_report;

      applyThemeAndMainUI();

      // Refresh visible sheet if needed
      const top = state.sheet_stack[state.sheet_stack.length - 1];
      if (top && !$("sheet-overlay").classList.contains("hidden")) {
        const stage = $("sheet-body").querySelector(".page-stage");
        if (stage) {
          if (top.type === "servers") renderServersPage(stage);
          else if (top.type === "services" && !state.services_dirty) renderServicesPage(stage);
          else if (top.type === "ring") renderRingPage(stage);
          else if (top.type === "display") renderDisplayPage(stage);
          else if (top.type === "alerts") renderAlertsPage(stage);
          else if (top.type === "about") renderAboutPage(stage);
          else if (top.type === "evo") renderEvoPage(stage);
          else if (top.type === "settings") renderSettingsMenu(stage);
          else if (top.type === "stats") updateStatsValues(stage);
        }
      }
    } else if (msg.type === "telemetry") {
      state.conn = msg.conn;
      applyThemeAndMainUI();
      const top = state.sheet_stack[state.sheet_stack.length - 1];
      if (top && top.type === "stats" && !$("sheet-overlay").classList.contains("hidden")) {
        const stage = $("sheet-body").querySelector(".page-stage");
        if (stage) updateStatsValues(stage);
      }
    } else if (msg.type === "logs_sync") {
      state.logs = msg.entries || [];
      const top = state.sheet_stack[state.sheet_stack.length - 1];
      if (top && top.type === "console") {
        const stage = $("sheet-body").querySelector(".page-stage");
        if (stage) updateConsoleList(stage);
      }
    } else if (msg.type === "log_append") {
      if (msg.entry) {
        state.logs.push(msg.entry);
        if (state.logs.length > 1000) state.logs.shift();
        const top = state.sheet_stack[state.sheet_stack.length - 1];
        if (top && top.type === "console" && !$("sheet-overlay").classList.contains("hidden")) {
          const stage = $("sheet-body").querySelector(".page-stage");
          if (stage) updateConsoleList(stage);
        }
      }
    } else if (msg.type === "toast") {
      showToast(msg.message);
    } else if (msg.type === "open_servers") {
      state.selected_server_id = state.cfg.active_profile_id;
      openRootSheet({ type: "servers", title: "Серверы", showBack: false });
    } else if (msg.type === "probe_result") {
      state.probe_state = { running: false, ok: !!msg.ok, msg: msg.message || "" };
      const top = state.sheet_stack[state.sheet_stack.length - 1];
      const stage = $("sheet-body").querySelector(".page-stage");
      if (stage && top) {
        if (top.type === "servers") renderServersPage(stage);
        else if (top.type === "profile_editor") renderProfileEditorPage(stage, top.profileId);
      }
    } else if (msg.type === "profile_validation_error") {
      if (state.editor_draft) {
        state.editor_draft.errUri = msg.err_uri || "";
        state.editor_draft.errName = msg.err_name || "";
        const top = state.sheet_stack[state.sheet_stack.length - 1];
        const stage = $("sheet-body").querySelector(".page-stage");
        if (stage && top && top.type === "profile_editor") {
          renderProfileEditorPage(stage, top.profileId);
        }
      }
    } else if (msg.type === "profile_saved_done") {
      state.editor_draft = null;
      doPopOrClose();
      if (msg.ask_reconnect) {
        showConfirmModal(
          "Применить изменения",
          `Параметры активного профиля «${msg.name}» изменены. Переподключиться сейчас?`,
          "Переподключиться",
          () => post({ cmd: "reconnect_now" })
        );
      }
    } else if (msg.type === "profile_deleted_done") {
      state.editor_draft = null;
      doPopOrClose();
      if (msg.ask_reconnect) {
        showConfirmModal(
          "Активный профиль удален",
          "Переподключиться через «Встроенный EU» сейчас?",
          "Переподключиться",
          () => post({ cmd: "reconnect_now" })
        );
      }
    } else if (msg.type === "running_apps_done") {
      const list = Array.isArray(msg.apps) ? msg.apps : [];
      if (!state.app_icons) state.app_icons = {};
      for (const a of list) {
        if (a && a.exe && a.icon) {
          state.app_icons[String(a.exe).toLowerCase()] = a.icon;
        }
      }
      if (!state._appsSub) state._appsSub = { loading: false, filter: "all", query: "", apps: [] };
      state._appsSub.loading = false;
      state._appsSub.apps = list;
      const top = state.sheet_stack[state.sheet_stack.length - 1];
      if (top && top.type === "custom_apps") {
        updateCustomAppsList();
      }
    } else if (msg.type === "exe_picked") {
      const exe = (msg.exe || "").trim().toLowerCase();
      if (exe && msg.icon) {
        if (!state.app_icons) state.app_icons = {};
        state.app_icons[exe] = msg.icon;
      }
      if (exe && state.services_draft) {
        if (!state.services_draft.extra_apps.includes(exe)) {
          state.services_draft.extra_apps.push(exe);
          state.services_draft.extra_apps.sort();
          state.services_dirty = true;
        }
        const top = state.sheet_stack[state.sheet_stack.length - 1];
        const stage = $("sheet-body").querySelector(".page-stage");
        if (top && top.type === "custom_apps") {
          updateCustomAppsList();
        } else if (stage && top && top.type === "services") {
          renderServicesPage(stage);
        }
      }
    } else if (msg.type === "services_error") {
      if (state.services_draft) {
        state.services_draft.err = msg.message || "Некорректные домены";
        const stage = $("sheet-body").querySelector(".page-stage");
        if (stage) renderServicesPage(stage);
      }
    } else if (msg.type === "services_saved_done") {
      state.services_dirty = false;
      state.services_draft = null;
      doPopOrClose();
      if (msg.ask_reconnect) {
        showConfirmModal(
          "Применить правила доменов",
          "Переподключить онлайн-сеанс для применения новых настроек профиля?",
          "Переподключиться",
          () => post({ cmd: "reconnect_now" })
        );
      }
    } else if (msg.type === "clipboard_text") {
      const txt = (msg.text || "").trim();
      const top = state.sheet_stack[state.sheet_stack.length - 1];
      const stage = $("sheet-body").querySelector(".page-stage");
      if (state.editor_draft && top && top.type === "profile_editor" && stage) {
        if (msg.only_if_uri) {
          if (txt.toLowerCase().startsWith("quicbraslet://")) {
            state.editor_draft.uri = txt;
            renderProfileEditorPage(stage, top.profileId);
          }
        } else if (txt) {
          state.editor_draft.uri = txt;
          state.editor_draft.dirty = true;
          renderProfileEditorPage(stage, top.profileId);
        }
      }
    } else if (msg.type === "qr_ready") {
      showModal(`
        <div style="font-size:15px;font-weight:800">QR-код | ${esc(msg.name)}</div>
        <div class="qr-wrap">${msg.svg}</div>
        <div class="hint-txt" style="text-align:center">Наведи камеру телефона на QR-код или скопируй ссылку quicbraslet://</div>
        <div class="row-flex">
          <button id="qr-copy" class="btn-primary grow" type="button">Копировать ссылку</button>
          <button id="qr-close" class="btn-secondary" type="button">Закрыть</button>
        </div>
      `);
      $("qr-copy").onclick = () => {
        post({ cmd: "copy_text", text: msg.uri });
        $("qr-copy").textContent = "Скопировано";
      };
      $("qr-close").onclick = closeModal;
    } else if (msg.type === "confirm_update") {
      const info = msg.info;
      const sizeStr = info.zip_size > 0 ? ` (${(info.zip_size / 1048576).toFixed(1)} МБ)` : "";
      const title = info.is_prerelease ? `Тестовое обновление v${info.version}` : `Обновление v${info.version}`;
      showConfirmModal(
        title,
        `Скачать и установить QuicBraslet v${info.version}${sizeStr}?\n\n${(info.notes || "").slice(0, 420)}`,
        "Установить",
        () => {
          showModal(`
            <div style="font-size:15px;font-weight:800">${esc(title)}</div>
            <div id="upd-dl-lbl" class="hint-txt">Подготовка загрузки...</div>
            <div class="progress-track"><div id="upd-dl-bar" class="progress-fill"></div></div>
          `, { closeable: false });
          post({ cmd: "install_update" });
        }
      );
    } else if (msg.type === "update_progress") {
      const lbl = $("upd-dl-lbl");
      const bar = $("upd-dl-bar");
      if (lbl && bar) {
        if (msg.total > 0) {
          const pct = Math.max(0, Math.min(100, Math.round((msg.got * 100) / msg.total)));
          bar.style.width = `${pct}%`;
          lbl.textContent = `${(msg.got / 1048576).toFixed(1)} / ${(msg.total / 1048576).toFixed(1)} МБ (${pct}%)`;
        } else {
          lbl.textContent = `Загружено ${(msg.got / 1048576).toFixed(1)} МБ...`;
        }
      }
    } else if (msg.type === "update_error") {
      closeModal();
      showConfirmModal("Ошибка обновления", msg.message || "Не удалось установить обновление.", "ОК", () => {});
    } else if (msg.type === "rollback_offer") {
      showConfirmModal(
        "Ошибка применения профиля",
        `Не удалось подключиться к новому профилю:\n${msg.err}\n\nВозвращена прежняя конфигурация («${msg.prev_name}»). Восстановить сеанс?`,
        "Восстановить",
        () => post({ cmd: "toggle_connection" })
      );
    } else if (msg.type === "evo_progress") {
      state.evo.progress.push(msg.line);
      if (state.evo.progress.length > 50) state.evo.progress.shift();
      const top = state.sheet_stack[state.sheet_stack.length - 1];
      const stage = $("sheet-body").querySelector(".page-stage");
      if (top && top.type === "evo" && stage) renderEvoPage(stage);
    } else if (msg.type === "evo_done") {
      state.evo.running = false;
      state.evo.result = msg.result;
      if (msg.result && msg.result.conflicts) state.evo.conflicts = msg.result.conflicts;
      const top = state.sheet_stack[state.sheet_stack.length - 1];
      const stage = $("sheet-body").querySelector(".page-stage");
      if (top && top.type === "evo" && stage) renderEvoPage(stage);
    } else if (msg.type === "conflicts_done") {
      state.evo.conflicts = msg.conflicts || [];
      const top = state.sheet_stack[state.sheet_stack.length - 1];
      const stage = $("sheet-body").querySelector(".page-stage");
      if (top && top.type === "evo" && stage) renderEvoPage(stage);
    } else if (msg.type === "dns_probe_done") {
      state.evo.dns_probing = false;
      state.evo.dns_probes = msg.results || [];
      const top = state.sheet_stack[state.sheet_stack.length - 1];
      const stage = $("sheet-body").querySelector(".page-stage");
      if (top && top.type === "evo" && stage) renderEvoPage(stage);
    }
  };

  // Wire up Main Screen events
  document.addEventListener("DOMContentLoaded", () => {
    initStaticIcons();
    applyThemeAndMainUI();

    $("btn-theme").onclick = () => {
      const btn = $("btn-theme");
      btn.classList.remove("spin-anim");
      void btn.offsetWidth;
      btn.classList.add("spin-anim");
      const nextTheme = state.cfg.theme === "dark" ? "light" : "dark";
      post({ cmd: "set_theme", theme: nextTheme });
    };
    $("btn-console").onclick = () => openRootSheet({ type: "console", title: "Консоль", showBack: false });
    $("btn-settings").onclick = () => openRootSheet({ type: "settings", title: "Настройки", showBack: false });
    $("btn-status-pill").onclick = () => {
      state.selected_server_id = state.cfg.active_profile_id;
      openRootSheet({ type: "servers", title: "Серверы", showBack: false });
    };
    $("btn-power").onclick = () => post({ cmd: "toggle_connection" });
    $("btn-mode-local").onclick = () => post({ cmd: "select_mode", mode: "local" });
    $("btn-mode-online").onclick = () => post({ cmd: "select_mode", mode: "online" });
    $("btn-metrics").onclick = () => openRootSheet({ type: "stats", title: "Диагностика", showBack: false });
    $("btn-stats-compact").onclick = () => openRootSheet({ type: "stats", title: "Диагностика", showBack: false });
    $("btn-upd-now").onclick = () => {
      if (state.pending_update) {
        window.__qbPush({ type: "confirm_update", info: state.pending_update });
      }
    };

    $("sheet-back").onclick = popOrCloseSheet;
    $("sheet-close").onclick = popOrCloseSheet;
    $("sheet-backdrop").onclick = popOrCloseSheet;
    $("modal-backdrop").onclick = () => {
      if (state._modalCloseable) closeModal();
    };
    $("toast-close").onclick = hideToast;

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        if (state.modal_open && state._modalCloseable) {
          closeModal();
          return;
        }
        if (!$("sheet-overlay").classList.contains("hidden")) {
          popOrCloseSheet();
        }
      }
    });

    document.addEventListener("visibilitychange", () => {
      syncRingTicker();
      post({ cmd: "ring_paused", paused: document.hidden });
    });

    post({ cmd: "init" });
  });
})();
