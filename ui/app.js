// CLM Security Analyzer administration interface.
//
// Plain JavaScript, no dependency, no build step: the file is embedded in the binary.
// Security: findings carry log content (attacker-controlled). The DOM is only built
// with createElement/textContent, never innerHTML, and the CSP forbids inline scripts.
"use strict";

(() => {
  const TOKEN_KEY = "clmsa.token";
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const SEV_COLORS = {
    critical: "#f43f5e",
    high: "#fb923c",
    medium: "#facc15",
    low: "#38bdf8",
    info: "#94a3b8",
  };
  const SERIES_COLORS = ["#22d3ee", "#a78bfa", "#f472b6", "#34d399", "#fbbf24", "#60a5fa", "#fb7185", "#2dd4bf"];
  const REGIONS = [{ label: "EU West (Ireland)", url: "https://api.euwest1.obs.mycentreon.com" }];
  const DETECTIONS = {
    threshold: {
      label: "Threshold",
      icon: "gauge",
      text: "Too many matches in a sliding window.",
      defaults: { window: "15m", threshold: 50 },
    },
    anomaly: {
      label: "Anomaly",
      icon: "pulse",
      text: "Unusual for this entity at this time of the week.",
      defaults: {
        bucket: "5m",
        lookback: "28d",
        seasonality: "weekly",
        direction: "up",
        sensitivity: 4,
        min_count: 10,
        min_samples: 8,
      },
    },
    new_value: {
      label: "First seen",
      icon: "sparkle",
      text: "A value never seen before (user, IP, host...).",
      defaults: { field: "", after: "", learning_period: "14d", max_docs: 5000 },
    },
    trend: {
      label: "Trend",
      icon: "trend",
      text: "A slow, steady daily growth.",
      defaults: { lookback: "14d", min_daily_growth: 0.1, min_r2: 0.6, min_daily_mean: 100 },
    },
  };

  // Stroke icons, 24x24.
  const ICONS = {
    overview: "M3 13h8V3H3v10Zm0 8h8v-6H3v6Zm10 0h8V11h-8v10Zm0-18v6h8V3h-8Z",
    alert: "M12 9v4m0 4h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z",
    rules: "M9 5h11M9 12h11M9 19h11M4 5h.01M4 12h.01M4 19h.01",
    settings:
      "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Zm7.4-3a7.4 7.4 0 0 0-.1-1.2l2-1.6-2-3.4-2.4 1a7.6 7.6 0 0 0-2-1.2L14.5 3h-5l-.4 2.6a7.6 7.6 0 0 0-2 1.2l-2.4-1-2 3.4 2 1.6a7.4 7.4 0 0 0 0 2.4l-2 1.6 2 3.4 2.4-1a7.6 7.6 0 0 0 2 1.2l.4 2.6h5l.4-2.6a7.6 7.6 0 0 0 2-1.2l2.4 1 2-3.4-2-1.6c.1-.4.1-.8.1-1.2Z",
    gauge: "M12 14l4-4M3.3 17a10 10 0 1 1 17.4 0M12 14h.01",
    pulse: "M3 12h4l3-8 4 16 3-8h4",
    sparkle: "M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3Zm7 12 .8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8L19 15Z",
    trend: "M3 17l6-6 4 4 8-8M15 7h6v6",
    plus: "M12 5v14M5 12h14",
    search: "M21 21l-4.3-4.3M11 18a7 7 0 1 1 0-14 7 7 0 0 1 0 14Z",
    check: "M20 6 9 17l-5-5",
    x: "M18 6 6 18M6 6l12 12",
    logout: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4m7 14 5-5-5-5m5 5H9",
    plug: "M9 2v6m6-6v6M6 8h12v4a6 6 0 0 1-12 0V8Zm6 10v4",
    clock: "M12 7v5l3 2m6-2a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z",
    send: "M22 2 11 13M22 2l-7 20-4-9-9-4 20-7Z",
    db: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3Zm0 0v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
    shield: "M12 3 20 6v6c0 5-3.4 8.6-8 10-4.6-1.4-8-5-8-10V6l8-3Z",
    play: "M6 4l14 8-14 8V4Z",
    trash: "M4 7h16M10 11v6m4-6v6M6 7l1 13h10l1-13M9 7V4h6v3",
    back: "M15 18l-6-6 6-6",
    key: "M15 7a3 3 0 1 1 0 .01M3 21l8.5-8.5M7 17l2 2m1-5 2 2m3-11a5 5 0 1 1-4.6 7",
    info: "M12 16v-4m0-4h.01M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z",
    radar: "M12 12 19 5M21 12a9 9 0 1 1-9-9m5 9a5 5 0 1 1-5-5",
    refresh: "M21 12a9 9 0 1 1-2.6-6.4M21 4v5h-5",
    history: "M3 12a9 9 0 1 0 3-6.7L3 8m0-5v5h5m4-1v5l4 2",
    brain: "M7 4h10a3 3 0 0 1 3 3v10a3 3 0 0 1-3 3H7a3 3 0 0 1-3-3V7a3 3 0 0 1 3-3Zm5 3.5 1.2 3.3 3.3 1.2-3.3 1.2L12 16.5l-1.2-3.3L7.5 12l3.3-1.2L12 7.5ZM9 1v3m6-3v3M9 20v3m6-3v3M1 9h3m-3 6h3m16-6h3m-3 6h3",
  };

  const state = {
    token: sessionStorage.getItem(TOKEN_KEY),
    status: null,
    fields: null,
    statusTimer: null,
  };

  // ------------------------------------------------------------------ DOM helpers

  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    setAttrs(el, attrs);
    append(el, children);
    return el;
  }

  function s(tag, attrs, ...children) {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v !== undefined && v !== null) el.setAttribute(k, String(v));
    }
    append(el, children);
    return el;
  }

  function setAttrs(el, attrs) {
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "class") el.className = value;
      else if (key === "text") el.textContent = value;
      else if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
      // CSSOM, not the style attribute: the CSP forbids inline style attributes.
      else if (key === "style") el.style.cssText = value;
      else if (key === "value") el.value = value;
      else if (key === "checked") el.checked = Boolean(value);
      else el.setAttribute(key, value === true ? "" : String(value));
    }
  }

  function append(el, children) {
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      el.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
  }

  function icon(name, cls) {
    return s(
      "svg",
      {
        class: `ico ${cls || ""}`,
        viewBox: "0 0 24 24",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": 1.8,
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
        "aria-hidden": "true",
      },
      s("path", { d: ICONS[name] || ICONS.info }),
    );
  }

  function clear(el) {
    while (el.firstChild) el.firstChild.remove();
  }

  // ------------------------------------------------------------------- formatting

  const nf = new Intl.NumberFormat("en", { maximumFractionDigits: 1 });
  const cf = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });

  function fmtNum(n) {
    if (n === null || n === undefined || Number.isNaN(n)) return "—";
    return Math.abs(n) >= 10000 ? cf.format(n) : nf.format(n);
  }

  function fmtRel(ts) {
    if (!ts) return "never";
    const d = Math.round(Date.now() / 1000 - ts);
    const abs = Math.abs(d);
    const units = [
      [86400, "d"],
      [3600, "h"],
      [60, "min"],
    ];
    for (const [sec, u] of units) {
      if (abs >= sec) return d >= 0 ? `${Math.floor(abs / sec)} ${u} ago` : `in ${Math.floor(abs / sec)} ${u}`;
    }
    return d >= 0 ? "just now" : "in a moment";
  }

  function fmtDate(ts) {
    return new Date(ts * 1000).toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function sevChip(sev) {
    return h("span", { class: `sev sev-${sev}`, text: sev });
  }

  // -------------------------------------------------------------------------- API

  async function api(method, path, body) {
    const headers = { Authorization: `Bearer ${state.token}` };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const resp = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "omit",
      cache: "no-store",
    });
    if (resp.status === 401) {
      logout();
      throw new Error("Session expired: enter the admin token again.");
    }
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = null;
    }
    if (!resp.ok) throw new Error((data && data.error) || text || `HTTP ${resp.status}`);
    return data;
  }

  // ----------------------------------------------------------------------- toasts

  function toast(message, kind = "ok") {
    const box = document.getElementById("toasts");
    const el = h("div", { class: `toast ${kind}`, role: kind === "ok" ? "status" : "alert" }, icon(kind === "ok" ? "check" : "alert"), h("div", { text: message }));
    box.append(el);
    setTimeout(() => {
      el.classList.add("out");
      setTimeout(() => el.remove(), 300);
    }, kind === "ok" ? 3200 : 6500);
  }

  async function withBusy(button, fn) {
    const original = [...button.childNodes];
    button.disabled = true;
    clear(button);
    button.append(h("span", { class: "spin" }), h("span", { text: "Working…" }));
    try {
      return await fn();
    } finally {
      button.disabled = false;
      clear(button);
      button.append(...original);
    }
  }

  // ------------------------------------------------------------------------ login

  function logout() {
    sessionStorage.removeItem(TOKEN_KEY);
    state.token = null;
    clearInterval(state.statusTimer);
    renderLogin();
  }

  function renderLogin() {
    const root = document.getElementById("app");
    clear(root);
    const input = h("input", {
      id: "login-token",
      type: "password",
      placeholder: "Admin token",
      autocomplete: "current-password",
      class: "mono",
      required: true,
    });
    const button = h("button", { class: "btn primary", type: "submit" }, icon("key"), "Unlock");
    const card = h(
      "div",
      { class: "card login-card" },
      h("img", { class: "login-logo", src: "/assets/logo.svg", alt: "" }),
      h("h1", { text: "CLM Security Analyzer" }),
      h("p", { text: "Behavioural security analytics for Centreon Log Management" }),
      h(
        "form",
        {
          onsubmit: async (e) => {
            e.preventDefault();
            state.token = input.value.trim();
            try {
              await withBusy(button, () => api("GET", "/api/status"));
              sessionStorage.setItem(TOKEN_KEY, state.token);
              boot();
            } catch {
              state.token = null;
              card.classList.remove("shake");
              void card.offsetWidth;
              card.classList.add("shake");
              toast("Invalid token", "bad");
            }
          },
        },
        h("input", { type: "text", autocomplete: "username", value: "admin", hidden: true, "aria-hidden": "true", tabindex: -1 }),
        h("label", { class: "sr-only", for: "login-token", text: "Admin token" }),
        input,
        button,
      ),
      h(
        "div",
        { class: "hint-box" },
        "The token is generated on first start. Print it with:",
        h("code", { text: "docker compose exec clm-sa clm-sa admin-token" }),
      ),
    );
    document.title = "Sign in · CLM Security Analyzer";
    root.append(h("main", { class: "login" }, card));
    input.focus();
  }

  // ----------------------------------------------------------------------- shell

  const PAGES = [
    { id: "overview", label: "Overview", icon: "overview" },
    { id: "findings", label: "Findings", icon: "alert" },
    { id: "rules", label: "Rules", icon: "rules" },
    { id: "review", label: "Log review", icon: "brain" },
    { id: "ai", label: "AI history", icon: "history" },
    { id: "settings", label: "Settings", icon: "settings" },
  ];

  function route() {
    const parts = location.hash.replace(/^#\/?/, "").split("/").map(decodeURIComponent);
    return { page: parts[0] || "overview", arg: parts[1] || null };
  }

  function go(hash) {
    location.hash = hash;
  }

  function engineInfo(status) {
    const e = status && status.engine;
    if (!e) return { cls: "warn", label: "Connecting", radar: "warn" };
    switch (e.state) {
      case "running":
        return { cls: "ok", label: "Engine running", radar: "" };
      case "unconfigured":
        return { cls: "warn", label: "Setup required", radar: "warn" };
      case "error":
        return { cls: "bad", label: "Engine stopped", radar: "bad" };
      default:
        return { cls: "warn", label: "Starting", radar: "warn" };
    }
  }

  function statusPill() {
    const info = engineInfo(state.status);
    const ai = state.status && state.status.ai;
    const aiTag =
      ai && ai.state === "ready"
        ? h("span", { class: "ai-tag", title: `AI ready: ${PROVIDERS[ai.provider] ? PROVIDERS[ai.provider].label : ai.provider} · ${ai.model}` }, icon("brain"), h("span", { class: "sr-only", text: ", AI ready" }), h("span", { "aria-hidden": "true", text: "AI" }))
        : ai && ai.state === "error"
          ? h("span", { class: "ai-tag bad", title: `AI unavailable: ${ai.message}` }, icon("brain"), h("span", { class: "sr-only", text: ", AI unavailable" }), h("span", { "aria-hidden": "true", text: "AI" }))
          : null;
    return h("span", { class: "pill", id: "status-pill", role: "status" }, h("span", { class: `dot ${info.cls}`, "aria-hidden": "true" }), info.label, aiTag);
  }

  async function refreshStatus() {
    try {
      state.status = await api("GET", "/api/status");
      const pill = document.getElementById("status-pill");
      if (pill) pill.replaceWith(statusPill());
    } catch {
      /* the next poll retries */
    }
  }

  function shell(current, title, subtitle, actions, content) {
    const nav = h(
      "nav",
      { class: "nav", "aria-label": "Main" },
      PAGES.map((p) =>
        h("a", { href: `#/${p.id}`, class: p.id === current ? "active" : "", "aria-current": p.id === current ? "page" : null }, icon(p.icon), h("span", { text: p.label })),
      ),
    );
    document.title = `${title} · CLM Security Analyzer`;
    return h(
      "div",
      { class: "shell" },
      h("a", { class: "skip-link", href: "#content", onclick: (e) => { e.preventDefault(); const m = document.getElementById("content"); if (m) m.focus(); } }, "Skip to content"),
      h(
        "aside",
        { class: "sidebar", "aria-label": "Navigation" },
        h(
          "div",
          { class: "brand" },
          h("img", { src: "/assets/logo.svg", alt: "" }),
          h("div", { class: "brand-text" }, h("div", { class: "brand-name", text: "CLM Security" }), h("div", { class: "brand-sub", text: "Analyzer" })),
        ),
        nav,
        h(
          "div",
          { class: "sidebar-foot" },
          statusPill(),
          h("button", { class: "btn ghost small", type: "button", onclick: logout }, icon("logout"), "Lock"),
          h("div", { class: "faint", text: `v${(state.status && state.status.version) || ""}` }),
        ),
      ),
      h(
        "main",
        { class: "main", id: "content", tabindex: -1 },
        h(
          "div",
          { class: "topbar" },
          h("div", null, h("h1", { text: title }), subtitle ? h("div", { class: "subtitle", text: subtitle }) : null),
          h("div", { class: "spacer" }),
          actions,
        ),
        h("div", { class: "page" }, content),
      ),
    );
  }

  function mount(node) {
    const root = document.getElementById("app");
    const hadFocus = root.contains(document.activeElement) && document.activeElement !== document.body;
    clear(root);
    root.append(node);
    window.scrollTo({ top: 0 });
    // After a navigation, keyboard and screen reader users land on the new page.
    if (hadFocus || state.navigated) {
      const main = document.getElementById("content");
      if (main) main.focus({ preventScroll: true });
    }
    state.navigated = false;
  }

  function loading(current, title) {
    const root = document.getElementById("app");
    const keep = state.navigated;
    mount(shell(current, title, null, null, h("div", { class: "stack", "aria-busy": "true" }, h("span", { class: "sr-only", text: "Loading" }), h("div", { class: "skeleton" }), h("div", { class: "skeleton" }))));
    state.navigated = keep || root.contains(document.activeElement);
  }

  function engineBanner() {
    const e = state.status && state.status.engine;
    if (!e) return null;
    if (e.state === "unconfigured") {
      return h(
        "div",
        { class: "banner welcome" },
        icon("radar"),
        h(
          "div",
          null,
          h("b", { text: "Welcome! Connect your CLM tenant to start the analysis." }),
          h(
            "div",
            { class: "steps" },
            h("span", { class: "step current" }, h("i", { text: "1" }), "Connection"),
            h("span", { class: "step" }, h("i", { text: "2" }), "Review rules"),
            h("span", { class: "step" }, h("i", { text: "3" }), "Watch findings"),
          ),
        ),
        h("div", { class: "spacer", style: "flex:1" }),
        route().page === "settings" ? null : h("a", { class: "btn primary", href: "#/settings" }, icon("plug"), "Set up"),
      );
    }
    if (e.state === "error") {
      return h(
        "div",
        { class: "banner bad" },
        icon("alert"),
        h("div", null, h("b", { text: "The engine is stopped" }), h("span", { class: "muted", text: e.message })),
      );
    }
    return null;
  }

  // --------------------------------------------------------------------- charts

  function sparkline(values, color) {
    const w = 160;
    const hgt = 56;
    const max = Math.max(1, ...values);
    const step = values.length > 1 ? w / (values.length - 1) : w;
    const pts = values.map((v, i) => [i * step, hgt - 4 - (v / max) * (hgt - 12)]);
    const line = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join("");
    const id = `sp${Math.random().toString(36).slice(2)}`;
    return s(
      "svg",
      { class: "spark", viewBox: `0 0 ${w} ${hgt}`, preserveAspectRatio: "none", "aria-hidden": "true" },
      s("defs", null, s("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 }, s("stop", { offset: 0, "stop-color": color, "stop-opacity": 0.35 }), s("stop", { offset: 1, "stop-color": color, "stop-opacity": 0 }))),
      s("path", { d: `${line}L${w},${hgt}L0,${hgt}Z`, fill: `url(#${id})` }),
      s("path", { d: line, fill: "none", stroke: color, "stroke-width": 2, "stroke-linejoin": "round" }),
    );
  }

  // Width of a chart in CSS pixels: the SVG coordinates then match the screen, and the
  // labels keep the interface's text size instead of scaling with the drawing.
  function chartSize(share, heightRem) {
    const root = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
    const page = document.querySelector(".page");
    const avail = (page ? page.clientWidth : window.innerWidth - 300) * share - root * 2.6;
    return { W: Math.max(320, Math.round(avail)), H: Math.round(root * heightRem), root };
  }

  function stackedBars(histogram, since, days) {
    const { W, H } = chartSize(1, 12.5);
    const pad = { l: 34, r: 6, t: 10, b: 24 };
    const byDay = new Map();
    for (let i = 0; i < days; i++) byDay.set(since + i * 86400, {});
    for (const row of histogram) {
      const bucket = byDay.get(row.day);
      if (bucket) bucket[row.severity] = (bucket[row.severity] || 0) + row.count;
    }
    const entries = [...byDay.entries()];
    const totals = entries.map(([, b]) => Object.values(b).reduce((a, c) => a + c, 0));
    const max = Math.max(4, ...totals);
    const ih = H - pad.t - pad.b;
    const bw = (W - pad.l - pad.r) / entries.length;
    const y = (v) => pad.t + ih - (v / max) * ih;
    const total = histogram.reduce((a, r) => a + r.count, 0);
    const svg = s("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Findings per day and severity over ${days} days: ${total} in total` });
    for (const frac of [0, 0.5, 1]) {
      const v = Math.round(max * frac);
      svg.append(s("line", { class: "gridline", x1: pad.l, x2: W - pad.r, y1: y(v), y2: y(v) }), s("text", { x: pad.l - 8, y: y(v) + 3, "text-anchor": "end" }, String(v)));
    }
    entries.forEach(([day, bucket], i) => {
      const g = s("g", { class: "day" });
      let acc = 0;
      const x = pad.l + i * bw + bw * 0.18;
      const width = bw * 0.64;
      for (const sev of [...SEVERITIES].reverse()) {
        const v = bucket[sev] || 0;
        if (!v) continue;
        const top = y(acc + v);
        const height = y(acc) - top;
        g.append(s("rect", { class: "barseg", x, y: top, width, height: Math.max(height - 1, 1), rx: 3, fill: SEV_COLORS[sev] }));
        acc += v;
      }
      if (!acc) g.append(s("rect", { x, y: y(0) - 2, width, height: 2, rx: 1, fill: "rgba(148,163,184,.18)" }));
      const label = new Date(day * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" });
      const detail = SEVERITIES.filter((sv) => bucket[sv]).map((sv) => `${sv}: ${bucket[sv]}`).join(", ");
      g.append(s("title", null, `${label} — ${acc} finding${acc === 1 ? "" : "s"}${detail ? ` (${detail})` : ""}`));
      if (entries.length <= 16 || i % Math.ceil(entries.length / 12) === 0) {
        g.append(s("text", { x: x + width / 2, y: H - 6, "text-anchor": "middle" }, label));
      }
      svg.append(g);
    });
    return svg;
  }

  function lineChart(series, start, end) {
    const { W, H } = chartSize(window.innerWidth > 1180 ? 0.44 : 1, 13.75);
    const pad = { l: 40, r: 8, t: 10, b: 24 };
    const max = Math.max(1, ...series.flatMap((sr) => sr.points.map((p) => p[1])));
    const x = (t) => pad.l + ((t - start) / Math.max(1, end - start)) * (W - pad.l - pad.r);
    const y = (v) => pad.t + (H - pad.t - pad.b) * (1 - v / max);
    const svg = s("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Matches over the last 24 hours: ${series.map((sr) => `${sr.label} ${fmtNum(sr.total)}`).join(", ")}` });
    const defs = s("defs");
    svg.append(defs);
    for (const frac of [0, 0.5, 1]) {
      const v = max * frac;
      svg.append(s("line", { class: "gridline", x1: pad.l, x2: W - pad.r, y1: y(v), y2: y(v) }), s("text", { x: pad.l - 8, y: y(v) + 3, "text-anchor": "end" }, fmtNum(Math.round(v))));
    }
    for (let t = start; t <= end; t += 6 * 3600) {
      svg.append(s("text", { x: x(t), y: H - 6, "text-anchor": "middle" }, new Date(t * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })));
    }
    series.forEach((sr, i) => {
      const color = SERIES_COLORS[i % SERIES_COLORS.length];
      const pts = [...sr.points].sort((a, b) => a[0] - b[0]);
      if (!pts.length) return;
      const line = pts.map((p, j) => `${j ? "L" : "M"}${x(p[0]).toFixed(1)},${y(p[1]).toFixed(1)}`).join("");
      if (i === 0) {
        const id = `lc${Math.random().toString(36).slice(2)}`;
        defs.append(s("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 }, s("stop", { offset: 0, "stop-color": color, "stop-opacity": 0.32 }), s("stop", { offset: 1, "stop-color": color, "stop-opacity": 0 })));
        const last = pts[pts.length - 1];
        svg.append(s("path", { d: `${line}L${x(last[0])},${y(0)}L${x(pts[0][0])},${y(0)}Z`, fill: `url(#${id})` }));
      }
      const path = s("path", { d: line, fill: "none", stroke: color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" });
      path.append(s("title", null, `${sr.label}: ${fmtNum(sr.total)}`));
      svg.append(path);
    });
    return svg;
  }

  // ------------------------------------------------------------------- findings

  const KIND_ICON = { threshold: "gauge", anomaly: "pulse", new_value: "sparkle", trend: "trend" };

  const VERDICTS = {
    likely_malicious: { label: "Likely malicious", cls: "bad" },
    suspicious: { label: "Suspicious", cls: "warn" },
    likely_benign: { label: "Likely benign", cls: "ok" },
    inconclusive: { label: "Inconclusive", cls: "neutral" },
  };
  const PROVIDERS = {
    anthropic: { label: "Claude", vendor: "Anthropic", model: "claude-opus-5-5", key: "sk-ant-…" },
    openai: { label: "ChatGPT", vendor: "OpenAI", model: "", key: "sk-…" },
    mistral: { label: "Mistral", vendor: "Mistral AI", model: "mistral-medium-latest", key: "API key" },
  };
  const EFFORTS = [
    ["default", "Provider default"],
    ["low", "Low"],
    ["medium", "Medium"],
    ["high", "High"],
  ];

  function verdictBadge(t, small) {
    const v = VERDICTS[t.verdict] || VERDICTS.inconclusive;
    return h("span", { class: `verdict ${v.cls}${small ? " small" : ""}`, title: `AI triage: ${v.label} (${t.confidence}%)` }, icon("brain"), small ? `${t.confidence}%` : v.label);
  }

  function aiReady() {
    return state.status && state.status.ai && state.status.ai.state === "ready";
  }

  function triageSection(f) {
    const box = h("section", { class: "triage" });
    const draw = (busy, error) => {
      clear(box);
      const head = h("div", { class: "row", style: "justify-content:space-between" }, h("h3", null, icon("brain"), "AI triage"));
      box.append(head);
      if (aiReady()) {
        const btn = h("button", { class: "btn small", type: "button", disabled: busy }, icon(busy ? "clock" : "sparkle"), busy ? "Analysing…" : f.triage ? "Re-analyse" : "Analyse with AI");
        btn.addEventListener("click", async () => {
          draw(true);
          try {
            const r = await api("POST", `/api/findings/${encodeURIComponent(f.fingerprint)}/triage`);
            f.triage = r.triage;
            draw(false);
          } catch (err) {
            draw(false, err.message);
          }
        });
        head.append(btn);
      }
      if (error) box.append(h("div", { class: "test-result bad" }, icon("alert"), h("div", { text: error })));
      if (busy) {
        box.append(h("div", { class: "triage-card thinking" }, h("div", { class: "skeleton", style: "height:14px;width:60%" }), h("div", { class: "skeleton", style: "height:12px;width:90%" }), h("div", { class: "skeleton", style: "height:12px;width:75%" })));
        return;
      }
      const t = f.triage;
      if (!t) {
        box.append(h("div", { class: "faint", text: aiReady() ? "Not analysed yet." : "AI triage is off. Enable it in Settings to get a verdict, a summary and next steps for each finding." }));
        return;
      }
      const v = VERDICTS[t.verdict] || VERDICTS.inconclusive;
      const bar = h("i");
      const provider = PROVIDERS[t.provider] ? PROVIDERS[t.provider].label : t.provider;
      box.append(
        h(
          "div",
          { class: `triage-card ${v.cls}` },
          h("div", { class: "row", style: "justify-content:space-between;gap:12px" }, verdictBadge(t), h("div", { class: "confidence" }, h("span", { class: "faint", text: "Confidence" }), h("div", { class: "gauge" }, bar), h("b", { text: `${t.confidence}%` }))),
          h("p", { class: "triage-summary", text: t.summary }),
          t.analysis ? h("p", { class: "muted", text: t.analysis }) : null,
          t.recommended_actions && t.recommended_actions.length ? h("div", null, h("div", { class: "stat-label", text: "Next steps" }), h("ol", { class: "actions" }, t.recommended_actions.map((a) => h("li", { text: a })))) : null,
          t.attack_techniques && t.attack_techniques.length ? h("div", { class: "row", style: "flex-wrap:wrap;gap:6px" }, t.attack_techniques.map((id) => h("span", { class: "tag", text: id }))) : null,
          h("div", { class: "triage-foot" }, `${provider} · ${t.model} · effort ${t.effort} · ${fmtRel(t.created_at)}${t.evidence_sent ? "" : " · without log samples"}`),
        ),
        h("div", { class: "faint triage-note", text: "Advisory only: generated by a language model from log data that attackers can influence. Check before acting." }),
      );
      requestAnimationFrame(() => {
        bar.style.width = `${t.confidence}%`;
      });
    };
    draw(false);
    return box;
  }

  function findingRow(f, i) {
    const row = h(
      "div",
      { class: `finding sev-${f.severity}`, style: `animation-delay:${Math.min(i, 12) * 30}ms`, tabindex: 0, role: "button", "aria-label": `${f.severity} finding: ${f.title}${f.group ? `, ${f.group}` : ""}, ${fmtRel(f.detected_at)}${f.triage ? `, AI verdict ${(VERDICTS[f.triage.verdict] || VERDICTS.inconclusive).label}` : ""}`, onclick: () => openFinding(f), onkeydown: (e) => activate(e, () => openFinding(f)) },
      h("span", { class: "bar" }),
      h(
        "div",
        { style: "min-width:0" },
        h("div", { class: "finding-title", text: f.title }),
        h("div", { class: "finding-sub" }, h("span", { class: "kind" }, icon(KIND_ICON[f.kind] || "info"), f.group ? f.group : "all"), " · ", f.summary || f.rule_id),
      ),
      h("div", { class: "finding-side" }, h("div", { class: "row", style: "gap:6px" }, f.triage ? verdictBadge(f.triage, true) : null, sevChip(f.severity)), h("span", { class: "faint", text: fmtRel(f.detected_at), title: f.time })),
    );
    row.style.color = "inherit";
    row.querySelector(".bar").style.color = SEV_COLORS[f.severity] || SEV_COLORS.info;
    return row;
  }

  function openFinding(f) {
    const opener = document.activeElement;
    const close = () => {
      overlay.remove();
      drawer.remove();
      document.removeEventListener("keydown", onKey);
      if (opener && opener.isConnected) opener.focus();
    };
    const onKey = (e) => {
      if (e.key === "Escape") close();
      else if (e.key === "Tab") trapFocus(e, drawer);
    };
    document.addEventListener("keydown", onKey);
    const overlay = h("div", { class: "overlay", onclick: close });
    const score = typeof f.score === "number" ? f.score : null;
    const gauge = h("i");
    const evidence = (f.evidence || []).map((ev) => {
      if (typeof ev !== "object" || ev === null) return h("div", { class: "evidence-line" }, h("div", { class: "msg", text: String(ev) }));
      const meta = ["time", "host", "service_name", "severity"].filter((k) => ev[k]).map((k) => h("span", { text: `${k.replace("_name", "")}: ${ev[k]}` }));
      return h("div", { class: "evidence-line" }, h("div", { class: "meta" }, meta), h("div", { class: "msg", text: ev.message || JSON.stringify(ev) }));
    });
    const drawer = h(
      "aside",
      { class: "drawer", role: "dialog", "aria-modal": "true", "aria-labelledby": "drawer-title", tabindex: -1 },
      h("div", { class: "row" }, sevChip(f.severity), h("span", { class: "kind" }, icon(KIND_ICON[f.kind] || "info"), f.kind.replace("_", " ")), h("div", { style: "flex:1" }), h("button", { class: "btn ghost small", type: "button", onclick: close, "aria-label": "Close details" }, icon("x"))),
      h("h2", { id: "drawer-title", text: f.title }),
      h("div", { class: "muted", text: f.summary }),
      triageSection(f),
      h(
        "section",
        null,
        h("div", { class: "metrics3" }, metric("Observed", f.observed), metric("Expected", f.expected), h("div", { class: "metric" }, h("div", { class: "stat-label", text: "Score" }), h("div", { class: "v", text: score === null ? "—" : nf.format(score) }), h("div", { class: "gauge" }, gauge))),
      ),
      h(
        "section",
        null,
        h("h3", { text: "Context" }),
        h(
          "div",
          { class: "stack", style: "gap:8px" },
          kv("Rule", h("span", { class: "mono", text: f.rule_id })),
          kv("Group", f.group || "—"),
          kv("Window", `${fmtDate(f.window_start)} → ${fmtDate(f.window_end)}`),
          kv("Detected", `${fmtDate(f.detected_at)} (${fmtRel(f.detected_at)})`),
          kv("Fingerprint", h("span", { class: "mono", text: f.fingerprint })),
        ),
      ),
      f.tags && f.tags.length ? h("section", null, h("h3", { text: "Tags" }), h("div", { class: "row" }, f.tags.map((t) => h("span", { class: "tag", text: t })))) : null,
      h("section", null, h("h3", { text: "Query" }), h("div", { class: "code", text: f.query })),
      h("section", null, h("h3", { text: `Evidence (${evidence.length})` }), evidence.length ? h("div", { class: "evidence" }, evidence) : h("div", { class: "faint", text: "No sample attached." })),
    );
    document.body.append(overlay, drawer);
    drawer.focus();
    requestAnimationFrame(() => {
      gauge.style.width = `${score === null ? 0 : Math.min(100, (Math.abs(score) / 10) * 100)}%`;
    });
  }

  function metric(label, value) {
    return h("div", { class: "metric" }, h("div", { class: "stat-label", text: label }), h("div", { class: "v", text: typeof value === "number" ? fmtNum(value) : "—" }));
  }

  // Enter and Space activate elements that act as buttons.
  function activate(e, fn) {
    if (e.target !== e.currentTarget) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fn();
    }
  }

  // Keeps Tab inside an open dialog.
  function trapFocus(e, container) {
    const items = [...container.querySelectorAll("a[href], button:not([disabled]), input:not([disabled]):not([hidden]), select, textarea, [tabindex='0']")].filter((el) => el.offsetParent !== null);
    if (!items.length) return;
    const first = items[0];
    const last = items[items.length - 1];
    if (e.shiftKey && (document.activeElement === first || document.activeElement === container)) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }

  // A row of toggle chips with one selected value.
  function chipGroup(label, options, current, onPick) {
    const group = h("div", { class: "chips", role: "group", "aria-label": label });
    for (const [value, text] of options) {
      group.append(
        h("button", {
          type: "button",
          class: `chip ${value === current ? "on" : ""}`,
          "aria-pressed": String(value === current),
          text,
          onclick: (e) => {
            group.querySelectorAll(".chip").forEach((c) => {
              c.classList.remove("on");
              c.setAttribute("aria-pressed", "false");
            });
            e.currentTarget.classList.add("on");
            e.currentTarget.setAttribute("aria-pressed", "true");
            onPick(value);
          },
        }),
      );
    }
    return group;
  }

  function kv(k, v) {
    return h("div", { class: "row", style: "justify-content:space-between;gap:20px" }, h("span", { class: "faint", text: k }), h("span", { style: "text-align:right" }, v));
  }

  // ------------------------------------------------------------------- overview

  async function pageOverview() {
    loading("overview", "Overview");
    const [status, data, rules] = await Promise.all([api("GET", "/api/status"), api("GET", "/api/findings?days=14&limit=200"), api("GET", "/api/rules")]);
    state.status = status;
    const info = engineInfo(status);
    const e = status.engine;
    const findings = data.findings || [];
    const perDay = new Array(14).fill(0);
    for (const row of data.histogram) {
      const idx = Math.floor((row.day - data.since) / 86400);
      if (idx >= 0 && idx < 14) perDay[idx] += row.count;
    }
    const serious = findings.filter((f) => f.severity === "critical" || f.severity === "high").length;
    const enabledRules = rules.rules.filter((r) => r.rule.enabled).length;
    const c = status.counters;

    const hero = h(
      "div",
      { class: "card hero" },
      h("div", { class: `radar ${info.radar}` }),
      h(
        "div",
        null,
        h("div", { class: "hero-title", text: e.state === "running" ? "Watching your logs" : info.label }),
        h(
          "div",
          { class: "hero-meta" },
          h("span", null, "Organization ", h("b", { text: status.org || "—" })),
          e.state === "running" ? h("span", null, "Up since ", h("b", { text: fmtRel(e.since) })) : null,
          h("span", null, "Last cycle ", h("b", { text: fmtRel(status.last_cycle_at) })),
          h("span", null, "Rules ", h("b", { text: `${enabledRules} / ${rules.rules.length}` })),
        ),
      ),
      h("a", { class: "btn", href: "#/rules" }, icon("rules"), "Manage rules"),
    );

    const kpis = h(
      "div",
      { class: "kpis" },
      kpi("Findings · 14 d", fmtNum(perDay.reduce((a, b) => a + b, 0)), "delivered and recorded", sparkline(perDay, "#22d3ee"), true),
      kpi("Critical + high", fmtNum(serious), "in the latest 200", null),
      kpi("Rule runs", fmtNum((c.rule_runs_ok || 0) + (c.rule_runs_failed || 0)), `${fmtNum(c.rule_runs_failed || 0)} failed since start`, null),
      kpi("API requests", fmtNum(c.api_requests || 0), `${fmtNum(c.api_errors || 0)} errors · ${fmtNum(c.api_retries || 0)} retries`, null),
    );

    const chart = h(
      "div",
      { class: "card" },
      h("div", { class: "card-head" }, h("h2", null, icon("overview"), "Findings per day"), h("div", { class: "spacer" }), h("div", { class: "legend" }, SEVERITIES.map((sv) => h("span", null, colorDot(SEV_COLORS[sv]), sv)))),
      stackedBars(data.histogram, data.since, 14),
    );

    const recent = h(
      "div",
      { class: "card" },
      h("div", { class: "card-head" }, h("h2", null, icon("alert"), "Latest findings"), h("div", { class: "spacer" }), h("a", { class: "btn ghost small", href: "#/findings" }, "View all")),
      findings.length ? h("div", { class: "feed" }, findings.slice(0, 7).map(findingRow)) : emptyState("shield", "Nothing suspicious yet", e.state === "running" ? "Findings appear here as soon as a rule fires." : "Configure the engine to start the analysis."),
    );

    mount(shell("overview", "Overview", "Security posture of your CLM tenant", refreshButton(pageOverview), [engineBanner(), hero, kpis, h("div", { class: "stack" }, chart, recent)]));
  }

  function kpi(label, value, foot, spark, gradient) {
    return h("div", { class: "card kpi" }, h("div", { class: "kpi-label", text: label }), h("div", { class: `kpi-value ${gradient ? "gradient" : ""}`, text: value }), h("div", { class: "kpi-foot", text: foot }), spark);
  }

  function colorDot(color) {
    const i = h("i");
    i.style.background = color;
    return i;
  }

  function emptyState(ico, title, text) {
    return h("div", { class: "empty" }, icon(ico), h("b", { text: title }), h("span", { text }));
  }

  function refreshButton(fn) {
    return h("button", { class: "btn ghost", onclick: () => fn().catch(fail) }, icon("refresh"), "Refresh");
  }

  // ------------------------------------------------------------------- findings

  async function pageFindings(open) {
    loading("findings", "Findings");
    const data = await api("GET", "/api/findings?days=30&limit=1000");
    const all = data.findings || [];
    let sev = "all";
    let query = "";
    const list = h("div", { class: "feed" });
    const draw = () => {
      clear(list);
      const q = query.toLowerCase();
      const shown = all.filter((f) => (sev === "all" || f.severity === sev) && (!q || `${f.title} ${f.rule_id} ${f.group || ""} ${f.summary}`.toLowerCase().includes(q)));
      if (!shown.length) list.append(emptyState("search", "No finding matches", "Try another filter."));
      else list.append(...shown.slice(0, 300).map(findingRow));
    };
    const chips = chipGroup(
      "Filter by severity",
      ["all", ...SEVERITIES].map((sv) => [sv, sv === "all" ? `All (${all.length})` : `${sv} (${all.filter((f) => f.severity === sv).length})`]),
      sev,
      (v) => {
        sev = v;
        draw();
      },
    );
    const search = h("div", { class: "search" }, icon("search"), h("input", { type: "search", placeholder: "Search title, rule, host, user…", "aria-label": "Search findings", oninput: (e) => { query = e.target.value; draw(); } }));
    draw();
    mount(shell("findings", "Findings", "Last 30 days, most recent first", refreshButton(() => pageFindings()), [h("div", { class: "toolbar" }, search, chips), list]));
    const target = open && all.find((f) => f.fingerprint === open);
    if (target) openFinding(target);
    else if (open) toast("This finding is no longer recorded (retention)", "bad");
  }

  // ---------------------------------------------------------------------- rules

  async function pageRules() {
    loading("rules", "Rules");
    const data = await api("GET", "/api/rules");
    let type = "all";
    let query = "";
    const grid = h("div", { class: "rule-grid" });
    const draw = () => {
      clear(grid);
      const q = query.toLowerCase();
      const shown = data.rules.filter((r) => (type === "all" || r.rule.detection.type === type) && (!q || `${r.rule.id} ${r.rule.title} ${r.rule.description || ""} ${(r.rule.tags || []).join(" ")}`.toLowerCase().includes(q)));
      if (!shown.length) grid.append(emptyState("rules", "No rule", "Create one, or change the filter."));
      shown.forEach((r, i) => grid.append(ruleCard(r, i)));
    };
    const chips = chipGroup(
      "Filter by detection type",
      ["all", ...Object.keys(DETECTIONS)].map((t) => [t, t === "all" ? "All types" : DETECTIONS[t].label]),
      type,
      (v) => {
        type = v;
        draw();
      },
    );
    draw();
    mount(
      shell(
        "rules",
        "Detection rules",
        `${data.rules.length} rules · ${data.dir}`,
        h("a", { class: "btn primary", href: "#/rules/new" }, icon("plus"), "New rule"),
        [
          engineBanner(),
          data.error ? h("div", { class: "banner bad" }, icon("alert"), h("div", null, h("b", { text: "The rules directory cannot be loaded" }), h("span", { class: "muted", text: data.error }))) : null,
          h("div", { class: "toolbar" }, h("div", { class: "search" }, icon("search"), h("input", { type: "search", placeholder: "Search rules, tags, ATT&CK…", "aria-label": "Search rules", oninput: (e) => { query = e.target.value; draw(); } })), chips),
          grid,
        ],
      ),
    );
  }

  function ruleCard(entry, i) {
    const r = entry.rule;
    const a = entry.activity || {};
    const det = DETECTIONS[r.detection.type] || DETECTIONS.threshold;
    const toggle = h("input", {
      type: "checkbox",
      checked: r.enabled,
      "aria-label": `Enable ${r.title}`,
      onclick: (e) => e.stopPropagation(),
      onchange: async (e) => {
        const enabled = e.target.checked;
        try {
          await api("PUT", `/api/rules/${encodeURIComponent(r.id)}`, { ...r, enabled });
          r.enabled = enabled;
          card.classList.toggle("off", !enabled);
          toast(`${r.title}: ${enabled ? "enabled" : "disabled"}`);
          refreshStatus();
        } catch (err) {
          e.target.checked = !enabled;
          fail(err);
        }
      },
    });
    const card = h(
      "div",
      { class: `card rule ${r.enabled ? "" : "off"}`, style: `animation-delay:${Math.min(i, 16) * 25}ms`, tabindex: 0, role: "button", "aria-label": `Edit rule ${r.title}${r.enabled ? "" : " (disabled)"}`, onclick: () => go(`#/rules/${encodeURIComponent(r.id)}`), onkeydown: (e) => activate(e, () => go(`#/rules/${encodeURIComponent(r.id)}`)) },
      h(
        "div",
        { class: "rule-top" },
        h("div", { class: "rule-icon", title: det.label }, icon(det.icon)),
        h("div", { style: "min-width:0;flex:1" }, h("div", { class: "rule-title", text: r.title }), h("div", { class: "rule-id", text: r.id })),
        h("label", { class: "switch", onclick: (e) => e.stopPropagation() }, toggle, h("span", { class: "track" })),
      ),
      h("div", { class: "rule-desc", text: r.description || r.query }),
      h("div", { class: "row" }, sevChip(r.severity), h("span", { class: "kind" }, icon("clock"), `every ${r.interval}`), r.group_by ? h("span", { class: "kind" }, icon("overview"), `by ${r.group_by.split(".").slice(-2).join(".")}`) : null),
      h(
        "div",
        { class: "rule-stats" },
        stat("Last window", a.last_end ? fmtRel(a.last_end) : "not run"),
        stat("Findings", fmtNum(a.findings || 0)),
        stat("Last finding", a.last_finding_at ? fmtRel(a.last_finding_at) : "—"),
      ),
    );
    return card;
  }

  function stat(label, value) {
    return h("div", null, h("div", { class: "stat-label", text: label }), h("div", { class: "stat-value", text: value }));
  }

  // ---------------------------------------------------------------- rule editor

  async function loadFields() {
    if (state.fields) return state.fields;
    try {
      const raw = await api("GET", "/api/fields");
      const names = new Set();
      const walk = (v, depth) => {
        if (!v || depth > 5 || names.size > 3000) return;
        if (Array.isArray(v)) v.forEach((x) => walk(x, depth + 1));
        else if (typeof v === "object") {
          for (const k of ["name", "field", "field_name", "fieldName"]) if (typeof v[k] === "string") names.add(v[k]);
          for (const [k, x] of Object.entries(v)) {
            if (/^[A-Za-z_@][\w.@-]*$/.test(k) && k.includes(".")) names.add(k);
            walk(x, depth + 1);
          }
        }
      };
      walk(raw, 0);
      state.fields = [...names].sort();
    } catch {
      state.fields = [];
    }
    return state.fields;
  }

  function fieldInput(name, value, opts = {}) {
    return h("input", { name, value: value ?? "", class: opts.mono ? "mono" : "", placeholder: opts.placeholder || "", list: opts.list || null, "aria-label": opts.label || name, required: opts.required || null });
  }

  function field(label, input, help) {
    return h("label", { class: "field" }, h("span", { text: label }), input, help ? h("span", { class: "help", text: help }) : null);
  }

  function select(name, value, options, label) {
    const el = h("select", { name, "aria-label": label || null }, options.map((o) => h("option", { value: o, text: o })));
    el.value = value;
    return el;
  }

  async function pageRuleEditor(id) {
    loading("rules", id === "new" ? "New rule" : "Edit rule");
    const isNew = id === "new";
    let rule;
    if (isNew) {
      rule = { id: "", title: "", description: "", query: "", group_by: null, interval: "5m", severity: "medium", tags: [], enabled: true, detection: { type: "threshold", ...DETECTIONS.threshold.defaults } };
    } else {
      const data = await api("GET", "/api/rules");
      const entry = data.rules.find((r) => r.rule.id === id);
      if (!entry) {
        toast(`Rule ${id} not found`, "bad");
        go("#/rules");
        return;
      }
      rule = entry.rule;
    }
    loadFields().then((names) => {
      const dl = document.getElementById("field-names");
      if (dl) names.forEach((n) => dl.append(h("option", { value: n })));
    });

    let detType = rule.detection.type;
    const detValues = { [detType]: { ...rule.detection } };
    const f = {
      id: fieldInput("id", rule.id, { mono: true, placeholder: "auth.ssh.bruteforce", required: true }),
      title: fieldInput("title", rule.title, { placeholder: "SSH brute force", required: true }),
      description: h("textarea", { name: "description", value: rule.description || "", "aria-label": "Description", style: "font-family:var(--sans);min-height:64px" }),
      query: h("textarea", { name: "query", value: rule.query, "aria-label": "Query", placeholder: 'body.message:"Failed password" AND service_name:sshd' }),
      group_by: fieldInput("group_by", rule.group_by, { mono: true, list: "field-names", placeholder: "resource_attributes.host.name" }),
      interval: fieldInput("interval", rule.interval, { mono: true, placeholder: "5m" }),
      severity: select("severity", rule.severity, SEVERITIES),
      tags: fieldInput("tags", (rule.tags || []).join(", "), { placeholder: "attack.credential_access, attack.t1110" }),
      suppress_for: fieldInput("suppress_for", rule.suppress_for, { mono: true, placeholder: "default" }),
      enabled: h("input", { type: "checkbox", checked: rule.enabled }),
    };

    const detBox = h("div", { class: "form-grid" });
    const detInputs = {};
    const drawDetection = () => {
      clear(detBox);
      const vals = { ...DETECTIONS[detType].defaults, ...(detValues[detType] || {}) };
      const add = (key, label, el, help) => {
        detInputs[key] = el;
        detBox.append(field(label, el, help));
      };
      for (const k of Object.keys(detInputs)) delete detInputs[k];
      if (detType === "threshold") {
        add("window", "Window", fieldInput("window", vals.window, { mono: true }), "Sliding window, e.g. 15m");
        add("threshold", "Threshold", h("input", { type: "number", min: 1, step: "any", value: vals.threshold }), "Count that fires");
      } else if (detType === "anomaly") {
        add("bucket", "Bucket", fieldInput("bucket", vals.bucket, { mono: true }), "Series resolution; the interval must be a multiple");
        add("lookback", "Lookback", fieldInput("lookback", vals.lookback, { mono: true }), "History used as baseline");
        add("seasonality", "Seasonality", select("seasonality", vals.seasonality, ["weekly", "daily", "none"]), "Compare with the same slot of past days/weeks");
        add("direction", "Direction", select("direction", vals.direction, ["up", "down", "both"]), "down catches sources going silent");
        add("sensitivity", "Sensitivity", h("input", { type: "number", min: 0.5, step: 0.5, value: vals.sensitivity }), "Robust z-score that fires");
        add("min_count", "Minimum count", h("input", { type: "number", min: 0, step: "any", value: vals.min_count }), "Ignore tiny spikes");
        add("max_ratio", "Drop to at most (optional)", h("input", { type: "number", min: 0, max: 0.99, step: "any", value: vals.max_ratio ?? "" }), "For drops: share of the usual level, 0.1 = 10 %");
        add("min_samples", "Minimum samples", h("input", { type: "number", min: 3, step: 1, value: vals.min_samples }), "History needed before firing");
      } else if (detType === "new_value") {
        add("field", "Tracked field", fieldInput("field", vals.field, { mono: true, list: "field-names", placeholder: "attributes.user.name" }), "Each first occurrence becomes a finding");
        add("after", "Word after (optional)", fieldInput("after", vals.after || "", { mono: true, placeholder: "from" }), "Track the word that follows this one in the field, e.g. the address after \"from\" in an sshd line");
        add("learning_period", "Learning period", fieldInput("learning_period", vals.learning_period, { mono: true }), "Values seen meanwhile are learned silently");
        add("max_docs", "Max documents", h("input", { type: "number", min: 1, max: 10000, step: 1, value: vals.max_docs }), "Inspected per evaluation");
      } else {
        add("lookback", "Lookback", fieldInput("lookback", vals.lookback, { mono: true }), "Complete days fitted");
        add("min_daily_growth", "Daily growth", h("input", { type: "number", min: 0.01, step: 0.01, value: vals.min_daily_growth }), "0.1 = +10 % per day");
        add("min_r2", "Fit quality (R²)", h("input", { type: "number", min: 0, max: 1, step: 0.05, value: vals.min_r2 }), "0 to 1");
        add("min_daily_mean", "Minimum daily mean", h("input", { type: "number", min: 0, step: "any", value: vals.min_daily_mean }), "Ignore small series");
      }
    };
    const readDetection = () => {
      const out = { type: detType };
      for (const [k, el] of Object.entries(detInputs)) {
        if (k === "max_ratio" && !el.value.trim()) continue;
        if (el.type === "number") {
          const v = Number(el.value);
          out[k] = ["min_samples", "max_docs"].includes(k) ? Math.round(v) : v;
        } else if (k !== "after" || el.value.trim()) out[k] = el.value.trim();
      }
      return out;
    };
    const segments = h(
      "div",
      { class: "segmented", role: "radiogroup", "aria-label": "Detection type" },
      Object.entries(DETECTIONS).map(([key, d]) =>
        h(
          "button",
          {
            type: "button",
            class: `segment ${key === detType ? "on" : ""}`,
            role: "radio",
            "aria-checked": String(key === detType),
            onclick: (e) => {
              detValues[detType] = readDetection();
              detType = key;
              segments.querySelectorAll(".segment").forEach((b) => {
                b.classList.remove("on");
                b.setAttribute("aria-checked", "false");
              });
              e.currentTarget.classList.add("on");
              e.currentTarget.setAttribute("aria-checked", "true");
              drawDetection();
            },
          },
          h("b", null, icon(d.icon), d.label),
          h("span", { text: d.text }),
        ),
      ),
    );
    drawDetection();

    const collect = () => {
      const tags = f.tags.value.split(",").map((t) => t.trim()).filter(Boolean);
      const out = {
        id: f.id.value.trim(),
        title: f.title.value.trim(),
        description: f.description.value.trim(),
        query: f.query.value.trim(),
        interval: f.interval.value.trim(),
        severity: f.severity.value,
        tags,
        enabled: f.enabled.checked,
        detection: readDetection(),
      };
      const group = f.group_by.value.trim();
      if (group) out.group_by = group;
      const sup = f.suppress_for.value.trim();
      if (sup) out.suppress_for = sup;
      return out;
    };

    // Preview panel
    const previewBody = h("div", null, emptyState("play", "Test before saving", "Run the query over the last 24 hours to see what it matches."));
    const previewBtn = h("button", { class: "btn", type: "button" }, icon("play"), "Run on last 24 h");
    previewBtn.addEventListener("click", () =>
      withBusy(previewBtn, async () => {
        try {
          const p = await api("POST", "/api/rules/preview", collect());
          clear(previewBody);
          previewBody.append(
            h("div", { class: "row", style: "justify-content:space-between;align-items:baseline" }, h("div", null, h("div", { class: "preview-total", text: fmtNum(p.num_hits) }), h("div", { class: "faint", text: "matching logs in 24 h" })), h("span", { class: "faint", text: `${p.latency_ms} ms` })),
            p.series.length ? lineChart(p.series, p.start, p.end) : emptyState("search", "No match", "The query matched no log in the last 24 hours."),
            p.series.length > 1 ? h("div", { class: "legend" }, p.series.map((sr, i) => h("span", null, colorDot(SERIES_COLORS[i % SERIES_COLORS.length]), `${sr.label} (${fmtNum(sr.total)})`))) : null,
          );
        } catch (err) {
          fail(err);
        }
      }),
    );

    const save = h("button", { class: "btn primary", type: "button" }, icon("check"), isNew ? "Create rule" : "Save changes");
    save.addEventListener("click", () =>
      withBusy(save, async () => {
        try {
          const body = collect();
          const res = isNew ? await api("POST", "/api/rules", body) : await api("PUT", `/api/rules/${encodeURIComponent(id)}`, body);
          state.status = res.status;
          toast(isNew ? "Rule created" : "Rule saved");
          if (res.status.engine.state === "error") toast(res.status.engine.message, "bad");
          go("#/rules");
        } catch (err) {
          fail(err);
        }
      }),
    );
    const del = isNew
      ? null
      : h("button", {
          class: "btn danger",
          type: "button",
          onclick: async () => {
            if (!confirm(`Delete rule ${id}? Its file is rewritten or removed.`)) return;
            try {
              await api("DELETE", `/api/rules/${encodeURIComponent(id)}`);
              toast("Rule deleted");
              go("#/rules");
            } catch (err) {
              fail(err);
            }
          },
        }, icon("trash"), "Delete");

    const form = h(
      "div",
      { class: "stack" },
      h(
        "div",
        { class: "card" },
        h("h2", null, icon("shield"), "Identity"),
        h("p", { class: "hint", text: "Changing the query, grouping or detection restarts the rule's learned history." }),
        h(
          "div",
          { class: "form-grid" },
          field("Title", f.title),
          field("Identifier", f.id, "lowercase, digits, . _ -"),
          h("label", { class: "field wide" }, h("span", { text: "Description" }), f.description),
          field("Severity", f.severity),
          h("label", { class: "field" }, h("span", { text: "Tags" }), f.tags, h("span", { class: "help", text: "Comma separated, e.g. MITRE ATT&CK ids" })),
          h("label", { class: "switch wide" }, f.enabled, h("span", { class: "track" }), "Enabled"),
        ),
      ),
      h(
        "div",
        { class: "card" },
        h("h2", null, icon("search"), "What to look at"),
        h("p", { class: "hint", text: "Quickwit syntax. Operators are uppercase (AND, OR, NOT); no time range, the engine sets it." }),
        h("div", { class: "form-grid" }, h("label", { class: "field wide" }, h("span", { text: "Query" }), f.query), field("Group by", f.group_by, "Optional: split per host, user, service…"), field("Interval", f.interval, "Evaluation period, ≥ 1m")),
      ),
      h("div", { class: "card" }, h("h2", null, icon("radar"), "How to detect"), h("p", { class: "hint", text: "Pick the question the rule answers." }), segments, h("div", { style: "height:16px" }), detBox, h("div", { style: "height:14px" }), h("div", { class: "form-grid" }, field("Suppress for", f.suppress_for, "Minimum delay between two findings per group; empty = default"))),
    );

    const datalist = h("datalist", { id: "field-names" });
    mount(
      shell(
        "rules",
        isNew ? "New rule" : rule.title,
        isNew ? "Detection as code: saved as TOML in the rules directory" : rule.id,
        h("a", { class: "btn ghost", href: "#/rules" }, icon("back"), "Back"),
        [
          datalist,
          h("div", { class: "editor" }, h("div", null, form, h("div", { class: "savebar" }, del, h("div", { class: "spacer" }), h("a", { class: "btn ghost", href: "#/rules", text: "Cancel" }), save)), h("div", { class: "sticky" }, h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", null, icon("pulse"), "Live preview"), h("div", { class: "spacer" }), previewBtn), previewBody))),
        ],
      ),
    );
    if (state.fields) state.fields.forEach((n) => datalist.append(h("option", { value: n })));
  }

  // ------------------------------------------------------------------- settings

  async function pageSettings() {
    loading("settings", "Settings");
    const cfg = await api("GET", "/api/settings");
    const known = REGIONS.find((r) => r.url === cfg.clm.base_url);
    const region = h("select", { "aria-label": "Region" }, REGIONS.map((r) => h("option", { value: r.url, text: r.label, title: r.url })), h("option", { value: "custom", text: "Custom URL…" }));
    region.value = known ? known.url : "custom";
    const baseUrl = fieldInput("base_url", cfg.clm.base_url, { mono: true, placeholder: "https://api.<region>.obs.mycentreon.com" });
    const baseField = h("div", { class: "wide" }, field("API URL", baseUrl));
    baseField.style.display = known ? "none" : "";
    region.addEventListener("change", () => {
      if (region.value !== "custom") baseUrl.value = region.value;
      baseField.style.display = region.value === "custom" ? "" : "none";
    });
    const org = fieldInput("org", cfg.clm.org, { mono: true, placeholder: "my-organization" });
    const keySources = {
      config_file: ["Stored in the data directory", ""],
      env_file: ["Provided by CLM_API_KEY_FILE (takes precedence)", ""],
      env: ["Provided by CLM_API_KEY", ""],
      none: ["No key yet", "none"],
    };
    const [keyText, keyCls] = keySources[cfg.api_key_source] || keySources.none;
    const apiKey = h("input", { type: "password", autocomplete: "new-password", class: "mono", placeholder: cfg.api_key_source === "none" ? "Paste the M2M token" : "•••••••• (leave empty to keep)", "aria-label": "API key" });
    const testOut = h("div");
    const testBtn = h("button", { class: "btn", type: "button" }, icon("plug"), "Test connection");
    testBtn.addEventListener("click", () =>
      withBusy(testBtn, async () => {
        clear(testOut);
        try {
          const r = await api("POST", "/api/connection/test", { base_url: baseUrl.value, org: org.value, api_key: apiKey.value || null });
          testOut.append(h("div", { class: `test-result ${r.ok ? "ok" : "bad"}` }, icon(r.ok ? "check" : "alert"), h("div", null, h("b", { text: r.ok ? "Connected" : "Connection failed" }), h("div", { text: r.message })), h("div", { style: "flex:1" }), h("span", { class: "faint", text: `${r.latency_ms} ms` })));
        } catch (err) {
          testOut.append(h("div", { class: "test-result bad" }, icon("alert"), h("div", { text: err.message })));
        }
      }),
    );

    const num = (v, attrs) => h("input", { type: "number", value: v, ...attrs });
    const e = {
      tick: fieldInput("tick", cfg.engine.tick, { mono: true }),
      ingestion_delay: fieldInput("ingestion_delay", cfg.engine.ingestion_delay, { mono: true }),
      max_catchup: fieldInput("max_catchup", cfg.engine.max_catchup, { mono: true }),
      evidence_samples: num(cfg.engine.evidence_samples, { min: 0, max: 20 }),
      evidence_max_chars: num(cfg.engine.evidence_max_chars, { min: 32, max: 8192 }),
      retention: fieldInput("retention", cfg.storage.retention, { mono: true }),
      timeout: fieldInput("timeout", cfg.clm.timeout, { mono: true }),
      max_concurrency: num(cfg.clm.max_concurrency, { min: 1, max: 32 }),
      max_retries: num(cfg.clm.max_retries, { min: 0, max: 10 }),
    };
    const stdoutOn = h("input", { type: "checkbox", checked: cfg.stdout.enabled });
    const stdoutSev = select("stdout_min", cfg.stdout.min_severity, SEVERITIES.slice().reverse(), "Minimum severity on stdout");
    const hookOn = h("input", { type: "checkbox", checked: cfg.webhook.enabled });
    const hookSev = select("webhook_min", cfg.webhook.min_severity, SEVERITIES.slice().reverse(), "Minimum severity for the webhook");
    const hookTimeout = fieldInput("webhook_timeout", cfg.webhook.timeout, { mono: true });
    const hookUrl = h("input", { type: "password", autocomplete: "off", class: "mono", placeholder: cfg.webhook_url_set ? "•••••••• (leave empty to keep)" : "https://hooks.example.com/…", "aria-label": "Webhook URL" });

    const ai = aiSettings(cfg);
    const save = h("button", { class: "btn primary", type: "button" }, icon("check"), cfg.config_exists ? "Save and apply" : "Save and start the engine");
    save.addEventListener("click", () =>
      withBusy(save, async () => {
        try {
          const body = {
            clm: { base_url: baseUrl.value.trim(), org: org.value.trim(), timeout: e.timeout.value.trim(), max_concurrency: Number(e.max_concurrency.value), max_retries: Number(e.max_retries.value) },
            engine: { tick: e.tick.value.trim(), ingestion_delay: e.ingestion_delay.value.trim(), max_catchup: e.max_catchup.value.trim(), evidence_samples: Number(e.evidence_samples.value), evidence_max_chars: Number(e.evidence_max_chars.value) },
            storage: { retention: e.retention.value.trim() },
            stdout: { enabled: stdoutOn.checked, min_severity: stdoutSev.value },
            webhook: { enabled: hookOn.checked, min_severity: hookSev.value, timeout: hookTimeout.value.trim() },
          };
          if (apiKey.value.trim()) body.api_key = apiKey.value.trim();
          if (hookUrl.value.trim()) body.webhook_url = hookUrl.value.trim();
          body.ai = ai.read();
          if (ai.key()) body.ai_api_key = ai.key();
          const status = await api("PUT", "/api/settings", body);
          state.status = status;
          apiKey.value = "";
          hookUrl.value = "";
          ai.clearKey();
          if (status.engine.state === "running") {
            toast("Settings applied: the engine is running");
            go("#/overview");
          } else if (status.engine.state === "error") {
            toast(`Saved, but the engine did not start: ${status.engine.message}`, "bad");
            pageSettings().catch(fail);
          } else {
            toast("Settings saved");
          }
        } catch (err) {
          fail(err);
        }
      }),
    );

    const connection = h(
      "div",
      { class: "card" },
      h("h2", null, icon("plug"), "CLM connection"),
      h("p", { class: "hint", text: "Create an API token with the User role in Centreon (Administration › Token management). It is stored with owner-only permissions and never shown again." }),
      h(
        "div",
        { class: "form-grid" },
        field("Region", region),
        field("Organization", org, "Your CLM organization identifier"),
        baseField,
        h("label", { class: "field wide" }, h("span", { class: "row", style: "justify-content:space-between" }, "API key", h("span", { class: `secret-state ${keyCls}` }, icon(keyCls ? "alert" : "check"), keyText)), apiKey),
      ),
      h("div", { class: "row", style: "margin-top:14px" }, testBtn),
      testOut,
    );

    const analysis = h(
      "div",
      { class: "card" },
      h("h2", null, icon("radar"), "Analysis"),
      h("p", { class: "hint", text: "Durations: 90s, 5m, 1h30m, 28d, 2w." }),
      h(
        "div",
        { class: "form-grid" },
        field("Scheduler tick", e.tick, "How often due rules are looked for"),
        field("Ingestion delay", e.ingestion_delay, "Logs younger than this wait for late ingestion"),
        field("Max catch-up", e.max_catchup, "Replay depth after a downtime"),
        field("Retention", e.retention, "History, seen values and findings"),
        field("Evidence samples", e.evidence_samples, "Sample log lines per finding"),
        field("Evidence length", e.evidence_max_chars, "Characters kept per line"),
      ),
    );

    const delivery = h(
      "div",
      { class: "card" },
      h("h2", null, icon("send"), "Delivery"),
      h("p", { class: "hint", text: "Findings are always recorded and visible here; sinks forward them." }),
      h("div", { class: "stack", style: "gap:14px" }, h("div", { class: "row", style: "justify-content:space-between" }, h("label", { class: "switch" }, stdoutOn, h("span", { class: "track" }), "JSON lines on stdout"), h("div", { style: "width:160px" }, stdoutSev)), h("div", { class: "row", style: "justify-content:space-between" }, h("label", { class: "switch" }, hookOn, h("span", { class: "track" }), "Webhook (HTTPS POST)"), h("div", { style: "width:160px" }, hookSev)), h("div", { class: "form-grid" }, h("label", { class: "field" }, h("span", { class: "row", style: "justify-content:space-between" }, "Webhook URL", cfg.webhook_url_set ? h("span", { class: "secret-state" }, icon("check"), "Stored") : null), hookUrl), field("Timeout", hookTimeout))),
      cfg.other_sinks ? h("p", { class: "hint", style: "margin-top:12px", text: `${cfg.other_sinks} other sink(s) configured in the file are kept as they are.` }) : null,
    );

    const advanced = h(
      "div",
      { class: "card" },
      h("h2", null, icon("db"), "API client"),
      h("p", { class: "hint", text: `Configuration file: ${state.status ? state.status.config_path : ""}` }),
      h("div", { class: "form-grid-3" }, field("Timeout", e.timeout), field("Concurrency", e.max_concurrency), field("Retries", e.max_retries)),
    );

    mount(
      shell("settings", "Settings", cfg.config_exists ? "Changes apply immediately: the engine restarts" : "First setup", null, [
        engineBanner(),
        cfg.config_error ? h("div", { class: "banner bad" }, icon("alert"), h("div", null, h("b", { text: "The configuration file cannot be used; showing defaults" }), h("span", { class: "muted", text: cfg.config_error }))) : null,
        h("div", { class: "grid-2" }, h("div", { class: "stack" }, connection, advanced), h("div", { class: "stack" }, analysis, delivery)),
        ai.node,
        h("div", { class: "savebar" }, h("span", { class: "muted", text: "Secrets are write-only: they are never sent back to the browser." }), h("div", { class: "spacer" }), save),
      ]),
    );
  }


  // ----------------------------------------------------------------- log review

  const REVIEW_PRESETS = [
    ["Security logs", "service_name:security"],
    ["SSH", "body.message:sshd"],
    ["Web access", "attributes.log.type:access"],
    ["Web errors", "attributes.log.type:access AND NOT attributes.status:200"],
    ["Everything", "*"],
  ];
  const REVIEW_WINDOWS = [
    ["15m", "Last 15 minutes"],
    ["1h", "Last hour"],
    ["6h", "Last 6 hours"],
    ["24h", "Last 24 hours"],
    ["7d", "Last 7 days"],
  ];
  const ASSESSMENTS = {
    nothing_notable: "Nothing notable",
    worth_a_look: "Worth a look",
    suspicious: "Suspicious",
    likely_malicious: "Likely malicious",
  };

  function assessmentBadge(a) {
    return h("span", { class: `assessment ${a}` }, icon("brain"), ASSESSMENTS[a] || a);
  }

  function providerLabel(p) {
    return PROVIDERS[p] ? PROVIDERS[p].label : p;
  }

  function reviewView(r, onQuery) {
    const tokens = r.input_tokens || r.output_tokens ? ` · ${fmtNum(r.input_tokens || 0)} in / ${fmtNum(r.output_tokens || 0)} out tokens` : "";
    return h(
      "div",
      { class: "review" },
      h("div", { class: "review-head" }, assessmentBadge(r.assessment), h("span", { class: "faint", text: `${fmtNum(r.observations.length)} observation${r.observations.length === 1 ? "" : "s"}` }), h("div", { class: "spacer" }), h("span", { class: "faint", text: `${fmtDate(r.window_start)} → ${fmtDate(r.window_end)}` })),
      h("p", { class: "review-summary", text: r.summary }),
      r.observations.length
        ? h(
            "ul",
            { class: "observations", "aria-label": "Observations" },
            r.observations.map((o) =>
              h(
                "li",
                { class: `observation sev-${o.severity}` },
                h("h3", null, sevChip(o.severity), h("span", { text: o.title })),
                h("p", { text: o.explanation }),
                o.excerpts.map((x) => h("div", { class: "excerpt", text: x })),
                o.attack_techniques.length ? h("div", { class: "row", style: "flex-wrap:wrap;gap:6px;margin-top:8px" }, o.attack_techniques.map((t) => h("span", { class: "tag", text: t }))) : null,
              ),
            ),
          )
        : null,
      r.suggested_queries.length
        ? h(
            "div",
            null,
            h("div", { class: "stat-label", text: "Dig further" }),
            h(
              "div",
              { class: "queries" },
              r.suggested_queries.map((q) => h("div", { class: "query-row" }, h("code", { text: q }), onQuery ? h("button", { class: "btn small", type: "button", onclick: () => onQuery(q), "aria-label": `Review logs matching ${q}` }, icon("play"), "Review") : null)),
            ),
          )
        : null,
      h("div", { class: "triage-foot" }, `${fmtNum(r.matched)} lines matched · ${fmtNum(r.read)} read · ${fmtNum(r.patterns_sent)} of ${fmtNum(r.patterns)} patterns sent · ${providerLabel(r.provider)} · ${r.model} · effort ${r.effort}${tokens} · ${fmtRel(r.created_at)}`),
    );
  }

  async function pageReview() {
    loading("review", "Log review");
    const [data, status, sched] = await Promise.all([api("GET", "/api/ai/reviews?limit=20"), api("GET", "/api/status"), api("GET", "/api/ai/schedules")]);
    state.status = status;
    const ready = aiReady();
    const query = h("input", { id: "review-query", class: "mono", value: REVIEW_PRESETS[0][1], autocomplete: "off", spellcheck: "false", required: true });
    const windowSel = h("select", { id: "review-window" }, REVIEW_WINDOWS.map(([v, t]) => h("option", { value: v, text: t })));
    windowSel.value = "1h";
    const linesSel = h("select", { id: "review-lines" }, [200, 500, 1000].map((n) => h("option", { value: n, text: `${n} lines` })));
    linesSel.value = "500";
    const run = h("button", { class: "btn primary", type: "submit", disabled: !ready }, icon("sparkle"), "Review with AI");
    const result = h("div", { "aria-live": "polite" });
    const past = h("div", { class: "stack", style: "gap:10px" });

    const drawPast = (reviews) => {
      clear(past);
      if (!reviews.length) {
        past.append(emptyState("brain", "No review yet", ready ? "Pick logs above and ask for a review." : "Enable AI in Settings first."));
        return;
      }
      reviews.forEach((r) =>
        past.append(
          h(
            "details",
            { class: "past" },
            h("summary", null, assessmentBadge(r.assessment), r.schedule ? h("span", { class: "tag", title: "Scheduled review", text: r.schedule }) : null, h("span", { class: "q", text: r.query }), h("span", { class: "faint", text: `${fmtNum(r.observations.length)} obs. · ${fmtRel(r.created_at)}` })),
            reviewView(r, (q) => submit(q)),
          ),
        ),
      );
    };
    const reviews = data.reviews || [];
    drawPast(reviews);

    const submit = async (q) => {
      if (q !== undefined) {
        query.value = q;
        query.scrollIntoView({ behavior: "smooth", block: "center" });
      }
      if (!query.value.trim()) {
        query.focus();
        return;
      }
      await withBusy(run, async () => {
        clear(result);
        result.append(h("div", { class: "card triage-card thinking", "aria-busy": "true" }, h("span", { class: "sr-only", text: "Review in progress" }), h("div", { class: "skeleton", style: "height:14px;width:45%" }), h("div", { class: "skeleton", style: "height:12px;width:92%" }), h("div", { class: "skeleton", style: "height:12px;width:80%" }), h("div", { class: "faint", text: "Reading the logs, grouping them, asking the model… this can take a minute." })));
        try {
          const r = await api("POST", "/api/ai/reviews", { query: query.value.trim(), window: windowSel.value, max_docs: Number(linesSel.value) });
          clear(result);
          result.append(h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", null, icon("brain"), "Review"), h("div", { class: "spacer" }), h("span", { class: "faint mono", text: r.review.query })), reviewView(r.review, (q2) => submit(q2)), h("div", { class: "faint triage-note", text: "Advisory only: written by a language model from log data that attackers can influence. Check before acting." })));
          reviews.unshift(r.review);
          drawPast(reviews);
          refreshStatus();
        } catch (err) {
          clear(result);
          result.append(h("div", { class: "test-result bad", role: "alert" }, icon("alert"), h("div", { text: err.message })));
        }
      });
    };

    const form = h(
      "form",
      { class: "card", onsubmit: (e) => { e.preventDefault(); submit(); }, "aria-labelledby": "review-form-title" },
      h("h2", { id: "review-form-title" }, icon("search"), "Logs to review"),
      h("p", { class: "hint", text: "The engine reads up to the chosen number of lines, groups lines that only differ by their numbers into patterns, and sends the most frequent and the rarest patterns to the model. Nothing is created or changed: the review is advisory." }),
      h(
        "div",
        { class: "review-form" },
        h("label", { class: "field wide", for: "review-query" }, h("span", { text: "Query" }), query),
        h("label", { class: "field", for: "review-window" }, h("span", { text: "Period" }), windowSel),
        h("label", { class: "field", for: "review-lines" }, h("span", { text: "Lines read, at most" }), linesSel),
        run,
      ),
      h("div", { class: "presets" }, chipGroup("Query presets", REVIEW_PRESETS.map(([label, q]) => [q, label]), query.value, (q) => { query.value = q; })),
    );

    mount(
      shell("review", "Log review", "Ask the model what stands out in recent logs", refreshButton(pageReview), [
        ready
          ? null
          : h("div", { class: "banner bad" }, icon("brain"), h("div", null, h("b", { text: "AI is not enabled" }), h("span", { class: "muted", text: " Choose a provider, a model and a key in Settings › AI analysis, with “Send sample log lines” on." })), h("div", { style: "flex:1" }), h("a", { class: "btn", href: "#/settings" }, icon("settings"), "Settings")),
        form,
        result,
        scheduledReviews(sched, ready),
        h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", null, icon("history"), "Previous reviews")), past),
      ]),
    );
  }

  const SCHEDULE_PERIODS = [
    ["1h", "Every hour"],
    ["6h", "Every 6 hours"],
    ["12h", "Every 12 hours"],
    ["1d", "Every day"],
    ["7d", "Every week"],
  ];

  function periodLabel(every) {
    const known = SCHEDULE_PERIODS.find(([v]) => v === every);
    return known ? known[1] : `Every ${every}`;
  }

  // Scheduled log reviews: list, add, delete.
  function scheduledReviews(data, ready) {
    const body = h("tbody");
    const caption = h("caption");
    const note = h("div", { "aria-live": "polite" });
    const draw = (view) => {
      clear(body);
      clear(note);
      const list = view.schedules || [];
      caption.textContent = list.length ? `${list.length} scheduled ${list.length > 1 ? "reviews" : "review"}` : "No scheduled review";
      if (list.length && !view.running) note.append(h("div", { class: "banner bad" }, icon("alert"), h("span", { text: "AI is not ready: scheduled reviews wait until it is enabled with a valid key." })));
      if (!list.length) {
        body.append(h("tr", null, h("td", { colspan: 6 }, emptyState("clock", "Nothing scheduled", "Add a review below: it runs on its own and reads the logs of the last period each time."))));
        return;
      }
      for (const sc of list) {
        const last = sc.last;
        let lastCell;
        if (!last) lastCell = h("span", { class: "faint", text: "Not run yet" });
        else
          lastCell = h(
            "div",
            null,
            h("span", { class: `outcome ${last.outcome}`, text: last.outcome === "ok" ? "Success" : "Error" }),
            h("div", { class: "faint" }, h("time", { datetime: new Date(last.last_run * 1000).toISOString(), text: fmtRel(last.last_run), title: fmtDate(last.last_run) })),
            last.error ? h("div", { class: "err", text: last.error }) : null,
          );
        const next = sc.next_run && sc.next_run * 1000 > Date.now() ? fmtRel(sc.next_run) : "within a minute";
        const del = h("button", { type: "button", class: "btn ghost small", "aria-label": `Delete scheduled review ${sc.name}` }, icon("trash"));
        del.onclick = () => {
          if (!confirm(`Delete the scheduled review ${sc.name}? Past reviews are kept.`)) return;
          withBusy(del, async () => {
            try {
              draw(await api("DELETE", `/api/ai/schedules/${encodeURIComponent(sc.name)}`));
              toast(`Scheduled review ${sc.name} deleted`);
            } catch (err) {
              toast(err.message, "bad");
            }
          });
        };
        body.append(
          h(
            "tr",
            null,
            h("td", { class: "mono", text: sc.name }),
            h("td", { class: "subject" }, h("span", { class: "mono", text: sc.query })),
            h("td", null, h("div", { text: periodLabel(sc.every) }), h("div", { class: "faint", text: `${fmtNum(sc.max_docs)} lines at most` })),
            h("td", null, lastCell),
            h("td", { text: view.running ? next : "—" }),
            h("td", { class: "num" }, del),
          ),
        );
      }
    };
    draw(data);

    const name = h("input", { id: "schedule-name", class: "mono", autocomplete: "off", spellcheck: "false", required: true, pattern: "[a-z0-9][a-z0-9_\\-]{0,39}", maxlength: 40, placeholder: "daily-security", "aria-describedby": "schedule-name-help" });
    const query = h("input", { id: "schedule-query", class: "mono", value: REVIEW_PRESETS[0][1], autocomplete: "off", spellcheck: "false", required: true });
    const every = h("select", { id: "schedule-every" }, SCHEDULE_PERIODS.map(([v, t]) => h("option", { value: v, text: t })));
    every.value = "1d";
    const lines = h("select", { id: "schedule-lines" }, [200, 500, 1000].map((n) => h("option", { value: n, text: `${n} lines` })));
    lines.value = "500";
    const add = h("button", { class: "btn", type: "submit", disabled: !ready }, icon("clock"), "Schedule");
    const form = h(
      "form",
      {
        class: "schedule-form",
        "aria-label": "New scheduled review",
        onsubmit: (e) => {
          e.preventDefault();
          if (!form.reportValidity()) return;
          withBusy(add, async () => {
            try {
              draw(await api("POST", "/api/ai/schedules", { name: name.value.trim(), query: query.value.trim(), every: every.value, max_docs: Number(lines.value) }));
              toast(`Scheduled review ${name.value.trim()} added`);
              name.value = "";
            } catch (err) {
              toast(err.message, "bad");
            }
          });
        },
      },
      h("label", { class: "field", for: "schedule-name" }, h("span", { text: "Name" }), name),
      h("label", { class: "field wide", for: "schedule-query" }, h("span", { text: "Query" }), query),
      h("label", { class: "field", for: "schedule-every" }, h("span", { text: "Runs" }), every),
      h("label", { class: "field", for: "schedule-lines" }, h("span", { text: "Lines read, at most" }), lines),
      add,
    );
    return h(
      "div",
      { class: "card" },
      h("div", { class: "card-head" }, h("h2", null, icon("clock"), "Scheduled reviews")),
      h("p", { class: "hint", id: "schedule-name-help", text: "Each run reads the logs of the last period and counts against the hourly AI budget, like any other call. After a failure, the run is tried again 15 minutes later. Names use lowercase letters, digits, - and _." }),
      note,
      h("div", { class: "table-wrap", tabindex: 0, role: "region", "aria-label": "Scheduled reviews" }, h("table", { class: "data" }, caption, h("thead", null, h("tr", null, ["Name", "Query", "Period", "Last run", "Next run"].map((c) => h("th", { scope: "col", text: c })), h("th", { scope: "col", class: "num" }, h("span", { class: "sr-only", text: "Actions" })))), body)),
      form,
    );
  }

  // ----------------------------------------------------------------- AI history

  const PURPOSES = {
    triage: { label: "Finding triage", icon: "alert" },
    log_review: { label: "Log review", icon: "search" },
    model_list: { label: "Key test", icon: "key" },
  };
  const OUTCOMES = { ok: "Success", error: "Error", skipped: "Skipped (budget)" };
  const TRIGGERS = { auto: "automatic", manual: "manual", scheduled: "scheduled" };

  function fmtDuration(ms) {
    if (ms < 1000) return `${ms} ms`;
    return `${nf.format(ms / 1000)} s`;
  }

  async function pageAiHistory() {
    loading("ai", "AI history");
    const data = await api("GET", "/api/ai/calls?days=30&limit=1000");
    const calls = data.calls || [];
    let purpose = "all";
    let outcome = "all";
    const body = h("tbody");
    const caption = h("caption");
    const draw = () => {
      clear(body);
      const shown = calls.filter((c) => (purpose === "all" || c.purpose === purpose) && (outcome === "all" || c.outcome === outcome));
      caption.textContent = `${shown.length} of ${calls.length} calls, most recent first`;
      if (!shown.length) {
        body.append(h("tr", null, h("td", { colspan: 8 }, emptyState("history", "No call", calls.length ? "Try another filter." : "AI calls appear here: triages, log reviews and key tests."))));
        return;
      }
      for (const c of shown.slice(0, 1000)) {
        const p = PURPOSES[c.purpose] || { label: c.purpose, icon: "info" };
        let subject;
        if (c.purpose === "triage" && c.subject) subject = h("a", { href: `#/findings/${encodeURIComponent(c.subject)}`, text: c.label || c.subject });
        else if (c.purpose === "log_review") subject = h("span", { class: "mono", text: c.label || "—" });
        else subject = h("span", { class: "faint", text: "Model list" });
        body.append(
          h(
            "tr",
            null,
            h("td", { style: "white-space:nowrap" }, h("time", { datetime: new Date(c.started_at * 1000).toISOString(), text: fmtDate(c.started_at), title: fmtRel(c.started_at) })),
            h("td", null, h("span", { class: "purpose" }, icon(p.icon), p.label), h("div", { class: "faint", text: TRIGGERS[c.trigger] || c.trigger })),
            h("td", { class: "subject" }, subject),
            h("td", null, h("div", { text: providerLabel(c.provider) }), c.model ? h("div", { class: "faint mono", text: `${c.model}${c.effort ? ` · ${c.effort}` : ""}` }) : null),
            h("td", null, h("span", { class: `outcome ${c.outcome}`, text: OUTCOMES[c.outcome] || c.outcome }), c.error ? h("div", { class: "err", text: c.error }) : null),
            h("td", { class: "num", text: fmtDuration(c.duration_ms) }),
            h("td", { class: "num", text: c.input_tokens === null ? "—" : fmtNum(c.input_tokens) }),
            h("td", { class: "num", text: c.output_tokens === null ? "—" : fmtNum(c.output_tokens) }),
          ),
        );
      }
    };
    const filters = h(
      "div",
      { class: "toolbar" },
      chipGroup("Filter by purpose", [["all", "All"], ...Object.entries(PURPOSES).map(([k, v]) => [k, v.label])], purpose, (v) => { purpose = v; draw(); }),
      chipGroup("Filter by outcome", [["all", "Any outcome"], ...Object.entries(OUTCOMES)], outcome, (v) => { outcome = v; draw(); }),
    );
    draw();
    const t = data.totals;
    const hour = data.last_hour;
    const budget = data.max_per_hour;
    const used = hour.calls - hour.skipped;
    const bar = h("i");
    const budgetKpi = h(
      "div",
      { class: "card kpi" },
      h("div", { class: "kpi-label", text: "Last hour" }),
      h("div", { class: "kpi-value", text: budget ? `${fmtNum(used)} / ${fmtNum(budget)}` : fmtNum(used) }),
      h("div", { class: "kpi-foot", text: budget ? "calls used of the hourly budget" : "calls (AI not configured)" }),
      budget ? h("div", { class: `budget ${used >= budget ? "full" : ""}`, role: "progressbar", "aria-label": "Hourly budget used", "aria-valuemin": 0, "aria-valuemax": budget, "aria-valuenow": Math.min(used, budget) }, bar) : null,
    );
    bar.style.width = `${budget ? Math.min(100, (used / budget) * 100) : 0}%`;
    mount(
      shell("ai", "AI history", "Every call to the AI provider over the last 30 days", refreshButton(pageAiHistory), [
        h(
          "div",
          { class: "kpis" },
          kpi("Calls · 30 d", fmtNum(t.calls), `${fmtNum(t.errors)} errors · ${fmtNum(t.skipped)} skipped`, null, true),
          kpi("Input tokens", fmtNum(t.input_tokens), "sent to the provider", null),
          kpi("Output tokens", fmtNum(t.output_tokens), "generated, reasoning included", null),
          budgetKpi,
        ),
        h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", null, icon("history"), "Calls")), filters, h("div", { class: "table-wrap", tabindex: 0, role: "region", "aria-label": "AI calls" }, h("table", { class: "data" }, caption, h("thead", null, h("tr", null, ["When", "Purpose", "About", "Model", "Outcome", "Duration", "Tokens in", "Tokens out"].map((c, i) => h("th", { scope: "col", class: i >= 5 ? "num" : "", text: c })))), body))),
        h("p", { class: "faint", text: "The journal keeps what each call was about and how it went, never the prompt or the answer. It follows the storage retention." }),
      ]),
    );
  }

  // ---------------------------------------------------------------- AI settings

  function aiSettings(cfg) {
    const a = cfg.ai;
    let provider = a.provider;
    const enabled = h("input", { type: "checkbox", checked: a.enabled });
    const model = h("input", { type: "text", class: "mono", value: a.model, list: "ai-models", autocomplete: "off", spellcheck: "false", "aria-label": "Model" });
    const models = h("datalist", { id: "ai-models" });
    const keyState = h("span");
    const key = h("input", { type: "password", autocomplete: "new-password", class: "mono", "aria-label": "AI provider API key" });
    const baseUrl = fieldInput("ai_base_url", a.base_url || "", { mono: true });
    const out = h("div");
    let effort = a.effort;
    const effortChips = h(
      "div",
      { class: "chips", role: "radiogroup", "aria-label": "Effort" },
      EFFORTS.map(([value, label]) =>
        h("button", {
          type: "button",
          class: `chip ${value === effort ? "on" : ""}`,
          role: "radio",
          "aria-checked": String(value === effort),
          text: label,
          onclick: (e) => {
            effort = value;
            effortChips.querySelectorAll(".chip").forEach((c) => {
              c.classList.remove("on");
              c.setAttribute("aria-checked", "false");
            });
            e.currentTarget.classList.add("on");
            e.currentTarget.setAttribute("aria-checked", "true");
          },
        }),
      ),
    );
    const auto = h("input", { type: "checkbox", checked: a.auto_triage });
    const minSev = select("ai_min", a.min_severity, SEVERITIES.slice().reverse(), "Minimum severity analysed automatically");
    const evidence = h("input", { type: "checkbox", checked: a.include_evidence });
    const perHour = h("input", { type: "number", value: a.max_per_hour, min: 1, max: 1000, "aria-label": "Calls per hour" });
    const timeout = fieldInput("ai_timeout", a.timeout, { mono: true });
    const vendor = h("b");
    const notice = h("span");

    const drawProvider = () => {
      const p = PROVIDERS[provider];
      const stored = cfg.ai_keys && cfg.ai_keys[provider];
      clear(keyState);
      keyState.className = `secret-state ${stored || cfg.ai_key_from_env ? "" : "none"}`;
      keyState.append(icon(stored || cfg.ai_key_from_env ? "check" : "alert"), cfg.ai_key_from_env ? "Provided by the environment" : stored ? "Stored" : "No key yet");
      key.placeholder = stored ? "•••••••• (leave empty to keep)" : p.key;
      baseUrl.placeholder = { anthropic: "https://api.anthropic.com", openai: "https://api.openai.com", mistral: "https://api.mistral.ai" }[provider];
      vendor.textContent = p.vendor;
      clear(notice);
      notice.append("Findings — rule, counts, group", evidence.checked ? " and sample log lines" : "", " — are sent to ", vendor, evidence.checked ? ", and log reviews send a digest of the logs you choose" : "; log review stays off without sample lines", ". Make sure your data policy allows it.");
      clear(models);
      clear(out);
    };
    evidence.addEventListener("change", drawProvider);

    const providerSeg = h(
      "div",
      { class: "segmented three", role: "radiogroup", "aria-label": "Provider" },
      Object.entries(PROVIDERS).map(([id, p]) =>
        h(
          "button",
          {
            type: "button",
            class: `segment provider-${id} ${id === provider ? "on" : ""}`,
            role: "radio",
            "aria-checked": String(id === provider),
            onclick: (e) => {
              const previous = PROVIDERS[provider];
              provider = id;
              providerSeg.querySelectorAll(".segment").forEach((b) => {
                b.classList.remove("on");
                b.setAttribute("aria-checked", "false");
              });
              e.currentTarget.classList.add("on");
              e.currentTarget.setAttribute("aria-checked", "true");
              if (!model.value.trim() || model.value.trim() === previous.model || id !== a.provider) model.value = id === a.provider ? a.model : PROVIDERS[id].model;
              key.value = "";
              drawProvider();
            },
          },
          h("b", null, h("span", { class: `provider-mark ${id}` }), p.label),
          h("span", { text: p.vendor }),
        ),
      ),
    );

    const load = h("button", { class: "btn", type: "button" }, icon("refresh"), "Test key and load models");
    load.addEventListener("click", () =>
      withBusy(load, async () => {
        clear(out);
        clear(models);
        try {
          const r = await api("POST", "/api/ai/models", { provider, base_url: baseUrl.value.trim() || null, api_key: key.value.trim() || null });
          if (r.ok) {
            r.models.forEach((m) => models.append(h("option", { value: m.id, text: m.label })));
            if (!model.value.trim() && r.models.length) model.value = r.models[r.models.length - 1].id;
          }
          out.append(h("div", { class: `test-result ${r.ok ? "ok" : "bad"}` }, icon(r.ok ? "check" : "alert"), h("div", null, h("b", { text: r.ok ? "Key accepted" : "Request failed" }), h("div", { text: r.ok ? `${r.models.length} models: pick one in the Model field` : r.message })), h("div", { style: "flex:1" }), h("span", { class: "faint", text: `${r.latency_ms} ms` })));
        } catch (err) {
          out.append(h("div", { class: "test-result bad" }, icon("alert"), h("div", { text: err.message })));
        }
      }),
    );

    drawProvider();
    const node = h(
      "div",
      { class: "card ai-card" },
      h("div", { class: "row", style: "justify-content:space-between;gap:16px;flex-wrap:wrap" }, h("h2", null, icon("brain"), "AI analysis", h("span", { class: "badge-new", text: "beta" })), h("label", { class: "switch" }, enabled, h("span", { class: "track" }), "Enabled")),
      h("p", { class: "hint", text: "A language model triages new findings (verdict, confidence, analysis, next steps) and reviews logs on demand (Log review). Detection stays rule-based: the model never creates, hides or changes a finding. Every call is listed in AI history." }),
      providerSeg,
      h(
        "div",
        { class: "form-grid", style: "margin-top:16px" },
        h("label", { class: "field" }, h("span", { class: "row", style: "justify-content:space-between" }, "API key", keyState), key),
        h("label", { class: "field" }, h("span", null, "Model"), model, models, h("span", { class: "help", text: "Type an id, or load the list from the provider" })),
        h("div", { class: "field" }, h("span", null, "Reasoning effort"), effortChips, h("span", { class: "help", text: "Higher: deeper analysis, slower, costlier. Provider default works with every model." })),
        field("Endpoint", baseUrl, "Leave empty for the public API; set a proxy or regional gateway"),
      ),
      h("div", { class: "row", style: "margin-top:14px" }, load),
      out,
      h("div", { class: "ai-options" }, h("label", { class: "switch" }, auto, h("span", { class: "track" }), "Analyse new findings automatically"), h("div", { class: "row" }, h("span", { class: "faint", text: "from" }), h("div", { style: "width:150px" }, minSev)), h("label", { class: "switch" }, evidence, h("span", { class: "track" }), "Send sample log lines")),
      h("div", { class: "form-grid-3", style: "margin-top:14px" }, field("Calls per hour", perHour, "Budget, automatic and manual"), field("Timeout", timeout)),
      h("div", { class: "banner ai-notice" }, icon("shield"), notice),
    );
    return {
      node,
      read: () => ({
        enabled: enabled.checked,
        provider,
        model: model.value.trim(),
        effort,
        base_url: baseUrl.value.trim() || null,
        auto_triage: auto.checked,
        min_severity: minSev.value,
        include_evidence: evidence.checked,
        max_per_hour: Number(perHour.value),
        timeout: timeout.value.trim(),
      }),
      key: () => key.value.trim(),
      clearKey: () => {
        key.value = "";
      },
    };
  }

  // ----------------------------------------------------------------------- boot

  function fail(err) {
    toast(err && err.message ? err.message : String(err), "bad");
  }

  async function render() {
    if (!state.token) return renderLogin();
    const { page, arg } = route();
    try {
      if (page === "rules" && arg) await pageRuleEditor(arg);
      else if (page === "rules") await pageRules();
      else if (page === "findings") await pageFindings(arg);
      else if (page === "review") await pageReview();
      else if (page === "ai") await pageAiHistory();
      else if (page === "settings") await pageSettings();
      else await pageOverview();
    } catch (err) {
      if (state.token) fail(err);
    }
  }

  async function boot() {
    await refreshStatus();
    const e = state.status && state.status.engine;
    if (e && e.state === "unconfigured" && !location.hash) location.hash = "#/settings";
    clearInterval(state.statusTimer);
    state.statusTimer = setInterval(refreshStatus, 15000);
    render();
  }

  window.addEventListener("hashchange", () => {
    state.navigated = true;
    render();
  });
  if (state.token) boot();
  else renderLogin();
})();
