const SESSION_TOKEN_KEY = "agy_proxy_token";
const CSRF_HEADER = "X-Agy-Proxy-Csrf";

const state = {
  token: null,
  overview: null,
  accounts: [],
  searchQuery: "",
  statusFilter: "all",
  expandedModelRows: new Set(),
  revealedEmailAccountIds: new Set(),
  draggedAccountId: null,
  sseAbort: null,
  sseReconnectTimer: null,
  sseAttempt: 0,
  refreshDebounceTimer: null,
  activeLoginFlow: null,
  activeLoginPollTimer: null,
  activeTestAbort: null,
  activeTestTimer: null,
  activeProxyTestAbort: null,
  settingsExternalUpdateBanner: null,
  isSavingSettings: false,
  sessionsCache: null,
  failoversCache: null,
  openDrawerMode: null, // "sessions" | "settings" | null
};

const dom = {
  toastContainer: document.getElementById("toast-container"),
  authGate: document.getElementById("auth-gate"),
  authForm: document.getElementById("auth-form"),
  authTokenInput: document.getElementById("auth-token-input"),
  toggleTokenVisibility: document.getElementById("toggle-token-visibility"),
  authError: document.getElementById("auth-error"),
  appShell: document.getElementById("app-shell"),
  sseStatusBadge: document.getElementById("sse-status-badge"),
  proxyStatusPill: document.getElementById("proxy-status-pill"),
  agyBinaryMeta: document.getElementById("agy-binary-meta"),
  upgradeBanner: document.getElementById("upgrade-banner"),
  overviewCounters: document.getElementById("overview-counters"),
  overviewGroups: document.getElementById("overview-groups"),
  accountSearch: document.getElementById("account-search"),
  accountMatchCount: document.getElementById("account-match-count"),
  statusFilterChips: document.getElementById("status-filter-chips"),
  accountsTbody: document.getElementById("accounts-tbody"),
  accountsEmpty: document.getElementById("accounts-empty"),
  btnRefreshAll: document.getElementById("btn-refresh-all"),
  btnRepairLinks: document.getElementById("btn-repair-links"),
  btnAddAccount: document.getElementById("btn-add-account"),
  btnOpenDoctor: document.getElementById("btn-open-doctor"),
  btnOpenSessions: document.getElementById("btn-open-sessions"),
  btnOpenOverrides: document.getElementById("btn-open-overrides"),
  btnOpenSettings: document.getElementById("btn-open-settings"),
  btnLockSession: document.getElementById("btn-lock-session"),
  modalBackdrop: document.getElementById("modal-backdrop"),
  modalDialog: document.getElementById("modal-dialog"),
  modalTitle: document.getElementById("modal-title"),
  modalBody: document.getElementById("modal-body"),
  modalFooter: document.getElementById("modal-footer"),
  modalCloseBtn: document.getElementById("modal-close-btn"),
};

/**
 * Safe DOM element builder. Never interpolates untrusted HTML strings.
 */
function h(tag, props = null, ...children) {
  const el = document.createElement(tag);
  if (props) {
    for (const [key, val] of Object.entries(props)) {
      if (val === undefined || val === null || val === false) continue;
      if (key === "className") {
        el.className = String(val);
      } else if (key === "textContent") {
        el.textContent = String(val);
      } else if (key === "dataset" && typeof val === "object") {
        for (const [dk, dv] of Object.entries(val)) {
          if (dv !== undefined && dv !== null) {
            el.dataset[dk] = String(dv);
          }
        }
      } else if (key.startsWith("on") && typeof val === "function") {
        el.addEventListener(key.slice(2).toLowerCase(), val);
      } else if (key === "checked" || key === "disabled" || key === "required" || key === "readOnly") {
        el[key] = Boolean(val);
      } else if (key === "value") {
        el.value = String(val);
      } else {
        el.setAttribute(key, val === true ? "" : String(val));
      }
    }
  }
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) continue;
    if (child instanceof Node) {
      el.appendChild(child);
    } else {
      el.appendChild(document.createTextNode(String(child)));
    }
  }
  return el;
}

function showToast(message, variant = "info") {
  const cls =
    variant === "ok"
      ? "toast toast-ok"
      : variant === "danger"
        ? "toast toast-danger"
        : "toast";
  const toast = h("div", { className: cls, textContent: message });
  dom.toastContainer.appendChild(toast);
  window.setTimeout(() => {
    toast.remove();
  }, 4500);
}

function extractTokenFromHashAndScrub() {
  const hash = window.location.hash || "";
  if (!hash || hash.length <= 1) return null;
  const raw = hash.startsWith("#") ? hash.slice(1) : hash;
  const params = new URLSearchParams(raw);
  const token = params.get("token");
  // Always scrub fragment from address bar/history immediately when token is present.
  if (token) {
    window.history.replaceState(
      null,
      "",
      `${window.location.pathname}${window.location.search}`,
    );
    return token.trim() || null;
  }
  return null;
}

function saveToken(token) {
  state.token = token;
  try {
    if (token) {
      window.sessionStorage.setItem(SESSION_TOKEN_KEY, token);
    } else {
      window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
    }
  } catch {
    // Ignore restricted sessionStorage environments.
  }
}

function loadStoredToken() {
  const fromHash = extractTokenFromHashAndScrub();
  if (fromHash) {
    saveToken(fromHash);
    return fromHash;
  }
  try {
    return window.sessionStorage.getItem(SESSION_TOKEN_KEY) || null;
  } catch {
    return null;
  }
}

function enterLockedState(errorMessage = null) {
  stopSse();
  stopLoginPolling();
  closeModal();
  saveToken(null);
  state.revealedEmailAccountIds.clear();
  dom.appShell.classList.add("hidden");
  dom.authGate.classList.remove("hidden");
  dom.authTokenInput.value = "";
  if (errorMessage) {
    dom.authError.textContent = errorMessage;
    dom.authError.classList.remove("hidden");
  } else {
    dom.authError.classList.add("hidden");
  }
  dom.authTokenInput.focus();
}

function enterAuthenticatedState() {
  dom.authGate.classList.add("hidden");
  dom.authError.classList.add("hidden");
  dom.appShell.classList.remove("hidden");
}

class ApiClientError extends Error {
  constructor(status, code, message, extra = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

async function apiFetch(path, options = {}) {
  if (!state.token) {
    enterLockedState("Access token is required.");
    throw new ApiClientError(401, "unauthorized", "missing bearer token");
  }

  const method = (options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers || {});
  headers.set("Authorization", `Bearer ${state.token}`);

  let body = options.body;
  if (method !== "GET" && method !== "HEAD") {
    headers.set(CSRF_HEADER, state.token);
    if (body !== undefined && body !== null && typeof body !== "string") {
      body = JSON.stringify(body);
    }
    if (typeof body === "string" && body.length > 0 && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
  }

  const resp = await fetch(path, {
    method,
    headers,
    body,
    signal: options.signal,
  });

  if (resp.status === 401) {
    enterLockedState("Invalid or expired daemon access token.");
    throw new ApiClientError(401, "unauthorized", "invalid bearer token");
  }

  const text = await resp.text();
  let parsed = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  if (!resp.ok) {
    const errObj = parsed && parsed.error ? parsed.error : {};
    throw new ApiClientError(
      resp.status,
      errObj.code || "http_error",
      errObj.message || `Request failed (${resp.status})`,
      errObj,
    );
  }

  return parsed;
}

function setSseBadge(status) {
  const el = dom.sseStatusBadge;
  el.className = "badge";
  if (status === "live") {
    el.classList.add("badge-ok");
    el.textContent = "Live SSE";
  } else if (status === "reconnecting") {
    el.classList.add("badge-warn");
    el.textContent = "Reconnecting";
  } else {
    el.classList.add("badge-neutral");
    el.textContent = "Disconnected";
  }
}

function stopSse() {
  if (state.sseReconnectTimer) {
    window.clearTimeout(state.sseReconnectTimer);
    state.sseReconnectTimer = null;
  }
  if (state.sseAbort) {
    state.sseAbort.abort();
    state.sseAbort = null;
  }
  setSseBadge("offline");
}

function scheduleSseReconnect() {
  if (!state.token) return;
  if (state.sseReconnectTimer) return;
  setSseBadge("reconnecting");
  const delay = Math.min(1000 * 2 ** state.sseAttempt, 30000);
  state.sseAttempt = Math.min(state.sseAttempt + 1, 5);
  state.sseReconnectTimer = window.setTimeout(() => {
    state.sseReconnectTimer = null;
    startSse();
  }, delay);
}

async function startSse() {
  if (!state.token) return;
  if (state.sseAbort) {
    state.sseAbort.abort();
  }
  const abortController = new AbortController();
  state.sseAbort = abortController;

  try {
    const resp = await fetch("/api/events", {
      method: "GET",
      headers: {
        Authorization: `Bearer ${state.token}`,
        Accept: "text/event-stream",
      },
      signal: abortController.signal,
    });

    if (resp.status === 401) {
      enterLockedState("Invalid or expired daemon access token.");
      return;
    }
    if (!resp.ok || !resp.body) {
      throw new Error(`SSE stream returned HTTP ${resp.status}`);
    }

    state.sseAttempt = 0;
    setSseBadge("live");

    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    let currentEvent = "message";
    let dataLines = [];

    const dispatchBlock = () => {
      if (dataLines.length > 0) {
        const rawData = dataLines.join("\n");
        handleSseEvent(currentEvent, rawData);
      }
      currentEvent = "message";
      dataLines = [];
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      let newlineIdx;
      while ((newlineIdx = buffer.indexOf("\n")) >= 0) {
        let line = buffer.slice(0, newlineIdx);
        buffer = buffer.slice(newlineIdx + 1);
        if (line.endsWith("\r")) {
          line = line.slice(0, -1);
        }
        if (line === "") {
          dispatchBlock();
        } else if (line.startsWith(":")) {
          // Keepalive comment; ignore.
        } else if (line.startsWith("event:")) {
          currentEvent = line.slice(6).trim() || "message";
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trimStart());
        }
      }
    }
  } catch (err) {
    if (abortController.signal.aborted) {
      return;
    }
    console.warn("SSE stream interrupted:", err);
  }

  if (!abortController.signal.aborted) {
    scheduleSseReconnect();
  }
}

function handleSseEvent(eventName, rawData) {
  let payload = null;
  try {
    payload = JSON.parse(rawData);
  } catch {
    return;
  }
  const kind = payload && payload.event ? payload.event : eventName;
  const data = payload ? payload.data : null;

  if (kind === "overview_updated" && data) {
    state.overview = data;
    renderOverview();
    return;
  }

  if (kind === "login_flow_updated" && data && state.activeLoginFlow && data.flow_id === state.activeLoginFlow.flow_id) {
    // Authorization URL is never carried in SSE; always pull flow-scoped GET.
    pollLoginFlowOnce(data.flow_id);
  }

  if (kind === "failover_recorded" && data) {
    if (Array.isArray(state.failoversCache)) {
      state.failoversCache = [data, ...state.failoversCache.slice(0, 99)];
      if (state.openDrawerMode === "sessions") {
        renderSessionsAndFailoversBody();
      }
    }
  }

  if (kind === "session_updated" && state.openDrawerMode === "sessions") {
    refreshSessionsAndFailovers();
  }

  if (kind === "settings_updated" && state.openDrawerMode === "settings" && !state.isSavingSettings) {
    if (state.settingsExternalUpdateBanner) {
      state.settingsExternalUpdateBanner.textContent =
        "Settings changed externally while this dialog was open. Unsaved edits were preserved; close and reopen to discard and reload.";
      state.settingsExternalUpdateBanner.classList.remove("hidden");
    }
  }

  schedulePoolRefresh();
}

function schedulePoolRefresh() {
  if (state.refreshDebounceTimer) return;
  state.refreshDebounceTimer = window.setTimeout(async () => {
    state.refreshDebounceTimer = null;
    await refreshPoolData({ silent: true });
  }, 150);
}

async function refreshPoolData({ silent = false } = {}) {
  try {
    const [overview, accounts] = await Promise.all([
      apiFetch("/api/overview"),
      apiFetch("/api/accounts"),
    ]);
    state.overview = overview;
    state.accounts = Array.isArray(accounts) ? accounts : [];
    renderAll();
  } catch (err) {
    if (!silent && err.status !== 401) {
      showToast(err.message || "Failed to load pool state", "danger");
    }
  }
}

function formatWindowKind(windowKind) {
  if (windowKind === "five_hour") return "5h";
  if (windowKind === "weekly") return "weekly";
  if (windowKind && typeof windowKind === "object" && typeof windowKind.other === "string") {
    return windowKind.other;
  }
  return String(windowKind || "");
}

function formatCountdown(isoString) {
  if (!isoString) return "Untouched";
  const targetMs = Date.parse(isoString);
  if (Number.isNaN(targetMs)) return "Unknown";
  const diffSec = Math.floor((targetMs - Date.now()) / 1000);
  if (diffSec <= 0) return "Reset ready";
  const days = Math.floor(diffSec / 86400);
  const hours = Math.floor((diffSec % 86400) / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  const secs = diffSec % 60;
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m ${String(secs).padStart(2, "0")}s`;
  if (mins > 0) return `${mins}m ${String(secs).padStart(2, "0")}s`;
  return `${secs}s`;
}

function formatDateTime(isoString) {
  if (!isoString) return "—";
  const dt = new Date(isoString);
  if (Number.isNaN(dt.getTime())) return String(isoString);
  return dt.toLocaleString();
}

function quotaColorClass(fraction) {
  if (fraction <= 0.1) return "quota-danger";
  if (fraction <= 0.4) return "quota-warn";
  return "quota-ok";
}

function renderProgressBar(fraction) {
  const clamped = Math.max(0, Math.min(1, Number(fraction) || 0));
  const fill = h("div", { className: `quota-fill ${quotaColorClass(clamped)}` });
  fill.style.width = `${Math.round(clamped * 100)}%`;
  return h("div", { className: "quota-bar" }, fill);
}

function countdownSpan(isoString, prefix = "") {
  return h("span", {
    className: "mono muted",
    dataset: isoString ? { countdownIso: isoString, countdownPrefix: prefix } : {},
    textContent: isoString ? `${prefix}${formatCountdown(isoString)}` : `${prefix}Untouched`,
  });
}

function updateLiveCountdowns() {
  const nodes = document.querySelectorAll("[data-countdown-iso]");
  for (const node of nodes) {
    const iso = node.dataset.countdownIso;
    const prefix = node.dataset.countdownPrefix || "";
    node.textContent = `${prefix}${formatCountdown(iso)}`;
  }
}

function renderProxyStatusPill(proxy) {
  const pill = dom.proxyStatusPill;
  if (!pill) return;
  if (proxy && proxy.enabled && proxy.url) {
    const urlText = String(proxy.url);
    pill.textContent = `Proxy: ON · ${urlText}`;
    pill.title = `Network proxy active: ${urlText} (click to configure)`;
    pill.setAttribute("aria-label", "Network proxy active — open settings");
    pill.classList.remove("hidden");
  } else {
    pill.textContent = "";
    pill.removeAttribute("title");
    pill.classList.add("hidden");
  }
}

function renderOverview() {
  const ov = state.overview;
  if (!ov) return;

  renderProxyStatusPill(ov.proxy);

  // Header metadata & upgrade banner
  const binText = ov.agy_binary ? ov.agy_binary : "Not found";
  const verText = ov.agy_version ? `v${ov.agy_version}` : "unknown version";
  const usageSupport = ov.proactive_usage_supported ? "usage --json supported" : "reactive only (< 1.5.22)";
  dom.agyBinaryMeta.textContent = `agy: ${binText} (${verText}) · ${usageSupport}`;

  if (!ov.agy_binary) {
    dom.upgradeBanner.textContent =
      "No unmodified upstream agy executable was discovered. Configure agy_binary_path in Settings or install agy in PATH.";
    dom.upgradeBanner.classList.remove("hidden");
  } else if (!ov.proactive_usage_supported) {
    dom.upgradeBanner.textContent =
      `Upstream agy (${ov.agy_version || "unknown"}) is older than 1.5.22. Proactive "agy usage --json" polling is unavailable; quota tracking falls back to reactive turn inspection. Upgrade agy to 1.5.22+ for proactive meters.`;
    dom.upgradeBanner.classList.remove("hidden");
  } else {
    dom.upgradeBanner.classList.add("hidden");
  }

  // Counters
  const counters = [
    { label: "Total Accounts", value: ov.total_accounts, cls: "" },
    { label: "Healthy", value: ov.healthy_accounts, cls: "badge-ok" },
    { label: "Cooling Down", value: ov.cooling_down_accounts, cls: "badge-warn" },
    { label: "Needs Auth", value: ov.needs_auth_accounts, cls: "badge-danger" },
    {
      label: "Validation / Sub",
      value: `${ov.validation_required_accounts} / ${ov.subscription_required_accounts}`,
      cls: "badge-danger",
    },
    { label: "Disabled", value: ov.disabled_accounts, cls: "badge-neutral" },
    { label: "Active Sessions", value: ov.active_session_count, cls: "badge-info" },
  ];

  const counterCards = counters.map((item) =>
    h(
      "div",
      { className: "counter-card" },
      h("div", { className: "counter-label", textContent: item.label }),
      h("div", { className: "counter-value", textContent: String(item.value) }),
    ),
  );

  counterCards.push(
    h(
      "div",
      { className: "counter-card" },
      h("div", { className: "counter-label", textContent: "Next Recovery" }),
      h(
        "div",
        { className: "counter-value" },
        ov.next_recovery_at
          ? h("span", {
              dataset: { countdownIso: ov.next_recovery_at },
              textContent: formatCountdown(ov.next_recovery_at),
            })
          : "None",
      ),
      ov.next_recovery_at
        ? h("div", { className: "counter-sub", textContent: formatDateTime(ov.next_recovery_at) })
        : null,
    ),
  );

  dom.overviewCounters.replaceChildren(...counterCards);

  // Group quota summaries
  const groups = Array.isArray(ov.group_summaries) ? ov.group_summaries : [];
  if (groups.length === 0) {
    dom.overviewGroups.replaceChildren(
      h(
        "div",
        { className: "group-card muted" },
        "No quota group snapshots cached yet. Add/authenticate accounts or click Refresh All Quotas.",
      ),
    );
    return;
  }

  const groupCards = groups.map((group) => {
    const pct = Math.round((Number(group.min_remaining_fraction) || 0) * 100);
    const windowRows = (group.windows || []).map((w) => {
      const wPct = Math.round((Number(w.remaining_fraction) || 0) * 100);
      return h(
        "div",
        { className: "quota-item" },
        h(
          "div",
          { className: "quota-head" },
          h("span", { textContent: `${formatWindowKind(w.window)} (${w.bucket_id})` }),
          h(
            "span",
            { className: "row-wrap" },
            h("strong", { textContent: `${wPct}%` }),
            countdownSpan(w.resets_at, " · "),
          ),
        ),
        renderProgressBar(w.remaining_fraction),
      );
    });

    return h(
      "div",
      { className: "group-card" },
      h(
        "div",
        { className: "group-card-head" },
        h("span", { className: "group-card-title", textContent: group.group_name }),
        h("span", {
          className: group.exhausted_accounts > 0 ? "badge badge-warn" : "badge badge-ok",
          textContent: `${pct}% min · ${group.exhausted_accounts}/${group.total_accounts} exhausted`,
        }),
      ),
      ...windowRows,
      group.earliest_reset_at
        ? h(
            "div",
            { className: "acct-sub" },
            "Earliest pool recovery: ",
            countdownSpan(group.earliest_reset_at),
          )
        : null,
    );
  });

  dom.overviewGroups.replaceChildren(...groupCards);
}

function renderStatusChips() {
  const counts = {
    all: state.accounts.length,
    healthy: 0,
    cooling_down: 0,
    needs_auth: 0,
    validation_required: 0,
    subscription_required: 0,
    disabled: 0,
    active_leases: 0,
  };
  for (const acct of state.accounts) {
    if (Object.prototype.hasOwnProperty.call(counts, acct.health)) {
      counts[acct.health] += 1;
    }
    if (acct.active_session_count > 0) {
      counts.active_leases += 1;
    }
  }

  const defs = [
    { id: "all", label: "All" },
    { id: "healthy", label: "Healthy" },
    { id: "cooling_down", label: "Cooling Down" },
    { id: "needs_auth", label: "Needs Auth" },
    { id: "validation_required", label: "Validation Required" },
    { id: "subscription_required", label: "Subscription Required" },
    { id: "disabled", label: "Disabled" },
    { id: "active_leases", label: "Active Leases" },
  ];

  const chips = defs.map((d) =>
    h("button", {
      type: "button",
      className: state.statusFilter === d.id ? "chip active" : "chip",
      textContent: `${d.label} (${counts[d.id]})`,
      onClick: () => {
        state.statusFilter = d.id;
        renderStatusChips();
        renderAccountsTable();
      },
    }),
  );

  dom.statusFilterChips.replaceChildren(...chips);
}

function computeModelExclusivityMap(accounts) {
  const eligibleWithModels = accounts.filter(
    (a) =>
      a.record.enabled &&
      a.record.auth_status &&
      a.record.auth_status.status === "authenticated" &&
      Array.isArray(a.entitled_models) &&
      a.entitled_models.length > 0,
  );
  const denominator = eligibleWithModels.length;
  const counts = new Map();
  for (const acct of eligibleWithModels) {
    const seen = new Set();
    for (const m of acct.entitled_models) {
      if (!seen.has(m.model_id)) {
        seen.add(m.model_id);
        counts.set(m.model_id, (counts.get(m.model_id) || 0) + 1);
      }
    }
  }
  return { denominator, counts };
}

function redactedEmailPlaceholder(value) {
  const str = String(value || "");
  let hash = 2166136261;
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  const letters = "abcdefghijkmnpqrstuvwxyz";
  const digits = "23456789";
  let out = "";
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (/[\s@._\-+]/.test(ch)) {
      out += ch;
      continue;
    }
    hash ^= (i + 1) * 0x9e3779b1;
    hash = Math.imul(hash, 16777619) >>> 0;
    if (/[0-9]/.test(ch)) {
      let pick = digits[hash % digits.length];
      if (pick === ch) pick = digits[(hash + 1) % digits.length];
      out += pick;
    } else {
      let pick = letters[hash % letters.length];
      if (pick === ch.toLowerCase()) pick = letters[(hash + 1) % letters.length];
      out += pick;
    }
  }
  return out;
}

function renderBlurredEmailButton(accountId, email) {
  const revealed = state.revealedEmailAccountIds.has(accountId);
  const btn = h("button", {
    type: "button",
    className: revealed ? "email-redact-btn" : "email-redact-btn is-blurred",
    "aria-pressed": revealed ? "true" : "false",
    "aria-label": revealed ? "Hide email address" : "Reveal email address",
    title: revealed ? "Click to blur email" : "Click to reveal email",
    textContent: revealed ? email : redactedEmailPlaceholder(email),
    onClick: (ev) => {
      if (ev && typeof ev.stopPropagation === "function") ev.stopPropagation();
      const nextRevealed = !state.revealedEmailAccountIds.has(accountId);
      if (nextRevealed) {
        state.revealedEmailAccountIds.add(accountId);
        btn.className = "email-redact-btn";
        btn.setAttribute("aria-pressed", "true");
        btn.setAttribute("aria-label", "Hide email address");
        btn.title = "Click to blur email";
        btn.textContent = email;
      } else {
        state.revealedEmailAccountIds.delete(accountId);
        btn.className = "email-redact-btn is-blurred";
        btn.setAttribute("aria-pressed", "false");
        btn.setAttribute("aria-label", "Reveal email address");
        btn.title = "Click to reveal email";
        const filterAnim =
          typeof btn.getAnimations === "function"
            ? btn.getAnimations().find((a) => a && a.transitionProperty === "filter")
            : null;
        if (filterAnim && filterAnim.finished && typeof filterAnim.finished.then === "function") {
          filterAnim.finished.then(
            () => {
              if (!state.revealedEmailAccountIds.has(accountId)) {
                btn.textContent = redactedEmailPlaceholder(email);
              }
            },
            () => {
              if (!state.revealedEmailAccountIds.has(accountId)) {
                btn.textContent = redactedEmailPlaceholder(email);
              }
            },
          );
        } else {
          btn.textContent = redactedEmailPlaceholder(email);
        }
      }
    },
  });
  return btn;
}

function effectiveAccountTier(rec) {
  const manual = rec.tier ? String(rec.tier).trim() : "";
  if (manual) {
    return { value: manual, isAuto: false };
  }
  const detected = rec.detected_tier ? String(rec.detected_tier).trim() : "";
  if (detected) {
    return { value: detected, isAuto: true };
  }
  return { value: null, isAuto: false };
}

function tierBadgeClass(tierValue) {
  const normalized = String(tierValue || "").toLowerCase();
  if (normalized.includes("ultra")) return "badge-tier-ultra";
  if (normalized.includes("trial")) return "badge-tier-trial";
  if (normalized.includes("pro")) return "badge-tier-pro";
  if (normalized.includes("plus")) return "badge-tier-plus";
  if (normalized.includes("free") || normalized.includes("starter")) return "badge-tier-free";
  return "badge-accent";
}

function getFilteredAccounts() {
  const q = state.searchQuery.trim().toLowerCase();
  return state.accounts.filter((acct) => {
    if (state.statusFilter === "active_leases") {
      if ((acct.active_session_count || 0) === 0) return false;
    } else if (state.statusFilter !== "all" && acct.health !== state.statusFilter) {
      return false;
    }

    if (!q) return true;
    const rec = acct.record;
    const revealedEmail =
      rec.discovered_email && state.revealedEmailAccountIds.has(rec.id)
        ? rec.discovered_email
        : "";
    const hay = [
      rec.id,
      rec.label,
      rec.email_hint || "",
      revealedEmail,
      rec.notes || "",
      rec.tier || "",
      rec.detected_tier || "",
      ...(acct.entitled_models || []).map((m) => `${m.model_id} ${m.display_name}`),
    ]
      .join(" ")
      .toLowerCase();
    return hay.includes(q);
  });
}

function healthBadgeSpec(health) {
  switch (health) {
    case "healthy":
      return { cls: "badge-ok", label: "Healthy" };
    case "cooling_down":
      return { cls: "badge-warn", label: "Cooling Down" };
    case "needs_auth":
      return { cls: "badge-danger", label: "Needs Auth" };
    case "validation_required":
      return { cls: "badge-danger", label: "Validation Required" };
    case "subscription_required":
      return { cls: "badge-danger", label: "Subscription Required" };
    case "disabled":
      return { cls: "badge-neutral", label: "Disabled" };
    default:
      return { cls: "badge-neutral", label: String(health || "unknown") };
  }
}

function isTrustedGoogleContinueUrl(raw) {
  if (typeof raw !== "string" || !raw) return false;
  try {
    const parsed = new URL(raw);
    return (
      parsed.protocol === "https:" &&
      parsed.hostname === "accounts.google.com" &&
      (parsed.pathname === "/signin/continue" || parsed.pathname === "/v3/signin/continue") &&
      parsed.search.length > 1
    );
  } catch {
    return false;
  }
}

function isTrustedGoogleOAuthUrl(raw) {
  if (typeof raw !== "string" || !raw) return false;
  try {
    const parsed = new URL(raw);
    return (
      parsed.protocol === "https:" &&
      parsed.hostname === "accounts.google.com" &&
      (parsed.pathname === "/o/oauth2/auth" || parsed.pathname === "/o/oauth2/v2/auth")
    );
  } catch {
    return false;
  }
}

function formatCooldownScope(scope) {
  if (!scope) return "Unknown";
  if (scope.kind === "global") return "Global (*)";
  if (scope.kind === "group") return `Group: ${scope.value}`;
  if (scope.kind === "model") return `Model: ${scope.value}`;
  return String(scope.kind);
}

async function submitPriorityOrder(orderedIds) {
  try {
    await apiFetch("/api/accounts/priority", {
      method: "PUT",
      body: { ordered_ids: orderedIds },
    });
    showToast("Account priority order updated.", "ok");
    await refreshPoolData({ silent: true });
  } catch (err) {
    showToast(err.message || "Failed to update account priority.", "danger");
  }
}

async function moveAccountToPosition(accountId, oneBasedTarget) {
  const ordered = state.accounts.map((a) => a.record.id);
  const currentIdx = ordered.indexOf(accountId);
  if (currentIdx < 0) return;
  const clampedIdx = Math.max(0, Math.min(ordered.length - 1, oneBasedTarget - 1));
  if (clampedIdx === currentIdx) return;
  ordered.splice(currentIdx, 1);
  ordered.splice(clampedIdx, 0, accountId);
  await submitPriorityOrder(ordered);
}

async function moveAccountBefore(sourceId, targetId) {
  if (!sourceId || !targetId || sourceId === targetId) return;
  const ordered = state.accounts.map((a) => a.record.id);
  const srcIdx = ordered.indexOf(sourceId);
  if (srcIdx < 0) return;
  ordered.splice(srcIdx, 1);
  const dstIdx = ordered.indexOf(targetId);
  if (dstIdx < 0) return;
  ordered.splice(dstIdx, 0, sourceId);
  await submitPriorityOrder(ordered);
}

function renderAccountsTable() {
  const filtered = getFilteredAccounts();
  dom.accountMatchCount.textContent =
    filtered.length === state.accounts.length
      ? `${state.accounts.length} account(s)`
      : `Showing ${filtered.length} of ${state.accounts.length}`;

  if (filtered.length === 0) {
    dom.accountsTbody.replaceChildren();
    dom.accountsEmpty.textContent =
      state.accounts.length === 0
        ? 'No accounts registered yet. Click "+ Add Account" to onboard your first Antigravity subscription.'
        : "No accounts match the active search or status filter.";
    dom.accountsEmpty.classList.remove("hidden");
    return;
  }
  dom.accountsEmpty.classList.add("hidden");

  const { denominator, counts } = computeModelExclusivityMap(state.accounts);

  const rows = filtered.map((acct) => {
    const rec = acct.record;
    const globalIndex = state.accounts.findIndex((a) => a.record.id === rec.id);
    const rankDisplay = globalIndex >= 0 ? globalIndex + 1 : 1;

    // 1. Priority / Rank cell
    const rankInput = h("input", {
      type: "number",
      className: "rank-input",
      min: "1",
      max: String(Math.max(1, state.accounts.length)),
      value: String(rankDisplay),
      title: "Enter priority position (1 = highest) and press Enter",
      onKeydown: (e) => {
        if (e.key === "Enter") {
          const val = Number.parseInt(rankInput.value, 10);
          if (!Number.isNaN(val)) moveAccountToPosition(rec.id, val);
        }
      },
      onChange: () => {
        const val = Number.parseInt(rankInput.value, 10);
        if (!Number.isNaN(val)) moveAccountToPosition(rec.id, val);
      },
    });

    const rankCell = h(
      "td",
      { className: "col-rank" },
      h(
        "div",
        { className: "rank-controls" },
        h("span", { className: "drag-handle", title: "Drag row to reorder", textContent: "⋮⋮" }),
        rankInput,
      ),
      h(
        "div",
        { className: "row-wrap" },
        h("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          textContent: "↑",
          disabled: rankDisplay <= 1,
          title: "Move up",
          onClick: () => moveAccountToPosition(rec.id, rankDisplay - 1),
        }),
        h("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          textContent: "↓",
          disabled: rankDisplay >= state.accounts.length,
          title: "Move down",
          onClick: () => moveAccountToPosition(rec.id, rankDisplay + 1),
        }),
      ),
    );

    // 2. Account metadata cell
    const tierInfo = effectiveAccountTier(rec);
    const displayEmail = rec.discovered_email || rec.email_hint || null;
    const accountCell = h(
      "td",
      { className: "col-account" },
      h(
        "div",
        { className: "stack-xs" },
        h(
          "div",
          { className: "row-wrap" },
          h("span", { className: "acct-title", textContent: rec.label }),
          tierInfo.value
            ? h("span", {
                className: `badge ${tierBadgeClass(tierInfo.value)}`,
                title: tierInfo.isAuto
                  ? "Auto-detected from Google tier / quota check"
                  : rec.detected_tier
                    ? `Manual tier override (auto-detected: ${rec.detected_tier})`
                    : "Manual tier",
                textContent: tierInfo.value,
              })
            : null,
        ),
        h("div", { className: "acct-sub mono", textContent: rec.id }),
        displayEmail
          ? h("div", { className: "acct-sub" }, renderBlurredEmailButton(rec.id, displayEmail))
          : null,
        rec.notes ? h("div", { className: "acct-sub", textContent: rec.notes }) : null,
        rec.agy_version
          ? h("div", { className: "acct-sub", textContent: `agy v${rec.agy_version}` })
          : null,
      ),
    );

    // 3. Health & active leases cell
    const badge = healthBadgeSpec(acct.health);
    const valUrl =
      rec.auth_status &&
      rec.auth_status.status === "validation_required" &&
      isTrustedGoogleContinueUrl(rec.auth_status.validation_url)
        ? rec.auth_status.validation_url
        : null;

    const statusCell = h(
      "td",
      { className: "col-status" },
      h(
        "div",
        { className: "stack-xs" },
        h("span", { className: `badge ${badge.cls}`, textContent: badge.label }),
        acct.active_session_count > 0
          ? h("span", {
              className: "badge badge-info",
              textContent: `${acct.active_session_count} active session${acct.active_session_count > 1 ? "s" : ""}`,
            })
          : h("span", { className: "acct-sub", textContent: "0 active sessions" }),
        valUrl
          ? h("a", {
              className: "btn btn-danger btn-xs",
              href: valUrl,
              target: "_blank",
              rel: "noopener noreferrer",
              textContent: "Verify Account ↗",
            })
          : null,
      ),
    );

    // 4. Quota & Cooldowns cell
    const bucketEls = (acct.quota_buckets || []).map((b) => {
      const pct = Math.round((Number(b.remaining_fraction) || 0) * 100);
      return h(
        "div",
        { className: "quota-item" },
        h(
          "div",
          { className: "quota-head" },
          h("span", {
            className: "muted",
            textContent: `${b.group_name} · ${formatWindowKind(b.window)}`,
          }),
          h(
            "span",
            null,
            h("strong", { textContent: `${pct}%` }),
            countdownSpan(b.resets_at, " · "),
          ),
        ),
        renderProgressBar(b.remaining_fraction),
      );
    });

    const cooldownEls = (acct.cooldowns || []).map((cd) =>
      h(
        "div",
        { className: "badge badge-warn" },
        `${formatCooldownScope(cd.scope)} · ${cd.reason}`,
        cd.reset_at ? countdownSpan(cd.reset_at, " · ") : " · manual clear",
      ),
    );

    const quotaCell = h(
      "td",
      { className: "col-quota" },
      h(
        "div",
        { className: "stack-sm" },
        bucketEls.length > 0
          ? bucketEls
          : h("span", { className: "acct-sub", textContent: "No cached quota buckets" }),
        cooldownEls.length > 0 ? h("div", { className: "stack-xs" }, cooldownEls) : null,
      ),
    );

    // 5. Entitled Models cell
    const models = acct.entitled_models || [];
    const expanded = state.expandedModelRows.has(rec.id);
    const visibleModels = expanded ? models : models.slice(0, 5);
    const modelChips = visibleModels.map((m) => {
      const c = counts.get(m.model_id) || 0;
      const isExclusive = denominator > 1 && c > 0 && c < denominator;
      return h("span", {
        className: isExclusive ? "model-chip model-chip-exclusive" : "model-chip",
        title: isExclusive
          ? `Exclusive: available on ${c} of ${denominator} eligible accounts`
          : m.display_name || m.model_id,
        textContent: isExclusive ? `${m.model_id} ★` : m.model_id,
      });
    });

    const modelsCell = h(
      "td",
      { className: "col-models" },
      models.length === 0
        ? h("span", { className: "acct-sub", textContent: "Not probed yet" })
        : h(
            "div",
            { className: "stack-xs" },
            h("div", { className: "row-wrap" }, modelChips),
            models.length > 5
              ? h("button", {
                  type: "button",
                  className: "btn btn-ghost btn-xs",
                  textContent: expanded ? "Show less" : `+${models.length - 5} more (${models.length} total)`,
                  onClick: () => {
                    if (expanded) state.expandedModelRows.delete(rec.id);
                    else state.expandedModelRows.add(rec.id);
                    renderAccountsTable();
                  },
                })
              : null,
          ),
    );

    // 6. Actions cell
    const actionsCell = h(
      "td",
      { className: "col-actions" },
      h(
        "div",
        { className: "row-wrap" },
        h("button", {
          type: "button",
          className: "btn btn-primary btn-xs",
          textContent: "Test",
          onClick: () => openTestAccountModal(acct),
        }),
        h("button", {
          type: "button",
          className: "btn btn-secondary btn-xs",
          textContent: "Refresh Quota",
          onClick: () => runAccountAction(rec.id, "refresh-quota", "Quota refresh triggered."),
        }),
        h("button", {
          type: "button",
          className: "btn btn-secondary btn-xs",
          textContent: "Refresh Models",
          onClick: () => runAccountAction(rec.id, "refresh-models", "Model catalog refreshed."),
        }),
        h("button", {
          type: "button",
          className: "btn btn-secondary btn-xs",
          textContent: "Refresh Auth",
          onClick: () => startRefreshAuthWizard(acct),
        }),
        (acct.cooldowns || []).length > 0
          ? h("button", {
              type: "button",
              className: "btn btn-secondary btn-xs",
              textContent: "Clear Cooldown",
              onClick: () => runAccountAction(rec.id, "clear-cooldown", "Cooldowns cleared."),
            })
          : null,
        h("button", {
          type: "button",
          className: "btn btn-secondary btn-xs",
          textContent: rec.enabled ? "Disable" : "Enable",
          onClick: () => toggleAccountEnabled(acct),
        }),
        h("button", {
          type: "button",
          className: "btn btn-secondary btn-xs",
          textContent: "Inspect Home",
          onClick: () => openInspectHomeModal(rec.id, rec.label),
        }),
        h("button", {
          type: "button",
          className: "btn btn-secondary btn-xs",
          textContent: "Edit",
          onClick: () => openEditAccountModal(acct),
        }),
        h("button", {
          type: "button",
          className: "btn btn-danger btn-xs",
          textContent: "Delete",
          onClick: () => handleDeleteAccount(acct),
        }),
      ),
    );

    const tr = h(
      "tr",
      {
        draggable: "true",
        dataset: { accountId: rec.id },
        onDragstart: (e) => {
          state.draggedAccountId = rec.id;
          tr.classList.add("row-dragging");
          if (e.dataTransfer) {
            e.dataTransfer.effectAllowed = "move";
            e.dataTransfer.setData("text/plain", rec.id);
          }
        },
        onDragend: () => {
          state.draggedAccountId = null;
          tr.classList.remove("row-dragging");
          for (const row of dom.accountsTbody.querySelectorAll(".row-drop-target")) {
            row.classList.remove("row-drop-target");
          }
        },
        onDragover: (e) => {
          if (state.draggedAccountId && state.draggedAccountId !== rec.id) {
            e.preventDefault();
            tr.classList.add("row-drop-target");
          }
        },
        onDragleave: () => {
          tr.classList.remove("row-drop-target");
        },
        onDrop: async (e) => {
          e.preventDefault();
          tr.classList.remove("row-drop-target");
          const srcId = state.draggedAccountId;
          state.draggedAccountId = null;
          if (srcId && srcId !== rec.id) {
            await moveAccountBefore(srcId, rec.id);
          }
        },
      },
      rankCell,
      accountCell,
      statusCell,
      quotaCell,
      modelsCell,
      actionsCell,
    );
    return tr;
  });

  dom.accountsTbody.replaceChildren(...rows);
}

function renderAll() {
  renderOverview();
  renderStatusChips();
  renderAccountsTable();
}

async function runAccountAction(accountId, actionPath, successMsg) {
  try {
    await apiFetch(`/api/accounts/${encodeURIComponent(accountId)}/${actionPath}`, {
      method: "POST",
    });
    showToast(successMsg, "ok");
    await refreshPoolData({ silent: true });
  } catch (err) {
    showToast(err.message || `Failed to run ${actionPath}.`, "danger");
  }
}

async function toggleAccountEnabled(acct) {
  const nextEnabled = !acct.record.enabled;
  try {
    await apiFetch(`/api/accounts/${encodeURIComponent(acct.record.id)}`, {
      method: "PATCH",
      body: { enabled: nextEnabled },
    });
    showToast(
      `${acct.record.label} ${nextEnabled ? "enabled" : "disabled"}.`,
      "ok",
    );
    await refreshPoolData({ silent: true });
  } catch (err) {
    showToast(err.message || "Failed to toggle account status.", "danger");
  }
}

/* Modal Management */

function openModal(title, bodyNodes, footerNodes = [], wide = false) {
  dom.modalTitle.textContent = title;
  dom.modalBody.replaceChildren(...(Array.isArray(bodyNodes) ? bodyNodes : [bodyNodes]));
  if (footerNodes && footerNodes.length > 0) {
    dom.modalFooter.replaceChildren(...footerNodes);
    dom.modalFooter.classList.remove("hidden");
  } else {
    dom.modalFooter.replaceChildren();
    dom.modalFooter.classList.add("hidden");
  }
  dom.modalDialog.classList.toggle("modal-wide", Boolean(wide));
  dom.modalBackdrop.classList.remove("hidden");
}

function closeModal() {
  stopLoginPolling();
  stopAccountTestRequest();
  stopProxyTestRequest();
  state.activeLoginFlow = null;
  state.openDrawerMode = null;
  state.settingsExternalUpdateBanner = null;
  state.isSavingSettings = false;
  dom.modalBackdrop.classList.add("hidden");
  dom.modalBody.replaceChildren();
  dom.modalFooter.replaceChildren();
}

function stopAccountTestRequest() {
  if (state.activeTestTimer) {
    window.clearInterval(state.activeTestTimer);
    state.activeTestTimer = null;
  }
  if (state.activeTestAbort) {
    state.activeTestAbort.abort();
    state.activeTestAbort = null;
  }
}

function stopProxyTestRequest() {
  if (state.activeProxyTestAbort) {
    state.activeProxyTestAbort.abort();
    state.activeProxyTestAbort = null;
  }
}

/* Add Account & Refresh Auth Wizard */

function stopLoginPolling() {
  if (state.activeLoginPollTimer) {
    window.clearInterval(state.activeLoginPollTimer);
    state.activeLoginPollTimer = null;
  }
}

function startLoginPolling(flowId) {
  stopLoginPolling();
  state.activeLoginPollTimer = window.setInterval(() => {
    pollLoginFlowOnce(flowId);
  }, 750);
}

const LOGIN_PHASE_RANK = {
  starting: 0,
  awaiting_code: 1,
  completing: 2,
  succeeded: 3,
  failed: 3,
  cancelled: 3,
};

function isNonTerminalLoginPhase(phase) {
  return phase === "starting" || phase === "awaiting_code" || phase === "completing";
}

function isTerminalLoginPhase(phase) {
  return phase === "succeeded" || phase === "failed" || phase === "cancelled";
}

async function pollLoginFlowOnce(flowId) {
  if (!state.activeLoginFlow || state.activeLoginFlow.flow_id !== flowId) return;
  try {
    const flow = await apiFetch(`/api/accounts/login/${encodeURIComponent(flowId)}`);
    if (!state.activeLoginFlow || state.activeLoginFlow.flow_id !== flowId) return;
    const prev = state.activeLoginFlow;
    const prevRank = LOGIN_PHASE_RANK[prev.phase];
    const nextRank = LOGIN_PHASE_RANK[flow.phase];
    if (prevRank !== undefined && nextRank !== undefined && nextRank < prevRank) {
      return;
    }
    const changed =
      prev.phase !== flow.phase ||
      prev.authorization_url !== flow.authorization_url ||
      prev.error !== flow.error ||
      prev.account_id !== flow.account_id ||
      prev.is_refresh !== flow.is_refresh ||
      prev.label !== flow.label;
    state.activeLoginFlow = flow;
    if (changed) {
      renderLoginWizardFlow(flow);
    }
    if (isTerminalLoginPhase(flow.phase)) {
      stopLoginPolling();
      await refreshPoolData({ silent: true });
    }
  } catch (err) {
    if (!state.activeLoginFlow || state.activeLoginFlow.flow_id !== flowId) return;
    if (err.status !== 401) {
      stopLoginPolling();
    }
  }
}

function openAddAccountWizard() {
  const labelInput = h("input", { type: "text", required: true, placeholder: "e.g. Work Google AI Ultra #1" });
  const emailInput = h("input", {
    type: "text",
    placeholder: "optional (auto-discovered from login)",
  });
  const tierInput = h("input", {
    type: "text",
    placeholder: "optional override (auto-detected if blank)",
  });
  const notesInput = h("textarea", { rows: "2", placeholder: "optional operator notes..." });
  const dupWarning = h("div", { className: "alert alert-warn hidden" });
  const submitError = h("div", { className: "alert alert-danger hidden" });

  const checkDuplicates = () => {
    const labelVal = labelInput.value.trim().toLowerCase();
    const emailVal = emailInput.value.trim().toLowerCase();
    const warnings = [];
    if (labelVal && state.accounts.some((a) => a.record.label.trim().toLowerCase() === labelVal)) {
      warnings.push(`An account labeled "${labelInput.value.trim()}" already exists.`);
    }
    if (
      emailVal &&
      state.accounts.some(
        (a) => a.record.email_hint && a.record.email_hint.trim().toLowerCase() === emailVal,
      )
    ) {
      warnings.push(`An account with email hint "${emailInput.value.trim()}" already exists.`);
    }
    if (warnings.length > 0) {
      dupWarning.textContent = warnings.join(" ");
      dupWarning.classList.remove("hidden");
    } else {
      dupWarning.classList.add("hidden");
    }
  };

  labelInput.addEventListener("input", checkDuplicates);
  emailInput.addEventListener("input", checkDuplicates);

  const form = h(
    "form",
    {
      className: "stack-md",
      onSubmit: async (e) => {
        e.preventDefault();
        submitError.classList.add("hidden");
        const label = labelInput.value.trim();
        if (!label) {
          submitError.textContent = "Account label is required.";
          submitError.classList.remove("hidden");
          return;
        }
        try {
          const flow = await apiFetch("/api/accounts/login/start", {
            method: "POST",
            body: {
              label,
              email_hint: emailInput.value.trim() || null,
              notes: notesInput.value.trim() || null,
              tier: tierInput.value.trim() || null,
            },
          });
          state.activeLoginFlow = flow;
          renderLoginWizardFlow(flow);
          if (isNonTerminalLoginPhase(flow.phase)) {
            startLoginPolling(flow.flow_id);
          } else {
            stopLoginPolling();
            if (flow.phase === "succeeded") {
              await refreshPoolData({ silent: true });
            }
          }
        } catch (err) {
          submitError.textContent = err.message || "Failed to start login flow.";
          submitError.classList.remove("hidden");
        }
      },
    },
    h("div", {
      className: "alert alert-info",
      textContent:
        "Incognito / Private Window Tip: Google OAuth auto-selects your current browser session unless you open the authorization link in an Incognito/Private window or a separate browser profile for each subscription.",
    }),
    h(
      "div",
      { className: "field-grid" },
      h("label", { className: "field" }, h("span", { textContent: "Label (required)" }), labelInput),
      h("label", { className: "field" }, h("span", { textContent: "Email Hint (optional)" }), emailInput),
      h("label", { className: "field" }, h("span", { textContent: "Tier Tag (optional)" }), tierInput),
    ),
    h("label", { className: "field" }, h("span", { textContent: "Notes (optional)" }), notesInput),
    dupWarning,
    submitError,
    h(
      "div",
      { className: "row-wrap" },
      h("button", { type: "submit", className: "btn btn-primary", textContent: "Start Google Sign-In" }),
      h("button", { type: "button", className: "btn btn-secondary", textContent: "Cancel", onClick: closeModal }),
    ),
  );

  openModal("Add Antigravity Account", [form]);
}

async function startRefreshAuthWizard(acct) {
  try {
    const flow = await apiFetch(
      `/api/accounts/${encodeURIComponent(acct.record.id)}/refresh-auth`,
      { method: "POST" },
    );
    state.activeLoginFlow = flow;
    openModal(`Refresh Auth — ${acct.record.label}`, []);
    renderLoginWizardFlow(flow);
    if (isNonTerminalLoginPhase(flow.phase)) {
      startLoginPolling(flow.flow_id);
    } else {
      stopLoginPolling();
      if (flow.phase === "succeeded") {
        await refreshPoolData({ silent: true });
      }
    }
  } catch (err) {
    showToast(err.message || "Failed to start auth refresh.", "danger");
  }
}

function renderLoginWizardFlow(flow) {
  const phaseBadgeCls =
    flow.phase === "succeeded"
      ? "badge-ok"
      : flow.phase === "failed" || flow.phase === "cancelled"
        ? "badge-danger"
        : "badge-info";

  const nodes = [
    h("div", {
      className: "alert alert-info",
      textContent:
        "Incognito / Private Window Tip: Open the Google OAuth URL in a Private / Incognito browser window so you sign into the intended Google account.",
    }),
    h(
      "div",
      { className: "row-wrap" },
      h("strong", { textContent: flow.label }),
      h("span", { className: `badge ${phaseBadgeCls}`, textContent: `Phase: ${flow.phase}` }),
      flow.is_refresh ? h("span", { className: "badge badge-accent", textContent: "In-Place Refresh" }) : null,
      h("span", { className: "acct-sub mono", textContent: flow.flow_id }),
    ),
  ];

  if (flow.error) {
    nodes.push(h("div", { className: "alert alert-danger", textContent: flow.error }));
  }

  if (flow.authorization_url && isTrustedGoogleOAuthUrl(flow.authorization_url)) {
    const urlDisplay = h("input", {
      type: "text",
      readOnly: true,
      value: flow.authorization_url,
    });
    nodes.push(
      h(
        "div",
        { className: "stack-sm" },
        h("span", { className: "field", textContent: "1. Open Google OAuth Authorization URL" }),
        urlDisplay,
        h(
          "div",
          { className: "row-wrap" },
          h("a", {
            className: "btn btn-primary btn-sm",
            href: flow.authorization_url,
            target: "_blank",
            rel: "noopener noreferrer",
            textContent: "Open Google Sign-In ↗",
          }),
          h("button", {
            type: "button",
            className: "btn btn-secondary btn-sm",
            textContent: "Copy OAuth URL",
            onClick: async () => {
              try {
                await navigator.clipboard.writeText(flow.authorization_url);
                showToast("Copied authorization URL (open in Incognito!).", "ok");
              } catch {
                urlDisplay.select();
                showToast("Select and copy the URL from the box above.", "info");
              }
            },
          }),
        ),
      ),
    );
  } else if (flow.phase === "starting") {
    nodes.push(
      h("div", {
        className: "muted",
        textContent: "Launching unmodified agy acp --login and waiting for Google authorization URL...",
      }),
    );
  }

  if (flow.phase === "awaiting_code" || flow.phase === "starting") {
    const codeInput = h("input", {
      type: "text",
      autocomplete: "off",
      spellcheck: "false",
      placeholder: "Paste authorization code or full https://antigravity.google/oauth-callback?... URL",
      required: true,
    });
    const submitErr = h("div", { className: "alert alert-danger hidden" });
    nodes.push(
      h(
        "form",
        {
          className: "stack-sm",
          onSubmit: async (e) => {
            e.preventDefault();
            submitErr.classList.add("hidden");
            const codeOrUrl = codeInput.value.trim();
            if (!codeOrUrl) return;
            try {
              const updated = await apiFetch(
                `/api/accounts/login/${encodeURIComponent(flow.flow_id)}/submit`,
                { method: "POST", body: { code_or_url: codeOrUrl } },
              );
              if (!state.activeLoginFlow || state.activeLoginFlow.flow_id !== flow.flow_id) {
                if (updated.phase === "succeeded") {
                  await refreshPoolData({ silent: true });
                }
                return;
              }
              state.activeLoginFlow = updated;
              renderLoginWizardFlow(updated);
              if (isNonTerminalLoginPhase(updated.phase)) {
                startLoginPolling(updated.flow_id);
              } else {
                stopLoginPolling();
                if (updated.phase === "succeeded") {
                  await refreshPoolData({ silent: true });
                }
              }
            } catch (err) {
              submitErr.textContent = err.message || "Failed to submit OAuth code/callback.";
              submitErr.classList.remove("hidden");
            }
          },
        },
        h("label", { className: "field" }, h("span", { textContent: "2. Paste Authorization Code or Callback URL" }), codeInput),
        submitErr,
        h(
          "div",
          { className: "row-wrap" },
          h("button", { type: "submit", className: "btn btn-primary", textContent: "Complete Login" }),
          h("button", {
            type: "button",
            className: "btn btn-danger",
            textContent: "Cancel Login",
            onClick: async () => {
              try {
                const cancelled = await apiFetch(
                  `/api/accounts/login/${encodeURIComponent(flow.flow_id)}/cancel`,
                  { method: "POST" },
                );
                if (!state.activeLoginFlow || state.activeLoginFlow.flow_id !== flow.flow_id) return;
                stopLoginPolling();
                state.activeLoginFlow = cancelled;
                renderLoginWizardFlow(cancelled);
              } catch (err) {
                showToast(err.message || "Failed to cancel flow.", "danger");
              }
            },
          }),
        ),
      ),
    );
  }

  if (flow.phase === "succeeded") {
    nodes.push(
      h("div", {
        className: "alert alert-ok",
        textContent: `Authentication succeeded${flow.account_id ? ` (${flow.account_id})` : ""}! Pool quotas and models will synchronize automatically.`,
      }),
    );
  }

  const footer = [
    h("button", { type: "button", className: "btn btn-secondary", textContent: "Close", onClick: closeModal }),
  ];

  openModal(
    flow.is_refresh ? `Refresh Auth — ${flow.label}` : `Add Account — ${flow.label}`,
    nodes,
    footer,
  );
}

/* Edit Metadata Modal */

function openEditAccountModal(acct) {
  const rec = acct.record;
  const labelInput = h("input", { type: "text", value: rec.label, required: true });
  const emailInput = h("input", { type: "text", value: rec.email_hint || "" });
  const tierInput = h("input", {
    type: "text",
    value: rec.tier || "",
    placeholder: rec.detected_tier ? `Auto-detected: ${rec.detected_tier}` : "Auto-detected when available",
  });
  const notesInput = h("textarea", { rows: "3", value: rec.notes || "" });
  const errBox = h("div", { className: "alert alert-danger hidden" });

  const form = h(
    "form",
    {
      className: "stack-md",
      onSubmit: async (e) => {
        e.preventDefault();
        errBox.classList.add("hidden");
        const label = labelInput.value.trim();
        if (!label) {
          errBox.textContent = "Label cannot be empty.";
          errBox.classList.remove("hidden");
          return;
        }
        try {
          await apiFetch(`/api/accounts/${encodeURIComponent(rec.id)}`, {
            method: "PATCH",
            body: {
              label,
              email_hint: emailInput.value.trim() || null,
              tier: tierInput.value.trim() || null,
              notes: notesInput.value.trim() || null,
            },
          });
          showToast(`Updated ${label}.`, "ok");
          closeModal();
          await refreshPoolData({ silent: true });
        } catch (err) {
          errBox.textContent = err.message || "Failed to update account.";
          errBox.classList.remove("hidden");
        }
      },
    },
    h("label", { className: "field" }, h("span", { textContent: "Label" }), labelInput),
    h(
      "div",
      { className: "field-grid" },
      h("label", { className: "field" }, h("span", { textContent: "Email Hint (leave blank to clear)" }), emailInput),
      h(
        "label",
        { className: "field" },
        h("span", { textContent: "Tier Override (leave blank for auto-detected)" }),
        tierInput,
      ),
    ),
    rec.discovered_email
      ? h(
          "div",
          { className: "field" },
          h("span", { textContent: "Discovered Email (click to toggle)" }),
          h("div", { className: "acct-sub" }, renderBlurredEmailButton(rec.id, rec.discovered_email)),
        )
      : null,
    h("label", { className: "field" }, h("span", { textContent: "Notes (leave blank to clear)" }), notesInput),
    errBox,
    h(
      "div",
      { className: "row-wrap" },
      h("button", { type: "submit", className: "btn btn-primary", textContent: "Save Changes" }),
      h("button", { type: "button", className: "btn btn-secondary", textContent: "Cancel", onClick: closeModal }),
    ),
  );

  openModal(`Edit Account — ${rec.label}`, [form]);
}

/* Live Account Diagnostic Test Modal */

function formatLatencyMs(ms) {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s (${Math.round(ms)} ms)`;
}

function formatTestClassification(classification) {
  if (!classification || !classification.kind) return null;
  switch (classification.kind) {
    case "completed":
      return "Completed";
    case "quota_exhausted":
      return "Quota Exhausted";
    case "validation_required":
      return "Validation Required";
    case "unentitled_model404":
      return "Model Unavailable";
    case "transient_edge404":
      return "Transient 404";
    case "broken_session_signature":
      return "Invalid Thinking Signature";
    case "account_auth_failed":
      return classification.subscription_required
        ? "Subscription Required"
        : "Auth / Subscription Rejected";
    case "provider_error":
      return "Provider Error";
    default:
      return String(classification.kind);
  }
}

function collectAccountTestModels(acct) {
  const rawEntitled = Array.isArray(acct.entitled_models) ? acct.entitled_models.slice() : [];
  rawEntitled.sort((a, b) => Number(Boolean(b.is_default)) - Number(Boolean(a.is_default)));

  const entitledModels = [];
  const entitledIds = new Set();
  for (const m of rawEntitled) {
    if (!m || !m.model_id || entitledIds.has(m.model_id)) continue;
    entitledIds.add(m.model_id);
    entitledModels.push(m);
  }

  const otherMap = new Map();
  for (const peer of state.accounts) {
    for (const m of peer.entitled_models || []) {
      if (!m || !m.model_id || entitledIds.has(m.model_id) || otherMap.has(m.model_id)) continue;
      otherMap.set(m.model_id, m);
    }
  }
  const otherPoolModels = Array.from(otherMap.values()).sort((a, b) =>
    a.model_id.localeCompare(b.model_id),
  );

  return { entitledModels, otherPoolModels };
}

function openTestAccountModal(acct) {
  stopAccountTestRequest();
  const rec = acct.record;
  const { entitledModels, otherPoolModels } = collectAccountTestModels(acct);
  const initialModel =
    (entitledModels.find((m) => m.is_default) || entitledModels[0] || {}).model_id || "";

  const selectChildren = [];
  if (entitledModels.length > 0) {
    selectChildren.push(
      h(
        "optgroup",
        { label: "Entitled on this account" },
        entitledModels.map((m) => {
          const title = m.display_name && m.display_name !== m.model_id
            ? `${m.display_name} (${m.model_id})`
            : m.model_id;
          return h("option", {
            value: m.model_id,
            textContent: m.is_default ? `${title} [default]` : title,
          });
        }),
      ),
    );
  } else {
    selectChildren.push(
      h("option", {
        value: "",
        textContent: "Account default model (catalog not cached yet)",
      }),
    );
  }

  if (otherPoolModels.length > 0) {
    selectChildren.push(
      h(
        "optgroup",
        { label: "Other pool models (test availability)" },
        otherPoolModels.map((m) => {
          const title = m.display_name && m.display_name !== m.model_id
            ? `${m.display_name} (${m.model_id})`
            : m.model_id;
          return h("option", { value: m.model_id, textContent: title });
        }),
      ),
    );
  }

  selectChildren.push(
    h("option", { value: "__custom__", textContent: "Custom model ID…" }),
  );

  const modelSelect = h("select", { ariaLabel: "Model" }, selectChildren);
  // Assign selected value AFTER child options/optgroups exist in the DOM.
  modelSelect.value = initialModel;

  const customModelInput = h("input", {
    type: "text",
    placeholder: "e.g. gemini-4-neon",
    spellcheck: "false",
  });
  const customModelRow = h(
    "label",
    { className: "field hidden" },
    h("span", { textContent: "Custom Model ID" }),
    customModelInput,
  );
  modelSelect.addEventListener("change", () => {
    const isCustom = modelSelect.value === "__custom__";
    customModelRow.classList.toggle("hidden", !isCustom);
    if (isCustom) customModelInput.focus();
  });

  const promptInput = h("textarea", {
    rows: "3",
    value: "How much is 2 + 5?",
    required: true,
  });

  const statusBanner = h("div", { className: "alert alert-info hidden", role: "status" });
  const resultContainer = h("div", { className: "stack-sm" });

  const sendBtn = h("button", {
    type: "submit",
    className: "btn btn-primary",
    textContent: "Send Test",
  });

  const setRunning = (running) => {
    modelSelect.disabled = running;
    customModelInput.disabled = running;
    promptInput.disabled = running;
    sendBtn.disabled = running;
    sendBtn.textContent = running ? "Testing…" : "Send Test";
  };

  const renderTestResult = (res) => {
    const clsLabel = formatTestClassification(res.classification);
    const valHref = isTrustedGoogleContinueUrl(res.validation_url) ? res.validation_url : null;
    const modelLabel =
      res.effective_model || res.requested_model || "Account default";
    const showRequestedNote =
      res.requested_model &&
      res.effective_model &&
      res.requested_model !== res.effective_model;

    const metaGrid = h(
      "div",
      { className: "test-meta-grid" },
      h(
        "div",
        { className: "test-meta-item" },
        h("div", { className: "test-meta-label", textContent: "Total Latency" }),
        h("div", { className: "test-meta-value mono", textContent: formatLatencyMs(res.total_latency_ms) }),
      ),
      h(
        "div",
        { className: "test-meta-item" },
        h("div", { className: "test-meta-label", textContent: "Prompt Latency" }),
        h("div", { className: "test-meta-value mono", textContent: formatLatencyMs(res.prompt_latency_ms) }),
      ),
      h(
        "div",
        { className: "test-meta-item" },
        h("div", { className: "test-meta-label", textContent: "Active Model" }),
        h("div", {
          className: "test-meta-value mono",
          textContent: showRequestedNote
            ? `${modelLabel} (requested: ${res.requested_model})`
            : modelLabel,
        }),
      ),
      h(
        "div",
        { className: "test-meta-item" },
        h("div", { className: "test-meta-label", textContent: "Stop Reason" }),
        h("div", { className: "test-meta-value mono", textContent: res.stop_reason || "—" }),
      ),
    );

    const card = h(
      "div",
      { className: "test-result-card" },
      h(
        "div",
        { className: "test-result-head" },
        h(
          "div",
          { className: "row-wrap" },
          h("span", {
            className: res.ok ? "badge badge-ok" : "badge badge-danger",
            textContent: res.ok ? "Passed" : "Failed",
          }),
          clsLabel
            ? h("span", {
                className: res.ok ? "badge badge-neutral" : "badge badge-warn",
                textContent: clsLabel,
              })
            : null,
        ),
        res.completed_at
          ? h("span", {
              className: "acct-sub",
              textContent: new Date(res.completed_at).toLocaleTimeString(),
            })
          : null,
      ),
      metaGrid,
      res.error
        ? h("div", { className: "alert alert-danger", textContent: res.error })
        : null,
      valHref
        ? h(
            "div",
            { className: "row-wrap" },
            h("a", {
              className: "btn btn-danger btn-sm",
              href: valHref,
              target: "_blank",
              rel: "noopener noreferrer",
              textContent: "Verify Account ↗",
            }),
          )
        : null,
      h(
        "div",
        { className: "stack-xs" },
        h("span", { className: "field", textContent: "Response" }),
        h("pre", {
          className: "test-response-box",
          textContent: res.response_text || "(no response text)",
        }),
      ),
    );

    resultContainer.replaceChildren(card);
  };

  const form = h(
    "form",
    {
      className: "stack-md",
      onSubmit: async (e) => {
        e.preventDefault();
        resultContainer.replaceChildren();

        let selectedModel = null;
        if (modelSelect.value === "__custom__") {
          const trimmedCustom = customModelInput.value.trim();
          if (!trimmedCustom) {
            resultContainer.replaceChildren(
              h("div", { className: "alert alert-danger", textContent: "Enter a custom model ID." }),
            );
            customModelInput.focus();
            return;
          }
          selectedModel = trimmedCustom;
        } else if (modelSelect.value) {
          selectedModel = modelSelect.value;
        }

        const promptText = promptInput.value.trim();
        if (!promptText) {
          resultContainer.replaceChildren(
            h("div", { className: "alert alert-danger", textContent: "Prompt cannot be empty." }),
          );
          promptInput.focus();
          return;
        }

        stopAccountTestRequest();
        const controller = new AbortController();
        state.activeTestAbort = controller;

        const startedAt = Date.now();
        const updateElapsed = () => {
          const secs = ((Date.now() - startedAt) / 1000).toFixed(1);
          statusBanner.textContent = `Running live test against "${rec.label}" (${selectedModel || "default model"})… ${secs} s`;
        };
        updateElapsed();
        statusBanner.classList.remove("hidden");
        state.activeTestTimer = window.setInterval(updateElapsed, 100);
        setRunning(true);

        try {
          const res = await apiFetch(`/api/accounts/${encodeURIComponent(rec.id)}/test`, {
            method: "POST",
            body: { model_id: selectedModel, prompt: promptText },
            signal: controller.signal,
          });
          renderTestResult(res);
          if (res && res.ok) {
            refreshPoolData({ silent: true });
          }
        } catch (err) {
          if (err && err.name === "AbortError") return;
          resultContainer.replaceChildren(
            h("div", {
              className: "alert alert-danger",
              textContent: (err && err.message) || "Failed to execute account diagnostic test.",
            }),
          );
        } finally {
          if (state.activeTestTimer) {
            window.clearInterval(state.activeTestTimer);
            state.activeTestTimer = null;
          }
          if (state.activeTestAbort === controller) {
            state.activeTestAbort = null;
          }
          statusBanner.classList.add("hidden");
          setRunning(false);
        }
      },
    },
    h(
      "div",
      { className: "alert alert-info" },
      `Runs a disposable one-turn probe directly on "${rec.label}" (${effectiveAccountTier(rec).value || rec.id}). Failures never add cooldowns or penalize the seat; a passing test clears stale auth or verification flags.`,
    ),
    h("label", { className: "field" }, h("span", { textContent: "Model" }), modelSelect),
    customModelRow,
    h("label", { className: "field" }, h("span", { textContent: "Test Prompt" }), promptInput),
    statusBanner,
    resultContainer,
    h(
      "div",
      { className: "row-wrap" },
      sendBtn,
      h("button", { type: "button", className: "btn btn-secondary", textContent: "Close", onClick: closeModal }),
    ),
  );

  openModal(`Test Account — ${rec.label}`, [form]);
}

/* Safe Delete & Force Drain Confirmation */

async function handleDeleteAccount(acct) {
  openModal(
    `Delete Account — ${acct.record.label}`,
    [
      h("p", {
        textContent: `Remove account "${acct.record.label}" (${acct.record.id})? Shared conversations, brain, annotations, and implicit directories will remain untouched.`,
      }),
    ],
    [
      h("button", { type: "button", className: "btn btn-secondary", textContent: "Cancel", onClick: closeModal }),
      h("button", {
        type: "button",
        className: "btn btn-danger",
        textContent: "Delete Account",
        onClick: () => executeDeleteAccount(acct, false),
      }),
    ],
  );
}

async function executeDeleteAccount(acct, forceDrain) {
  try {
    await apiFetch(`/api/accounts/${encodeURIComponent(acct.record.id)}`, {
      method: "DELETE",
      body: { force_drain: forceDrain },
    });
    showToast(`Deleted account "${acct.record.label}".`, "ok");
    closeModal();
    await refreshPoolData({ silent: true });
  } catch (err) {
    if (err.code === "active_lease_conflict" && !forceDrain) {
      const activeSessions = err.extra && typeof err.extra.active_sessions === "number"
        ? err.extra.active_sessions
        : acct.active_session_count || 1;
      openModal(
        `Force Drain Active Leases — ${acct.record.label}`,
        [
          h("div", {
            className: "alert alert-warn",
            textContent: `Account "${acct.record.label}" currently holds ${activeSessions} active session lease(s). Force-draining will evict live upstream agy processes for this account before unlinking and deleting its private directory.`,
          }),
        ],
        [
          h("button", { type: "button", className: "btn btn-secondary", textContent: "Cancel", onClick: closeModal }),
          h("button", {
            type: "button",
            className: "btn btn-danger",
            textContent: "Force Drain & Delete",
            onClick: () => executeDeleteAccount(acct, true),
          }),
        ],
      );
      return;
    }
    showToast(err.message || "Failed to delete account.", "danger");
  }
}

/* Inspect Home Modal */

async function openInspectHomeModal(accountId, label) {
  try {
    const info = await apiFetch(`/api/accounts/${encodeURIComponent(accountId)}/home`);
    const boolBadge = (flag, okLabel, badLabel, invertWarn = false) => {
      const cls = invertWarn
        ? flag
          ? "badge-warn"
          : "badge-ok"
        : flag
          ? "badge-ok"
          : "badge-neutral";
      return h("span", { className: `badge ${cls}`, textContent: flag ? okLabel : badLabel });
    };

    const linkRows = (info.links || []).map((link) => {
      const cls =
        link.status === "healthy"
          ? "badge-ok"
          : link.status === "missing" || link.status === "broken"
            ? "badge-danger"
            : "badge-warn";
      return h(
        "tr",
        null,
        h("td", { className: "mono", textContent: link.relative_path }),
        h("td", null, h("span", { className: `badge ${cls}`, textContent: link.status })),
        h("td", { className: "mono", textContent: link.expected_target }),
        h("td", { className: "mono", textContent: link.actual_target || "—" }),
      );
    });

    const content = [
      h("div", { className: "stack-xs" }, h("span", { className: "field", textContent: "Isolated GEMINI_HOME" }), h("code", { textContent: info.gemini_home })),
      h(
        "div",
        { className: "row-wrap" },
        boolBadge(info.settings_present, "settings.json present", "settings.json missing"),
        boolBadge(info.token_present, "OAuth token present", "OAuth token absent"),
        boolBadge(info.acp_token_present, "acp_token.json present", "acp_token.json absent"),
        boolBadge(info.usage_home_token_present, "usage-home stale token!", "usage-home clean", true),
      ),
      h(
        "table",
        { className: "subtable" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", { textContent: "Relative Path" }),
            h("th", { textContent: "Status" }),
            h("th", { textContent: "Expected Target" }),
            h("th", { textContent: "Actual Target" }),
          ),
        ),
        h("tbody", null, ...linkRows),
      ),
    ];

    openModal(
      `Inspect Home — ${label}`,
      content,
      [
        h("button", {
          type: "button",
          className: "btn btn-secondary",
          textContent: "Repair Links",
          onClick: async () => {
            await runDoctor(true);
          },
        }),
        h("button", { type: "button", className: "btn btn-primary", textContent: "Close", onClick: closeModal }),
      ],
      true,
    );
  } catch (err) {
    showToast(err.message || "Failed to inspect account home.", "danger");
  }
}

/* Model-Group Overrides Modal */

async function openOverridesModal() {
  try {
    const existing = await apiFetch("/api/model-group-overrides");
    const rows = Array.isArray(existing) ? existing.map((r) => ({ ...r })) : [];

    const tableBody = h("tbody");
    const errBox = h("div", { className: "alert alert-danger hidden" });

    const renderOverrideRows = () => {
      const trs = rows.map((row, idx) => {
        const patternInput = h("input", {
          type: "text",
          value: row.model_pattern || "",
          placeholder: "e.g. claude-opus-*",
          onInput: () => {
            row.model_pattern = patternInput.value;
          },
        });
        const groupInput = h("input", {
          type: "text",
          value: row.group_name || "",
          placeholder: "e.g. Claude and GPT models",
          onInput: () => {
            row.group_name = groupInput.value;
          },
        });
        return h(
          "tr",
          null,
          h("td", null, patternInput),
          h("td", null, groupInput),
          h(
            "td",
            null,
            h("button", {
              type: "button",
              className: "btn btn-danger btn-xs",
              textContent: "Remove",
              onClick: () => {
                rows.splice(idx, 1);
                renderOverrideRows();
              },
            }),
          ),
        );
      });
      tableBody.replaceChildren(...trs);
    };

    renderOverrideRows();

    const body = [
      h("p", {
        className: "muted",
        textContent:
          'Map model slugs or glob patterns (e.g. "gemini-*", "claude-*", "gpt-*") to Antigravity quota group names.',
      }),
      h(
        "table",
        { className: "subtable" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", { textContent: "Model Pattern" }),
            h("th", { textContent: "Quota Group Name" }),
            h("th", { textContent: "Action" }),
          ),
        ),
        tableBody,
      ),
      h(
        "div",
        { className: "row-wrap" },
        h("button", {
          type: "button",
          className: "btn btn-secondary btn-sm",
          textContent: "+ Add Rule",
          onClick: () => {
            rows.push({ model_pattern: "", group_name: "Claude and GPT models" });
            renderOverrideRows();
          },
        }),
      ),
      errBox,
    ];

    openModal(
      "Model-Group Overrides",
      body,
      [
        h("button", { type: "button", className: "btn btn-secondary", textContent: "Cancel", onClick: closeModal }),
        h("button", {
          type: "button",
          className: "btn btn-primary",
          textContent: "Save Overrides",
          onClick: async () => {
            errBox.classList.add("hidden");
            try {
              const cleaned = rows
                .map((r) => ({
                  model_pattern: (r.model_pattern || "").trim(),
                  group_name: (r.group_name || "").trim(),
                }))
                .filter((r) => r.model_pattern || r.group_name);
              await apiFetch("/api/model-group-overrides", {
                method: "PUT",
                body: { overrides: cleaned },
              });
              showToast("Model-group overrides saved.", "ok");
              closeModal();
            } catch (err) {
              errBox.textContent = err.message || "Failed to save overrides.";
              errBox.classList.remove("hidden");
            }
          },
        }),
      ],
      true,
    );
  } catch (err) {
    showToast(err.message || "Failed to load model-group overrides.", "danger");
  }
}

/* Settings Modal */

function parseClientProxyUrl(raw) {
  const str = String(raw ?? "");
  if (/[\x00-\x1f\x7f]/.test(str)) {
    return { error: "Proxy URL must not contain control characters." };
  }
  const trimmed = str.trim();
  if (!trimmed) {
    return { empty: true };
  }
  if (/\s/.test(trimmed)) {
    return { error: "Proxy URL must not contain whitespace." };
  }
  const match = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(.*)$/.exec(trimmed);
  if (!match) {
    return {
      error: "Invalid proxy URL; expected http://host:port, https://host:port, or socks5://host:port.",
    };
  }
  const rawScheme = match[1].toLowerCase();
  const rest = match[2];
  if (rawScheme === "socks4" || rawScheme === "socks4a") {
    return {
      error: "SOCKS4/SOCKS4a is not supported by agy; use a socks5://, http://, or https:// proxy instead.",
    };
  }
  if (rawScheme !== "http" && rawScheme !== "https" && rawScheme !== "socks5" && rawScheme !== "socks5h") {
    return {
      error: `Unsupported proxy scheme "${rawScheme}"; expected http://, https://, or socks5://.`,
    };
  }
  if (rest.startsWith("/") || rest.startsWith("\\")) {
    return {
      error: "Invalid proxy URL; expected scheme://host:port without extra leading slashes.",
    };
  }
  const normScheme = rawScheme === "socks5h" ? "socks5" : rawScheme;
  const normalizedFromSocks5h = rawScheme === "socks5h";
  const defaultPort = normScheme === "http" ? 80 : normScheme === "https" ? 443 : 1080;

  let parsed;
  try {
    parsed = new URL(`http://${rest}`);
  } catch {
    return {
      error: "Invalid proxy URL; expected http://host:port, https://host:port, or socks5://host:port.",
    };
  }
  if (parsed.search || parsed.hash || (parsed.pathname && parsed.pathname !== "/")) {
    return { error: "Proxy URL must not contain a path, query string, or fragment." };
  }
  if (!parsed.hostname) {
    return { error: "Proxy URL must include a hostname or IP address." };
  }

  const authEnd = rest.search(/[/?#]/);
  const authority = authEnd >= 0 ? rest.slice(0, authEnd) : rest;
  const atIdx = authority.lastIndexOf("@");
  const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
  let port;
  if (parsed.port) {
    port = Number.parseInt(parsed.port, 10);
  } else if (/:0*80$/.test(hostPort)) {
    port = 80;
  } else {
    port = defaultPort;
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { error: "Proxy URL port must be between 1 and 65535." };
  }

  let userinfoUser = null;
  let userinfoCredential = null;
  if (atIdx >= 0) {
    const rawUserinfo = authority.slice(0, atIdx);
    if (!rawUserinfo) {
      return { error: "Proxy URL must not contain empty userinfo before '@'." };
    }
    const colonIdx = rawUserinfo.indexOf(":");
    const rawUser = colonIdx >= 0 ? rawUserinfo.slice(0, colonIdx) : rawUserinfo;
    const rawCredential = colonIdx >= 0 ? rawUserinfo.slice(colonIdx + 1) : null;
    if (!rawUser) {
      return { error: "Proxy username is required when a proxy password is set." };
    }
    if (rawCredential === "") {
      return { error: "Proxy password cannot be empty." };
    }
    try {
      userinfoUser = decodeURIComponent(rawUser);
      if (rawCredential !== null) {
        userinfoCredential = decodeURIComponent(rawCredential);
      }
    } catch {
      return { error: "Invalid percent-encoding in proxy URL credentials." };
    }
  }

  return {
    canonicalUrl: `${normScheme}://${parsed.hostname}:${port}`,
    scheme: normScheme,
    normalizedFromSocks5h,
    userinfoUser,
    userinfoCredential,
  };
}

function parseNoProxyInput(raw) {
  return String(raw || "")
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

async function openSettingsModal(options = {}) {
  try {
    const settings = await apiFetch("/api/settings");
    const savedProxy = settings.proxy || {
      enabled: false,
      url: null,
      username: null,
      has_password: false,
      no_proxy: [],
      ca_cert_path: null,
    };
    const savedHasPassword = Boolean(savedProxy.has_password);
    const savedCanonicalUrl = savedProxy.url || "";
    const savedUsername = savedProxy.username || "";

    const fields = {
      agy_binary_path: h("input", { type: "text", value: settings.agy_binary_path || "", placeholder: "Auto-discover (leave blank)" }),
      canonical_shared_root: h("input", { type: "text", value: settings.canonical_shared_root || "", required: true }),
      t3_profile_dir: h("input", { type: "text", value: settings.t3_profile_dir || "", placeholder: "Disabled (leave blank)" }),
      web_ui_port: h("input", { type: "number", min: "0", max: "65535", required: true, value: String(settings.web_ui_port ?? 4242) }),
      max_concurrent_probes: h("input", { type: "number", min: "1", required: true, value: String(settings.max_concurrent_probes ?? 1) }),
      max_concurrent_sessions_per_account: h("input", { type: "number", min: "0", required: true, value: String(settings.max_concurrent_sessions_per_account ?? 2) }),
      proactive_switch_threshold: h("input", { type: "number", step: "0.01", min: "0", max: "1", required: true, value: String(settings.proactive_switch_threshold ?? 0) }),
      idle_evict_secs: h("input", { type: "number", min: "0", required: true, value: String(settings.idle_evict_secs ?? 600) }),
      max_failovers_per_turn: h("input", { type: "number", min: "1", required: true, value: String(settings.max_failovers_per_turn ?? 10) }),
      hot_tier_size: h("input", { type: "number", min: "1", required: true, value: String(settings.hot_tier_size ?? 5) }),
      custom_models: h("textarea", { rows: "2", value: (settings.custom_models || []).join(", "), placeholder: "Comma-separated custom model slugs" }),
    };

    const proxyEnabledInput = h("input", {
      id: "proxy-enabled-checkbox",
      type: "checkbox",
      checked: Boolean(savedProxy.enabled),
    });
    const proxyStatusBadge = h("span", {
      className: savedProxy.enabled ? "badge badge-info" : "badge badge-neutral",
      textContent: savedProxy.enabled ? "Enabled" : "Disabled",
    });
    const proxyUrlInput = h("input", {
      id: "proxy-url-input",
      type: "text",
      spellcheck: "false",
      autocomplete: "off",
      autocapitalize: "off",
      value: savedCanonicalUrl,
      placeholder: "http://proxy.corp:8080 or socks5://127.0.0.1:1080",
    });
    const proxyUsernameInput = h("input", {
      id: "proxy-username-input",
      type: "text",
      autocomplete: "off",
      spellcheck: "false",
      value: savedUsername,
      placeholder: "Optional proxy username",
    });
    const proxyPasswordInput = h("input", {
      id: "proxy-password-input",
      type: "password",
      autocomplete: "new-password",
      value: "",
      placeholder: savedHasPassword ? "Saved (leave blank to keep)" : "Optional proxy password",
    });
    const toggleProxyPasswordBtn = h("button", {
      type: "button",
      className: "btn btn-secondary btn-sm",
      "aria-pressed": "false",
      textContent: "Show",
      onClick: () => {
        const isPass = proxyPasswordInput.type === "password";
        proxyPasswordInput.type = isPass ? "text" : "password";
        toggleProxyPasswordBtn.textContent = isPass ? "Hide" : "Show";
        toggleProxyPasswordBtn.setAttribute("aria-pressed", isPass ? "true" : "false");
      },
    });
    const clearSavedPasswordInput = h("input", {
      id: "proxy-clear-password-checkbox",
      type: "checkbox",
      checked: false,
    });
    const clearSavedPasswordLabel = h(
      "label",
      { className: savedHasPassword ? "checkbox-field" : "checkbox-field hidden" },
      clearSavedPasswordInput,
      h("span", { textContent: "Clear saved password" }),
    );
    const proxyNoProxyInput = h("input", {
      id: "proxy-no-proxy-input",
      type: "text",
      spellcheck: "false",
      autocomplete: "off",
      value: (savedProxy.no_proxy || []).join(", "),
      placeholder: ".internal.corp, 10.0.0.0/8",
    });
    const proxyCaCertInput = h("input", {
      id: "proxy-ca-cert-input",
      type: "text",
      spellcheck: "false",
      autocomplete: "off",
      value: savedProxy.ca_cert_path || "",
      placeholder: "Path to PEM CA bundle (AGY_CA_CERT)",
    });

    const externalUpdateBanner = h("div", {
      className: "alert alert-info hidden",
      role: "status",
    });
    const proxyUrlNote = h("div", {
      className: "alert alert-info hidden",
      role: "status",
    });
    const proxyCredNote = h("div", {
      className: "alert alert-warn hidden",
      role: "status",
    });
    const proxyTestResultBox = h("div", {
      id: "proxy-test-result",
      className: "hidden",
      role: "status",
      "aria-live": "polite",
    });
    const errBox = h("div", { className: "alert alert-danger hidden", role: "alert" });

    const clearProxyTestResult = () => {
      proxyTestResultBox.replaceChildren();
      proxyTestResultBox.className = "hidden";
    };

    const extractInlineCredentialsIfPresent = () => {
      const parsed = parseClientProxyUrl(proxyUrlInput.value);
      if (parsed.error || parsed.empty) return parsed;
      const notes = [];
      if (parsed.userinfoUser || parsed.userinfoCredential) {
        proxyUrlInput.value = parsed.canonicalUrl;
        proxyUsernameInput.value = parsed.userinfoUser || "";
        if (parsed.userinfoCredential !== null) {
          proxyPasswordInput.value = parsed.userinfoCredential;
          clearSavedPasswordInput.checked = false;
        }
        notes.push("Extracted inline credentials from URL into Username / Password fields.");
      } else if (parsed.normalizedFromSocks5h) {
        proxyUrlInput.value = parsed.canonicalUrl;
        notes.push("Normalized socks5h:// to socks5:// (agy uses remote DNS automatically).");
      }
      if (notes.length > 0) {
        proxyUrlNote.textContent = notes.join(" ");
        proxyUrlNote.classList.remove("hidden");
      }
      return parsed;
    };

    const getCredentialConsistency = () => {
      const parsed = parseClientProxyUrl(proxyUrlInput.value);
      const effectiveCanonicalUrl = parsed.canonicalUrl || proxyUrlInput.value.trim();
      const currentUsername = proxyUsernameInput.value.trim();
      const typedPassword = proxyPasswordInput.value; // Do NOT trim password!
      const clearPassword = savedHasPassword && clearSavedPasswordInput.checked;

      const willAutoClearOnUrlClear =
        savedHasPassword && !typedPassword && !clearPassword && Boolean(parsed.empty);
      const willAutoClearPassword =
        willAutoClearOnUrlClear ||
        (savedHasPassword && !typedPassword && !clearPassword && !currentUsername);
      const pivotRequiresPasswordAction =
        savedHasPassword &&
        !typedPassword &&
        !clearPassword &&
        !willAutoClearPassword &&
        (effectiveCanonicalUrl !== savedCanonicalUrl || currentUsername !== savedUsername);
      const canReuseSavedPassword =
        savedHasPassword &&
        !typedPassword &&
        !clearPassword &&
        !willAutoClearPassword &&
        !pivotRequiresPasswordAction &&
        effectiveCanonicalUrl === savedCanonicalUrl &&
        currentUsername === savedUsername;

      return {
        parsed,
        effectiveCanonicalUrl,
        currentUsername,
        typedPassword,
        clearPassword,
        willAutoClearOnUrlClear,
        willAutoClearPassword,
        pivotRequiresPasswordAction,
        canReuseSavedPassword,
      };
    };

    const updateCredentialGuidance = () => {
      const c = getCredentialConsistency();
      if (c.willAutoClearOnUrlClear) {
        proxyCredNote.className = "alert alert-info";
        proxyCredNote.textContent = "Clearing proxy URL will also remove saved credentials.";
      } else if (c.willAutoClearPassword) {
        proxyCredNote.className = "alert alert-info";
        proxyCredNote.textContent = "Clearing username will also remove the saved password.";
      } else if (c.pivotRequiresPasswordAction) {
        proxyCredNote.className = "alert alert-warn";
        proxyCredNote.textContent =
          "Enter a password for the new proxy/username or check 'Clear saved password'.";
      } else {
        proxyCredNote.className = "hidden";
        proxyCredNote.textContent = "";
      }
    };

    const onProxyFieldEdited = () => {
      clearProxyTestResult();
      errBox.classList.add("hidden");
      updateCredentialGuidance();
    };

    proxyEnabledInput.addEventListener("change", () => {
      const on = proxyEnabledInput.checked;
      proxyStatusBadge.className = on ? "badge badge-info" : "badge badge-neutral";
      proxyStatusBadge.textContent = on ? "Enabled" : "Disabled";
      onProxyFieldEdited();
    });
    proxyUrlInput.addEventListener("input", () => {
      proxyUrlNote.classList.add("hidden");
      onProxyFieldEdited();
    });
    proxyUrlInput.addEventListener("blur", () => {
      extractInlineCredentialsIfPresent();
      updateCredentialGuidance();
    });
    proxyUrlInput.addEventListener("paste", () => {
      window.setTimeout(() => {
        extractInlineCredentialsIfPresent();
        onProxyFieldEdited();
      }, 0);
    });
    proxyUsernameInput.addEventListener("input", onProxyFieldEdited);
    proxyPasswordInput.addEventListener("input", () => {
      if (proxyPasswordInput.value.length > 0 && clearSavedPasswordInput.checked) {
        clearSavedPasswordInput.checked = false;
      }
      onProxyFieldEdited();
    });
    clearSavedPasswordInput.addEventListener("change", () => {
      if (clearSavedPasswordInput.checked) {
        proxyPasswordInput.value = "";
      }
      onProxyFieldEdited();
    });
    proxyNoProxyInput.addEventListener("input", onProxyFieldEdited);
    proxyCaCertInput.addEventListener("input", onProxyFieldEdited);

    const renderProxyTestResult = (res, fallbackError = null) => {
      if (fallbackError) {
        proxyTestResultBox.className = "alert alert-danger";
        proxyTestResultBox.replaceChildren(
          h(
            "div",
            { className: "proxy-test-result-head" },
            h("span", { className: "badge badge-danger", textContent: "Test Failed" }),
          ),
          h("div", { textContent: fallbackError }),
        );
        return;
      }
      const ok = Boolean(res && res.ok);
      const stage = res && res.stage ? String(res.stage) : ok ? "ok" : "error";
      const isTcpOnly = ok && stage === "tls_note";
      const latency = res && typeof res.latency_ms === "number" ? `${res.latency_ms} ms` : "";
      const target = res && res.redacted_url ? String(res.redacted_url) : "";
      proxyTestResultBox.className = isTcpOnly
        ? "alert alert-warn"
        : ok
          ? "alert alert-ok"
          : "alert alert-danger";
      proxyTestResultBox.replaceChildren(
        h(
          "div",
          { className: "proxy-test-result-head" },
          h("span", {
            className: isTcpOnly
              ? "badge badge-warn"
              : ok
                ? "badge badge-ok"
                : "badge badge-danger",
            textContent: isTcpOnly
              ? "TCP Reachable (TLS/Auth Unverified)"
              : ok
                ? "Proxy Reachable"
                : `Failed · ${stage}`,
          }),
          latency ? h("span", { className: "badge badge-neutral mono", textContent: latency }) : null,
          target ? h("span", { className: "acct-sub mono", textContent: target }) : null,
        ),
        h("div", { textContent: (res && res.message) || (ok ? "Connectivity verified." : "Proxy test failed.") }),
      );
    };

    const testProxyBtn = h("button", {
      id: "btn-test-proxy",
      type: "button",
      className: "btn btn-secondary",
      textContent: "Test Proxy",
      onClick: async () => {
        clearProxyTestResult();
        errBox.classList.add("hidden");
        extractInlineCredentialsIfPresent();
        const c = getCredentialConsistency();
        updateCredentialGuidance();

        if (c.parsed.empty) {
          renderProxyTestResult(null, "Enter a proxy URL before running a connectivity test.");
          proxyUrlInput.focus();
          return;
        }
        if (c.parsed.error) {
          renderProxyTestResult(null, c.parsed.error);
          proxyUrlInput.focus();
          return;
        }
        if (c.pivotRequiresPasswordAction) {
          renderProxyTestResult(
            null,
            "Enter a password for the new proxy/username or check 'Clear saved password' before testing.",
          );
          proxyPasswordInput.focus();
          return;
        }
        if (c.typedPassword.length > 0 && !c.currentUsername) {
          renderProxyTestResult(null, "Proxy username is required when a proxy password is provided.");
          proxyUsernameInput.focus();
          return;
        }

        stopProxyTestRequest();
        const controller = new AbortController();
        state.activeProxyTestAbort = controller;
        testProxyBtn.disabled = true;
        testProxyBtn.textContent = "Testing…";

        try {
          const payload = {
            url: c.parsed.canonicalUrl,
            username: c.currentUsername || null,
            use_saved_password: c.canReuseSavedPassword,
            ca_cert_path: proxyCaCertInput.value.trim() || null,
          };
          if (c.typedPassword.length > 0) {
            payload.password = c.typedPassword;
          }
          const res = await apiFetch("/api/settings/proxy/test", {
            method: "POST",
            body: payload,
            signal: controller.signal,
          });
          renderProxyTestResult(res);
        } catch (err) {
          if (err && err.name === "AbortError") return;
          renderProxyTestResult(null, (err && err.message) || "Proxy connectivity test failed.");
        } finally {
          if (state.activeProxyTestAbort === controller) {
            state.activeProxyTestAbort = null;
          }
          testProxyBtn.disabled = false;
          testProxyBtn.textContent = "Test Proxy";
        }
      },
    });

    const saveBtn = h("button", {
      id: "btn-save-settings",
      type: "submit",
      form: "settings-form",
      className: "btn btn-primary",
      textContent: "Save Settings",
    });
    const cancelBtn = h("button", {
      type: "button",
      className: "btn btn-secondary",
      textContent: "Cancel",
      onClick: closeModal,
    });

    const proxySection = h(
      "section",
      { id: "settings-proxy-section", className: "settings-section" },
      h(
        "div",
        { className: "settings-section-head" },
        h("h3", { textContent: "Network Proxy (All agy Instances)" }),
        proxyStatusBadge,
      ),
      h(
        "label",
        { className: "checkbox-field" },
        proxyEnabledInput,
        h("span", { textContent: "Enable Proxy for all spawned and running agy instances" }),
      ),
      h(
        "label",
        { className: "field" },
        h("span", { textContent: "Proxy URL" }),
        proxyUrlInput,
        h("span", {
          className: "field-hint",
          textContent:
            "Supports http://, https://, and socks5:// (socks5h:// is normalized to socks5:// with remote DNS; socks4:// is unsupported).",
        }),
      ),
      proxyUrlNote,
      h(
        "div",
        { className: "field-grid" },
        h(
          "label",
          { className: "field" },
          h("span", { textContent: "Username (Optional)" }),
          proxyUsernameInput,
        ),
        h(
          "label",
          { className: "field" },
          h("span", { textContent: "Password (Optional)" }),
          h("div", { className: "input-with-action" }, proxyPasswordInput, toggleProxyPasswordBtn),
        ),
      ),
      clearSavedPasswordLabel,
      h("span", {
        className: "field-hint",
        textContent:
          "Security note: When proxy authentication is configured, credentials are passed via environment variables to spawned agy child processes.",
      }),
      proxyCredNote,
      h(
        "div",
        { className: "field-grid" },
        h(
          "label",
          { className: "field" },
          h("span", { textContent: "Bypass List (No Proxy)" }),
          proxyNoProxyInput,
          h("span", {
            className: "field-hint",
            textContent:
              "localhost, 127.0.0.1, and ::1 are always bypassed automatically. Use .domain.com suffix or CIDR notation.",
          }),
        ),
        h(
          "label",
          { className: "field" },
          h("span", { textContent: "Custom CA Certificate (Optional)" }),
          proxyCaCertInput,
          h("span", {
            className: "field-hint",
            textContent: "PEM CA bundle appended via AGY_CA_CERT for TLS-inspecting corporate proxies.",
          }),
        ),
      ),
      h("div", { className: "proxy-test-row" }, testProxyBtn),
      proxyTestResultBox,
    );

    const form = h(
      "form",
      {
        id: "settings-form",
        className: "stack-md",
        onSubmit: async (e) => {
          e.preventDefault();
          errBox.classList.add("hidden");

          extractInlineCredentialsIfPresent();
          const c = getCredentialConsistency();
          updateCredentialGuidance();

          const enabled = proxyEnabledInput.checked;
          if (enabled && c.parsed.empty) {
            errBox.textContent = "Proxy URL must be set before enabling the proxy.";
            errBox.classList.remove("hidden");
            proxyUrlInput.focus();
            return;
          }
          if (!c.parsed.empty && c.parsed.error) {
            errBox.textContent = c.parsed.error;
            errBox.classList.remove("hidden");
            proxyUrlInput.focus();
            return;
          }
          if (c.parsed.empty && c.typedPassword.length > 0) {
            errBox.textContent = "Enter a proxy URL before setting a proxy password.";
            errBox.classList.remove("hidden");
            proxyUrlInput.focus();
            return;
          }
          if (c.pivotRequiresPasswordAction) {
            errBox.textContent =
              "Changing proxy URL or username while a password is saved requires entering a new password or checking 'Clear saved password'.";
            errBox.classList.remove("hidden");
            proxyPasswordInput.focus();
            return;
          }
          if (c.typedPassword.length > 0 && !c.currentUsername) {
            errBox.textContent = "Proxy username is required when setting a proxy password.";
            errBox.classList.remove("hidden");
            proxyUsernameInput.focus();
            return;
          }
          if (
            enabled &&
            c.parsed.scheme === "socks5" &&
            c.currentUsername &&
            !c.typedPassword &&
            !c.canReuseSavedPassword
          ) {
            errBox.textContent = "SOCKS5 authentication requires both username and password (RFC 1929).";
            errBox.classList.remove("hidden");
            proxyPasswordInput.focus();
            return;
          }

          const nextUrl = c.parsed.empty ? null : c.parsed.canonicalUrl;
          const nextUsername = nextUrl ? c.currentUsername || null : null;
          const nextNoProxy = parseNoProxyInput(proxyNoProxyInput.value);
          const nextCaCert = proxyCaCertInput.value.trim() || null;

          const proxyPatch = {
            enabled,
            url: nextUrl,
            username: nextUsername,
            no_proxy: nextNoProxy,
            ca_cert_path: nextCaCert,
          };
          const clearingSavedPassword =
            savedHasPassword && (c.clearPassword || c.willAutoClearPassword || !nextUrl);
          if (nextUrl && c.typedPassword.length > 0) {
            proxyPatch.password = c.typedPassword;
          } else if (clearingSavedPassword) {
            proxyPatch.password = null;
          }

          const wasEnabled = Boolean(savedProxy.enabled);
          const proxyChanged =
            enabled !== wasEnabled ||
            nextUrl !== (savedProxy.url || null) ||
            nextUsername !== (savedProxy.username || null) ||
            Object.prototype.hasOwnProperty.call(proxyPatch, "password") ||
            JSON.stringify(nextNoProxy) !== JSON.stringify(savedProxy.no_proxy || []) ||
            nextCaCert !== (savedProxy.ca_cert_path || null);

          saveBtn.disabled = true;
          saveBtn.textContent = "Saving…";
          state.isSavingSettings = true;
          try {
            const customModels = fields.custom_models.value
              .split(/[,\n]/)
              .map((s) => s.trim())
              .filter(Boolean);
            await apiFetch("/api/settings", {
              method: "PATCH",
              body: {
                agy_binary_path: fields.agy_binary_path.value.trim() || null,
                canonical_shared_root: fields.canonical_shared_root.value.trim(),
                t3_profile_dir: fields.t3_profile_dir.value.trim() || null,
                web_ui_port: Number.parseInt(fields.web_ui_port.value, 10),
                max_concurrent_probes: Number.parseInt(fields.max_concurrent_probes.value, 10),
                max_concurrent_sessions_per_account: Number.parseInt(
                  fields.max_concurrent_sessions_per_account.value,
                  10,
                ),
                proactive_switch_threshold: Number.parseFloat(
                  fields.proactive_switch_threshold.value,
                ),
                idle_evict_secs: Number.parseInt(fields.idle_evict_secs.value, 10),
                max_failovers_per_turn: Number.parseInt(fields.max_failovers_per_turn.value, 10),
                hot_tier_size: Number.parseInt(fields.hot_tier_size.value, 10),
                custom_models: customModels,
                proxy: proxyPatch,
              },
            });
            if (proxyChanged && enabled) {
              showToast(
                "Settings saved. Idle agy instances are being recycled; active sessions will switch on their next turn. Restart any in-progress login flow to use the new proxy.",
                "ok",
              );
            } else if (wasEnabled && !enabled) {
              showToast(
                "Settings saved. Proxy disabled; idle agy instances are being recycled; active sessions will switch on their next turn.",
                "ok",
              );
            } else {
              showToast("Daemon settings updated.", "ok");
            }
            closeModal();
            await refreshPoolData({ silent: true });
          } catch (err) {
            errBox.textContent = err.message || "Failed to update settings.";
            errBox.classList.remove("hidden");
          } finally {
            state.isSavingSettings = false;
            saveBtn.disabled = false;
            saveBtn.textContent = "Save Settings";
          }
        },
      },
      externalUpdateBanner,
      h(
        "div",
        { className: "field-grid" },
        h("label", { className: "field" }, h("span", { textContent: "Explicit agy Binary Path" }), fields.agy_binary_path),
        h("label", { className: "field" }, h("span", { textContent: "Canonical Shared Root" }), fields.canonical_shared_root),
        h("label", { className: "field" }, h("span", { textContent: "T3 Drop-In Profile Dir" }), fields.t3_profile_dir),
        h("label", { className: "field" }, h("span", { textContent: "Preferred Web UI Port" }), fields.web_ui_port),
        h("label", { className: "field" }, h("span", { textContent: "Max Concurrent Usage Probes" }), fields.max_concurrent_probes),
        h("label", { className: "field" }, h("span", { textContent: "Max Concurrent Sessions / Account (0 = off)" }), fields.max_concurrent_sessions_per_account),
        h("label", { className: "field" }, h("span", { textContent: "Proactive Switch Threshold (0.0 - 1.0)" }), fields.proactive_switch_threshold),
        h("label", { className: "field" }, h("span", { textContent: "Idle Evict Timeout (seconds)" }), fields.idle_evict_secs),
        h("label", { className: "field" }, h("span", { textContent: "Max Failovers / Turn" }), fields.max_failovers_per_turn),
        h("label", { className: "field" }, h("span", { textContent: "Hot Quota Tier Size" }), fields.hot_tier_size),
      ),
      h("label", { className: "field" }, h("span", { textContent: "Custom Model Slugs" }), fields.custom_models),
      proxySection,
      errBox,
    );

    openModal("Daemon Settings", [form], [cancelBtn, saveBtn], true);
    state.openDrawerMode = "settings";
    state.settingsExternalUpdateBanner = externalUpdateBanner;

    if (options && options.focusProxy) {
      window.requestAnimationFrame(() => {
        if (typeof proxySection.scrollIntoView === "function") {
          proxySection.scrollIntoView({ behavior: "smooth", block: "start" });
        }
        proxyUrlInput.focus({ preventScroll: true });
      });
    }
  } catch (err) {
    showToast(err.message || "Failed to load settings.", "danger");
  }
}

/* Doctor Modal */

async function runDoctor(repairLinks) {
  try {
    const report = await apiFetch(
      repairLinks ? "/api/doctor/repair-links" : "/api/doctor",
      { method: repairLinks ? "POST" : "GET" },
    );

    const overallCls =
      report.overall_status === "pass"
        ? "badge-ok"
        : report.overall_status === "warn"
          ? "badge-warn"
          : "badge-danger";

    const rows = (report.checks || []).map((c) => {
      const cls =
        c.status === "pass" ? "badge-ok" : c.status === "warn" ? "badge-warn" : "badge-danger";
      return h(
        "tr",
        null,
        h("td", { className: "mono", textContent: c.name }),
        h(
          "td",
          null,
          h("span", { className: `badge ${cls}`, textContent: c.status }),
          c.repaired ? h("span", { className: "badge badge-info", textContent: "repaired" }) : null,
        ),
        h("td", { textContent: c.message }),
      );
    });

    openModal(
      repairLinks ? "Doctor — Links Repaired" : "System Doctor Report",
      [
        h(
          "div",
          { className: "row-wrap" },
          h("span", { className: `badge ${overallCls}`, textContent: `Overall: ${report.overall_status}` }),
          h("span", { className: "acct-sub mono", textContent: `data_dir: ${report.data_dir}` }),
          h("span", { className: "acct-sub mono", textContent: `shared: ${report.canonical_shared_root}` }),
        ),
        h(
          "table",
          { className: "subtable" },
          h(
            "thead",
            null,
            h("tr", null, h("th", { textContent: "Check" }), h("th", { textContent: "Status" }), h("th", { textContent: "Message" })),
          ),
          h("tbody", null, ...rows),
        ),
      ],
      [
        h("button", {
          type: "button",
          className: "btn btn-secondary",
          textContent: "Repair Links",
          onClick: () => runDoctor(true),
        }),
        h("button", { type: "button", className: "btn btn-primary", textContent: "Close", onClick: closeModal }),
      ],
      true,
    );
    if (repairLinks) {
      showToast("Link repair check completed.", "ok");
    }
  } catch (err) {
    showToast(err.message || "Doctor check failed.", "danger");
  }
}

/* Sessions & Failover Audit Modal */

async function refreshSessionsAndFailovers() {
  const [sessions, failovers] = await Promise.all([
    apiFetch("/api/sessions"),
    apiFetch("/api/failover-events?limit=100"),
  ]);
  state.sessionsCache = Array.isArray(sessions) ? sessions : [];
  state.failoversCache = Array.isArray(failovers) ? failovers : [];
  if (state.openDrawerMode === "sessions") {
    renderSessionsAndFailoversBody();
  }
}

function renderSessionsAndFailoversBody() {
  const labelFor = (accountId) => {
    if (!accountId) return "—";
    const found = state.accounts.find((a) => a.record.id === accountId);
    return found ? `${found.record.label} (${accountId})` : accountId;
  };

  const sessionRows = (state.sessionsCache || []).map((s) =>
    h(
      "tr",
      null,
      h("td", { className: "mono", textContent: s.session_id }),
      h("td", { textContent: labelFor(s.active_account_id) }),
      h("td", { className: "mono", textContent: s.selected_model || "—" }),
      h(
        "td",
        null,
        s.has_live_lock
          ? h("span", {
              className: "badge badge-ok",
              textContent: s.upstream_pid ? `Locked (PID ${s.upstream_pid})` : "Locked",
            })
          : h("span", { className: "badge badge-neutral", textContent: "Idle" }),
      ),
      h("td", { className: "mono", textContent: s.cwd }),
      h("td", { textContent: formatDateTime(s.last_turn_at || s.updated_at) }),
    ),
  );

  const failoverRows = (state.failoversCache || []).map((f) =>
    h(
      "tr",
      null,
      h("td", { textContent: formatDateTime(f.created_at) }),
      h("td", { className: "mono", textContent: f.session_id }),
      h("td", {
        textContent: `${f.from_account_id ? labelFor(f.from_account_id) : "none"} → ${labelFor(f.to_account_id)}`,
      }),
      h("td", { className: "mono", textContent: f.model_id || "—" }),
      h("td", null, h("span", { className: "badge badge-warn", textContent: f.reason })),
      h("td", { textContent: f.detail || "—" }),
    ),
  );

  openModal(
    "Live Sessions & Failover Audit Log",
    [
      h("h3", { textContent: `Active & Tracked Sessions (${sessionRows.length})` }),
      sessionRows.length === 0
        ? h("p", { className: "muted", textContent: "No tracked sessions recorded yet." })
        : h(
            "table",
            { className: "subtable" },
            h(
              "thead",
              null,
              h(
                "tr",
                null,
                h("th", { textContent: "Session UUID" }),
                h("th", { textContent: "Account" }),
                h("th", { textContent: "Model" }),
                h("th", { textContent: "Lock / PID" }),
                h("th", { textContent: "Workspace" }),
                h("th", { textContent: "Last Activity" }),
              ),
            ),
            h("tbody", null, ...sessionRows),
          ),
      h("h3", { textContent: `Recent Failover Events (${failoverRows.length})` }),
      failoverRows.length === 0
        ? h("p", { className: "muted", textContent: "No failover events recorded." })
        : h(
            "table",
            { className: "subtable" },
            h(
              "thead",
              null,
              h(
                "tr",
                null,
                h("th", { textContent: "Time" }),
                h("th", { textContent: "Session" }),
                h("th", { textContent: "Switch" }),
                h("th", { textContent: "Model" }),
                h("th", { textContent: "Reason" }),
                h("th", { textContent: "Detail" }),
              ),
            ),
            h("tbody", null, ...failoverRows),
          ),
    ],
    [
      h("button", {
        type: "button",
        className: "btn btn-secondary",
        textContent: "Refresh",
        onClick: () => refreshSessionsAndFailovers(),
      }),
      h("button", { type: "button", className: "btn btn-primary", textContent: "Close", onClick: closeModal }),
    ],
    true,
  );
  state.openDrawerMode = "sessions";
}

async function openSessionsAndFailoversModal() {
  try {
    state.openDrawerMode = "sessions";
    await refreshSessionsAndFailovers();
  } catch (err) {
    state.openDrawerMode = null;
    showToast(err.message || "Failed to load sessions and failover log.", "danger");
  }
}

/* Event Bindings & Boot */

function bindEvents() {
  dom.toggleTokenVisibility.addEventListener("click", () => {
    const isPass = dom.authTokenInput.type === "password";
    dom.authTokenInput.type = isPass ? "text" : "password";
    dom.toggleTokenVisibility.textContent = isPass ? "Hide" : "Show";
  });

  dom.authForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const candidate = dom.authTokenInput.value.trim();
    if (!candidate) return;
    saveToken(candidate);
    try {
      const [overview, accounts] = await Promise.all([
        apiFetch("/api/overview"),
        apiFetch("/api/accounts"),
      ]);
      state.overview = overview;
      state.accounts = Array.isArray(accounts) ? accounts : [];
      enterAuthenticatedState();
      renderAll();
      startSse();
    } catch (err) {
      if (err.status !== 401) {
        dom.authError.textContent = err.message || "Failed to authenticate.";
        dom.authError.classList.remove("hidden");
      }
    }
  });

  dom.accountSearch.addEventListener("input", () => {
    state.searchQuery = dom.accountSearch.value;
    renderAccountsTable();
  });

  dom.btnRefreshAll.addEventListener("click", async () => {
    try {
      await apiFetch("/api/accounts/refresh-all", { method: "POST" });
      showToast("Triggered pool-wide quota refresh.", "ok");
      await refreshPoolData({ silent: true });
    } catch (err) {
      showToast(err.message || "Failed to refresh all quotas.", "danger");
    }
  });

  dom.btnRepairLinks.addEventListener("click", () => runDoctor(true));
  dom.btnOpenDoctor.addEventListener("click", () => runDoctor(false));
  dom.btnAddAccount.addEventListener("click", openAddAccountWizard);
  dom.btnOpenOverrides.addEventListener("click", openOverridesModal);
  dom.btnOpenSettings.addEventListener("click", () => openSettingsModal());
  if (dom.proxyStatusPill) {
    dom.proxyStatusPill.addEventListener("click", () => openSettingsModal({ focusProxy: true }));
  }
  dom.btnOpenSessions.addEventListener("click", openSessionsAndFailoversModal);
  dom.btnLockSession.addEventListener("click", () => enterLockedState(null));

  dom.modalCloseBtn.addEventListener("click", closeModal);
  dom.modalBackdrop.addEventListener("click", (e) => {
    if (e.target === dom.modalBackdrop) closeModal();
  });
  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !dom.modalBackdrop.classList.contains("hidden")) {
      closeModal();
    }
  });

  window.setInterval(updateLiveCountdowns, 1000);
}

async function boot() {
  bindEvents();
  const initialToken = loadStoredToken();
  if (!initialToken) {
    enterLockedState(null);
    return;
  }

  saveToken(initialToken);
  try {
    const [overview, accounts] = await Promise.all([
      apiFetch("/api/overview"),
      apiFetch("/api/accounts"),
    ]);
    state.overview = overview;
    state.accounts = Array.isArray(accounts) ? accounts : [];
    enterAuthenticatedState();
    renderAll();
    startSse();
  } catch (err) {
    if (err.status !== 401) {
      enterLockedState(err.message || "Unable to connect to daemon.");
    }
  }
}

boot();
