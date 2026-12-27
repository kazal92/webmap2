"use strict";

const UPLOAD_CONCURRENCY = 4;
const RECORD_TIMEOUT_MS = 30000;
const DEFAULT_SERVER_URL = "http://127.0.0.1:9000";
const PROJECT_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;

function validateProjectId(raw) {
  const clean = typeof raw === "string" ? raw.trim() : "";
  if (!PROJECT_ID_RE.test(clean)) {
    return {
      ok: false,
      id: clean,
      error: "프로젝트 ID는 영문, 숫자, '-', '_'만 사용할 수 있습니다 (1~64자).",
    };
  }
  return { ok: true, id: clean, error: "" };
}

function formatProjectOptionLabel(project) {
  const id = String(project && project.id ? project.id : "").trim();
  const name = String(project && project.name ? project.name : "").trim();
  const routes = Number(project && project.counts && project.counts.routes != null ? project.counts.routes : 0);
  const base = name && name !== id ? `${name} (${id})` : id;
  return `${base} · 경로 ${routes}`;
}

function pickSelectedProjectId(projects, preferredId) {
  const list = Array.isArray(projects) ? projects : [];
  const pref = typeof preferredId === "string" ? preferredId.trim() : "";
  if (pref && list.some((p) => p && p.id === pref)) {
    return pref;
  }
  return list.length > 0 && list[0] && list[0].id ? String(list[0].id) : "";
}

function sanitizeTriggerLabel(raw) {
  if (typeof raw !== "string") return "";
  return raw.replace(/\s+/g, " ").trim().slice(0, 60);
}

function composeHierarchicalTrigger(
  activeView,
  rawLabel,
  { isPrimaryView = false, pageMenuName = "" } = {}
) {
  const label = sanitizeTriggerLabel(rawLabel);
  if (!label) return "";
  const view = sanitizeTriggerLabel(activeView);
  if (isPrimaryView || !view || view === label) return label;
  if (label.startsWith(`${view} > `)) return label.slice(0, 100);
  if (pageMenuName && (pageMenuName === view || pageMenuName.endsWith(` > ${view}`))) {
    return label;
  }
  return `${view} > ${label}`.slice(0, 100);
}

function hasActiveClassToken(className) {
  if (!className || typeof className !== "string") return false;
  const tokens = className.trim().split(/\s+/);
  for (const tok of tokens) {
    if (!tok) continue;
    if (/(?:in|de|un|non[-_]?)(?:active|selected)/i.test(tok)) continue;
    if (/(?:^|[-_])(?:active|selected|current|on)$/i.test(tok)) return true;
  }
  return false;
}

function detectSiblingClassToggle(beforeClasses, afterClasses, clickedIdx) {
  if (!Array.isArray(beforeClasses) || !Array.isArray(afterClasses)) return false;
  const len = beforeClasses.length;
  if (len < 2 || len > 10 || afterClasses.length !== len) return false;
  if (clickedIdx < 0 || clickedIdx >= len) return false;
  if (String(beforeClasses[clickedIdx] || "") === String(afterClasses[clickedIdx] || "")) {
    return false;
  }
  let otherChanged = 0;
  for (let i = 0; i < len; i += 1) {
    if (i === clickedIdx) continue;
    if (String(beforeClasses[i] || "") !== String(afterClasses[i] || "")) {
      otherChanged += 1;
    }
  }
  return otherChanged >= 1 && otherChanged <= 2;
}

function sanitizeRoleLabel(raw) {
  if (typeof raw !== "string") return "";
  return raw.replace(/\s+/g, " ").trim().slice(0, 40);
}

function normalizePageKey(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  try {
    const u = new URL(rawUrl.trim());
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    let path = u.pathname || "/";
    if (path.length > 1) path = path.replace(/\/+$/, "") || "/";
    let hashPart = "";
    if (u.hash && u.hash.startsWith("#/")) {
      let hp = u.hash.split("?")[0].trim();
      if (hp.length > 2) hp = hp.replace(/\/+$/, "") || "#/";
      hashPart = hp;
    }
    return `${u.origin.toLowerCase()}${path}${hashPart}`;
  } catch {
    return "";
  }
}

function pagePathFromUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return "/";
  try {
    const u = new URL(rawUrl.trim());
    let path = u.pathname || "/";
    if (path.length > 1) path = path.replace(/\/+$/, "") || "/";
    if (u.hash && u.hash.startsWith("#/")) {
      let hp = u.hash.split("?")[0].trim();
      if (hp.length > 2) hp = hp.replace(/\/+$/, "") || "#/";
      return `${path}${hp}`;
    }
    return path;
  } catch {
    return "/";
  }
}

function isNavigationTargetUrl(linkHref, currentUrl) {
  if (!linkHref || typeof linkHref !== "string") return false;
  const trimmed = linkHref.trim();
  if (!trimmed || trimmed.startsWith("#") || /^(javascript|mailto|tel):/i.test(trimmed)) {
    return false;
  }
  let resolved = trimmed;
  if (currentUrl && typeof currentUrl === "string") {
    try {
      resolved = new URL(trimmed, currentUrl).href;
    } catch {
      resolved = trimmed;
    }
  }
  const targetKey = normalizePageKey(resolved);
  if (!targetKey) return false;
  const curKey = normalizePageKey(currentUrl);
  if (!curKey) return true;
  return targetKey !== curKey;
}

function transitionPageContext(prevPageCtx, prevTriggerCtx, nextUrl) {
  const nextKey = normalizePageKey(nextUrl);
  if (!nextKey) {
    return { pageCtx: prevPageCtx, triggerCtx: prevTriggerCtx, changed: false };
  }
  const prevKey = normalizePageKey(
    prevPageCtx && typeof prevPageCtx === "object" ? prevPageCtx.page_url || "" : ""
  );
  const cleanUrl = String(nextUrl).trim();
  if (nextKey !== prevKey) {
    return {
      pageCtx: {
        page_url: cleanUrl,
        page_path: pagePathFromUrl(cleanUrl),
        page_key: nextKey,
        page_title: "",
        heading: "",
        active_nav: "",
        active_view: "",
        breadcrumb: [],
        menu_name: "",
      },
      triggerCtx: null,
      changed: true,
    };
  }
  const base = prevPageCtx && typeof prevPageCtx === "object" ? prevPageCtx : {};
  return {
    pageCtx: {
      ...base,
      page_url: cleanUrl,
      page_path: base.page_path || pagePathFromUrl(cleanUrl),
      page_key: nextKey,
    },
    triggerCtx: prevTriggerCtx,
    changed: false,
  };
}

function deriveMenuName({ breadcrumb, activeNav, heading, title, pagePath } = {}) {
  if (Array.isArray(breadcrumb)) {
    const cleanBc = breadcrumb.map((x) => sanitizeTriggerLabel(String(x || ""))).filter(Boolean);
    if (cleanBc.length > 0) {
      return cleanBc.slice(0, 4).join(" > ").slice(0, 80);
    }
  }
  for (const cand of [activeNav, heading, title, pagePath]) {
    const clean = sanitizeTriggerLabel(String(cand || ""));
    if (clean) return clean.slice(0, 80);
  }
  return "/";
}

function resolvePageContextForRequest(
  pageCtx,
  triggerCtx,
  nowMs,
  { windowMs = 3000, resourceType = "", documentUrl = "" } = {}
) {
  let effCtx = pageCtx && typeof pageCtx === "object" ? pageCtx : {};
  let effTrigger = triggerCtx && typeof triggerCtx === "object" ? triggerCtx : null;

  if (documentUrl) {
    const docKey = normalizePageKey(documentUrl);
    const ctxKey = normalizePageKey(effCtx.page_url || "");
    if (docKey && (!ctxKey || docKey !== ctxKey)) {
      const transitioned = transitionPageContext(effCtx, effTrigger, documentUrl);
      effCtx = transitioned.pageCtx;
      effTrigger = transitioned.triggerCtx;
    }
  }

  const pageUrl = typeof effCtx.page_url === "string" ? effCtx.page_url.trim() : "";
  const pageKey = effCtx.page_key || normalizePageKey(pageUrl);
  const pageTitle = sanitizeTriggerLabel(effCtx.page_title || "");
  const heading = sanitizeTriggerLabel(effCtx.heading || "");
  const activeNav = sanitizeTriggerLabel(effCtx.active_nav || "");
  const breadcrumb = Array.isArray(effCtx.breadcrumb)
    ? effCtx.breadcrumb.map((x) => sanitizeTriggerLabel(String(x || ""))).filter(Boolean).slice(0, 6)
    : [];
  const rawMenuName = sanitizeTriggerLabel(effCtx.menu_name || "");
  const hasDomMeta = Boolean(rawMenuName || breadcrumb.length > 0 || activeNav || heading || pageTitle);
  const menuName =
    rawMenuName ||
    (hasDomMeta
      ? deriveMenuName({
          breadcrumb,
          activeNav,
          heading,
          title: pageTitle,
          pagePath: effCtx.page_path || "/",
        })
      : "");

  const isDoc = String(resourceType || "") === "Document";
  const elapsed =
    effTrigger && typeof effTrigger.ts === "number" ? Number(nowMs || 0) - effTrigger.ts : -1;
  const fresh = Boolean(effTrigger && elapsed >= 0 && elapsed <= windowMs);
  const samePage = Boolean(
    !effTrigger || !effTrigger.page_key || !pageKey || effTrigger.page_key === pageKey
  );
  const notNavCross = Boolean(!effTrigger || effTrigger.kind !== "nav_cross");
  const rawTrigLabel =
    !isDoc && fresh && samePage && notNavCross ? sanitizeTriggerLabel(effTrigger.label || "") : "";
  const activeView = sanitizeTriggerLabel(
    (effTrigger && effTrigger.active_view) || effCtx.active_view || ""
  );
  const trigLabel = rawTrigLabel
    ? composeHierarchicalTrigger(activeView, rawTrigLabel, {
        isPrimaryView: Boolean(effTrigger && effTrigger.is_primary_view),
        pageMenuName: menuName,
      })
    : "";
  const trigKind =
    !isDoc && fresh && samePage && notNavCross && trigLabel ? String(effTrigger.kind || "click") : "load";

  return {
    page_url: pageUrl,
    page_title: pageTitle,
    menu_name: menuName,
    heading,
    breadcrumb,
    trigger_label: trigLabel || "페이지 로드",
    trigger_kind: trigKind,
  };
}

const TWO_LEVEL_SUFFIXES = new Set([
  "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr", "re.kr", "pe.kr", "mil.kr",
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
  "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
  "com.tw", "org.tw", "net.tw",
  "com.sg", "org.sg", "com.hk", "org.hk",
  "co.nz", "org.nz", "com.br", "org.br",
  "co.in", "org.in", "net.in", "co.th", "com.vn",
]);

function isIpLiteral(host) {
  const clean = (host || "").replace(/^\[|\]$/g, "");
  if (!clean) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)) return true;
  if (clean.includes(":")) return true;
  return false;
}

function originOf(url) {
  if (!url || typeof url !== "string") return "";
  try {
    const u = new URL(url.trim());
    if (u.protocol !== "http:" && u.protocol !== "https:" && u.protocol !== "ws:" && u.protocol !== "wss:") {
      return "";
    }
    return u.origin.toLowerCase();
  } catch {
    return "";
  }
}

function httpOriginOf(url) {
  const orig = originOf(url);
  if (orig.startsWith("wss://")) return "https://" + orig.slice(6);
  if (orig.startsWith("ws://")) return "http://" + orig.slice(5);
  return orig;
}

function hostOf(url) {
  if (!url || typeof url !== "string") return "";
  try {
    return new URL(url.trim()).hostname.toLowerCase().replace(/\.+$/, "");
  } catch {
    return "";
  }
}

function siteDomain(host) {
  const clean = (host || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!clean) return "";
  if (clean === "localhost" || isIpLiteral(clean)) return clean;
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 1) return clean;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (TWO_LEVEL_SUFFIXES.has(lastTwo)) {
    if (parts.length >= 3) {
      return `${parts[parts.length - 3]}.${lastTwo}`;
    }
    return lastTwo;
  }
  return lastTwo;
}

function inCaptureScope(targetUrl, scopeOrigin, includeSubdomains = true) {
  const normScope = httpOriginOf(scopeOrigin);
  const normTarget = httpOriginOf(targetUrl);
  if (!normScope || !normTarget) return false;
  if (normTarget === normScope) return true;
  if (!includeSubdomains) return false;

  const scopeHost = hostOf(normScope);
  const targetHost = hostOf(normTarget);
  if (!scopeHost || !targetHost) return false;
  if (TWO_LEVEL_SUFFIXES.has(scopeHost)) {
    return targetHost === scopeHost;
  }
  const scopeDom = siteDomain(scopeHost);
  const targetDom = siteDomain(targetHost);
  if (!scopeDom || scopeDom !== targetDom) return false;
  return targetHost === scopeDom || targetHost.endsWith(`.${scopeDom}`);
}

function addAttachedTabId(state, tabId) {
  if (tabId == null || !state) return [];
  const prev = Array.isArray(state.attachedTabIds)
    ? state.attachedTabIds.filter((id) => id != null)
    : state.tabId != null
      ? [state.tabId]
      : [];
  const next = prev.includes(tabId) ? prev.slice() : [...prev, tabId];
  state.attachedTabIds = next;
  state.tabId = next.length > 0 ? next[0] : null;
  return next;
}

function removeAttachedTabId(state, tabId) {
  if (!state) return [];
  const prev = Array.isArray(state.attachedTabIds)
    ? state.attachedTabIds.filter((id) => id != null)
    : state.tabId != null
      ? [state.tabId]
      : [];
  const next = prev.filter((id) => id !== tabId);
  state.attachedTabIds = next;
  state.tabId = next.length > 0 ? next[0] : null;
  return next;
}

function shouldAutoAttachNewTab({
  status,
  autoAttachNewTabs,
  tabId,
  url,
  isNewTab,
  attachedTabIds = [],
  scopeOrigin = "",
  includeSubdomains = true,
}) {
  if (status !== "active" || !autoAttachNewTabs || !isNewTab || tabId == null) {
    return false;
  }
  if (Array.isArray(attachedTabIds) && attachedTabIds.includes(tabId)) {
    return false;
  }
  if (typeof url !== "string" || !/^https?:\/\//i.test(url.trim())) {
    return false;
  }
  return inCaptureScope(url, scopeOrigin, includeSubdomains);
}

function createUploadQueue({
  concurrency = UPLOAD_CONCURRENCY,
  timeoutMs = RECORD_TIMEOUT_MS,
  uploader,
}) {
  const pending = [];
  let active = 0;
  let completed = 0;
  let failed = 0;
  const idleWaiters = [];
  const activeControllers = new Set();

  function notifyIfIdle() {
    if (active === 0 && pending.length === 0) {
      while (idleWaiters.length > 0) {
        const resolve = idleWaiters.shift();
        resolve({ timedOut: false });
      }
    }
  }

  function pump() {
    while (active < concurrency && pending.length > 0) {
      const task = pending.shift();
      active += 1;
      const controller = new AbortController();
      activeControllers.add(controller);
      const timer = setTimeout(() => controller.abort(new Error("Upload timeout")), timeoutMs);

      Promise.resolve()
        .then(() => uploader(task.payload, { signal: controller.signal }))
        .then((res) => {
          completed += 1;
          task.resolve(res);
        })
        .catch((err) => {
          failed += 1;
          task.reject(err);
        })
        .finally(() => {
          clearTimeout(timer);
          activeControllers.delete(controller);
          active -= 1;
          pump();
          notifyIfIdle();
        });
    }
  }

  function cancelAll(reason = new Error("Upload canceled")) {
    while (pending.length > 0) {
      const task = pending.shift();
      failed += 1;
      task.reject(reason);
    }
    for (const controller of activeControllers) {
      controller.abort(reason);
    }
    notifyIfIdle();
  }

  return {
    enqueue(payload) {
      return new Promise((resolve, reject) => {
        pending.push({ payload, resolve, reject });
        pump();
      });
    },
    cancelAll,
    drain(options = {}) {
      const { maxWaitMs = 0, abortOnTimeout = false } = options || {};
      if (active === 0 && pending.length === 0) {
        return Promise.resolve({ timedOut: false });
      }
      return new Promise((resolve) => {
        let timer = null;
        const onIdle = (res) => {
          if (timer) clearTimeout(timer);
          resolve(res || { timedOut: false });
        };
        idleWaiters.push(onIdle);
        if (maxWaitMs > 0) {
          timer = setTimeout(() => {
            const idx = idleWaiters.indexOf(onIdle);
            if (idx >= 0) idleWaiters.splice(idx, 1);
            if (abortOnTimeout) {
              cancelAll(new Error("Stop drain timeout"));
            }
            resolve({ timedOut: true });
          }, maxWaitMs);
        }
      });
    },
    stats() {
      return {
        active,
        queued: pending.length,
        completed,
        failed,
      };
    },
  };
}

async function stopCaptureSession({
  state,
  detachDebugger,
  uploadQueue,
  stopRemoteSession,
  clearLocalContext,
  saveState,
  drainMaxWaitMs = 2000,
}) {
  const prevTabSet = new Set();
  if (Array.isArray(state.attachedTabIds)) {
    for (const tid of state.attachedTabIds) {
      if (tid != null) prevTabSet.add(tid);
    }
  }
  if (state.tabId != null) prevTabSet.add(state.tabId);
  const prevTabIds = Array.from(prevTabSet);
  const prevSessionId = state.sessionId;
  let drainTimedOut = false;
  let remoteStopError = "";

  state.status = "stopping";
  state.tabId = null;
  state.attachedTabIds = [];

  if (typeof clearLocalContext === "function") {
    clearLocalContext();
  }

  if (typeof detachDebugger === "function") {
    for (const tid of prevTabIds) {
      try {
        await detachDebugger(tid);
      } catch {
        // Already detached or tab closed
      }
    }
  }

  if (uploadQueue && typeof uploadQueue.drain === "function") {
    const drainRes = await uploadQueue.drain({
      maxWaitMs: drainMaxWaitMs,
      abortOnTimeout: true,
    });
    drainTimedOut = Boolean(drainRes && drainRes.timedOut);
  }

  state.sessionId = null;
  state.browserToken = null;
  state.status = "stopped";

  if (prevSessionId && typeof stopRemoteSession === "function") {
    try {
      await stopRemoteSession(prevSessionId);
    } catch (err) {
      remoteStopError = String((err && err.message) || err || "연결 실패");
    }
  }

  if (remoteStopError) {
    state.lastError = `서버 연결이 끊겨 로컬 캡처만 중지했습니다 (${remoteStopError})`;
  } else if (drainTimedOut) {
    state.lastError = "일부 대기 업로드를 취소하고 로컬 캡처를 중지했습니다.";
  } else {
    state.lastError = "";
  }

  if (typeof saveState === "function") {
    try {
      await saveState();
    } catch {
      // ignore storage error on stop
    }
  }

  return { ok: true, state, remoteStopError, drainTimedOut };
}

class RequestTracker {
  constructor() {
    this.entries = new Map();
  }

  onRequestWillBeSent(params, pageContext = null) {
    const id = params.requestId;
    if (!id || !params.request) return;
    const prev = this.entries.get(id);
    const redirectChain = prev ? [...prev.redirectChain] : [];

    if (params.redirectResponse && prev) {
      redirectChain.push({
        url: prev.url,
        method: prev.method,
        status: params.redirectResponse.status,
        location:
          (params.redirectResponse.headers &&
            (params.redirectResponse.headers.location || params.redirectResponse.headers.Location)) ||
          "",
      });
    }

    const effPageCtx =
      pageContext && pageContext.page_url
        ? pageContext
        : prev && prev.pageContext
          ? prev.pageContext
          : null;

    this.entries.set(id, {
      requestId: id,
      url: params.request.url,
      method: (params.request.method || "GET").toUpperCase(),
      requestHeaders: { ...(params.request.headers || {}) },
      wireRequestHeaders: prev ? { ...prev.wireRequestHeaders } : {},
      requestBody: params.request.postData || "",
      initiatorUrl: (params.initiator && params.initiator.url) || (prev ? prev.initiatorUrl : ""),
      resourceType: params.type || (prev ? prev.resourceType : ""),
      startTs: prev ? prev.startTs : Number(params.timestamp || 0),
      startedAt: prev ? prev.startedAt : new Date().toISOString(),
      redirectChain,
      pageContext: effPageCtx,
      status: null,
      mimeType: "",
      responseHeaders: {},
      durationMs: 0,
    });
  }

  onRequestWillBeSentExtraInfo(params) {
    const id = params.requestId;
    if (!id) return;
    const entry = this.entries.get(id);
    if (!entry) {
      this.entries.set(id, {
        requestId: id,
        url: "",
        method: "GET",
        requestHeaders: {},
        wireRequestHeaders: { ...(params.headers || {}) },
        requestBody: "",
        initiatorUrl: "",
        resourceType: "",
        startTs: 0,
        startedAt: new Date().toISOString(),
        redirectChain: [],
        status: null,
        mimeType: "",
        responseHeaders: {},
        durationMs: 0,
      });
      return;
    }
    entry.wireRequestHeaders = {
      ...entry.wireRequestHeaders,
      ...(params.headers || {}),
    };
  }

  onResponseReceived(params) {
    const entry = this.entries.get(params.requestId);
    if (!entry || !params.response) return;
    entry.status = params.response.status;
    entry.mimeType = params.response.mimeType || "";
    entry.responseHeaders = { ...(params.response.headers || {}) };
    if (params.type) entry.resourceType = params.type;
    const endTs = Number(params.timestamp || 0);
    if (entry.startTs > 0 && endTs >= entry.startTs) {
      entry.durationMs = Math.round((endTs - entry.startTs) * 1000 * 100) / 100;
    }
  }

  consumeRecord(requestId, responseBody = "") {
    const entry = this.entries.get(requestId);
    if (!entry || !entry.url) return null;
    this.entries.delete(requestId);
    const wire =
      Object.keys(entry.wireRequestHeaders).length > 0
        ? entry.wireRequestHeaders
        : entry.requestHeaders;
    return {
      url: entry.url,
      method: entry.method,
      status: entry.status,
      mime_type: entry.mimeType,
      resource_type: entry.resourceType,
      request_headers: entry.requestHeaders,
      wire_request_headers: wire,
      request_body: entry.requestBody,
      response_headers: entry.responseHeaders,
      response_body: responseBody || "",
      redirect_chain: entry.redirectChain,
      initiator_url: entry.initiatorUrl,
      page_context: entry.pageContext || undefined,
      started_at: entry.startedAt,
      duration_ms: entry.durationMs,
    };
  }
}

class WebSocketTracker {
  constructor() {
    this.connections = new Map();
  }

  onWebSocketCreated(params) {
    if (!params || !params.requestId || !params.url) return;
    this.connections.set(params.requestId, {
      connectionId: params.requestId,
      url: params.url,
    });
  }

  onWebSocketClosed(params) {
    if (!params || !params.requestId) return;
    this.connections.delete(params.requestId);
  }

  buildFrame(direction, params) {
    if (!params || !params.requestId) return null;
    const conn = this.connections.get(params.requestId);
    if (!conn || !conn.url) return null;
    const resp = params.response || {};
    return {
      connection_id: conn.connectionId,
      url: conn.url,
      protocol: "ws",
      direction,
      opcode: Number(resp.opcode ?? 1),
      event_type: "",
      payload: typeof resp.payloadData === "string" ? resp.payloadData : "",
      timestamp_iso: new Date().toISOString(),
    };
  }

  onWebSocketFrameSent(params) {
    return this.buildFrame("sent", params);
  }

  onWebSocketFrameReceived(params) {
    return this.buildFrame("received", params);
  }

  onEventSourceMessageReceived(params, url) {
    if (!params || !url) return null;
    return {
      connection_id: params.requestId || "sse",
      url,
      protocol: "sse",
      direction: "received",
      opcode: 1,
      event_type: params.eventName || "message",
      payload: typeof params.data === "string" ? params.data : "",
      timestamp_iso: new Date().toISOString(),
    };
  }
}

// Chrome MV3 Service Worker wiring
if (typeof chrome !== "undefined" && chrome.runtime && chrome.debugger) {
  const runtimeState = {
    serverUrl: DEFAULT_SERVER_URL,
    projectId: "default",
    scopeOrigin: "",
    includeSubdomains: true,
    autoAttachNewTabs: false,
    roleLabel: "",
    sessionId: null,
    browserToken: null,
    status: "idle", // idle | active | paused | stopped
    tabId: null,
    attachedTabIds: [],
    captured: 0,
    errors: 0,
    lastError: "",
  };

  const tabSessions = new Map(); // tabId -> per-tab capture context
  const attachingTabIds = new Set();
  const newTabCandidates = new Set();

  function createTabSession(initialUrl = "") {
    return {
      tracker: new RequestTracker(),
      wsTracker: new WebSocketTracker(),
      latestPageCtx: {
        page_url: initialUrl,
        page_path: pagePathFromUrl(initialUrl),
        page_key: normalizePageKey(initialUrl),
        page_title: "",
        heading: "",
        active_nav: "",
        active_view: "",
        breadcrumb: [],
        menu_name: "",
      },
      latestTriggerCtx: null,
      mainFrameId: null,
      pendingSnapTimers: [],
      lastSyncedMetaSig: "",
      pendingNavVisitKey: "",
    };
  }

  function clearTabSnapTimers(tabSess) {
    if (!tabSess || !Array.isArray(tabSess.pendingSnapTimers)) return;
    while (tabSess.pendingSnapTimers.length > 0) {
      clearTimeout(tabSess.pendingSnapTimers.pop());
    }
  }

  function clearAllTabSessions() {
    for (const tabSess of tabSessions.values()) {
      clearTabSnapTimers(tabSess);
      tabSess.tracker.entries.clear();
      tabSess.wsTracker.connections.clear();
    }
    tabSessions.clear();
  }

  function scheduleSettledSnaps(tabId) {
    const tabSess = tabSessions.get(tabId);
    if (!tabSess) return;
    clearTabSnapTimers(tabSess);
    for (const delay of [150, 600]) {
      const tid = setTimeout(() => {
        if (tabSessions.has(tabId) && runtimeState.status === "active") {
          chrome.debugger
            .sendCommand({ tabId }, "Runtime.evaluate", {
              expression: CONTEXT_TRACKER_SCRIPT,
            })
            .catch(() => {});
        }
      }, delay);
      tabSess.pendingSnapTimers.push(tid);
    }
  }

  function applyPageTransition(tabId, nextUrl) {
    const tabSess = tabSessions.get(tabId);
    if (!tabSess) return false;
    const res = transitionPageContext(tabSess.latestPageCtx, tabSess.latestTriggerCtx, nextUrl);
    if (!res.changed) {
      tabSess.latestPageCtx = res.pageCtx;
      return false;
    }
    tabSess.latestPageCtx = res.pageCtx;
    tabSess.latestTriggerCtx = null;
    tabSess.pendingNavVisitKey = tabSess.latestPageCtx.page_key || "";
    tabSess.lastSyncedMetaSig = "";
    scheduleSettledSnaps(tabId);
    return true;
  }

  function enqueuePageMeta(tabSess, ctx, { isNavigation = false } = {}) {
    if (!tabSess) return;
    if (!runtimeState.sessionId || !runtimeState.browserToken || runtimeState.status !== "active") {
      return;
    }
    if (!ctx || !ctx.page_url) return;
    if (!inCaptureScope(ctx.page_url, runtimeState.scopeOrigin, runtimeState.includeSubdomains)) {
      return;
    }
    const bc = Array.isArray(ctx.breadcrumb) ? ctx.breadcrumb : [];
    const hasMeta = Boolean(ctx.menu_name || ctx.heading || ctx.page_title || bc.length > 0);
    if (!isNavigation && !hasMeta) return;

    const sig = `${ctx.page_key || ""}|${ctx.menu_name || ""}|${ctx.page_title || ""}|${ctx.heading || ""}|${bc.join(">")}|${isNavigation ? "nav" : "meta"}`;
    if (sig === tabSess.lastSyncedMetaSig) return;
    tabSess.lastSyncedMetaSig = sig;

    uploadQueue
      .enqueue({
        kind: "page_meta",
        data: {
          page_url: ctx.page_url,
          page_title: ctx.page_title || "",
          menu_name: ctx.menu_name || "",
          heading: ctx.heading || "",
          breadcrumb: bc,
          is_navigation: Boolean(isNavigation),
        },
      })
      .catch((err) => {
        if (runtimeState.status === "active" || runtimeState.status === "paused") {
          runtimeState.errors += 1;
          runtimeState.lastError = String(err.message || err);
        }
      });
  }

  const CONTEXT_TRACKER_SCRIPT = `(() => {
    const send = (payload) => {
      try {
        if (typeof window.__webmap2Ctx === "function") {
          window.__webmap2Ctx(JSON.stringify(payload));
        }
      } catch {}
    };
    const clean = (s) => String(s || "").replace(/\\s+/g, " ").trim().slice(0, 80);
    const HIDDEN_SEL = '[aria-hidden="true"], .sr-only, .visually-hidden, .hide-txt, .blind, .a11y-hidden, .offscreen';
    const LANDMARK_EXCL = 'header, nav, footer, [role="banner"], [role="navigation"], [role="contentinfo"], .logo, [class*="logo"]';
    const pageKeyOf = (rawUrl) => {
      try {
        const u = new URL(String(rawUrl || location.href), location.href);
        if (u.protocol !== "http:" && u.protocol !== "https:") return "";
        let p = u.pathname || "/";
        if (p.length > 1) p = p.replace(/\\/+$/, "") || "/";
        let hp = "";
        if (u.hash && u.hash.startsWith("#/")) {
          hp = u.hash.split("?")[0].trim();
          if (hp.length > 2) hp = hp.replace(/\\/+$/, "") || "#/";
        }
        return u.origin.toLowerCase() + p + hp;
      } catch {
        return "";
      }
    };
    const isVisiblyRendered = (el) => {
      if (!el || el.nodeType !== 1) return false;
      try {
        if (el.closest(HIDDEN_SEL)) return false;
        const st = getComputedStyle(el);
        if (!st || st.display === "none" || st.visibility === "hidden" || parseFloat(st.opacity) === 0) {
          return false;
        }
        const rect = el.getBoundingClientRect();
        if (rect.width <= 1 && rect.height <= 1) return false;
        return true;
      } catch {
        return true;
      }
    };
    const visibleText = (el) => {
      if (!isVisiblyRendered(el)) return "";
      try {
        if (el.querySelector && el.querySelector(HIDDEN_SEL)) {
          const clone = el.cloneNode(true);
          clone.querySelectorAll(HIDDEN_SEL).forEach((n) => n.remove());
          return clean(clone.textContent);
        }
        return clean(el.innerText || el.textContent);
      } catch {
        return clean(el.innerText || el.textContent);
      }
    };
    const extractHeading = () => {
      const tiers = [
        { rootSel: 'main, [role="main"], article, #content, .content', tags: ["h1", "h2"] },
        { rootSel: null, tags: ["h1", "h2"] },
      ];
      for (const tier of tiers) {
        const roots = tier.rootSel ? Array.from(document.querySelectorAll(tier.rootSel)) : [document];
        for (const tag of tier.tags) {
          for (const root of roots) {
            const els = Array.from(root.querySelectorAll(tag));
            for (const el of els) {
              if (el.closest(LANDMARK_EXCL)) continue;
              const txt = visibleText(el);
              if (txt && !/^logo$/i.test(txt)) return txt;
            }
          }
        }
      }
      return "";
    };
    const extractBreadcrumb = () => {
      const container = document.querySelector(
        'nav[aria-label*="breadcrumb" i], [role="navigation"][aria-label*="breadcrumb" i], .breadcrumb, [class*="breadcrumb"]'
      );
      if (!container) return [];
      const items = container.querySelectorAll("li");
      const nodes = items.length > 0 ? Array.from(items) : Array.from(container.querySelectorAll("a, span"));
      const out = [];
      for (const el of nodes) {
        if (el.getAttribute && el.getAttribute("role") === "presentation") continue;
        const txt = visibleText(el);
        if (!txt || /^([/>›»|·•-])+$/.test(txt)) continue;
        if (out[out.length - 1] !== txt) out.push(txt);
        if (out.length >= 5) break;
      }
      return out;
    };
    const PRIMARY_NAV_CONTAINER_SEL =
      '.tabsbar, .tabbar, .gnb, .lnb, .snb, .sidebar, .sidenav, .main-nav, .side-nav, header nav, aside, nav, [role="navigation"], [role="menubar"], [class*="ant-menu"], [class*="el-menu"]';
    const IN_PAGE_TAB_SEL =
      '[role="tablist"], .tabs, .nav-tabs, [class*="tabs-nav"], [class*="ant-tabs-nav"], [class*="MuiTabs"], [class*="el-tabs__nav"]';
    const CONTENT_SCOPED_SEL = 'main, article, .modal, [role="dialog"]';
    const EXCLUDED_OVERLAY_SEL = '.modal, [role="dialog"], .dropdown-menu, .popover, [role="listbox"], .tooltip';
    const ACTIONABLE_DESC_SEL = 'button, a, [role="tab"], [role="menuitem"], [role="treeitem"], .tab, .nav-item, li';
    const PAGINATION_ONLY_RE = /^[0-9<>«»‹›·…]+$/;
    let lastActiveView = "";
    let lastViewPageKey = "";
    let learnedTabContainer = null;
    const syncViewPageKey = (curKey) => {
      if (curKey && lastViewPageKey && curKey !== lastViewPageKey) {
        lastActiveView = "";
        learnedTabContainer = null;
      }
      if (curKey) lastViewPageKey = curKey;
    };
    const hasActiveClassToken = (className) => {
      if (!className || typeof className !== "string") return false;
      const tokens = className.trim().split(/\s+/);
      for (const tok of tokens) {
        if (!tok) continue;
        if (/(?:in|de|un|non[-_]?)(?:active|selected)/i.test(tok)) continue;
        if (/(?:^|[-_])(?:active|selected|current|on)$/i.test(tok)) return true;
      }
      return false;
    };
    const detectSiblingClassToggle = (beforeClasses, afterClasses, clickedIdx) => {
      if (!Array.isArray(beforeClasses) || !Array.isArray(afterClasses)) return false;
      const len = beforeClasses.length;
      if (len < 2 || len > 10 || afterClasses.length !== len) return false;
      if (clickedIdx < 0 || clickedIdx >= len) return false;
      if (String(beforeClasses[clickedIdx] || "") === String(afterClasses[clickedIdx] || "")) return false;
      let otherChanged = 0;
      for (let i = 0; i < len; i += 1) {
        if (i === clickedIdx) continue;
        if (String(beforeClasses[i] || "") !== String(afterClasses[i] || "")) otherChanged += 1;
      }
      return otherChanged >= 1 && otherChanged <= 2;
    };
    const isActiveEl = (el) => {
      if (!el || !el.getAttribute) return false;
      const ariaCur = el.getAttribute("aria-current");
      if (ariaCur === "page" || ariaCur === "true") return true;
      if (el.getAttribute("aria-selected") === "true") return true;
      if (el.getAttribute("data-active") === "true") return true;
      if (el.getAttribute("data-state") === "active") return true;
      const cls = typeof el.className === "string" ? el.className : (el.className && el.className.baseVal) || "";
      return hasActiveClassToken(cls);
    };
    const isCrossNavLink = (target) => {
      if (!target || !target.tagName) return false;
      const tag = target.tagName.toLowerCase();
      if (tag !== "a") return false;
      const rawHref = String(target.getAttribute("href") || "").trim();
      if (!rawHref || rawHref.startsWith("#") || /^(javascript|mailto|tel):/i.test(rawHref)) return false;
      const targetKey = pageKeyOf(target.href || rawHref);
      const curKey = pageKeyOf(location.href);
      return Boolean(targetKey && curKey && targetKey !== curKey);
    };
    const isCrossNavTarget = (el) => {
      if (!el || !el.tagName) return false;
      if (isCrossNavLink(el)) return true;
      if (el.tagName.toLowerCase() === "li") {
        const anchors = el.querySelectorAll ? Array.from(el.querySelectorAll("a[href]")) : [];
        if (anchors.length === 1 && isCrossNavLink(anchors[0])) return true;
      }
      return false;
    };
    const isNavActionable = (el) => {
      if (!el || !el.tagName) return false;
      const tag = el.tagName.toLowerCase();
      if (tag === "button" || tag === "a") return true;
      const role = String(el.getAttribute("role") || "").toLowerCase();
      if (role === "tab" || role === "menuitem" || role === "treeitem") return true;
      if (el.classList && (el.classList.contains("tab") || el.classList.contains("nav-item"))) return true;
      if (tag === "li") {
        if (el.querySelector && el.querySelector("ul, ol")) return false;
        const txt = visibleText(el);
        return Boolean(txt && txt.length <= 48);
      }
      return false;
    };
    const hasInPageViewItems = (container) => {
      if (!container || !container.querySelectorAll) return false;
      const seen = new Set();
      let count = 0;
      for (const el of Array.from(container.querySelectorAll(ACTIONABLE_DESC_SEL))) {
        if (el.closest('.logo, [class*="logo"]')) continue;
        if (el.closest(EXCLUDED_OVERLAY_SEL)) continue;
        if (!isNavActionable(el) || isCrossNavTarget(el)) continue;
        const txt = visibleText(el);
        if (!txt || txt.length > 48 || /^logo$/i.test(txt)) continue;
        if (seen.has(txt)) continue;
        seen.add(txt);
        count += 1;
        if (count >= 2) return true;
      }
      return false;
    };
    const findPrimaryViewContainers = () => {
      const outside = [];
      for (const el of Array.from(document.querySelectorAll(PRIMARY_NAV_CONTAINER_SEL))) {
        if (!isVisiblyRendered(el)) continue;
        if (el.closest(CONTENT_SCOPED_SEL)) continue;
        if (!hasInPageViewItems(el)) continue;
        outside.push(el);
      }
      if (outside.length > 0) return outside;
      for (const el of Array.from(document.querySelectorAll(IN_PAGE_TAB_SEL))) {
        if (!isVisiblyRendered(el)) continue;
        if (el.closest(EXCLUDED_OVERLAY_SEL)) continue;
        if (!hasInPageViewItems(el)) continue;
        return [el];
      }
      if (learnedTabContainer && document.contains(learnedTabContainer) && isVisiblyRendered(learnedTabContainer)) {
        return [learnedTabContainer];
      }
      return [];
    };
    const isInPageViewElement = (target) => {
      if (!target || isCrossNavTarget(target) || !isNavActionable(target)) return false;
      const containers = findPrimaryViewContainers();
      return containers.some((c) => c.contains(target));
    };
    const extractActiveView = () => {
      const containers = findPrimaryViewContainers();
      for (const container of containers) {
        for (const el of Array.from(container.querySelectorAll(ACTIONABLE_DESC_SEL))) {
          if (el.closest('.logo, [class*="logo"]')) continue;
          if (!isActiveEl(el) || !isNavActionable(el) || isCrossNavTarget(el)) continue;
          const txt = visibleText(el);
          if (txt && txt.length <= 48 && !/^logo$/i.test(txt)) return txt;
        }
      }
      return "";
    };
    const extractActiveNav = () => {
      const els = Array.from(
        document.querySelectorAll(
          '[aria-current="page"], [role="tab"][aria-selected="true"], nav .active, nav a.selected, aside .active, .sidebar .active, .menu .active, [data-active="true"]'
        )
      );
      for (const el of els) {
        if (el.closest('.logo, [class*="logo"]')) continue;
        const txt = visibleText(el);
        if (txt && !/^logo$/i.test(txt)) return txt;
      }
      return "";
    };
    const snap = () => {
      try {
        const key = pageKeyOf(location.href);
        syncViewPageKey(key);
        const curView = extractActiveView();
        if (curView) lastActiveView = curView;
        send({
          kind: "page",
          page_url: location.href,
          page_path: location.pathname || "/",
          page_key: key,
          page_title: clean(document.title),
          heading: extractHeading(),
          active_nav: extractActiveNav(),
          active_view: curView || lastActiveView,
          breadcrumb: extractBreadcrumb()
        });
      } catch {}
    };
    if (window.__webmap2TrackerInstalled) {
      snap();
      return;
    }
    window.__webmap2TrackerInstalled = true;
    const labelFor = (el) => {
      if (!el || !el.tagName) return "";
      const tag = el.tagName.toLowerCase();
      if (tag === "input") {
        const tp = String(el.type || "").toLowerCase();
        if (tp === "submit" || tp === "button" || tp === "reset") return clean(el.value || el.getAttribute("aria-label"));
        return "";
      }
      return clean(el.getAttribute("aria-label") || visibleText(el) || el.getAttribute("title"));
    };
    document.addEventListener("click", (ev) => {
      try {
        let target = ev.target && ev.target.closest
          ? ev.target.closest('button, a, [role="button"], [role="menuitem"], [role="tab"], [role="treeitem"], input[type="submit"], input[type="button"]')
          : null;
        if (!target && ev.target && ev.target.closest) {
          const liCand = ev.target.closest('li[class*="menu"], li[class*="tab"], li[class*="nav"], [class*="ant-menu-item"], [class*="el-menu-item"]');
          if (liCand && !(liCand.querySelector && liCand.querySelector("ul, ol"))) {
            target = liCand;
          }
        }
        if (!target) return;
        if (isCrossNavTarget(target)) return;
        const lbl = labelFor(target);
        if (!lbl) return;
        const curKey = pageKeyOf(location.href);
        syncViewPageKey(curKey);
        const role = String(target.getAttribute("role") || "").toLowerCase();
        const tag = target.tagName.toLowerCase();
        const isPrimary = isInPageViewElement(target);
        const curView = isPrimary ? lbl : (extractActiveView() || lastActiveView);
        if (isPrimary) lastActiveView = lbl;
        const kind = isPrimary ? "nav" : (role === "tab" ? "tab" : (tag === "a" || role === "menuitem" ? "nav" : "click"));
        send({
          kind: "trigger",
          label: lbl,
          trigger_kind: kind,
          is_primary_view: isPrimary,
          active_view: curView,
          page_url: location.href,
          page_key: curKey
        });
        // Fallback learner for utility-class (Tailwind/CSS-in-JS) tab bars without semantic selectors
        if (
          !isPrimary &&
          tag === "button" &&
          findPrimaryViewContainers().length === 0 &&
          !target.closest('table, tbody, form, .modal, [role="dialog"]') &&
          target.parentElement
        ) {
          const parent = target.parentElement;
          const sibs = Array.from(parent.children).filter(
            (ch) => ch && ch.tagName && ch.tagName.toLowerCase() === "button" && isVisiblyRendered(ch)
          );
          if (sibs.length >= 2 && sibs.length <= 10) {
            const sibLabels = sibs.map((b) => labelFor(b));
            const allConciseTabs = sibLabels.every(
              (t) => t && t.length <= 32 && !PAGINATION_ONLY_RE.test(t)
            );
            const clickedIdx = sibs.indexOf(target);
            if (allConciseTabs && clickedIdx !== -1) {
              const before = sibs.map((b) => (typeof b.className === "string" ? b.className : ""));
              setTimeout(() => {
                try {
                  if (pageKeyOf(location.href) !== curKey) return;
                  const after = sibs.map((b) => (typeof b.className === "string" ? b.className : ""));
                  if (detectSiblingClassToggle(before, after, clickedIdx)) {
                    learnedTabContainer = parent;
                    lastActiveView = lbl;
                    snap();
                  }
                } catch {}
              }, 120);
            }
          }
        }
        snap();
        setTimeout(snap, 250);
      } catch {}
    }, true);
    document.addEventListener("submit", (ev) => {
      try {
        const form = ev.target;
        if (!form || !form.querySelector) return;
        const subBtn = form.querySelector('button[type="submit"], button:not([type]), input[type="submit"]');
        const lbl = labelFor(subBtn) || "폼 제출";
        const curKey = pageKeyOf(location.href);
        send({
          kind: "trigger",
          label: lbl,
          trigger_kind: "submit",
          is_primary_view: false,
          active_view: extractActiveView() || lastActiveView,
          page_url: location.href,
          page_key: curKey
        });
        snap();
        setTimeout(snap, 250);
        setTimeout(snap, 700);
      } catch {}
    }, true);
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", snap, { once: true });
    } else {
      snap();
    }
    window.addEventListener("popstate", () => {
      setTimeout(snap, 120);
      setTimeout(snap, 450);
    });
    window.addEventListener("hashchange", () => {
      setTimeout(snap, 120);
      setTimeout(snap, 450);
    });
  })();`;

  async function installPageContextHooks(tabId, tabSess) {
    try {
      await chrome.debugger.sendCommand({ tabId }, "Page.enable");
      const tree = await chrome.debugger.sendCommand({ tabId }, "Page.getFrameTree");
      if (tabSess && tree && tree.frameTree && tree.frameTree.frame && tree.frameTree.frame.id) {
        tabSess.mainFrameId = tree.frameTree.frame.id;
      }
    } catch {}
    try {
      await chrome.debugger.sendCommand({ tabId }, "Runtime.enable");
      await chrome.debugger.sendCommand({ tabId }, "Runtime.addBinding", { name: "__webmap2Ctx" });
      await chrome.debugger.sendCommand({ tabId }, "Page.addScriptToEvaluateOnNewDocument", {
        source: CONTEXT_TRACKER_SCRIPT,
      });
      await chrome.debugger.sendCommand({ tabId }, "Runtime.evaluate", {
        expression: CONTEXT_TRACKER_SCRIPT,
      });
    } catch {
      // Ignore pages that disallow script evaluation
    }
  }

  async function attachTab(tabId, tabUrl = "") {
    if (tabId == null) throw new Error("유효한 탭을 찾지 못했습니다.");
    if (tabSessions.has(tabId)) {
      addAttachedTabId(runtimeState, tabId);
      return tabSessions.get(tabId);
    }
    if (attachingTabIds.has(tabId)) return null;
    attachingTabIds.add(tabId);
    let attachedNow = false;
    try {
      await chrome.debugger.attach({ tabId }, "1.3");
      attachedNow = true;
      await chrome.debugger.sendCommand({ tabId }, "Network.enable");
      const tabSess = createTabSession(tabUrl);
      tabSessions.set(tabId, tabSess);
      addAttachedTabId(runtimeState, tabId);
      await installPageContextHooks(tabId, tabSess);
      return tabSess;
    } catch (err) {
      tabSessions.delete(tabId);
      removeAttachedTabId(runtimeState, tabId);
      if (attachedNow) {
        chrome.debugger.detach({ tabId }).catch(() => {});
      }
      throw err;
    } finally {
      attachingTabIds.delete(tabId);
    }
  }

  async function detachTab(tabId) {
    if (tabId == null) return;
    const tabSess = tabSessions.get(tabId);
    if (tabSess) {
      clearTabSnapTimers(tabSess);
      tabSess.tracker.entries.clear();
      tabSess.wsTracker.connections.clear();
      tabSessions.delete(tabId);
    }
    removeAttachedTabId(runtimeState, tabId);
    try {
      await chrome.debugger.detach({ tabId });
    } catch {
      // Already detached or tab closed
    }
  }
  const uploadQueue = createUploadQueue({
    concurrency: UPLOAD_CONCURRENCY,
    timeoutMs: RECORD_TIMEOUT_MS,
    uploader: async (item, { signal }) => {
      if (!runtimeState.sessionId || !runtimeState.browserToken) return null;
      const itemKind = item && item.kind ? item.kind : "record";
      const suffix =
        itemKind === "ws" ? "ws-frame" : itemKind === "page_meta" ? "page-meta" : "record";
      const bodyObj = itemKind === "ws" || itemKind === "page_meta" ? item.data : item;
      const endpoint = `${runtimeState.serverUrl.replace(/\/+$/, "")}/api/v1/chrome/capture/${runtimeState.sessionId}/${suffix}`;
      const resp = await fetch(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-WebMap-Browser-Token": runtimeState.browserToken,
        },
        body: JSON.stringify(bodyObj),
        signal,
      });
      if (!resp.ok) {
        const text = await resp.text();
        throw new Error(`HTTP ${resp.status}: ${text.slice(0, 120)}`);
      }
      if (itemKind !== "ws" && itemKind !== "page_meta") runtimeState.captured += 1;
      return resp.json();
    },
  });

  async function saveState() {
    await chrome.storage.local.set({ webmap2State: runtimeState });
  }

  const restoreStatePromise = (async () => {
    try {
      if (!chrome.storage || !chrome.storage.local || !chrome.storage.local.get) return;
      const saved = await chrome.storage.local.get("webmap2State");
      const st = saved && saved.webmap2State;
      if (!st || typeof st !== "object") return;
      if (runtimeState.status !== "idle") return;
      if (typeof st.serverUrl === "string" && st.serverUrl.trim()) {
        runtimeState.serverUrl = st.serverUrl.trim();
      }
      if (typeof st.projectId === "string" && st.projectId.trim()) {
        runtimeState.projectId = st.projectId.trim();
      }
      if (typeof st.roleLabel === "string") {
        runtimeState.roleLabel = sanitizeRoleLabel(st.roleLabel);
      }
      if (typeof st.includeSubdomains === "boolean") {
        runtimeState.includeSubdomains = st.includeSubdomains;
      }
      if (typeof st.autoAttachNewTabs === "boolean") {
        runtimeState.autoAttachNewTabs = st.autoAttachNewTabs;
      }
    } catch {
      // ignore storage read error
    }
  })();

  function enqueueWsFrame(frame) {
    if (!frame || !inCaptureScope(frame.url, runtimeState.scopeOrigin, runtimeState.includeSubdomains)) {
      return;
    }
    uploadQueue.enqueue({ kind: "ws", data: frame }).catch((err) => {
      if (runtimeState.status === "active" || runtimeState.status === "paused") {
        runtimeState.errors += 1;
        runtimeState.lastError = String(err.message || err);
      }
    });
  }

  chrome.debugger.onEvent.addListener(async (source, method, params) => {
    const tabSess = tabSessions.get(source.tabId);
    if (!tabSess) return;
    if (runtimeState.status !== "active") return;

    if (method === "Runtime.bindingCalled" && params && params.name === "__webmap2Ctx") {
      try {
        const info = JSON.parse(params.payload || "{}");
        if (info.kind === "trigger" && info.label) {
          const trigPageUrl = String(info.page_url || tabSess.latestPageCtx.page_url || "");
          const trigKey = String(info.page_key || normalizePageKey(trigPageUrl));
          if (!tabSess.latestPageCtx.page_key || !trigKey || trigKey === tabSess.latestPageCtx.page_key) {
            const isPrimary = Boolean(info.is_primary_view);
            const cleanLbl = sanitizeTriggerLabel(info.label);
            const activeView = sanitizeTriggerLabel(
              isPrimary ? cleanLbl : (info.active_view || tabSess.latestPageCtx.active_view || "")
            );
            tabSess.latestTriggerCtx = {
              label: cleanLbl,
              kind: String(info.trigger_kind || "click"),
              is_primary_view: isPrimary,
              active_view: activeView,
              ts: Date.now(),
              page_key: trigKey,
            };
            if (isPrimary && cleanLbl) {
              tabSess.latestPageCtx.active_view = cleanLbl;
            }
          }
        } else if (info.kind === "page") {
          const infoUrl = String(info.page_url || "");
          const infoKey = String(info.page_key || normalizePageKey(infoUrl));
          if (infoKey && tabSess.latestPageCtx.page_key && infoKey !== tabSess.latestPageCtx.page_key) {
            return;
          }
          const bc = Array.isArray(info.breadcrumb) ? info.breadcrumb : [];
          const hasDomMeta = Boolean(
            bc.length > 0 || info.active_nav || info.heading || info.page_title
          );
          const derivedMenu = hasDomMeta
            ? deriveMenuName({
                breadcrumb: bc,
                activeNav: info.active_nav,
                heading: info.heading,
                title: info.page_title,
                pagePath: info.page_path,
              })
            : "";
          tabSess.latestPageCtx = {
            page_url: infoUrl || tabSess.latestPageCtx.page_url || "",
            page_path: String(info.page_path || pagePathFromUrl(infoUrl) || "/"),
            page_key: infoKey || tabSess.latestPageCtx.page_key || "",
            page_title: String(info.page_title || ""),
            heading: String(info.heading || ""),
            active_nav: String(info.active_nav || ""),
            active_view: sanitizeTriggerLabel(info.active_view || ""),
            breadcrumb: bc,
            menu_name: derivedMenu,
          };
          const isNav = Boolean(tabSess.pendingNavVisitKey && infoKey && tabSess.pendingNavVisitKey === infoKey);
          if (isNav) tabSess.pendingNavVisitKey = "";
          enqueuePageMeta(tabSess, tabSess.latestPageCtx, { isNavigation: isNav });
        }
      } catch {
        // ignore malformed binding payload
      }
      return;
    }

    if (method === "Page.navigatedWithinDocument" && params && params.url) {
      if (tabSess.mainFrameId && params.frameId && params.frameId !== tabSess.mainFrameId) return;
      applyPageTransition(source.tabId, String(params.url));
      return;
    }

    if (method === "Page.frameNavigated" && params && params.frame && !params.frame.parentId && params.frame.url) {
      tabSess.mainFrameId = params.frame.id || tabSess.mainFrameId;
      applyPageTransition(source.tabId, String(params.frame.url));
      return;
    }

    if (method === "Network.requestWillBeSent") {
      const isMainFrame = !tabSess.mainFrameId || !params.frameId || params.frameId === tabSess.mainFrameId;
      if (isMainFrame && params && params.type === "Document" && params.request && params.request.url) {
        applyPageTransition(source.tabId, String(params.request.url));
      }
      const rawDocUrl =
        isMainFrame &&
        params &&
        params.documentURL &&
        inCaptureScope(params.documentURL, runtimeState.scopeOrigin, runtimeState.includeSubdomains)
          ? String(params.documentURL)
          : "";
      if (rawDocUrl) {
        const docKey = normalizePageKey(rawDocUrl);
        if (docKey && docKey !== tabSess.latestPageCtx.page_key) {
          applyPageTransition(source.tabId, rawDocUrl);
        }
      }
      const pageCtx = resolvePageContextForRequest(tabSess.latestPageCtx, tabSess.latestTriggerCtx, Date.now(), {
        resourceType: params && params.type ? params.type : "",
        documentUrl: rawDocUrl,
      });
      tabSess.tracker.onRequestWillBeSent(params, pageCtx);
    } else if (method === "Network.requestWillBeSentExtraInfo") {
      tabSess.tracker.onRequestWillBeSentExtraInfo(params);
    } else if (method === "Network.responseReceived") {
      tabSess.tracker.onResponseReceived(params);
    } else if (method === "Network.webSocketCreated") {
      tabSess.wsTracker.onWebSocketCreated(params);
    } else if (method === "Network.webSocketFrameSent") {
      enqueueWsFrame(tabSess.wsTracker.onWebSocketFrameSent(params));
    } else if (method === "Network.webSocketFrameReceived") {
      enqueueWsFrame(tabSess.wsTracker.onWebSocketFrameReceived(params));
    } else if (method === "Network.webSocketClosed") {
      tabSess.wsTracker.onWebSocketClosed(params);
    } else if (method === "Network.eventSourceMessageReceived") {
      const httpEntry = tabSess.tracker.entries.get(params.requestId);
      if (httpEntry && httpEntry.url) {
        enqueueWsFrame(tabSess.wsTracker.onEventSourceMessageReceived(params, httpEntry.url));
      }
    } else if (method === "Network.loadingFinished") {
      const entry = tabSess.tracker.entries.get(params.requestId);
      if (!entry || !inCaptureScope(entry.url, runtimeState.scopeOrigin, runtimeState.includeSubdomains)) {
        tabSess.tracker.entries.delete(params.requestId);
        return;
      }
      let bodyText = "";
      try {
        const bodyRes = await chrome.debugger.sendCommand(
          { tabId: source.tabId },
          "Network.getResponseBody",
          { requestId: params.requestId }
        );
        if (bodyRes && bodyRes.body) {
          bodyText = bodyRes.base64Encoded ? atob(bodyRes.body) : bodyRes.body;
        }
      } catch {
        // Redirect or empty body
      }
      const record = tabSess.tracker.consumeRecord(params.requestId, bodyText);
      if (record) {
        record.role_label = runtimeState.roleLabel || "";
        uploadQueue.enqueue(record).catch((err) => {
          if (runtimeState.status === "active" || runtimeState.status === "paused") {
            runtimeState.errors += 1;
            runtimeState.lastError = String(err.message || err);
          }
        });
      }
    } else if (method === "Network.loadingFailed") {
      tabSess.tracker.entries.delete(params.requestId);
    }
  });

  chrome.debugger.onDetach.addListener((source) => {
    const tabSess = tabSessions.get(source.tabId);
    if (!tabSess && !runtimeState.attachedTabIds.includes(source.tabId)) return;
    if (tabSess) {
      clearTabSnapTimers(tabSess);
      tabSess.tracker.entries.clear();
      tabSess.wsTracker.connections.clear();
      tabSessions.delete(source.tabId);
    }
    removeAttachedTabId(runtimeState, source.tabId);
    if (runtimeState.attachedTabIds.length === 0 && runtimeState.status === "active") {
      runtimeState.status = "paused";
    }
    saveState();
  });

  if (chrome.tabs) {
    if (chrome.tabs.onCreated) {
      chrome.tabs.onCreated.addListener((tab) => {
        if (runtimeState.status !== "active" || !runtimeState.autoAttachNewTabs) return;
        if (!tab || tab.id == null) return;
        const candidateUrl = tab.pendingUrl || tab.url || "";
        if (
          shouldAutoAttachNewTab({
            status: runtimeState.status,
            autoAttachNewTabs: runtimeState.autoAttachNewTabs,
            tabId: tab.id,
            url: candidateUrl,
            isNewTab: true,
            attachedTabIds: runtimeState.attachedTabIds,
            scopeOrigin: runtimeState.scopeOrigin,
            includeSubdomains: runtimeState.includeSubdomains,
          })
        ) {
          attachTab(tab.id, candidateUrl)
            .then(() => saveState())
            .catch(() => {});
          return;
        }
        if (newTabCandidates.size > 200) {
          const oldest = newTabCandidates.values().next().value;
          if (oldest !== undefined) newTabCandidates.delete(oldest);
        }
        newTabCandidates.add(tab.id);
      });
    }

    if (chrome.tabs.onUpdated) {
      chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
        if (!newTabCandidates.has(tabId)) return;
        if (runtimeState.status !== "active" || !runtimeState.autoAttachNewTabs) {
          newTabCandidates.delete(tabId);
          return;
        }
        const nextUrl = changeInfo.url || (tab && tab.url) || "";
        if (!nextUrl || nextUrl.startsWith("about:") || nextUrl.startsWith("chrome://")) return;
        newTabCandidates.delete(tabId);
        if (
          shouldAutoAttachNewTab({
            status: runtimeState.status,
            autoAttachNewTabs: runtimeState.autoAttachNewTabs,
            tabId,
            url: nextUrl,
            isNewTab: true,
            attachedTabIds: runtimeState.attachedTabIds,
            scopeOrigin: runtimeState.scopeOrigin,
            includeSubdomains: runtimeState.includeSubdomains,
          })
        ) {
          attachTab(tabId, nextUrl)
            .then(() => saveState())
            .catch(() => {});
        }
      });
    }

    if (chrome.tabs.onRemoved) {
      chrome.tabs.onRemoved.addListener((tabId) => {
        newTabCandidates.delete(tabId);
        const tabSess = tabSessions.get(tabId);
        if (!tabSess && !runtimeState.attachedTabIds.includes(tabId)) return;
        if (tabSess) {
          clearTabSnapTimers(tabSess);
          tabSess.tracker.entries.clear();
          tabSess.wsTracker.connections.clear();
          tabSessions.delete(tabId);
        }
        removeAttachedTabId(runtimeState, tabId);
        if (runtimeState.attachedTabIds.length === 0 && runtimeState.status === "active") {
          runtimeState.status = "paused";
        }
        saveState();
      });
    }
  }

  async function apiRequest(method, path, body, serverUrlOverride, options = {}) {
    const base = String(serverUrlOverride || runtimeState.serverUrl || DEFAULT_SERVER_URL).replace(/\/+$/, "");
    const headers = {};
    if (method !== "GET") {
      headers["Content-Type"] = "application/json";
      headers["x-webmap-action"] = "sync";
    }
    const timeoutMs = Number(options && options.timeoutMs) > 0 ? Number(options.timeoutMs) : 8000;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error("요청 시간 초과")), timeoutMs);
    let resp;
    try {
      resp = await fetch(`${base}${path}`, {
        method,
        headers,
        body: method === "GET" ? undefined : body ? JSON.stringify(body) : "{}",
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
    if (!resp.ok) {
      let detail = "";
      try {
        const raw = await resp.text();
        if (raw) {
          try {
            const parsed = JSON.parse(raw);
            detail = parsed && parsed.detail ? String(parsed.detail) : raw;
          } catch {
            detail = raw;
          }
        }
      } catch {
        // ignore read error
      }
      throw new Error(detail ? `HTTP ${resp.status}: ${detail.slice(0, 140)}` : `HTTP ${resp.status}`);
    }
    return resp.json();
  }

  function apiGet(path, serverUrlOverride, options) {
    return apiRequest("GET", path, null, serverUrlOverride, options);
  }

  function apiPost(path, body, serverUrlOverride, options) {
    return apiRequest("POST", path, body, serverUrlOverride, options);
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    (async () => {
      if (msg.type === "GET_STATE") {
        await restoreStatePromise;
        sendResponse({ ok: true, state: runtimeState, queue: uploadQueue.stats() });
        return;
      }
      if (msg.type === "LIST_PROJECTS") {
        if (msg.serverUrl) {
          runtimeState.serverUrl = String(msg.serverUrl).trim() || runtimeState.serverUrl;
        }
        const data = await apiGet("/api/v1/projects", msg.serverUrl);
        sendResponse({ ok: true, projects: Array.isArray(data.projects) ? data.projects : [] });
        return;
      }
      if (msg.type === "CREATE_PROJECT") {
        const check = validateProjectId(msg.id);
        if (!check.ok) throw new Error(check.error);
        if (msg.serverUrl) {
          runtimeState.serverUrl = String(msg.serverUrl).trim() || runtimeState.serverUrl;
        }
        const cleanName = typeof msg.name === "string" && msg.name.trim() ? msg.name.trim() : check.id;
        const data = await apiPost(
          "/api/v1/projects",
          { id: check.id, name: cleanName },
          msg.serverUrl
        );
        runtimeState.projectId = data.project.id;
        await saveState();
        sendResponse({ ok: true, project: data.project, state: runtimeState });
        return;
      }
      if (msg.type === "START") {
        const check = validateProjectId(msg.projectId);
        if (!check.ok) throw new Error("유효한 프로젝트를 선택하세요.");
        runtimeState.serverUrl = msg.serverUrl || DEFAULT_SERVER_URL;
        runtimeState.projectId = check.id;
        runtimeState.scopeOrigin = msg.scopeOrigin;
        runtimeState.includeSubdomains = Boolean(msg.includeSubdomains);
        runtimeState.autoAttachNewTabs = Boolean(msg.autoAttachNewTabs);
        runtimeState.roleLabel = sanitizeRoleLabel(msg.roleLabel);
        runtimeState.captured = 0;
        runtimeState.errors = 0;
        runtimeState.lastError = "";

        const data = await apiPost("/api/v1/chrome/sessions", {
          project_id: runtimeState.projectId,
          scope_origin: runtimeState.scopeOrigin,
          include_subdomains: runtimeState.includeSubdomains,
          role_label: runtimeState.roleLabel,
        });
        const createdSessionId = data.session.id;
        let attachedTabId = null;
        try {
          const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
          if (!tab || !tab.id) throw new Error("No active tab found");
          newTabCandidates.clear();
          clearAllTabSessions();
          runtimeState.attachedTabIds = [];
          runtimeState.tabId = null;
          runtimeState.sessionId = createdSessionId;
          runtimeState.browserToken = data.session.browser_token;
          runtimeState.status = "active";

          await attachTab(tab.id, tab.url || "");
          attachedTabId = tab.id;
          await saveState();
          sendResponse({ ok: true, state: runtimeState, queue: uploadQueue.stats() });
        } catch (err) {
          if (attachedTabId != null) {
            await detachTab(attachedTabId);
          }
          clearAllTabSessions();
          runtimeState.tabId = null;
          runtimeState.attachedTabIds = [];
          runtimeState.sessionId = null;
          runtimeState.browserToken = null;
          runtimeState.status = "stopped";
          if (createdSessionId) {
            apiPost(`/api/v1/chrome/sessions/${createdSessionId}/stop`, null, null, { timeoutMs: 2500 }).catch(
              () => {}
            );
          }
          try {
            await saveState();
          } catch {
            // ignore storage error
          }
          throw err;
        }
        return;
      }
      if (msg.type === "SET_ROLE") {
        const nextRole = sanitizeRoleLabel(msg.roleLabel);
        if (runtimeState.sessionId && (runtimeState.status === "active" || runtimeState.status === "paused")) {
          await apiPost(`/api/v1/chrome/sessions/${runtimeState.sessionId}/role`, {
            role_label: nextRole,
          });
        }
        runtimeState.roleLabel = nextRole;
        runtimeState.lastError = "";
        await saveState();
        sendResponse({ ok: true, state: runtimeState, queue: uploadQueue.stats() });
        return;
      }
      if (msg.type === "SET_OPTIONS") {
        runtimeState.autoAttachNewTabs = Boolean(msg.autoAttachNewTabs);
        if (!runtimeState.autoAttachNewTabs) {
          newTabCandidates.clear();
        }
        await saveState();
        sendResponse({ ok: true, state: runtimeState, queue: uploadQueue.stats() });
        return;
      }
      if (msg.type === "ATTACH_CURRENT_TAB") {
        if (!runtimeState.sessionId || (runtimeState.status !== "active" && runtimeState.status !== "paused")) {
          throw new Error("진행 중인 캡처 세션이 없습니다.");
        }
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab || !tab.id) throw new Error("현재 활성 탭을 찾지 못했습니다.");
        const hadNoTabs = runtimeState.attachedTabIds.length === 0;
        await attachTab(tab.id, tab.url || "");
        if (hadNoTabs && runtimeState.status === "paused") {
          await apiPost(`/api/v1/chrome/sessions/${runtimeState.sessionId}/resume`);
          runtimeState.status = "active";
        }
        runtimeState.lastError = "";
        await saveState();
        sendResponse({ ok: true, state: runtimeState, queue: uploadQueue.stats() });
        return;
      }
      if (msg.type === "SWITCH_TO_CURRENT_TAB") {
        if (!runtimeState.sessionId || (runtimeState.status !== "active" && runtimeState.status !== "paused")) {
          throw new Error("진행 중인 캡처 세션이 없습니다.");
        }
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab || !tab.id) throw new Error("현재 활성 탭을 찾지 못했습니다.");
        const others = runtimeState.attachedTabIds.filter((tid) => tid !== tab.id);
        for (const tid of others) {
          await detachTab(tid);
        }
        await attachTab(tab.id, tab.url || "");
        if (runtimeState.status === "paused") {
          await apiPost(`/api/v1/chrome/sessions/${runtimeState.sessionId}/resume`);
          runtimeState.status = "active";
        }
        runtimeState.lastError = "";
        await saveState();
        sendResponse({ ok: true, state: runtimeState, queue: uploadQueue.stats() });
        return;
      }
      if (msg.type === "DETACH_CURRENT_TAB") {
        if (!runtimeState.sessionId || (runtimeState.status !== "active" && runtimeState.status !== "paused")) {
          throw new Error("진행 중인 캡처 세션이 없습니다.");
        }
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab || !tab.id) throw new Error("현재 활성 탭을 찾지 못했습니다.");
        await detachTab(tab.id);
        if (runtimeState.attachedTabIds.length === 0 && runtimeState.status === "active") {
          await apiPost(`/api/v1/chrome/sessions/${runtimeState.sessionId}/pause`);
          runtimeState.status = "paused";
        }
        await saveState();
        sendResponse({ ok: true, state: runtimeState, queue: uploadQueue.stats() });
        return;
      }
      if (msg.type === "PAUSE" && runtimeState.sessionId) {
        await apiPost(`/api/v1/chrome/sessions/${runtimeState.sessionId}/pause`);
        runtimeState.status = "paused";
        await saveState();
        sendResponse({ ok: true, state: runtimeState, queue: uploadQueue.stats() });
        return;
      }
      if (msg.type === "RESUME" && runtimeState.sessionId) {
        await apiPost(`/api/v1/chrome/sessions/${runtimeState.sessionId}/resume`);
        runtimeState.status = "active";
        await saveState();
        sendResponse({ ok: true, state: runtimeState, queue: uploadQueue.stats() });
        return;
      }
      if (msg.type === "STOP") {
        await stopCaptureSession({
          state: runtimeState,
          clearLocalContext: () => {
            newTabCandidates.clear();
            clearAllTabSessions();
          },
          detachDebugger: (tabId) => chrome.debugger.detach({ tabId }),
          uploadQueue,
          stopRemoteSession: (sid) =>
            apiPost(`/api/v1/chrome/sessions/${sid}/stop`, null, null, { timeoutMs: 2500 }),
          saveState,
        });
        sendResponse({ ok: true, state: runtimeState, queue: uploadQueue.stats() });
        return;
      }
      sendResponse({ ok: false, error: "Unknown command" });
    })().catch((err) => {
      runtimeState.lastError = String(err.message || err);
      sendResponse({ ok: false, error: runtimeState.lastError });
    });
    return true;
  });
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    UPLOAD_CONCURRENCY,
    RECORD_TIMEOUT_MS,
    DEFAULT_SERVER_URL,
    PROJECT_ID_RE,
    TWO_LEVEL_SUFFIXES,
    validateProjectId,
    formatProjectOptionLabel,
    pickSelectedProjectId,
    sanitizeTriggerLabel,
    composeHierarchicalTrigger,
    hasActiveClassToken,
    detectSiblingClassToggle,
    sanitizeRoleLabel,
    normalizePageKey,
    pagePathFromUrl,
    isNavigationTargetUrl,
    transitionPageContext,
    deriveMenuName,
    resolvePageContextForRequest,
    originOf,
    httpOriginOf,
    siteDomain,
    inCaptureScope,
    addAttachedTabId,
    removeAttachedTabId,
    shouldAutoAttachNewTab,
    createUploadQueue,
    stopCaptureSession,
    RequestTracker,
    WebSocketTracker,
  };
}
