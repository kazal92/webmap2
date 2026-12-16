"use strict";

const UPLOAD_CONCURRENCY = 4;
const RECORD_TIMEOUT_MS = 30000;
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

  function notifyIfIdle() {
    if (active === 0 && pending.length === 0) {
      while (idleWaiters.length > 0) {
        const resolve = idleWaiters.shift();
        resolve();
      }
    }
  }

  function pump() {
    while (active < concurrency && pending.length > 0) {
      const task = pending.shift();
      active += 1;
      const controller = new AbortController();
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
          active -= 1;
          pump();
          notifyIfIdle();
        });
    }
  }

  return {
    enqueue(payload) {
      return new Promise((resolve, reject) => {
        pending.push({ payload, resolve, reject });
        pump();
      });
    },
    drain() {
      if (active === 0 && pending.length === 0) return Promise.resolve();
      return new Promise((resolve) => idleWaiters.push(resolve));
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

class RequestTracker {
  constructor() {
    this.entries = new Map();
  }

  onRequestWillBeSent(params) {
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
    serverUrl: "http://127.0.0.1:8765",
    projectId: "default",
    scopeOrigin: "",
    includeSubdomains: true,
    sessionId: null,
    browserToken: null,
    status: "idle", // idle | active | paused | stopped
    tabId: null,
    captured: 0,
    errors: 0,
    lastError: "",
  };

  const tracker = new RequestTracker();
  const wsTracker = new WebSocketTracker();
  const uploadQueue = createUploadQueue({
    concurrency: UPLOAD_CONCURRENCY,
    timeoutMs: RECORD_TIMEOUT_MS,
    uploader: async (item, { signal }) => {
      if (!runtimeState.sessionId || !runtimeState.browserToken) return null;
      const isWs = item && item.kind === "ws";
      const suffix = isWs ? "ws-frame" : "record";
      const bodyObj = isWs ? item.data : item;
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
      if (!isWs) runtimeState.captured += 1;
      return resp.json();
    },
  });

  async function saveState() {
    await chrome.storage.local.set({ webmap2State: runtimeState });
  }

  function enqueueWsFrame(frame) {
    if (!frame || !inCaptureScope(frame.url, runtimeState.scopeOrigin, runtimeState.includeSubdomains)) {
      return;
    }
    uploadQueue.enqueue({ kind: "ws", data: frame }).catch((err) => {
      runtimeState.errors += 1;
      runtimeState.lastError = String(err.message || err);
    });
  }

  chrome.debugger.onEvent.addListener(async (source, method, params) => {
    if (!runtimeState.tabId || source.tabId !== runtimeState.tabId) return;
    if (runtimeState.status !== "active") return;

    if (method === "Network.requestWillBeSent") {
      tracker.onRequestWillBeSent(params);
    } else if (method === "Network.requestWillBeSentExtraInfo") {
      tracker.onRequestWillBeSentExtraInfo(params);
    } else if (method === "Network.responseReceived") {
      tracker.onResponseReceived(params);
    } else if (method === "Network.webSocketCreated") {
      wsTracker.onWebSocketCreated(params);
    } else if (method === "Network.webSocketFrameSent") {
      enqueueWsFrame(wsTracker.onWebSocketFrameSent(params));
    } else if (method === "Network.webSocketFrameReceived") {
      enqueueWsFrame(wsTracker.onWebSocketFrameReceived(params));
    } else if (method === "Network.webSocketClosed") {
      wsTracker.onWebSocketClosed(params);
    } else if (method === "Network.eventSourceMessageReceived") {
      const httpEntry = tracker.entries.get(params.requestId);
      if (httpEntry && httpEntry.url) {
        enqueueWsFrame(wsTracker.onEventSourceMessageReceived(params, httpEntry.url));
      }
    } else if (method === "Network.loadingFinished") {
      const entry = tracker.entries.get(params.requestId);
      if (!entry || !inCaptureScope(entry.url, runtimeState.scopeOrigin, runtimeState.includeSubdomains)) {
        tracker.entries.delete(params.requestId);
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
      const record = tracker.consumeRecord(params.requestId, bodyText);
      if (record) {
        uploadQueue.enqueue(record).catch((err) => {
          runtimeState.errors += 1;
          runtimeState.lastError = String(err.message || err);
        });
      }
    } else if (method === "Network.loadingFailed") {
      tracker.entries.delete(params.requestId);
    }
  });

  chrome.debugger.onDetach.addListener((source) => {
    if (source.tabId === runtimeState.tabId) {
      runtimeState.tabId = null;
      if (runtimeState.status === "active") runtimeState.status = "paused";
      saveState();
    }
  });

  async function apiRequest(method, path, body, serverUrlOverride) {
    const base = String(serverUrlOverride || runtimeState.serverUrl || "http://127.0.0.1:8765").replace(/\/+$/, "");
    const headers = {};
    if (method !== "GET") {
      headers["Content-Type"] = "application/json";
      headers["x-webmap-action"] = "sync";
    }
    const resp = await fetch(`${base}${path}`, {
      method,
      headers,
      body: method === "GET" ? undefined : body ? JSON.stringify(body) : "{}",
    });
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

  function apiGet(path, serverUrlOverride) {
    return apiRequest("GET", path, null, serverUrlOverride);
  }

  function apiPost(path, body, serverUrlOverride) {
    return apiRequest("POST", path, body, serverUrlOverride);
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    (async () => {
      if (msg.type === "GET_STATE") {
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
        runtimeState.serverUrl = msg.serverUrl || "http://127.0.0.1:8765";
        runtimeState.projectId = check.id;
        runtimeState.scopeOrigin = msg.scopeOrigin;
        runtimeState.includeSubdomains = Boolean(msg.includeSubdomains);
        runtimeState.captured = 0;
        runtimeState.errors = 0;
        runtimeState.lastError = "";

        const data = await apiPost("/api/v1/chrome/sessions", {
          project_id: runtimeState.projectId,
          scope_origin: runtimeState.scopeOrigin,
          include_subdomains: runtimeState.includeSubdomains,
        });
        runtimeState.sessionId = data.session.id;
        runtimeState.browserToken = data.session.browser_token;
        runtimeState.status = "active";

        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab || !tab.id) throw new Error("No active tab found");
        runtimeState.tabId = tab.id;
        await chrome.debugger.attach({ tabId: tab.id }, "1.3");
        await chrome.debugger.sendCommand({ tabId: tab.id }, "Network.enable");
        await saveState();
        sendResponse({ ok: true, state: runtimeState });
        return;
      }
      if (msg.type === "PAUSE" && runtimeState.sessionId) {
        await apiPost(`/api/v1/chrome/sessions/${runtimeState.sessionId}/pause`);
        runtimeState.status = "paused";
        await saveState();
        sendResponse({ ok: true, state: runtimeState });
        return;
      }
      if (msg.type === "RESUME" && runtimeState.sessionId) {
        await apiPost(`/api/v1/chrome/sessions/${runtimeState.sessionId}/resume`);
        runtimeState.status = "active";
        await saveState();
        sendResponse({ ok: true, state: runtimeState });
        return;
      }
      if (msg.type === "STOP") {
        if (runtimeState.tabId) {
          try {
            await chrome.debugger.detach({ tabId: runtimeState.tabId });
          } catch {
            // Already detached
          }
          runtimeState.tabId = null;
        }
        await uploadQueue.drain();
        if (runtimeState.sessionId) {
          await apiPost(`/api/v1/chrome/sessions/${runtimeState.sessionId}/stop`);
        }
        runtimeState.status = "stopped";
        await saveState();
        sendResponse({ ok: true, state: runtimeState });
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
    PROJECT_ID_RE,
    TWO_LEVEL_SUFFIXES,
    validateProjectId,
    formatProjectOptionLabel,
    pickSelectedProjectId,
    originOf,
    httpOriginOf,
    siteDomain,
    inCaptureScope,
    createUploadQueue,
    RequestTracker,
    WebSocketTracker,
  };
}
