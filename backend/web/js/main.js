import { apiJson } from "./api.js";
import { initAudit } from "./audit.js";
import { initCaptureList } from "./capture_list.js";
import { initGraph } from "./graph.js";
import { initInspector } from "./inspector.js";
import { initReport } from "./report.js";
import { initScripts } from "./scripts.js";
import { state, subscribe } from "./state.js";
import { initTree } from "./tree.js";
import { initWsFrames } from "./ws_frames.js";

const projectSelect = document.getElementById("projectSelect");
const siteSelect = document.getElementById("siteSelect");
const sessionPill = document.getElementById("sessionStatusPill");
const toastEl = document.getElementById("toastBanner");
const leftPane = document.getElementById("leftPane");
const splitter = document.getElementById("paneSplitter");

let toastTimer = null;
function showToast(msg, isError = false) {
  toastEl.textContent = msg;
  toastEl.classList.toggle("error", Boolean(isError));
  toastEl.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.add("hidden"), 3200);
}

function switchTab(tabName) {
  state.activeTab = tabName;
  for (const btn of document.querySelectorAll(".tab-btn")) {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  }
  document.getElementById("tabInspector").classList.toggle("active", tabName === "inspector");
  document.getElementById("tabScripts").classList.toggle("active", tabName === "scripts");
  document.getElementById("tabCaptures").classList.toggle("active", tabName === "captures");
  document.getElementById("tabWs").classList.toggle("active", tabName === "ws");
  document.getElementById("tabAudit").classList.toggle("active", tabName === "audit");
  document.getElementById("tabGraph").classList.toggle("active", tabName === "graph");
  document.getElementById("tabReport").classList.toggle("active", tabName === "report");
}

const tree = initTree({
  onSelectRoute: async (routeId) => {
    state.selectedRouteId = routeId;
    tree.render();
    await loadRouteDetail(routeId);
    switchTab("inspector");
  },
  onToast: showToast,
});

const inspector = initInspector({
  onJumpToScript: async (loc) => {
    state.scriptsSubTab = "docs";
    state.showFullScript = false;
    state.jumpTarget = {
      scriptId: loc.script_id,
      line: loc.line,
      col: loc.col,
      startOffset: loc.start_offset,
      endOffset: loc.end_offset,
    };
    switchTab("scripts");
    await loadScriptDetail(loc.script_id);
  },
  onToast: showToast,
  onReviewSaved: async () => {
    await loadRoutes();
    if (state.selectedRouteId) await loadRouteDetail(state.selectedRouteId);
  },
});

const scriptsView = initScripts({
  onSelectScript: async (scriptId) => {
    state.jumpTarget = null;
    state.showFullScript = false;
    await loadScriptDetail(scriptId);
  },
  onSelectSourcemap: async (smId) => {
    state.selectedSourcemapId = smId;
    state.selectedSourceId = "";
    state.selectedSource = null;
    state.sourceJumpTarget = null;
    await loadSourcemapSources();
  },
  onSelectSource: async (sourceId, jumpInfo) => {
    state.showFullScript = false;
    state.sourceJumpTarget = jumpInfo || null;
    await loadSourcemapSourceDetail(sourceId);
  },
  onSearchSources: async (query) => {
    state.sourcemapSearchQuery = query;
    await searchSourcemapSources(query);
  },
  onToggleNodeModules: async (checked) => {
    state.includeNodeModules = checked;
    await loadSourcemapSources();
    if (state.sourcemapSearchResults !== null && state.sourcemapSearchQuery) {
      await searchSourcemapSources(state.sourcemapSearchQuery);
    }
  },
  onToast: showToast,
});

const captureList = initCaptureList({
  onSelectRoute: async (routeId) => {
    state.selectedRouteId = routeId;
    tree.render();
    await loadRouteDetail(routeId);
    switchTab("inspector");
  },
});

const wsView = initWsFrames({
  onReloadWs: async () => {
    await loadWsFrames();
  },
  onToast: showToast,
});

const auditView = initAudit({
  onRunAudit: async () => {
    if (!state.siteId || state.auditRunning) return;
    state.auditRunning = true;
    auditView.render();
    try {
      const res = await apiJson(
        `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/audit/run?project_id=${encodeURIComponent(state.projectId)}`,
        { method: "POST", action: "sync" }
      );
      await loadAuditFindings();
      showToast(`패시브 감사 완료: 총 ${res.summary.total}건 탐지`);
    } catch (err) {
      showToast(`감사 실패: ${err.message}`, true);
    } finally {
      state.auditRunning = false;
      auditView.render();
    }
  },
  onReloadAudit: async () => {
    await loadAuditFindings();
  },
  onJumpFromAudit: async (finding) => {
    if (finding.target_kind === "script" && finding.target_id) {
      state.scriptsSubTab = "docs";
      state.showFullScript = false;
      state.jumpTarget = {
        scriptId: finding.target_id,
        line: finding.line,
        col: finding.col,
        startOffset: finding.start_offset,
        endOffset: finding.end_offset,
      };
      switchTab("scripts");
      await loadScriptDetail(finding.target_id);
      return;
    }
    if (finding.target_kind === "sourcemap_source" && finding.target_id) {
      state.scriptsSubTab = "sourcemaps";
      state.showFullScript = false;
      state.sourceJumpTarget = {
        sourceId: finding.target_id,
        line: finding.line,
        col: finding.col,
        startOffset: finding.start_offset,
        endOffset: finding.end_offset,
      };
      switchTab("scripts");
      await loadSourcemapSourceDetail(finding.target_id);
      return;
    }
    if (finding.target_kind === "record") {
      try {
        const u = new URL(finding.target_url);
        const match = state.routes.find((r) => {
          const baseTpl = (r.path_template || "").split("#")[0];
          if (u.pathname === baseTpl) return true;
          const regexStr = "^" + baseTpl.replace(/[.*+?^${}()|[\]\\]/g, (m) => (m === "{" || m === "}" ? m : "\\" + m)).replace(/\{[^}]+\}/g, "[^/]+") + "$";
          try {
            return new RegExp(regexStr).test(u.pathname);
          } catch {
            return false;
          }
        });
        if (match) {
          state.selectedRouteId = match.id;
          tree.render();
          await loadRouteDetail(match.id);
          switchTab("inspector");
          return;
        }
      } catch {
        // ignore URL parse error
      }
      switchTab("captures");
    }
  },
  onToast: showToast,
});

function buildReportQueryString(extra = {}) {
  const o = state.reportOptions;
  const qs = new URLSearchParams({
    scope: o.scope,
    include_audit: o.includeAudit ? "true" : "false",
    include_http: o.includeHttp ? "true" : "false",
    mask_sensitive: o.maskSensitive ? "true" : "false",
    include_vendor: o.includeVendor ? "true" : "false",
    ...extra,
  });
  if (!o.allSites && state.siteId) qs.set("site_id", state.siteId);
  return qs.toString();
}

const reportView = initReport({
  onLoadReport: async () => {
    await loadReportPreview();
  },
  onDownloadMd: () => {
    window.open(
      `/api/v1/projects/${encodeURIComponent(state.projectId)}/export?${buildReportQueryString({ format: "md" })}`,
      "_blank"
    );
  },
  onDownloadCsv: () => {
    const extra = state.siteId ? `&site_id=${encodeURIComponent(state.siteId)}` : "";
    window.open(
      `/api/v1/projects/${encodeURIComponent(state.projectId)}/export?format=csv${extra}`,
      "_blank"
    );
  },
  onToast: showToast,
});

const graphView = initGraph({
  onReloadGraph: async () => {
    await loadGraphData();
  },
  onOpenRoute: async (nodeData) => {
    if (nodeData.site_id && nodeData.site_id !== state.siteId) {
      state.siteId = nodeData.site_id;
      siteSelect.value = nodeData.site_id;
      await Promise.all([loadRoutes(), loadScripts(), loadSourcemaps(), loadRecords(), loadWsFrames(), loadAuditFindings()]);
    }
    state.selectedRouteId = nodeData.route_id;
    tree.render();
    await loadRouteDetail(nodeData.route_id);
    switchTab("inspector");
  },
  onOpenScript: async (nodeData) => {
    state.scriptsSubTab = "docs";
    state.showFullScript = false;
    state.jumpTarget = null;
    switchTab("scripts");
    await loadScriptDetail(nodeData.script_id);
  },
  onSelectOrigin: async (targetSiteId) => {
    if (!targetSiteId || targetSiteId === state.siteId) return;
    state.siteId = targetSiteId;
    siteSelect.value = targetSiteId;
    await Promise.all([loadRoutes(), loadScripts(), loadSourcemaps(), loadRecords(), loadWsFrames(), loadAuditFindings()]);
    inspector.render();
    showToast("선택한 Origin으로 전환했습니다.");
  },
});

subscribe(() => {
  tree.render();
});

async function loadProjects() {
  const data = await apiJson("/api/v1/projects");
  state.projects = data.projects || [];
  projectSelect.textContent = "";
  for (const p of state.projects) {
    const opt = document.createElement("option");
    opt.value = p.id;
    opt.textContent = `${p.name} (${p.id})`;
    if (p.id === state.projectId) opt.selected = true;
    projectSelect.appendChild(opt);
  }
}

async function loadSites({ fromPolling = false } = {}) {
  const data = await apiJson(`/api/v1/chrome/sites?project_id=${encodeURIComponent(state.projectId)}`);
  state.sites = data.sites || [];
  siteSelect.textContent = "";
  if (state.sites.length === 0) {
    state.siteId = "";
    state.routes = [];
    state.selectedRouteId = "";
    state.routeDetail = null;
    state.scripts = [];
    state.selectedScript = null;
    state.sourcemaps = [];
    state.selectedSourcemapId = "";
    state.sourcemapSources = [];
    state.selectedSource = null;
    state.records = [];
    state.wsConnections = [];
    state.wsFrames = [];
    state.auditFindings = [];
    state.auditSummary = { total: 0, by_severity: {}, by_category: {} };
    renderAll();
    return;
  }
  if (!state.sites.some((s) => s.id === state.siteId)) {
    state.siteId = state.sites[0].id;
  }
  for (const s of state.sites) {
    const opt = document.createElement("option");
    opt.value = s.id;
    opt.textContent = `${s.origin} (경로 ${s.route_count})`;
    if (s.id === state.siteId) opt.selected = true;
    siteSelect.appendChild(opt);
  }
  await Promise.all([
    loadRoutes(),
    loadScripts(),
    loadSourcemaps(),
    loadRecords(),
    loadWsFrames({ skipRenderIfTyping: fromPolling }),
    loadAuditFindings(),
  ]);
}

async function loadRoutes() {
  if (!state.siteId) return;
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/routes?project_id=${encodeURIComponent(state.projectId)}&include_hidden=true`
  );
  state.routes = data.routes || [];
  tree.render();
}

async function loadRouteDetail(routeId) {
  if (!state.siteId || !routeId) return;
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/routes/${encodeURIComponent(routeId)}?project_id=${encodeURIComponent(state.projectId)}`
  );
  state.routeDetail = data;
  inspector.render();
}

async function loadScripts() {
  if (!state.siteId) return;
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/scripts?project_id=${encodeURIComponent(state.projectId)}`
  );
  state.scripts = data.scripts || [];
  scriptsView.render();
}

async function loadScriptDetail(scriptId) {
  if (!scriptId) return;
  const data = await apiJson(
    `/api/v1/chrome/scripts/${encodeURIComponent(scriptId)}?project_id=${encodeURIComponent(state.projectId)}`
  );
  state.selectedScriptId = scriptId;
  state.selectedScript = data.script;
  scriptsView.render();
}

async function loadRecords() {
  if (!state.siteId) return;
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/records?project_id=${encodeURIComponent(state.projectId)}`
  );
  state.records = data.records || [];
  captureList.render();
}

async function loadSourcemaps() {
  if (!state.siteId) return;
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/sourcemaps?project_id=${encodeURIComponent(state.projectId)}`
  );
  state.sourcemaps = data.sourcemaps || [];
  if (state.sourcemaps.length === 0) {
    state.selectedSourcemapId = "";
    state.sourcemapSources = [];
    state.selectedSource = null;
    scriptsView.render();
    return;
  }
  if (!state.sourcemaps.some((sm) => sm.id === state.selectedSourcemapId)) {
    state.selectedSourcemapId = state.sourcemaps[0].id;
  }
  await loadSourcemapSources();
}

async function loadSourcemapSources() {
  if (!state.selectedSourcemapId) {
    state.sourcemapSources = [];
    scriptsView.render();
    return;
  }
  const data = await apiJson(
    `/api/v1/chrome/sourcemaps/${encodeURIComponent(state.selectedSourcemapId)}/sources?project_id=${encodeURIComponent(state.projectId)}&include_node_modules=${state.includeNodeModules ? "true" : "false"}`
  );
  state.sourcemapSources = data.sources || [];
  scriptsView.render();
}

async function loadSourcemapSourceDetail(sourceId) {
  if (!sourceId) return;
  const data = await apiJson(
    `/api/v1/chrome/sourcemaps/source/${encodeURIComponent(sourceId)}?project_id=${encodeURIComponent(state.projectId)}`
  );
  state.selectedSourceId = sourceId;
  state.selectedSource = data.source;
  scriptsView.render();
}

async function searchSourcemapSources(query) {
  if (!state.siteId) return;
  const q = (query || "").trim();
  if (!q) {
    state.sourcemapSearchResults = null;
    scriptsView.render();
    return;
  }
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/sourcemaps/search?project_id=${encodeURIComponent(state.projectId)}&q=${encodeURIComponent(q)}&include_node_modules=${state.includeNodeModules ? "true" : "false"}`
  );
  state.sourcemapSearchResults = data.matches || [];
  scriptsView.render();
}

async function loadWsFrames({ skipRenderIfTyping = false } = {}) {
  if (!state.siteId) return;
  const f = state.wsFilters;
  const qs = new URLSearchParams({
    project_id: state.projectId,
    connection_id: f.connectionId || "",
    protocol: f.protocol === "all" ? "" : f.protocol,
    direction: f.direction === "all" ? "" : f.direction,
    search: f.search || "",
  });
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/ws-frames?${qs.toString()}`
  );
  const prevLen = state.wsFrames.length;
  state.wsConnections = data.connections || [];
  state.wsFrames = data.frames || [];
  const activeEl = document.activeElement;
  const typingInWs = skipRenderIfTyping && activeEl && activeEl.closest("#tabWs");
  if (typingInWs && prevLen === state.wsFrames.length) return;
  wsView.render();
}

async function loadAuditFindings() {
  if (!state.siteId) return;
  const qs = new URLSearchParams({
    project_id: state.projectId,
    include_vendor: state.auditFilters.includeVendor ? "true" : "false",
  });
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/audit?${qs.toString()}`
  );
  state.auditFindings = data.findings || [];
  state.auditSummary = data.summary || { total: 0, by_severity: {}, by_category: {} };
  if (data.engines) state.auditEngines = data.engines;
  auditView.render();
}

async function loadReportPreview() {
  if (state.reportLoading) return;
  state.reportLoading = true;
  reportView.render();
  try {
    const data = await apiJson(
      `/api/v1/projects/${encodeURIComponent(state.projectId)}/report/preview?${buildReportQueryString()}`
    );
    state.reportPreview = data;
  } catch (err) {
    showToast(`리포트 미리보기 실패: ${err.message}`, true);
  } finally {
    state.reportLoading = false;
    reportView.render();
  }
}

async function loadGraphData() {
  if (!state.siteId || state.graphLoading) return;
  state.graphLoading = true;
  graphView.render();
  try {
    const o = state.graphOptions;
    const qs = new URLSearchParams({
      project_id: state.projectId,
      all_sites: o.allSites ? "true" : "false",
      include_string: o.includeString ? "true" : "false",
      include_vendor: o.includeVendor ? "true" : "false",
      high_risk_only: o.highRiskOnly ? "true" : "false",
    });
    state.graphData = await apiJson(
      `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/graph?${qs.toString()}`
    );
    state.graphSelectedNode = null;
  } catch (err) {
    showToast(`그래프 로드 실패: ${err.message}`, true);
  } finally {
    state.graphLoading = false;
    graphView.render();
    if (state.activeTab === "graph") {
      requestAnimationFrame(() => graphView.resize());
    }
  }
}

async function pollSessions() {
  try {
    const data = await apiJson(
      `/api/v1/chrome/sessions?project_id=${encodeURIComponent(state.projectId)}`
    );
    const sessions = data.sessions || [];
    state.sessions = sessions;
    const active = sessions.find((s) => s.status === "active" || s.status === "paused") || sessions[0];
    sessionPill.className = "session-pill";
    if (!active) {
      sessionPill.textContent = "세션 없음";
      return;
    }
    if (active.status === "active") sessionPill.classList.add("active");
    if (active.status === "paused") sessionPill.classList.add("paused");
    const c = active.counters;
    const extras = [];
    if (c.sourcemaps_captured > 0) extras.push(`SM ${c.sourcemaps_captured}`);
    if (c.ws_frames > 0) extras.push(`WS ${c.ws_frames}`);
    sessionPill.textContent =
      `캡처 ${active.status.toUpperCase()} · 요청 ${c.captured} · 분석 ${c.analyzed_scripts}/${c.queued_scripts}${extras.length ? ` · ${extras.join(" · ")}` : ""}`;
    if (active.status === "active") {
      await loadSites({ fromPolling: true });
    }
  } catch {
    // ignore background polling errors
  }
}

function renderAll() {
  tree.render();
  inspector.render();
  scriptsView.render();
  captureList.render();
  wsView.render();
  auditView.render();
  graphView.render();
  reportView.render();
}

// Event bindings
projectSelect.addEventListener("change", async () => {
  state.projectId = projectSelect.value;
  state.siteId = "";
  state.selectedRouteId = "";
  state.routeDetail = null;
  state.selectedScriptId = "";
  state.selectedScript = null;
  state.selectedSourcemapId = "";
  state.selectedSourceId = "";
  state.selectedSource = null;
  state.sourcemapSearchResults = null;
  state.graphData = null;
  state.graphSelectedNode = null;
  state.reportPreview = null;
  await loadSites();
  if (state.activeTab === "graph") await loadGraphData();
  if (state.activeTab === "report") await loadReportPreview();
});

siteSelect.addEventListener("change", async () => {
  state.siteId = siteSelect.value;
  state.selectedRouteId = "";
  state.routeDetail = null;
  state.selectedScriptId = "";
  state.selectedScript = null;
  state.selectedSourcemapId = "";
  state.selectedSourceId = "";
  state.selectedSource = null;
  state.sourcemapSearchResults = null;
  state.graphData = null;
  state.graphSelectedNode = null;
  state.reportPreview = null;
  await Promise.all([
    loadRoutes(),
    loadScripts(),
    loadSourcemaps(),
    loadRecords(),
    loadWsFrames(),
    loadAuditFindings(),
  ]);
  inspector.render();
  graphView.render();
  reportView.render();
  if (state.activeTab === "graph") await loadGraphData();
  if (state.activeTab === "report") await loadReportPreview();
});

document.getElementById("btnNewProject").addEventListener("click", async () => {
  const id = prompt("새 프로젝트 ID (영문/숫자/-/_):", "target-app");
  if (!id) return;
  try {
    await apiJson("/api/v1/projects", {
      method: "POST",
      action: "sync",
      body: JSON.stringify({ id: id.trim(), name: id.trim() }),
    });
    state.projectId = id.trim();
    await loadProjects();
    await loadSites();
    showToast(`프로젝트 '${id.trim()}' 생성 완료`);
  } catch (err) {
    showToast(`프로젝트 생성 실패: ${err.message}`, true);
  }
});

document.getElementById("btnReanalyze").addEventListener("click", async () => {
  if (!state.siteId) {
    showToast("재분석할 사이트를 선택하세요.", true);
    return;
  }
  const btn = document.getElementById("btnReanalyze");
  btn.disabled = true;
  btn.textContent = "재분석 중...";
  try {
    const res = await apiJson(
      `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/reanalyze?project_id=${encodeURIComponent(state.projectId)}`,
      { method: "POST", action: "sync" }
    );
    state.graphData = null;
    state.reportPreview = null;
    await loadSites();
    if (state.selectedRouteId) await loadRouteDetail(state.selectedRouteId);
    showToast(
      `재분석 완료: 문서 ${res.summary.analyzed}건, 호출/폼 ${res.summary.refs_added}건`
    );
  } catch (err) {
    showToast(`재분석 실패: ${err.message}`, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "저장된 JS 다시 분석";
  }
});

document.getElementById("btnExportMd").addEventListener("click", () => {
  switchTab("report");
  loadReportPreview();
});

document.getElementById("btnExportCsv").addEventListener("click", () => {
  window.open(
    `/api/v1/projects/${encodeURIComponent(state.projectId)}/export?format=csv`,
    "_blank"
  );
});

document.getElementById("btnExportJson").addEventListener("click", () => {
  window.open(
    `/api/v1/projects/${encodeURIComponent(state.projectId)}/export?format=json`,
    "_blank"
  );
});

for (const btn of document.querySelectorAll(".tab-btn")) {
  btn.addEventListener("click", () => {
    switchTab(btn.dataset.tab);
    if (btn.dataset.tab === "graph") {
      if (!state.graphData) loadGraphData();
      else requestAnimationFrame(() => graphView.resize());
    }
    if (btn.dataset.tab === "report" && !state.reportPreview) {
      loadReportPreview();
    }
  });
}

// Resizable splitter (mouse + keyboard)
let dragging = false;
splitter.addEventListener("mousedown", () => {
  dragging = true;
});
window.addEventListener("mouseup", () => {
  dragging = false;
});
window.addEventListener("mousemove", (ev) => {
  if (!dragging) return;
  const width = Math.max(260, Math.min(window.innerWidth * 0.68, ev.clientX));
  leftPane.style.width = `${width}px`;
});
splitter.addEventListener("keydown", (ev) => {
  const cur = leftPane.getBoundingClientRect().width;
  if (ev.key === "ArrowLeft") {
    leftPane.style.width = `${Math.max(260, cur - 24)}px`;
  } else if (ev.key === "ArrowRight") {
    leftPane.style.width = `${Math.min(window.innerWidth * 0.68, cur + 24)}px`;
  }
});

// Global keyboard shortcuts
window.addEventListener("keydown", (ev) => {
  const tag = (document.activeElement?.tagName || "").toLowerCase();
  if (tag === "input" || tag === "textarea" || tag === "select") {
    if (ev.key === "Escape") document.activeElement.blur();
    return;
  }
  if (ev.key === "/") {
    ev.preventDefault();
    document.getElementById("routeSearch").focus();
  } else if (ev.key === "j" || ev.key === "ArrowDown") {
    ev.preventDefault();
    tree.moveSelection(1);
  } else if (ev.key === "k" || ev.key === "ArrowUp") {
    ev.preventDefault();
    tree.moveSelection(-1);
  }
});

const themeBtn = document.getElementById("btnThemeToggle");
function applyThemeMode(theme) {
  const clean = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = clean;
  try {
    localStorage.setItem("webmap2_theme", clean);
  } catch {
    // ignore storage restriction
  }
  if (themeBtn) {
    themeBtn.textContent = clean === "light" ? "🌙 다크" : "☀ 라이트";
    themeBtn.title = clean === "light" ? "어두운 테마로 전환" : "밝은 테마로 전환";
  }
  graphView.applyTheme();
}

let initialTheme = "dark";
try {
  initialTheme = localStorage.getItem("webmap2_theme") === "light" ? "light" : "dark";
} catch {
  initialTheme = "dark";
}
applyThemeMode(initialTheme);

if (themeBtn) {
  themeBtn.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    applyThemeMode(next);
  });
}

async function bootstrap() {
  await loadProjects();
  await loadSites();
  await pollSessions();
  setInterval(pollSessions, 3000);
}

bootstrap();
