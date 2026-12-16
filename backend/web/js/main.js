import { apiJson } from "./api.js";
import { initAudit } from "./audit.js";
import { initCaptureList } from "./capture_list.js";
import {
  buildAuditSignature,
  buildPagesSignature,
  buildRecordsSignature,
  buildRoutesSignature,
  buildScriptsSignature,
  buildSessionPollSignature,
  buildSitesSignature,
  buildSourcemapsSignature,
  buildWsSignature,
} from "./format.js";
import { initGraph } from "./graph.js";
import { initInspector } from "./inspector.js";
import { initPages } from "./pages.js";
import { initReport } from "./report.js";
import { initScripts } from "./scripts.js";
import { state, subscribe } from "./state.js";
import { initTree } from "./tree.js";
import { initWsFrames } from "./ws_frames.js";

const projectSelect = document.getElementById("projectSelect");
const btnEditProject = document.getElementById("btnEditProject");
const btnDeleteProject = document.getElementById("btnDeleteProject");
const btnReanalyze = document.getElementById("btnReanalyze");
const btnExportMenu = document.getElementById("btnExportMenu");
const exportDropdown = document.getElementById("exportDropdown");
const projectModalBackdrop = document.getElementById("projectModalBackdrop");
const projectModalTitle = document.getElementById("projectModalTitle");
const projectModalForm = document.getElementById("projectModalForm");
const projectModalId = document.getElementById("projectModalId");
const projectModalName = document.getElementById("projectModalName");
const projectModalError = document.getElementById("projectModalError");
const btnProjectModalCancel = document.getElementById("btnProjectModalCancel");
const btnProjectModalSubmit = document.getElementById("btnProjectModalSubmit");
const siteSelect = document.getElementById("siteSelect");
const sessionPill = document.getElementById("sessionStatusPill");
const toastEl = document.getElementById("toastBanner");
const workspaceEl = document.getElementById("workspace");
const btnToggleLeftPane = document.getElementById("btnToggleLeftPane");
const leftPane = document.getElementById("leftPane");
const splitter = document.getElementById("paneSplitter");

let leftPaneOpen = true;
function setLeftPaneOpen(open) {
  leftPaneOpen = Boolean(open);
  if (workspaceEl) {
    workspaceEl.classList.toggle("left-collapsed", !leftPaneOpen);
  }
  if (btnToggleLeftPane) {
    btnToggleLeftPane.classList.toggle("active", leftPaneOpen);
    btnToggleLeftPane.setAttribute("aria-pressed", leftPaneOpen ? "true" : "false");
  }
  if (state.activeTab === "graph") {
    requestAnimationFrame(() => graphView.resize());
  }
}

if (btnToggleLeftPane) {
  btnToggleLeftPane.addEventListener("click", () => {
    setLeftPaneOpen(!leftPaneOpen);
  });
}

let pollInFlight = false;
let lastActiveSessionPending = false;
const lastSignatures = {
  session: null,
  sites: null,
  routes: null,
  pages: null,
  scripts: null,
  sourcemaps: null,
  records: null,
  ws: null,
  audit: null,
};

function resetViewSignatures() {
  lastSignatures.sites = null;
  lastSignatures.routes = null;
  lastSignatures.pages = null;
  lastSignatures.scripts = null;
  lastSignatures.sourcemaps = null;
  lastSignatures.records = null;
  lastSignatures.ws = null;
  lastSignatures.audit = null;
}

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
  document.getElementById("tabPages").classList.toggle("active", tabName === "pages");
  document.getElementById("tabScripts").classList.toggle("active", tabName === "scripts");
  document.getElementById("tabCaptures").classList.toggle("active", tabName === "captures");
  document.getElementById("tabWs").classList.toggle("active", tabName === "ws");
  document.getElementById("tabAudit").classList.toggle("active", tabName === "audit");
  document.getElementById("tabGraph").classList.toggle("active", tabName === "graph");
  document.getElementById("tabReport").classList.toggle("active", tabName === "report");
  setLeftPaneOpen(tabName === "inspector");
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

async function openRouteInInspector({ route_id, site_id }) {
  if (!route_id) return;
  if (site_id && site_id !== state.siteId) {
    state.siteId = site_id;
    siteSelect.value = site_id;
    resetViewSignatures();
    await Promise.all([
      loadRoutes(),
      loadPages(),
      loadScripts(),
      loadSourcemaps(),
      loadRecords(),
      loadWsFrames(),
      loadAuditFindings(),
    ]);
  }
  state.selectedRouteId = route_id;
  tree.render();
  await loadRouteDetail(route_id);
  switchTab("inspector");
}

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
  onSelectRelatedRoute: async (rel) => {
    await openRouteInInspector(rel);
  },
  onOpenPage: async (pageId) => {
    if (pageId) {
      state.selectedPageId = pageId;
      if (!state.pagesAllSites && !state.pages.some((p) => p.id === pageId)) {
        state.pagesAllSites = true;
        lastSignatures.pages = null;
        await loadPages();
      }
    }
    switchTab("pages");
    pagesView.render();
  },
  onToast: showToast,
  onReviewSaved: async () => {
    await Promise.all([loadRoutes(), loadPages()]);
    if (state.selectedRouteId) await loadRouteDetail(state.selectedRouteId);
  },
});

const pagesView = initPages({
  onOpenRoute: async (target) => {
    await openRouteInInspector(target);
  },
  onRenamePage: async (pageId, customMenuName) => {
    try {
      await apiJson(
        `/api/v1/chrome/pages/${encodeURIComponent(pageId)}?project_id=${encodeURIComponent(state.projectId)}`,
        {
          method: "PATCH",
          action: "review",
          body: JSON.stringify({ custom_menu_name: customMenuName }),
        }
      );
      await loadPages();
      if (state.selectedRouteId) await loadRouteDetail(state.selectedRouteId);
      showToast("메뉴 이름을 저장했습니다.");
    } catch (err) {
      showToast(`메뉴명 저장 실패: ${err.message}`, true);
    }
  },
  onToggleAllSites: async (checked) => {
    state.pagesAllSites = Boolean(checked);
    lastSignatures.pages = null;
    await loadPages();
  },
  onExportMenuCsv: () => {
    if (!state.projectId) {
      showToast("먼저 프로젝트를 생성하세요.", true);
      return;
    }
    const extra = !state.pagesAllSites && state.siteId ? `&site_id=${encodeURIComponent(state.siteId)}` : "";
    window.open(
      `/api/v1/projects/${encodeURIComponent(state.projectId)}/export?format=menu_csv${extra}`,
      "_blank"
    );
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
    if (!state.projectId) {
      showToast("먼저 프로젝트를 생성하세요.", true);
      return;
    }
    window.open(
      `/api/v1/projects/${encodeURIComponent(state.projectId)}/export?${buildReportQueryString({ format: "md" })}`,
      "_blank"
    );
  },
  onDownloadCsv: () => {
    if (!state.projectId) {
      showToast("먼저 프로젝트를 생성하세요.", true);
      return;
    }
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
    await openRouteInInspector(nodeData);
  },
  onOpenPage: async (pageId) => {
    if (pageId) {
      state.selectedPageId = pageId;
      if (!state.pagesAllSites && !state.pages.some((p) => p.id === pageId)) {
        state.pagesAllSites = true;
        lastSignatures.pages = null;
        await loadPages();
      }
    }
    switchTab("pages");
    pagesView.render();
  },
  onOpenScript: async (nodeData) => {
    state.scriptsSubTab = "docs";
    state.showFullScript = false;
    state.jumpTarget = null;
    switchTab("scripts");
    await loadScriptDetail(nodeData.script_id);
  },
  onOpenAudit: async (nodeData) => {
    if (nodeData.site_id && nodeData.site_id !== state.siteId) {
      state.siteId = nodeData.site_id;
      siteSelect.value = nodeData.site_id;
      resetViewSignatures();
      await Promise.all([loadRoutes(), loadPages(), loadScripts(), loadSourcemaps(), loadRecords(), loadWsFrames(), loadAuditFindings()]);
    }
    if (nodeData.finding_id) {
      state.selectedAuditId = nodeData.finding_id;
    }
    switchTab("audit");
    auditView.render();
  },
  onSelectOrigin: async (targetSiteId) => {
    if (!targetSiteId || targetSiteId === state.siteId) return;
    state.siteId = targetSiteId;
    siteSelect.value = targetSiteId;
    resetViewSignatures();
    await Promise.all([loadRoutes(), loadPages(), loadScripts(), loadSourcemaps(), loadRecords(), loadWsFrames(), loadAuditFindings()]);
    inspector.render();
    showToast("선택한 Origin으로 전환했습니다.");
  },
});

subscribe(() => {
  tree.render();
});

function resetProjectDependentState() {
  state.siteId = "";
  state.sites = [];
  state.routes = [];
  state.selectedRouteId = "";
  state.routeDetail = null;
  state.pages = [];
  state.selectedPageId = "";
  state.scripts = [];
  state.selectedScriptId = "";
  state.selectedScript = null;
  state.selectedSourcemapId = "";
  state.sourcemapSources = [];
  state.selectedSourceId = "";
  state.selectedSource = null;
  state.sourcemapSearchResults = null;
  state.records = [];
  state.recordsAnalysisSummary = null;
  state.wsConnections = [];
  state.wsFrames = [];
  state.auditFindings = [];
  state.auditSummary = { total: 0, by_severity: {}, by_category: {} };
  state.graphData = null;
  state.graphSelectedNode = null;
  state.reportPreview = null;
}

function clearProjectWorkspace() {
  state.projectId = "";
  state.sessions = [];
  resetProjectDependentState();
  projectSelect.textContent = "";
  const opt = document.createElement("option");
  opt.value = "";
  opt.textContent = "(프로젝트 없음)";
  opt.selected = true;
  projectSelect.appendChild(opt);
  projectSelect.disabled = true;
  siteSelect.textContent = "";
  btnEditProject.disabled = true;
  btnDeleteProject.disabled = true;
  btnReanalyze.disabled = true;
  sessionPill.className = "session-pill";
  sessionPill.textContent = "세션 없음";
  lastSignatures.session = null;
  resetViewSignatures();
  renderAll();
}

async function loadProjects() {
  const data = await apiJson("/api/v1/projects");
  state.projects = data.projects || [];
  projectSelect.textContent = "";
  if (state.projects.length === 0) {
    clearProjectWorkspace();
    return;
  }
  projectSelect.disabled = false;
  btnEditProject.disabled = false;
  btnDeleteProject.disabled = false;
  btnReanalyze.disabled = false;

  if (!state.projects.some((p) => p.id === state.projectId)) {
    state.projectId = state.projects[0].id;
  }
  for (const p of state.projects) {
    const opt = document.createElement("option");
    opt.value = p.id;
    opt.textContent = p.name && p.name !== p.id ? `${p.name} (${p.id})` : p.id;
    if (p.id === state.projectId) opt.selected = true;
    projectSelect.appendChild(opt);
  }
}

async function loadSites({ fromPolling = false } = {}) {
  if (!state.projectId) return;
  const data = await apiJson(`/api/v1/chrome/sites?project_id=${encodeURIComponent(state.projectId)}`);
  state.sites = data.sites || [];
  const nextSitesSig = buildSitesSignature(state.sites);
  if (state.sites.length === 0) {
    state.siteId = "";
    state.routes = [];
    state.selectedRouteId = "";
    state.routeDetail = null;
    state.pages = [];
    state.selectedPageId = "";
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
    const shouldRender = !fromPolling || lastSignatures.sites !== nextSitesSig;
    siteSelect.textContent = "";
    resetViewSignatures();
    lastSignatures.sites = nextSitesSig;
    if (shouldRender) renderAll();
    return;
  }
  const prevSiteId = state.siteId;
  if (!state.sites.some((s) => s.id === state.siteId)) {
    state.siteId = state.sites[0].id;
  }
  const siteChanged = state.siteId !== prevSiteId;
  if (siteChanged) {
    resetViewSignatures();
  }
  const shouldRebuildSelect =
    (!fromPolling || nextSitesSig !== lastSignatures.sites || siteChanged) &&
    document.activeElement !== siteSelect;
  if (shouldRebuildSelect) {
    siteSelect.textContent = "";
    for (const s of state.sites) {
      const opt = document.createElement("option");
      opt.value = s.id;
      opt.textContent = `${s.origin} (경로 ${s.route_count})`;
      if (s.id === state.siteId) opt.selected = true;
      siteSelect.appendChild(opt);
    }
    lastSignatures.sites = nextSitesSig;
  }
  await Promise.all([
    loadRoutes({ fromPolling }),
    loadPages({ fromPolling }),
    loadScripts({ fromPolling }),
    loadSourcemaps({ fromPolling }),
    loadRecords({ fromPolling }),
    loadWsFrames({ fromPolling, skipRenderIfTyping: fromPolling }),
    loadAuditFindings({ fromPolling }),
  ]);
}

async function loadRoutes({ fromPolling = false } = {}) {
  if (!state.siteId) return;
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/routes?project_id=${encodeURIComponent(state.projectId)}&include_hidden=true`
  );
  state.routes = data.routes || [];
  const sig = `${state.siteId}|${buildRoutesSignature(state.routes)}`;
  if (fromPolling && sig === lastSignatures.routes) return;
  lastSignatures.routes = sig;
  tree.render();
}

async function loadPages({ fromPolling = false } = {}) {
  if (!state.siteId) return;
  const allFlag = state.pagesAllSites ? "true" : "false";
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/pages?project_id=${encodeURIComponent(state.projectId)}&all_sites=${allFlag}`
  );
  state.pages = data.pages || [];
  const sig = `${state.siteId}|${allFlag}|${buildPagesSignature(state.pages)}`;
  if (fromPolling && sig === lastSignatures.pages) return;
  const activeEl = document.activeElement;
  if (fromPolling && activeEl && activeEl.closest("#tabPages") && activeEl.matches("input, select, textarea")) {
    return;
  }
  lastSignatures.pages = sig;
  pagesView.render();
}

async function loadRouteDetail(routeId) {
  if (!state.siteId || !routeId) return;
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/routes/${encodeURIComponent(routeId)}?project_id=${encodeURIComponent(state.projectId)}`
  );
  state.routeDetail = data;
  inspector.render();
}

async function loadScripts({ fromPolling = false } = {}) {
  if (!state.siteId) return;
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/scripts?project_id=${encodeURIComponent(state.projectId)}`
  );
  state.scripts = data.scripts || [];
  const sig = `${state.siteId}|${buildScriptsSignature(state.scripts)}`;
  if (fromPolling && sig === lastSignatures.scripts) return;
  lastSignatures.scripts = sig;
  scriptsView.render({ preserveScroll: fromPolling });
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

let recordsFastPollTimer = null;

function scheduleRecordsFastPoll() {
  if (recordsFastPollTimer) {
    clearTimeout(recordsFastPollTimer);
    recordsFastPollTimer = null;
  }
  const sum = state.recordsAnalysisSummary;
  const active = sum && (Number(sum.running || 0) > 0 || Number(sum.pending || 0) > 0);
  if (active && state.activeTab === "captures" && state.siteId) {
    recordsFastPollTimer = setTimeout(() => {
      recordsFastPollTimer = null;
      loadRecords({ fromPolling: true }).catch(() => {});
    }, 1500);
  }
}

async function loadRecords({ fromPolling = false } = {}) {
  if (!state.siteId) return;
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/records?project_id=${encodeURIComponent(state.projectId)}`
  );
  state.records = data.records || [];
  state.recordsAnalysisSummary = data.analysis_summary || null;
  scheduleRecordsFastPoll();
  const sig = `${state.siteId}|${buildRecordsSignature(state.records, state.recordsAnalysisSummary)}`;
  if (fromPolling && sig === lastSignatures.records) return;
  lastSignatures.records = sig;
  captureList.render();
}

async function loadSourcemaps({ fromPolling = false } = {}) {
  if (!state.siteId) return;
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/sourcemaps?project_id=${encodeURIComponent(state.projectId)}`
  );
  state.sourcemaps = data.sourcemaps || [];
  if (state.sourcemaps.length === 0) {
    state.selectedSourcemapId = "";
    state.sourcemapSources = [];
    state.selectedSource = null;
    const sig = `${state.siteId}|empty|${buildSourcemapsSignature([], [])}`;
    if (fromPolling && sig === lastSignatures.sourcemaps) return;
    lastSignatures.sourcemaps = sig;
    if (fromPolling && state.scriptsSubTab !== "sourcemaps") return;
    scriptsView.render({ preserveScroll: fromPolling });
    return;
  }
  if (!state.sourcemaps.some((sm) => sm.id === state.selectedSourcemapId)) {
    state.selectedSourcemapId = state.sourcemaps[0].id;
  }
  await loadSourcemapSources({ fromPolling });
}

async function loadSourcemapSources({ fromPolling = false } = {}) {
  if (!state.selectedSourcemapId) {
    state.sourcemapSources = [];
    const sig = `${state.siteId}|none|${buildSourcemapsSignature(state.sourcemaps, [])}`;
    if (fromPolling && sig === lastSignatures.sourcemaps) return;
    lastSignatures.sourcemaps = sig;
    if (fromPolling && state.scriptsSubTab !== "sourcemaps") return;
    scriptsView.render({ preserveScroll: fromPolling });
    return;
  }
  const data = await apiJson(
    `/api/v1/chrome/sourcemaps/${encodeURIComponent(state.selectedSourcemapId)}/sources?project_id=${encodeURIComponent(state.projectId)}&include_node_modules=${state.includeNodeModules ? "true" : "false"}`
  );
  state.sourcemapSources = data.sources || [];
  const sig = `${state.siteId}|${state.selectedSourcemapId}|${state.includeNodeModules}|${buildSourcemapsSignature(state.sourcemaps, state.sourcemapSources)}`;
  if (fromPolling && sig === lastSignatures.sourcemaps) return;
  lastSignatures.sourcemaps = sig;
  if (fromPolling && state.scriptsSubTab !== "sourcemaps") return;
  scriptsView.render({ preserveScroll: fromPolling });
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

async function loadWsFrames({ fromPolling = false, skipRenderIfTyping = false } = {}) {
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
  const sig = `${state.siteId}|${buildWsSignature(state.wsConnections, state.wsFrames)}`;
  if (fromPolling && sig === lastSignatures.ws) return;
  const activeEl = document.activeElement;
  const typingInWs = (fromPolling || skipRenderIfTyping) && activeEl && activeEl.closest("#tabWs");
  if (typingInWs && prevLen === state.wsFrames.length) return;
  lastSignatures.ws = sig;
  wsView.render();
}

async function loadAuditFindings({ fromPolling = false } = {}) {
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
  const sig = `${state.siteId}|${state.auditFilters.includeVendor}|${buildAuditSignature(state.auditFindings, state.auditSummary)}`;
  if (fromPolling && sig === lastSignatures.audit) return;
  const activeEl = document.activeElement;
  if (fromPolling && activeEl && activeEl.closest("#tabAudit") && activeEl.matches("input, select, textarea")) {
    return;
  }
  lastSignatures.audit = sig;
  auditView.render();
}

async function loadReportPreview() {
  if (!state.projectId || state.reportLoading) return;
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
      mode: o.mode || "screen_flow",
      all_sites: o.allSites ? "true" : "false",
      include_string: o.includeString ? "true" : "false",
      include_vendor: o.includeVendor ? "true" : "false",
      high_risk_only: o.highRiskOnly ? "true" : "false",
      include_param_links: o.includeParamLinks ? "true" : "false",
      include_findings: o.includeFindings ? "true" : "false",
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

async function pollSessions({ skipRefresh = false } = {}) {
  if (!state.projectId) return;
  if (pollInFlight) return;
  pollInFlight = true;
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
      lastSignatures.session = buildSessionPollSignature(state.projectId, null);
      lastActiveSessionPending = false;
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

    const nextSessionSig = buildSessionPollSignature(state.projectId, active);
    const prevSessionSig = lastSignatures.session;
    const isActiveOrPending = Boolean(
      active.status === "active" || Number(c?.pending_analysis || 0) > 0
    );
    const shouldRefresh =
      !skipRefresh &&
      nextSessionSig !== prevSessionSig &&
      (isActiveOrPending || lastActiveSessionPending);
    lastSignatures.session = nextSessionSig;
    lastActiveSessionPending = isActiveOrPending;
    if (shouldRefresh) {
      await loadSites({ fromPolling: true });
    }
  } catch {
    // ignore background polling errors
  } finally {
    pollInFlight = false;
  }
}

function renderAll() {
  tree.render();
  inspector.render();
  pagesView.render();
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
  lastSignatures.session = null;
  resetViewSignatures();
  await loadSites();
  await pollSessions({ skipRefresh: true });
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
  resetViewSignatures();
  await Promise.all([
    loadRoutes(),
    loadPages(),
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

// Project create / edit modal
let projectModalMode = "create";
let projectModalTargetId = "";

function openProjectModal(mode, project = null) {
  projectModalMode = mode;
  projectModalTargetId = project ? project.id : "";
  projectModalTitle.textContent = mode === "edit" ? "프로젝트 수정" : "새 프로젝트 생성";
  btnProjectModalSubmit.textContent = mode === "edit" ? "변경 저장" : "생성";
  projectModalId.value = project ? project.id : "target-app";
  projectModalName.value = project ? project.name || project.id : "";
  projectModalError.textContent = "";
  projectModalError.classList.add("hidden");
  projectModalBackdrop.classList.remove("hidden");
  requestAnimationFrame(() => {
    projectModalId.focus();
    projectModalId.select();
  });
}

function closeProjectModal() {
  projectModalBackdrop.classList.add("hidden");
  projectModalError.textContent = "";
  projectModalError.classList.add("hidden");
}

btnProjectModalCancel.addEventListener("click", closeProjectModal);
projectModalBackdrop.addEventListener("click", (ev) => {
  if (ev.target === projectModalBackdrop) closeProjectModal();
});

projectModalForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const idVal = projectModalId.value.trim();
  const nameVal = projectModalName.value.trim();
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(idVal)) {
    projectModalError.textContent = "프로젝트 ID는 영문, 숫자, '-', '_'만 사용할 수 있습니다 (1~64자).";
    projectModalError.classList.remove("hidden");
    return;
  }
  btnProjectModalSubmit.disabled = true;
  projectModalError.classList.add("hidden");
  try {
    if (projectModalMode === "create") {
      const res = await apiJson("/api/v1/projects", {
        method: "POST",
        action: "sync",
        body: JSON.stringify({ id: idVal, name: nameVal || idVal }),
      });
      state.projectId = res.project.id;
      resetProjectDependentState();
      lastSignatures.session = null;
      resetViewSignatures();
      await loadProjects();
      await loadSites();
      await pollSessions({ skipRefresh: true });
      if (state.activeTab === "graph") await loadGraphData();
      if (state.activeTab === "report") await loadReportPreview();
      closeProjectModal();
      showToast(`프로젝트 '${res.project.name} (${res.project.id})' 생성 완료`);
    } else {
      const res = await apiJson(
        `/api/v1/projects/${encodeURIComponent(projectModalTargetId)}`,
        {
          method: "PATCH",
          action: "sync",
          body: JSON.stringify({ new_id: idVal, name: nameVal || idVal }),
        }
      );
      state.projectId = res.project.id;
      lastSignatures.session = null;
      resetViewSignatures();
      await loadProjects();
      await loadSites();
      await pollSessions({ skipRefresh: true });
      if (state.activeTab === "graph") await loadGraphData();
      if (state.activeTab === "report") await loadReportPreview();
      closeProjectModal();
      showToast(`프로젝트 '${res.project.name} (${res.project.id})' 수정 완료`);
    }
  } catch (err) {
    projectModalError.textContent = err.message || "요청 처리 실패";
    projectModalError.classList.remove("hidden");
  } finally {
    btnProjectModalSubmit.disabled = false;
  }
});

document.getElementById("btnNewProject").addEventListener("click", () => {
  openProjectModal("create");
});

btnEditProject.addEventListener("click", () => {
  const cur = state.projects.find((p) => p.id === state.projectId);
  if (!cur) return;
  openProjectModal("edit", cur);
});

btnDeleteProject.addEventListener("click", async () => {
  const cur = state.projects.find((p) => p.id === state.projectId);
  if (!cur) return;
  const c = cur.counts || {};
  const msg =
    `프로젝트 '${cur.name} (${cur.id})'을(를) 영구 삭제할까요?\n` +
    `- 사이트 ${c.sites ?? 0}개 · 경로 ${c.routes ?? 0}건 · 요청 ${c.records ?? 0}건\n` +
    `SQLite DB 파일(${cur.id}.sqlite3)이 삭제되며 복구할 수 없습니다.`;
  if (!confirm(msg)) return;

  btnDeleteProject.disabled = true;
  try {
    await apiJson(`/api/v1/projects/${encodeURIComponent(cur.id)}`, {
      method: "DELETE",
      action: "sync",
    });
    const deletedId = cur.id;
    resetProjectDependentState();
    lastSignatures.session = null;
    resetViewSignatures();
    await loadProjects();
    if (state.projectId) {
      await loadSites();
      await pollSessions({ skipRefresh: true });
      if (state.activeTab === "graph") await loadGraphData();
      if (state.activeTab === "report") await loadReportPreview();
    }
    showToast(`프로젝트 '${deletedId}' 삭제 완료`);
  } catch (err) {
    showToast(`프로젝트 삭제 실패: ${err.message}`, true);
  } finally {
    if (state.projects.length > 0) btnDeleteProject.disabled = false;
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
    resetViewSignatures();
    await loadSites();
    if (state.selectedRouteId) await loadRouteDetail(state.selectedRouteId);
    showToast(
      `재분석 완료: 문서 ${res.summary.analyzed}건, 호출/폼 ${res.summary.refs_added}건`
    );
  } catch (err) {
    showToast(`재분석 실패: ${err.message}`, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "재분석";
  }
});

function closeExportMenu() {
  if (!exportDropdown) return;
  exportDropdown.classList.add("hidden");
  if (btnExportMenu) btnExportMenu.setAttribute("aria-expanded", "false");
}

if (btnExportMenu && exportDropdown) {
  btnExportMenu.addEventListener("click", (ev) => {
    ev.stopPropagation();
    const opening = exportDropdown.classList.contains("hidden");
    exportDropdown.classList.toggle("hidden", !opening);
    btnExportMenu.setAttribute("aria-expanded", opening ? "true" : "false");
  });
  document.addEventListener("click", (ev) => {
    if (!exportDropdown.contains(ev.target) && ev.target !== btnExportMenu) {
      closeExportMenu();
    }
  });
}

document.getElementById("btnExportMd").addEventListener("click", () => {
  closeExportMenu();
  if (!state.projectId) {
    showToast("먼저 프로젝트를 생성하세요.", true);
    return;
  }
  switchTab("report");
  loadReportPreview();
});

document.getElementById("btnExportMenuCsv").addEventListener("click", () => {
  closeExportMenu();
  if (!state.projectId) {
    showToast("먼저 프로젝트를 생성하세요.", true);
    return;
  }
  window.open(
    `/api/v1/projects/${encodeURIComponent(state.projectId)}/export?format=menu_csv`,
    "_blank"
  );
});

document.getElementById("btnExportCsv").addEventListener("click", () => {
  closeExportMenu();
  if (!state.projectId) {
    showToast("먼저 프로젝트를 생성하세요.", true);
    return;
  }
  window.open(
    `/api/v1/projects/${encodeURIComponent(state.projectId)}/export?format=csv`,
    "_blank"
  );
});

document.getElementById("btnExportJson").addEventListener("click", () => {
  closeExportMenu();
  if (!state.projectId) {
    showToast("먼저 프로젝트를 생성하세요.", true);
    return;
  }
  window.open(
    `/api/v1/projects/${encodeURIComponent(state.projectId)}/export?format=json`,
    "_blank"
  );
});

for (const btn of document.querySelectorAll(".tab-btn")) {
  btn.addEventListener("click", () => {
    switchTab(btn.dataset.tab);
    if (btn.dataset.tab === "captures") {
      loadRecords({ fromPolling: true }).catch(() => {});
    }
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
  if (ev.key === "Escape") closeExportMenu();
  if (!projectModalBackdrop.classList.contains("hidden")) {
    if (ev.key === "Escape") {
      ev.preventDefault();
      closeProjectModal();
    }
    return;
  }
  const tag = (document.activeElement?.tagName || "").toLowerCase();
  if (tag === "input" || tag === "textarea" || tag === "select") {
    if (ev.key === "Escape") document.activeElement.blur();
    return;
  }
  if (ev.key === "[") {
    ev.preventDefault();
    setLeftPaneOpen(!leftPaneOpen);
  } else if (ev.key === "/") {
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
  await pollSessions({ skipRefresh: true });
  setInterval(() => pollSessions(), 3000);
}

bootstrap();
