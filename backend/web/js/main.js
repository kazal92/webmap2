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
  buildHashRoute,
  groupSitesForSelect,
  parseHashRoute,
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
const btnReanalyzeAll = document.getElementById("btnReanalyzeAll");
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
const btnToggleSiteHidden = document.getElementById("btnToggleSiteHidden");
const btnDeleteSite = document.getElementById("btnDeleteSite");
const btnShowHiddenSites = document.getElementById("btnShowHiddenSites");
const sessionPill = document.getElementById("sessionStatusPill");
const toastEl = document.getElementById("toastBanner");
const workspaceEl = document.getElementById("workspace");
const btnToggleLeftPane = document.getElementById("btnToggleLeftPane");
const leftPane = document.getElementById("leftPane");
const splitter = document.getElementById("paneSplitter");

let leftPaneOpen = false;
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

const TAB_ORDER = ["inspector", "pages", "scripts", "captures", "ws", "audit", "graph", "report"];
const UI_STATE_STORAGE_KEY = "webmap2_ui_view";

function saveUiSessionState() {
  try {
    sessionStorage.setItem(
      UI_STATE_STORAGE_KEY,
      JSON.stringify({
        projectId: state.projectId || "",
        siteId: state.siteId || "",
        activeTab: state.activeTab || "inspector",
        routeViewMode: state.routeViewMode || "list",
      })
    );
  } catch {
    // ignore storage restriction
  }
}

function loadUiSessionState() {
  try {
    const raw = sessionStorage.getItem(UI_STATE_STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function setTabCountBadge(elId, count, isAlert = false) {
  const el = document.getElementById(elId);
  if (!el) return;
  const n = Number(count || 0);
  if (n <= 0) {
    el.textContent = "";
    el.classList.add("hidden");
    el.classList.remove("has-alert");
    return;
  }
  el.textContent = String(n);
  el.classList.remove("hidden");
  el.classList.toggle("has-alert", Boolean(isAlert));
}

function updateTabBadges() {
  setTabCountBadge("tabCountPages", (state.pages || []).length, false);
  setTabCountBadge("tabCountScripts", (state.scripts || []).length, false);
  setTabCountBadge("tabCountCaptures", (state.records || []).length, false);
  setTabCountBadge("tabCountWs", (state.wsFrames || []).length, false);
  const sevCounts = state.auditSummary?.by_severity || {};
  const hasHighAudit = Number(sevCounts.critical || 0) + Number(sevCounts.high || 0) > 0;
  setTabCountBadge("tabCountAudit", state.auditSummary?.total ?? (state.auditFindings || []).length, hasHighAudit);
}

let isRestoringHistory = false;

function makeHistorySnapshot(tabName = state.activeTab) {
  return {
    projectId: state.projectId || "",
    siteId: state.siteId || "",
    tab: TAB_ORDER.includes(tabName) ? tabName : "inspector",
    selectedRouteId: state.selectedRouteId || "",
    selectedScriptId: state.selectedScriptId || "",
    selectedPageId: state.selectedPageId || "",
    selectedAuditId: state.selectedAuditId || "",
  };
}

function isSameHistorySnapshot(a, b) {
  if (!a || !b) return false;
  return (
    (a.projectId || "") === (b.projectId || "") &&
    (a.siteId || "") === (b.siteId || "") &&
    (a.tab || "") === (b.tab || "") &&
    (a.selectedRouteId || "") === (b.selectedRouteId || "") &&
    (a.selectedScriptId || "") === (b.selectedScriptId || "") &&
    (a.selectedPageId || "") === (b.selectedPageId || "") &&
    (a.selectedAuditId || "") === (b.selectedAuditId || "")
  );
}

function syncBrowserHistory(tabName, { mode = "push" } = {}) {
  if (mode === "none" || isRestoringHistory || typeof history === "undefined") return;
  const nextHash = buildHashRoute(tabName, {}, TAB_ORDER);
  const snap = makeHistorySnapshot(tabName);
  try {
    if (mode === "push" && window.location.hash === nextHash && isSameHistorySnapshot(history.state, snap)) {
      history.replaceState(snap, "", nextHash);
      return;
    }
    if (mode === "replace") {
      history.replaceState(snap, "", nextHash);
    } else {
      history.pushState(snap, "", nextHash);
    }
  } catch {
    // ignore history API errors
  }
}

function switchTab(tabName, { historyMode = "push", leftPane = null } = {}) {
  const safeTab = TAB_ORDER.includes(tabName) ? tabName : "inspector";
  state.activeTab = safeTab;
  for (const btn of document.querySelectorAll(".tab-btn")) {
    const active = btn.dataset.tab === safeTab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  }
  document.getElementById("tabInspector").classList.toggle("active", safeTab === "inspector");
  document.getElementById("tabPages").classList.toggle("active", safeTab === "pages");
  document.getElementById("tabScripts").classList.toggle("active", safeTab === "scripts");
  document.getElementById("tabCaptures").classList.toggle("active", safeTab === "captures");
  document.getElementById("tabWs").classList.toggle("active", safeTab === "ws");
  document.getElementById("tabAudit").classList.toggle("active", safeTab === "audit");
  document.getElementById("tabGraph").classList.toggle("active", safeTab === "graph");
  document.getElementById("tabReport").classList.toggle("active", safeTab === "report");
  if (typeof leftPane === "boolean") {
    setLeftPaneOpen(leftPane);
  } else if (safeTab !== "inspector") {
    setLeftPaneOpen(false);
  }
  saveUiSessionState();
  syncBrowserHistory(safeTab, { mode: historyMode });
}

async function toggleRouteHiddenFlow(route) {
  if (!state.siteId || !route || !route.id) return;
  const nextHidden = !Boolean(route.hidden);
  try {
    await apiJson(
      `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/routes/${encodeURIComponent(route.id)}/hidden?project_id=${encodeURIComponent(state.projectId)}`,
      {
        method: "PATCH",
        action: "review",
        body: JSON.stringify({ hidden: nextHidden }),
      }
    );
    await refreshAfterMutation();
    showToast(nextHidden ? "경로를 숨겼습니다." : "경로를 복원했습니다.");
  } catch (err) {
    showToast(`숨김 상태 저장 실패: ${err.message}`, true);
  }
}

async function deleteRoutesFlow(routeIds, label = "") {
  if (!state.siteId || !Array.isArray(routeIds) || routeIds.length === 0) return;
  const msg =
    routeIds.length === 1
      ? `경로 '${label || routeIds[0]}' 및 연결된 JS 참조 · 메모 · 화면맵 연결을 삭제할까요?\n(원본 캡처·JS는 유지되며, JS 추출 경로는 재분석 시 다시 생길 수 있습니다. 계속 숨기려면 '숨김'을 사용하세요.)`
      : `선택한 ${routeIds.length}개 경로 및 연결된 JS 참조 · 메모 · 화면맵 연결을 삭제할까요?\n(원본 캡처·JS는 유지되며, JS 추출 경로는 재분석 시 다시 생길 수 있습니다.)`;
  if (!window.confirm(msg)) return;
  try {
    const res = await apiJson(
      `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/routes/delete?project_id=${encodeURIComponent(state.projectId)}`,
      {
        method: "POST",
        action: "review",
        body: JSON.stringify({ route_ids: routeIds }),
      }
    );
    await refreshAfterMutation();
    showToast(`경로 ${res.deleted_routes ?? routeIds.length}건 삭제 완료`);
  } catch (err) {
    showToast(`경로 삭제 실패: ${err.message}`, true);
  }
}

const tree = initTree({
  onSelectRoute: async (routeId) => {
    state.selectedRouteId = routeId;
    tree.render();
    await loadRouteDetail(routeId);
    switchTab("inspector");
  },
  onDeleteRoutes: deleteRoutesFlow,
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
    state.selectedScriptId = loc.script_id;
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
  onToggleHidden: toggleRouteHiddenFlow,
  onDeleteRoute: (route) => {
    if (!route || !route.id) return;
    deleteRoutesFlow([route.id], `${route.method} ${route.path_template}`);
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
  onDeletePages: async (pageIds, label = "") => {
    if (!state.siteId || !Array.isArray(pageIds) || pageIds.length === 0) return;
    const msg =
      pageIds.length === 1
        ? `화면 '${label || pageIds[0]}' 및 연결된 API 매핑을 삭제할까요?`
        : `선택한 ${pageIds.length}개 화면 및 연결된 API 매핑을 삭제할까요?`;
    if (!window.confirm(msg)) return;
    try {
      const res = await apiJson(
        `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/pages/delete?project_id=${encodeURIComponent(state.projectId)}`,
        {
          method: "POST",
          action: "review",
          body: JSON.stringify({ page_ids: pageIds }),
        }
      );
      await refreshAfterMutation();
      showToast(`화면 ${res.deleted_pages ?? pageIds.length}개를 삭제했습니다.`);
    } catch (err) {
      showToast(`화면 삭제 실패: ${err.message}`, true);
    }
  },
  onClearSitePages: async () => {
    if (!state.siteId) return;
    const curSite = (state.sites || []).find((s) => s.id === state.siteId);
    const originLabel = curSite ? curSite.origin : state.siteId;
    if (!window.confirm(`${originLabel} 의 모든 화면 · 메뉴 매핑을 삭제할까요? (캡처·API 기록은 유지됩니다)`)) return;
    try {
      const res = await apiJson(
        `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/pages?project_id=${encodeURIComponent(state.projectId)}`,
        { method: "DELETE", action: "review" }
      );
      await refreshAfterMutation();
      showToast(`화면맵 ${res.deleted_pages ?? 0}개를 비웠습니다.`);
    } catch (err) {
      showToast(`화면맵 비우기 실패: ${err.message}`, true);
    }
  },
  onUpdatePageRouteTrigger: async (linkId, triggerLabel) => {
    try {
      await apiJson(
        `/api/v1/chrome/page-routes/${encodeURIComponent(linkId)}?project_id=${encodeURIComponent(state.projectId)}`,
        {
          method: "PATCH",
          action: "review",
          body: JSON.stringify({ trigger_label: triggerLabel }),
        }
      );
      await loadPages();
      if (state.selectedRouteId) await loadRouteDetail(state.selectedRouteId);
      showToast("액션 라벨을 수정했습니다.");
    } catch (err) {
      showToast(`액션 라벨 수정 실패: ${err.message}`, true);
    }
  },
  onReorganizePageTriggers: async (pageId, payload) => {
    try {
      const res = await apiJson(
        `/api/v1/chrome/pages/${encodeURIComponent(pageId)}/triggers/reorganize?project_id=${encodeURIComponent(state.projectId)}`,
        {
          method: "POST",
          action: "review",
          body: JSON.stringify(payload || {}),
        }
      );
      await loadPages();
      if (state.selectedRouteId) await loadRouteDetail(state.selectedRouteId);
      const updated = Number(res?.updated_links || 0);
      const merged = Number(res?.merged_links || 0);
      showToast(
        merged > 0
          ? `액션 계층 정리 완료 (${updated}건 변경 · 중복 ${merged}건 병합)`
          : `액션 계층을 정리했습니다 (${updated}건 변경).`
      );
    } catch (err) {
      showToast(`액션 계층 정리 실패: ${err.message}`, true);
    }
  },
  onDeletePageRoute: async (linkId, routePath = "") => {
    if (!window.confirm(`이 화면에서 '${routePath || linkId}' 연결을 제거할까요?`)) return;
    try {
      await apiJson(
        `/api/v1/chrome/page-routes/${encodeURIComponent(linkId)}?project_id=${encodeURIComponent(state.projectId)}`,
        { method: "DELETE", action: "review" }
      );
      await loadPages();
      if (state.selectedRouteId) await loadRouteDetail(state.selectedRouteId);
      showToast("화면-API 연결을 제거했습니다.");
    } catch (err) {
      showToast(`연결 제거 실패: ${err.message}`, true);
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

async function runSiteAuditFlow() {
  if (!state.siteId || state.auditRunning) return;
  state.auditRunning = true;
  auditView.render();
  captureList.render();
  try {
    const res = await apiJson(
      `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/audit/run?project_id=${encodeURIComponent(state.projectId)}`,
      { method: "POST", action: "sync" }
    );
    lastSignatures.audit = null;
    lastSignatures.records = null;
    await Promise.all([loadAuditFindings(), loadRecords()]);
    showToast(`패시브 감사 완료: 총 ${res.summary.total}건 탐지`);
  } catch (err) {
    showToast(`감사 실패: ${err.message}`, true);
  } finally {
    state.auditRunning = false;
    auditView.render();
    captureList.render();
  }
}

async function runTargetAuditFlow({
  targetKind,
  targetId,
  linkedScriptId = "",
  linkedRecordId = "",
  label = "",
} = {}) {
  if (!state.siteId || !targetKind || !targetId || state.auditRunning || state.auditTargetRunningKey) {
    return;
  }
  state.auditTargetRunningKey = `${targetKind}:${targetId}`;
  auditView.render();
  captureList.render();
  try {
    await apiJson(
      `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/audit/target?project_id=${encodeURIComponent(state.projectId)}`,
      {
        method: "POST",
        action: "sync",
        body: JSON.stringify({
          target_kind: targetKind,
          target_id: targetId,
          linked_script_id: linkedScriptId || "",
          linked_record_id: linkedRecordId || "",
        }),
      }
    );
    lastSignatures.audit = null;
    lastSignatures.records = null;
    await Promise.all([loadAuditFindings(), loadRecords()]);
    showToast(`단건 패시브 감사 완료${label ? `: ${label}` : ""}`);
  } catch (err) {
    showToast(`단건 감사 실패: ${err.message}`, true);
  } finally {
    state.auditTargetRunningKey = "";
    auditView.render();
    captureList.render();
  }
}

const captureList = initCaptureList({
  onSelectRoute: async (routeId) => {
    state.selectedRouteId = routeId;
    tree.render();
    await loadRouteDetail(routeId);
    switchTab("inspector");
  },
  onOpenScript: async (scriptId) => {
    if (!scriptId) return;
    state.scriptsSubTab = "docs";
    state.showFullScript = false;
    state.selectedScriptId = scriptId;
    state.jumpTarget = null;
    switchTab("scripts");
    await loadScriptDetail(scriptId);
  },
  onRunAudit: runSiteAuditFlow,
  onRunTargetAudit: runTargetAuditFlow,
  onOpenAudit: ({
    findingId = "",
    severity = "",
    targetKind = "",
    targetId = "",
    targetIds = [],
    targetLabel = "",
    viewMode = "",
    targetStatus = "",
  } = {}) => {
    if (viewMode === "targets") {
      state.auditViewMode = "targets";
      if (targetStatus) state.auditTargetFilters.status = targetStatus;
    } else {
      state.auditViewMode = "findings";
    }
    if (findingId) state.selectedAuditId = findingId;
    if (severity) state.auditFilters.severity = severity;
    if (targetId || (Array.isArray(targetIds) && targetIds.length > 0)) {
      state.auditFilters.targetKind = targetKind || "all";
      state.auditFilters.targetId = targetId || "";
      state.auditFilters.targetIds = Array.isArray(targetIds) ? targetIds.filter(Boolean) : [];
      state.auditFilters.targetLabel = targetLabel || targetId;
    }
    switchTab("audit");
    auditView.render();
  },
  onLoadCaptureRoles: async () => {
    await loadCaptureDiffRoles();
  },
  onRunRoleDiff: async (roleA, roleB) => {
    await runCaptureRoleDiff(roleA, roleB);
  },
  onDeleteRecords: async (recordIds, label = "") => {
    if (!state.siteId || !Array.isArray(recordIds) || recordIds.length === 0) return;
    const msg =
      recordIds.length === 1
        ? `'${label || recordIds[0]}' 캡처 및 연결된 스크립트 · 추출 경로 · 감사 기록을 삭제할까요?`
        : `선택한 ${recordIds.length}건의 캡처 및 연결된 스크립트 · 추출 경로 · 감사 기록을 삭제할까요?`;
    if (!window.confirm(msg)) return;
    try {
      const res = await apiJson(
        `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/records/delete?project_id=${encodeURIComponent(state.projectId)}`,
        {
          method: "POST",
          action: "review",
          body: JSON.stringify({ record_ids: recordIds }),
        }
      );
      await refreshAfterMutation();
      showToast(
        `캡처 ${res.deleted_records ?? 0}건 삭제 (스크립트 ${res.deleted_scripts ?? 0} · 경로 ${res.deleted_routes ?? 0} 정리)`
      );
    } catch (err) {
      showToast(`캡처 삭제 실패: ${err.message}`, true);
    }
  },
  onClearSiteCaptures: async () => {
    if (!state.siteId) return;
    const curSite = (state.sites || []).find((s) => s.id === state.siteId);
    const originLabel = curSite ? curSite.origin : state.siteId;
    if (
      !window.confirm(
        `${originLabel} 의 모든 캡처 기록 · JS 원문 · 추출 경로 · 화면맵 · 감사 결과를 삭제할까요? (되돌릴 수 없습니다)`
      )
    ) {
      return;
    }
    try {
      const res = await apiJson(
        `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/records?project_id=${encodeURIComponent(state.projectId)}`,
        { method: "DELETE", action: "review" }
      );
      await refreshAfterMutation();
      showToast(
        `전체 초기화 완료: 캡처 ${res.deleted_records ?? 0}건 · 스크립트 ${res.deleted_scripts ?? 0}건 삭제`
      );
    } catch (err) {
      showToast(`전체 삭제 실패: ${err.message}`, true);
    }
  },
});

const wsView = initWsFrames({
  onReloadWs: async () => {
    await loadWsFrames();
  },
  onToast: showToast,
});

const auditView = initAudit({
  onRunAudit: runSiteAuditFlow,
  onRunTargetAudit: runTargetAuditFlow,
  onReloadAudit: async () => {
    await loadAuditFindings();
  },
  onUpdateAuditTriage: async (findingId, status, note) => {
    if (!state.siteId || !findingId) return;
    try {
      await apiJson(
        `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/audit/${encodeURIComponent(findingId)}/triage?project_id=${encodeURIComponent(state.projectId)}&include_vendor=${state.auditFilters.includeVendor ? "true" : "false"}`,
        {
          method: "PUT",
          action: "review",
          body: JSON.stringify({ status, note }),
        }
      );
      state.reportPreview = null;
      await loadAuditFindings();
      const label = status === "confirmed" ? "확정" : status === "ignored" ? "오탐 무시" : "미분류";
      showToast(`감사 항목 상태를 '${label}'(으)로 저장했습니다.`);
    } catch (err) {
      showToast(`트리아지 저장 실패: ${err.message}`, true);
    }
  },
  onJumpFromAudit: async (finding) => {
    if (finding.target_kind === "script" && finding.target_id) {
      state.scriptsSubTab = "docs";
      state.showFullScript = false;
      state.selectedScriptId = finding.target_id;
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
    state.selectedScriptId = nodeData.script_id || "";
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
  state.hiddenSiteCount = 0;
  state.includeHiddenSites = false;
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
  state.captureDiffRoles = [];
  state.captureDiffRoleA = "";
  state.captureDiffRoleB = "";
  state.captureDiffData = null;
  state.captureDiffLoading = false;
  state.wsConnections = [];
  state.wsFrames = [];
  state.auditFindings = [];
  state.auditTargets = [];
  state.auditCoverage = null;
  state.auditSummary = { total: 0, by_severity: {}, by_category: {} };
  state.auditFilters.targetKind = "all";
  state.auditFilters.targetId = "";
  state.auditFilters.targetIds = [];
  state.auditFilters.targetLabel = "";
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
  if (btnReanalyzeAll) btnReanalyzeAll.disabled = true;
  sessionPill.className = "session-pill";
  sessionPill.textContent = "세션 없음";
  lastSignatures.session = null;
  resetViewSignatures();
  syncSiteControls();
  updateTabBadges();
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
  if (btnReanalyzeAll) btnReanalyzeAll.disabled = false;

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

function syncSiteControls() {
  const cur = (state.sites || []).find((s) => s.id === state.siteId) || null;
  if (btnToggleSiteHidden) {
    btnToggleSiteHidden.disabled = !cur;
    btnToggleSiteHidden.textContent = cur && cur.hidden ? "복원" : "숨김";
    btnToggleSiteHidden.title =
      cur && cur.hidden
        ? "숨긴 Origin 복원"
        : "현재 Origin 숨김 (재분석 후에도 유지)";
  }
  if (btnDeleteSite) {
    btnDeleteSite.disabled = !cur;
  }
  if (btnShowHiddenSites) {
    const cnt = Number(state.hiddenSiteCount || 0);
    const showBtn = cnt > 0 || Boolean(state.includeHiddenSites);
    btnShowHiddenSites.classList.toggle("hidden", !showBtn);
    btnShowHiddenSites.classList.toggle("active", Boolean(state.includeHiddenSites));
    btnShowHiddenSites.textContent = state.includeHiddenSites ? `숨김 포함 (${cnt})` : `숨김 ${cnt}`;
  }
}

async function loadSites({ fromPolling = false } = {}) {
  if (!state.projectId) return;
  const incHidden = state.includeHiddenSites ? "true" : "false";
  const data = await apiJson(
    `/api/v1/chrome/sites?project_id=${encodeURIComponent(state.projectId)}&include_hidden=${incHidden}`
  );
  state.sites = data.sites || [];
  state.hiddenSiteCount = Number(data.hidden_site_count || 0);
  const nextSitesSig = `${incHidden}|${state.hiddenSiteCount}|${buildSitesSignature(state.sites)}`;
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
    state.auditTargets = [];
    state.auditCoverage = null;
    state.auditSummary = { total: 0, by_severity: {}, by_category: {} };
    state.auditFilters.targetKind = "all";
    state.auditFilters.targetId = "";
    state.auditFilters.targetLabel = "";
    const shouldRender = !fromPolling || lastSignatures.sites !== nextSitesSig;
    siteSelect.textContent = "";
    resetViewSignatures();
    lastSignatures.sites = nextSitesSig;
    syncSiteControls();
    updateTabBadges();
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
    const { activeTraffic, staticOnly, hidden } = groupSitesForSelect(state.sites);
    const appendGroup = (label, items, formatter) => {
      if (!items.length) return;
      const og = document.createElement("optgroup");
      og.label = label;
      for (const s of items) {
        const opt = document.createElement("option");
        opt.value = s.id;
        opt.textContent = formatter(s);
        if (s.id === state.siteId) opt.selected = true;
        og.appendChild(opt);
      }
      siteSelect.appendChild(og);
    };
    appendGroup(
      "실제 통신 확인됨 (HTTP)",
      activeTraffic,
      (s) => `${s.origin} (경로 ${s.route_count})`
    );
    appendGroup(
      "JS 발견 · 미확인 (정적 참조만)",
      staticOnly,
      (s) => `${s.origin} (JS ${s.route_count})`
    );
    appendGroup(
      "숨긴 Origin",
      hidden,
      (s) => `[숨김] ${s.origin} (경로 ${s.route_count})`
    );
    lastSignatures.sites = nextSitesSig;
  }
  syncSiteControls();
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
  updateTabBadges();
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
  updateTabBadges();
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
  updateTabBadges();
}

async function loadCaptureDiffRoles() {
  if (!state.siteId) return;
  try {
    const data = await apiJson(
      `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/roles?project_id=${encodeURIComponent(state.projectId)}`
    );
    const list = data.roles || [];
    state.captureDiffRoles = list;
    if (list.length >= 2) {
      if (!list.some((r) => r.role_label === state.captureDiffRoleA)) {
        state.captureDiffRoleA = list[0].role_label;
      }
      if (
        !list.some((r) => r.role_label === state.captureDiffRoleB) ||
        state.captureDiffRoleB === state.captureDiffRoleA
      ) {
        const alt = list.find((r) => r.role_label !== state.captureDiffRoleA) || list[1];
        state.captureDiffRoleB = alt.role_label;
      }
      if (!state.captureDiffData) {
        await runCaptureRoleDiff(state.captureDiffRoleA, state.captureDiffRoleB);
        return;
      }
    } else {
      state.captureDiffData = null;
    }
    captureList.render();
  } catch (err) {
    showToast(`권한 목록 로드 실패: ${err.message}`, true);
  }
}

async function runCaptureRoleDiff(roleA, roleB) {
  if (!state.siteId || !roleA || !roleB) return;
  if (roleA === roleB) {
    showToast("서로 다른 두 권한을 선택하세요.", true);
    return;
  }
  state.captureDiffRoleA = roleA;
  state.captureDiffRoleB = roleB;
  state.captureDiffLoading = true;
  captureList.render();
  try {
    const qs = new URLSearchParams({
      project_id: state.projectId,
      role_a: roleA,
      role_b: roleB,
    });
    state.captureDiffData = await apiJson(
      `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/roles/diff?${qs.toString()}`
    );
  } catch (err) {
    showToast(`권한 비교 실패: ${err.message}`, true);
  } finally {
    state.captureDiffLoading = false;
    captureList.render();
  }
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
  updateTabBadges();
}

async function loadAuditFindings({ fromPolling = false } = {}) {
  if (!state.siteId) return;
  const qs = new URLSearchParams({
    project_id: state.projectId,
    include_vendor: state.auditFilters.includeVendor ? "true" : "false",
    include_ignored: "true",
  });
  const data = await apiJson(
    `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/audit?${qs.toString()}`
  );
  state.auditFindings = data.findings || [];
  state.auditTargets = data.targets || [];
  state.auditCoverage = data.coverage || null;
  state.auditSummary = data.summary || { total: 0, by_severity: {}, by_category: {} };
  if (data.engines) state.auditEngines = data.engines;
  const sig = `${state.siteId}|${state.auditFilters.includeVendor}|${buildAuditSignature(state.auditFindings, state.auditSummary, state.auditCoverage)}`;
  if (fromPolling && sig === lastSignatures.audit) return;
  const activeEl = document.activeElement;
  if (fromPolling && activeEl && activeEl.closest("#tabAudit") && activeEl.matches("input, select, textarea")) {
    return;
  }
  lastSignatures.audit = sig;
  auditView.render();
  captureList.render();
  updateTabBadges();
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
      requestAnimationFrame(() => graphView.resize({ fit: true }));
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
    const roleTag = active.role_label ? ` [${active.role_label}]` : "";
    sessionPill.textContent =
      `캡처 ${active.status.toUpperCase()}${roleTag} · 요청 ${c.captured} · 분석 ${c.analyzed_scripts}/${c.queued_scripts}${extras.length ? ` · ${extras.join(" · ")}` : ""}`;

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
  state.captureDiffRoles = [];
  state.captureDiffRoleA = "";
  state.captureDiffRoleB = "";
  state.captureDiffData = null;
  state.captureDiffLoading = false;
  state.graphData = null;
  state.graphSelectedNode = null;
  state.reportPreview = null;
  state.auditFilters.targetKind = "all";
  state.auditFilters.targetId = "";
  state.auditFilters.targetIds = [];
  state.auditFilters.targetLabel = "";
  lastSignatures.session = null;
  resetViewSignatures();
  await loadSites();
  await pollSessions({ skipRefresh: true });
  saveUiSessionState();
  if (state.activeTab === "graph") await loadGraphData();
  if (state.activeTab === "report") await loadReportPreview();
});

siteSelect.addEventListener("change", async () => {
  state.siteId = siteSelect.value;
  saveUiSessionState();
  syncSiteControls();
  state.selectedRouteId = "";
  state.routeDetail = null;
  state.selectedScriptId = "";
  state.selectedScript = null;
  state.selectedSourcemapId = "";
  state.selectedSourceId = "";
  state.selectedSource = null;
  state.sourcemapSearchResults = null;
  state.captureDiffRoles = [];
  state.captureDiffRoleA = "";
  state.captureDiffRoleB = "";
  state.captureDiffData = null;
  state.captureDiffLoading = false;
  state.graphData = null;
  state.graphSelectedNode = null;
  state.reportPreview = null;
  state.auditFilters.targetKind = "all";
  state.auditFilters.targetId = "";
  state.auditFilters.targetIds = [];
  state.auditFilters.targetLabel = "";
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
  if (state.activeTab === "captures" && state.captureViewMode === "diff") {
    await loadCaptureDiffRoles();
  }
  if (state.activeTab === "graph") await loadGraphData();
  if (state.activeTab === "report") await loadReportPreview();
});

async function refreshAfterMutation() {
  state.captureDiffData = null;
  state.graphData = null;
  state.reportPreview = null;
  resetViewSignatures();
  await loadSites();
  if (state.selectedRouteId && !(state.routes || []).some((r) => r.id === state.selectedRouteId)) {
    state.selectedRouteId = "";
    state.routeDetail = null;
  } else if (state.selectedRouteId) {
    await loadRouteDetail(state.selectedRouteId);
  }
  if (state.selectedScriptId && !(state.scripts || []).some((s) => s.id === state.selectedScriptId)) {
    state.selectedScriptId = "";
    state.selectedScript = null;
  }
  if (state.selectedPageId && !(state.pages || []).some((p) => p.id === state.selectedPageId)) {
    state.selectedPageId = "";
  }
  inspector.render();
  tree.render();
  pagesView.render();
  scriptsView.render();
  captureList.render();
  auditView.render();
  if (state.activeTab === "graph") await loadGraphData();
  if (state.activeTab === "report") await loadReportPreview();
}

if (btnToggleSiteHidden) {
  btnToggleSiteHidden.addEventListener("click", async () => {
    const cur = (state.sites || []).find((s) => s.id === state.siteId);
    if (!cur) return;
    const nextHidden = !Boolean(cur.hidden);
    btnToggleSiteHidden.disabled = true;
    try {
      await apiJson(
        `/api/v1/chrome/sites/${encodeURIComponent(cur.id)}/hidden?project_id=${encodeURIComponent(state.projectId)}`,
        {
          method: "PATCH",
          action: "review",
          body: JSON.stringify({ hidden: nextHidden }),
        }
      );
      if (nextHidden) {
        state.selectedRouteId = "";
        state.routeDetail = null;
      }
      state.graphData = null;
      state.reportPreview = null;
      lastSignatures.sites = null;
      resetViewSignatures();
      await loadSites();
      if (!state.siteId) {
        renderAll();
      } else {
        inspector.render();
        graphView.render();
        reportView.render();
        if (state.activeTab === "graph") await loadGraphData();
        if (state.activeTab === "report") await loadReportPreview();
      }
      showToast(
        nextHidden
          ? `'${cur.origin}' Origin을 숨겼습니다 (재분석 후에도 유지)`
          : `'${cur.origin}' Origin을 복원했습니다.`
      );
    } catch (err) {
      showToast(`Origin 상태 변경 실패: ${err.message}`, true);
    } finally {
      syncSiteControls();
    }
  });
}

if (btnDeleteSite) {
  btnDeleteSite.addEventListener("click", async () => {
    const cur = (state.sites || []).find((s) => s.id === state.siteId);
    if (!cur) return;
    const msg =
      `Origin '${cur.origin}' 및 하위 데이터(경로 ${cur.route_count ?? 0}건)를 프로젝트에서 영구 삭제할까요?\n` +
      `(보존한 채 화면에서만 가리려면 취소 후 '숨김'을 사용하세요.)`;
    if (!confirm(msg)) return;
    btnDeleteSite.disabled = true;
    try {
      await apiJson(
        `/api/v1/chrome/sites/${encodeURIComponent(cur.id)}?project_id=${encodeURIComponent(state.projectId)}`,
        { method: "DELETE", action: "review" }
      );
      state.siteId = "";
      state.selectedRouteId = "";
      state.routeDetail = null;
      state.graphData = null;
      state.reportPreview = null;
      lastSignatures.sites = null;
      resetViewSignatures();
      await loadSites();
      if (state.siteId) {
        inspector.render();
        graphView.render();
        reportView.render();
        if (state.activeTab === "graph") await loadGraphData();
        if (state.activeTab === "report") await loadReportPreview();
      }
      showToast(`'${cur.origin}' 삭제 완료`);
    } catch (err) {
      showToast(`Origin 삭제 실패: ${err.message}`, true);
    } finally {
      syncSiteControls();
    }
  });
}

if (btnShowHiddenSites) {
  btnShowHiddenSites.addEventListener("click", async () => {
    state.includeHiddenSites = !Boolean(state.includeHiddenSites);
    lastSignatures.sites = null;
    await loadSites();
    showToast(
      state.includeHiddenSites ? "숨긴 Origin도 목록에 표시합니다." : "숨긴 Origin을 목록에서 감춥니다."
    );
  });
}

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

async function runReanalyze({ allSites = false } = {}) {
  if (!state.projectId) {
    showToast("재분석할 프로젝트를 선택하세요.", true);
    return;
  }
  if (!allSites && !state.siteId) {
    showToast("재분석할 사이트를 선택하세요.", true);
    return;
  }

  const activeBtn = allSites ? btnReanalyzeAll : btnReanalyze;
  const idleLabel = allSites ? "전체 재분석" : "재분석";
  btnReanalyze.disabled = true;
  if (btnReanalyzeAll) btnReanalyzeAll.disabled = true;
  if (activeBtn) activeBtn.textContent = `${idleLabel} 중...`;

  let pollTimer = null;
  let stopped = false;
  const pollProgress = async () => {
    if (stopped || !activeBtn) return;
    try {
      const st = await apiJson(
        `/api/v1/chrome/reanalyze/status?project_id=${encodeURIComponent(state.projectId)}`
      );
      const pg = st?.progress;
      if (!stopped && pg && pg.status === "running" && pg.total > 0) {
        activeBtn.textContent = `${idleLabel} ${pg.processed}/${pg.total}...`;
      }
    } catch {
      // Ignore transient status poll errors while reanalysis runs
    }
  };
  pollTimer = setInterval(pollProgress, 500);

  try {
    const endpoint = allSites
      ? `/api/v1/chrome/reanalyze?project_id=${encodeURIComponent(state.projectId)}`
      : `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/reanalyze?project_id=${encodeURIComponent(state.projectId)}`;
    const res = await apiJson(endpoint, { method: "POST", action: "sync" });
    state.graphData = null;
    state.reportPreview = null;
    resetViewSignatures();
    await loadSites();
    if (state.selectedRouteId) await loadRouteDetail(state.selectedRouteId);
    const sum = res.summary || {};
    const siteInfo = allSites && sum.sites_count != null ? `Origin ${sum.sites_count}곳 · ` : "";
    const errInfo = sum.errors > 0 ? ` (오류 ${sum.errors}건)` : "";
    showToast(
      `${idleLabel} 완료: ${siteInfo}문서 ${sum.analyzed || 0}건, 호출/폼 ${sum.refs_added || 0}건${errInfo}`,
      sum.errors > 0
    );
  } catch (err) {
    showToast(`${idleLabel} 실패: ${err.message}`, true);
  } finally {
    stopped = true;
    if (pollTimer) clearInterval(pollTimer);
    btnReanalyze.disabled = false;
    if (btnReanalyzeAll) btnReanalyzeAll.disabled = false;
    if (activeBtn) activeBtn.textContent = idleLabel;
  }
}

if (btnReanalyze) {
  btnReanalyze.addEventListener("click", () => runReanalyze({ allSites: false }));
}
if (btnReanalyzeAll) {
  btnReanalyzeAll.addEventListener("click", () => runReanalyze({ allSites: true }));
}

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
    activateTabByName(btn.dataset.tab, { historyMode: "push" });
  });
}

// Resizable splitter (pointer capture + keyboard + persisted width)
const LEFT_WIDTH_KEY = "webmap2_left_width";
function applyLeftPaneWidth(px, { persist = false } = {}) {
  if (!leftPane) return;
  const maxPx = Math.max(
    240,
    Math.floor((workspaceEl?.getBoundingClientRect().width || window.innerWidth) * 0.75)
  );
  const w = Math.round(Math.max(240, Math.min(maxPx, Number(px) || 400)));
  leftPane.style.width = `${w}px`;
  leftPane.style.flexBasis = `${w}px`;
  if (persist) {
    try {
      localStorage.setItem(LEFT_WIDTH_KEY, String(w));
    } catch {
      // ignore storage errors
    }
  }
  if (state.activeTab === "graph") {
    requestAnimationFrame(() => graphView.resize());
  }
}

try {
  const savedWidth = Number(localStorage.getItem(LEFT_WIDTH_KEY));
  if (Number.isFinite(savedWidth) && savedWidth >= 240) {
    applyLeftPaneWidth(savedWidth);
  }
} catch {
  // ignore storage errors
}

if (splitter && leftPane) {
  let activePointerId = null;

  const finishDrag = () => {
    if (activePointerId === null) return;
    activePointerId = null;
    splitter.classList.remove("dragging");
    document.body.classList.remove("is-resizing");
    applyLeftPaneWidth(leftPane.getBoundingClientRect().width, { persist: true });
  };

  splitter.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    ev.preventDefault();
    activePointerId = ev.pointerId;
    try {
      splitter.setPointerCapture?.(ev.pointerId);
    } catch {
      // ignore capture errors
    }
    splitter.classList.add("dragging");
    document.body.classList.add("is-resizing");
  });

  splitter.addEventListener("pointermove", (ev) => {
    if (activePointerId !== ev.pointerId) return;
    const wsLeft = workspaceEl ? workspaceEl.getBoundingClientRect().left : 0;
    applyLeftPaneWidth(ev.clientX - wsLeft);
  });

  splitter.addEventListener("pointerup", finishDrag);
  splitter.addEventListener("pointercancel", finishDrag);
  splitter.addEventListener("lostpointercapture", finishDrag);

  splitter.addEventListener("dblclick", () => {
    applyLeftPaneWidth(400, { persist: true });
  });

  splitter.addEventListener("keydown", (ev) => {
    const cur = leftPane.getBoundingClientRect().width;
    if (ev.key === "ArrowLeft") {
      ev.preventDefault();
      applyLeftPaneWidth(cur - 24, { persist: true });
    } else if (ev.key === "ArrowRight") {
      ev.preventDefault();
      applyLeftPaneWidth(cur + 24, { persist: true });
    }
  });
}

function focusSearchForActiveTab() {
  const searchSelectors = {
    inspector: "#routeSearch",
    pages: "#pagesSearchInput",
    scripts: "#scriptFindInput, #scriptListSearchInput",
    captures: "#captureSearchInput",
    graph: "#graphSearchInput",
  };
  const sel = searchSelectors[state.activeTab] || "#routeSearch";
  const target = document.querySelector(sel) || document.getElementById("routeSearch");
  if (target) {
    target.focus();
    target.select?.();
  }
}

function activateTabByName(tabName, { historyMode = "push" } = {}) {
  switchTab(tabName, { historyMode });
  if (tabName === "captures") {
    loadRecords({ fromPolling: true }).catch(() => {});
    if (state.captureViewMode === "diff") {
      loadCaptureDiffRoles().catch(() => {});
    }
  } else if (tabName === "graph") {
    if (!state.graphData) loadGraphData();
    else requestAnimationFrame(() => graphView.resize({ fit: true }));
  } else if (tabName === "report" && !state.reportPreview) {
    loadReportPreview();
  }
}

async function restoreFromHistory(snap, hashStr) {
  isRestoringHistory = true;
  try {
    const parsed = parseHashRoute(hashStr, TAB_ORDER);
    const targetTab =
      snap && TAB_ORDER.includes(snap.tab) ? snap.tab : parsed.tab || "inspector";

    if (
      snap &&
      snap.projectId &&
      snap.projectId !== state.projectId &&
      state.projects.some((p) => p.id === snap.projectId)
    ) {
      state.projectId = snap.projectId;
      projectSelect.value = snap.projectId;
      resetProjectDependentState();
      lastSignatures.sites = null;
      await loadSites();
    } else if (
      snap &&
      snap.siteId &&
      snap.siteId !== state.siteId &&
      state.sites.some((s) => s.id === snap.siteId)
    ) {
      state.siteId = snap.siteId;
      siteSelect.value = snap.siteId;
      syncSiteControls();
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

    activateTabByName(targetTab, { historyMode: "none" });

    if (targetTab === "inspector") {
      if (snap && snap.selectedRouteId && snap.selectedRouteId !== state.selectedRouteId) {
        state.selectedRouteId = snap.selectedRouteId;
        tree.render();
        await loadRouteDetail(snap.selectedRouteId);
      } else {
        inspector.render();
      }
    } else if (targetTab === "scripts") {
      if (snap && snap.selectedScriptId && snap.selectedScriptId !== state.selectedScriptId) {
        await loadScriptDetail(snap.selectedScriptId);
      }
    } else if (targetTab === "pages") {
      if (snap && snap.selectedPageId) {
        state.selectedPageId = snap.selectedPageId;
      }
      pagesView.render();
    } else if (targetTab === "audit") {
      if (snap && snap.selectedAuditId) {
        state.selectedAuditId = snap.selectedAuditId;
      }
      auditView.render();
    }
  } finally {
    isRestoringHistory = false;
  }
}

window.addEventListener("popstate", (ev) => {
  restoreFromHistory(ev.state, window.location.hash).catch(() => {});
});

window.addEventListener("hashchange", () => {
  if (isRestoringHistory) return;
  const parsed = parseHashRoute(window.location.hash, TAB_ORDER);
  if (parsed.tab && parsed.tab !== state.activeTab) {
    activateTabByName(parsed.tab, { historyMode: "replace" });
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
  if (!ev.ctrlKey && !ev.metaKey && !ev.altKey && ev.key >= "1" && ev.key <= "8") {
    const targetTab = TAB_ORDER[Number(ev.key) - 1];
    if (targetTab) {
      ev.preventDefault();
      activateTabByName(targetTab);
    }
    return;
  }
  if (ev.key === "[") {
    ev.preventDefault();
    setLeftPaneOpen(!leftPaneOpen);
  } else if (ev.key === "/") {
    ev.preventDefault();
    focusSearchForActiveTab();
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
  const hashRoute = parseHashRoute(window.location.hash, TAB_ORDER);
  const saved = loadUiSessionState();
  if (saved && saved.projectId) state.projectId = String(saved.projectId);
  if (saved && saved.siteId) state.siteId = String(saved.siteId);
  if (saved && (saved.routeViewMode === "tree" || saved.routeViewMode === "list")) {
    state.routeViewMode = saved.routeViewMode;
  }
  await loadProjects();
  await loadSites();
  await pollSessions({ skipRefresh: true });
  const initialTab =
    hashRoute.tab || (saved && TAB_ORDER.includes(saved.activeTab) ? saved.activeTab : "inspector");
  activateTabByName(initialTab, { historyMode: "replace" });
  saveUiSessionState();
  setInterval(() => pollSessions(), 3000);
}

bootstrap();
