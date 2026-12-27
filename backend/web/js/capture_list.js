import {
  buildCaptureTree,
  buildRecordAuditMap,
  filterCaptureRecords,
  filterSessionDiffItems,
  severityRank,
} from "./format.js";
import { state } from "./state.js";

const CAPTURE_TABLE_COLUMNS = [
  { key: "seq", label: "#", defaultOrder: "desc" },
  { key: "method", label: "메서드", defaultOrder: "asc" },
  { key: "status", label: "상태", defaultOrder: "desc" },
  { key: "path", label: "경로", defaultOrder: "asc" },
  { key: "mime", label: "MIME", defaultOrder: "asc" },
  { key: "analysis", label: "정적 분석", defaultOrder: "desc" },
  { key: "audit", label: "패시브 감사", defaultOrder: "desc" },
  { key: "duration", label: "지연(ms)", defaultOrder: "desc" },
  { key: "time", label: "시각", defaultOrder: "desc" },
];

function formatBytesShort(bytes) {
  const n = Number(bytes || 0);
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  if (n >= 1024) return `${Math.round(n / 1024)} KB`;
  return `${n} B`;
}

function stageText(stage, status) {
  if (stage === "parsing") return "AST 파싱 중";
  if (stage === "persisting") return "DB 저장 중";
  if (status === "running") return "분석 중";
  if (status === "pending") return "대기 중";
  if (status === "done") return "분석완료";
  if (status === "error") return "분석오류";
  return "";
}

function statusClass(code) {
  if (!code) return "";
  if (code >= 500) return "st-5xx";
  if (code >= 400) return "st-4xx";
  if (code >= 300) return "st-3xx";
  return "st-2xx";
}

function createMiniProgress(pct, label, elapsedSec) {
  const wrap = document.createElement("div");
  wrap.className = "mini-progress-wrap";

  const bar = document.createElement("div");
  bar.className = "mini-progress-bar";
  const fill = document.createElement("div");
  fill.className = "mini-progress-fill";
  fill.style.width = `${Math.max(4, Math.min(100, Number(pct || 0)))}%`;
  bar.appendChild(fill);

  const txt = document.createElement("span");
  txt.style.fontSize = "11px";
  txt.style.color = "var(--accent)";
  txt.textContent =
    `${label} ${Number(pct || 0)}%` + (elapsedSec != null ? ` (${elapsedSec}s)` : "");

  wrap.append(bar, txt);
  return wrap;
}

function renderSummaryBanner(host, summary, { onRunAudit, onOpenAudit } = {}) {
  host.textContent = "";
  if (!state.siteId) return;
  const total = Number(summary?.total_scripts || 0);
  const done = Number(summary?.done || 0);
  const running = Number(summary?.running || 0);
  const pending = Number(summary?.pending || 0);
  const error = Number(summary?.error || 0);
  const pct = Number(summary?.overall_percent ?? (total > 0 ? 100 : 0));
  const hasActive = running > 0 || pending > 0;
  const auditTotal = Number(state.auditSummary?.total || 0);

  if (total === 0 && state.records.length === 0 && auditTotal === 0) return;

  const grid = document.createElement("div");
  grid.className = "capture-summary-grid";

  // Left card: JS / HTML static analysis status
  const card = document.createElement("div");
  card.className = "card analysis-summary-card";

  const head = document.createElement("div");
  head.className = "analysis-summary-head";

  const title = document.createElement("div");
  title.className = "card-title";
  title.textContent =
    total > 0
      ? `JS · HTML 정적 분석 · 완료 ${done}/${total} (${pct}%)`
      : "JS · HTML 정적 분석 · 대기 중";

  const badges = document.createElement("div");
  badges.style.display = "flex";
  badges.style.gap = "6px";
  badges.style.alignItems = "center";

  if (running > 0) {
    const rb = document.createElement("span");
    rb.className = "badge src-CALL";
    rb.textContent = `분석 중 ${running}건`;
    badges.appendChild(rb);
  }
  if (pending > 0) {
    const pb = document.createElement("span");
    pb.className = "badge st-3xx";
    pb.textContent = `대기 ${pending}건`;
    badges.appendChild(pb);
  }
  if (error > 0) {
    const eb = document.createElement("span");
    eb.className = "badge st-5xx";
    eb.textContent = `오류 ${error}건`;
    badges.appendChild(eb);
  }
  if (total > 0 && !hasActive && error === 0) {
    const db = document.createElement("span");
    db.className = "badge st-2xx";
    db.textContent = "모두 완료";
    badges.appendChild(db);
  } else if (total === 0) {
    const nb = document.createElement("span");
    nb.className = "badge src-STRING";
    nb.textContent = "문서 없음";
    badges.appendChild(nb);
  }

  head.append(title, badges);
  card.appendChild(head);

  if (total > 0) {
    const track = document.createElement("div");
    track.className = "analysis-bar-track";
    const fill = document.createElement("div");
    fill.className = `analysis-bar-fill ${hasActive ? "active" : ""}`;
    fill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
    track.appendChild(fill);
    card.appendChild(track);
  }

  const activeItems = Array.isArray(summary?.active_items) ? summary.active_items : [];
  if (activeItems.length > 0) {
    const list = document.createElement("div");
    list.className = "analysis-active-list";
    for (const item of activeItems) {
      const row = document.createElement("div");
      row.className = "analysis-active-row";

      const fileEl = document.createElement("span");
      fileEl.className = "analysis-active-file";
      fileEl.textContent = `${item.path || item.url || item.script_id} (${formatBytesShort(item.size_bytes)})`;
      fileEl.title = item.url || item.path || "";

      row.appendChild(fileEl);
      if (item.status === "running") {
        row.appendChild(
          createMiniProgress(
            item.progress,
            stageText(item.stage, item.status),
            item.elapsed_sec
          )
        );
      } else {
        const pb = document.createElement("span");
        pb.className = "badge st-3xx";
        pb.textContent = "대기 중";
        row.appendChild(pb);
      }
      list.appendChild(row);
    }
    card.appendChild(list);
  }
  grid.appendChild(card);

  // Right card: Passive Security Audit status
  const auditCard = document.createElement("div");
  auditCard.className = "card analysis-summary-card";

  const aHead = document.createElement("div");
  aHead.className = "analysis-summary-head";

  const aTitle = document.createElement("div");
  aTitle.className = "card-title";
  const cov = state.auditCoverage || null;
  aTitle.textContent =
    cov && Number(cov.total || 0) > 0
      ? `패시브 보안 감사 · 대상 ${cov.audited}/${cov.total} · 탐지 ${auditTotal}건`
      : `패시브 보안 감사 · 탐지 ${auditTotal}건`;

  const aActions = document.createElement("div");
  aActions.style.display = "flex";
  aActions.style.gap = "6px";
  aActions.style.alignItems = "center";

  if (onRunAudit) {
    const runBtn = document.createElement("button");
    runBtn.type = "button";
    runBtn.className = "btn btn-primary btn-xs";
    runBtn.disabled = Boolean(state.auditRunning);
    runBtn.textContent = state.auditRunning ? "감사 중..." : "감사 실행";
    runBtn.addEventListener("click", onRunAudit);
    aActions.appendChild(runBtn);
  }
  if (onOpenAudit) {
    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.className = "btn btn-ghost btn-xs";
    openBtn.textContent = "감사 탭";
    openBtn.addEventListener("click", () => onOpenAudit({}));
    aActions.appendChild(openBtn);
  }

  aHead.append(aTitle, aActions);
  auditCard.appendChild(aHead);

  const sevRow = document.createElement("div");
  sevRow.className = "capture-audit-sevs";
  const bySev = state.auditSummary?.by_severity || {};
  let hasNonZeroSev = false;
  for (const sev of ["critical", "high", "medium", "low", "info"]) {
    const cnt = Number(bySev[sev] || 0);
    if (cnt === 0) continue;
    hasNonZeroSev = true;
    const sb = document.createElement("button");
    sb.type = "button";
    sb.className = `badge sev-${sev} capture-audit-btn`;
    sb.textContent = `${sev.toUpperCase()} ${cnt}`;
    sb.title = `패시브 감사 탭에서 ${sev.toUpperCase()} 필터로 보기`;
    sb.addEventListener("click", () => onOpenAudit && onOpenAudit({ severity: sev }));
    sevRow.appendChild(sb);
  }
  if (!hasNonZeroSev) {
    const emptyHint = document.createElement("span");
    emptyHint.style.fontSize = "11px";
    emptyHint.style.color = "var(--text-muted)";
    emptyHint.textContent = state.auditRunning
      ? "헤더·쿠키·JWT·SAST·PII·Secret 스캔 진행 중..."
      : cov && Number(cov.unaudited || 0) > 0
        ? `미감사 대상 ${cov.unaudited}건 — '감사 실행' 또는 행별 '미감사' 클릭`
        : "탐지된 항목 없음 (감사 완료)";
    sevRow.appendChild(emptyHint);
  } else if (cov && Number(cov.unaudited || 0) > 0 && onOpenAudit) {
    const unBtn = document.createElement("button");
    unBtn.type = "button";
    unBtn.className = "badge st-3xx capture-audit-btn";
    unBtn.textContent = `미감사 ${cov.unaudited}`;
    unBtn.title = "감사 대상 탭에서 미감사 항목만 보기";
    unBtn.addEventListener("click", () =>
      onOpenAudit({ viewMode: "targets", targetStatus: "unaudited" })
    );
    sevRow.appendChild(unBtn);
  }

  auditCard.appendChild(sevRow);
  grid.appendChild(auditCard);
  host.appendChild(grid);
}

function renderStatusContent(host, item, { compact = false } = {}) {
  const st = item.analysis_status || "";
  if (!st) {
    if (!compact) {
      host.style.color = "var(--text-muted)";
      host.textContent = "수집됨";
    }
    return;
  }
  if (st === "running") {
    host.appendChild(
      createMiniProgress(
        item.analysis_progress ?? 20,
        stageText(item.analysis_stage, st),
        item.analysis_elapsed_sec
      )
    );
    return;
  }
  if (st === "pending") {
    const b = document.createElement("span");
    b.className = "badge st-3xx";
    b.textContent = "대기 중";
    host.appendChild(b);
    return;
  }
  if (st === "error") {
    const b = document.createElement("span");
    b.className = "badge st-5xx";
    b.textContent = "분석오류";
    b.title = item.analysis_error || "정적 분석 오류";
    host.appendChild(b);
    return;
  }

  const wrap = document.createElement("div");
  wrap.style.display = "inline-flex";
  wrap.style.alignItems = "center";
  wrap.style.gap = "5px";

  const b = document.createElement("span");
  b.className = `badge ${item.analysis_limited ? "st-3xx" : "st-2xx"}`;
  b.textContent = item.analysis_limited ? "부분분석" : "분석완료";
  wrap.appendChild(b);

  if (Number(item.script_location_count || 0) > 0) {
    const cnt = document.createElement("span");
    cnt.style.fontSize = "11px";
    cnt.style.color = "var(--text-muted)";
    cnt.textContent = `참조 ${item.script_location_count}건`;
    wrap.appendChild(cnt);
  }
  host.appendChild(wrap);
}

function collectDirKeys(dir, out = []) {
  for (const child of dir.children || []) {
    out.push(child.key);
    collectDirKeys(child, out);
  }
  return out;
}

export function initCaptureList({
  onSelectRoute,
  onOpenScript,
  onRunAudit,
  onRunTargetAudit,
  onOpenAudit,
  onLoadCaptureRoles,
  onRunRoleDiff,
  onDeleteRecords,
  onClearSiteCaptures,
}) {
  const panel = document.getElementById("tabCaptures");
  const expandedDirs = new Map();
  const selectedIds = new Set();
  let lastSiteId = "";
  let currentTreeRoot = null;

  let summaryHost = null;
  let toolbarHost = null;
  let bodyHost = null;
  let searchInput = null;
  let countBadge = null;
  let btnTree = null;
  let btnList = null;
  let btnDiff = null;
  let btnExpand = null;
  let btnCollapse = null;
  let btnCollapseDupJs = null;
  let btnDeleteSelected = null;
  let btnClearAll = null;
  const typeBtns = [];

  function recordIdsForRow(rec) {
    if (Array.isArray(rec?._dupIds) && rec._dupIds.length > 0) {
      return rec._dupIds.filter(Boolean);
    }
    return rec?.id ? [rec.id] : [];
  }

  function pruneSelection() {
    if (selectedIds.size === 0) return;
    const valid = new Set((state.records || []).map((r) => r.id).filter(Boolean));
    for (const id of Array.from(selectedIds)) {
      if (!valid.has(id)) selectedIds.delete(id);
    }
  }

  function ensureShell() {
    if (toolbarHost && panel.contains(toolbarHost)) return;
    panel.textContent = "";

    summaryHost = document.createElement("div");
    toolbarHost = document.createElement("div");
    toolbarHost.className = "ws-toolbar capture-toolbar";
    bodyHost = document.createElement("div");

    const modeGroup = document.createElement("div");
    modeGroup.className = "view-seg-group";
    btnList = document.createElement("button");
    btnList.type = "button";
    btnList.className = "view-seg";
    btnList.textContent = "목록";
    btnList.addEventListener("click", () => {
      if (state.captureViewMode === "list") return;
      state.captureViewMode = "list";
      renderBodyOnly();
    });
    btnTree = document.createElement("button");
    btnTree.type = "button";
    btnTree.className = "view-seg";
    btnTree.textContent = "트리";
    btnTree.addEventListener("click", () => {
      if (state.captureViewMode === "tree") return;
      state.captureViewMode = "tree";
      renderBodyOnly();
    });
    btnDiff = document.createElement("button");
    btnDiff.type = "button";
    btnDiff.className = "view-seg";
    btnDiff.textContent = "권한 비교";
    btnDiff.title = "확장 프로그램에서 지정한 권한 라벨별 API 노출·상태 코드 차이 비교 (Role Diff)";
    btnDiff.addEventListener("click", () => {
      if (state.captureViewMode === "diff") return;
      state.captureViewMode = "diff";
      renderBodyOnly();
      if (onLoadCaptureRoles && state.siteId) {
        onLoadCaptureRoles();
      }
    });
    modeGroup.append(btnList, btnTree, btnDiff);
    toolbarHost.appendChild(modeGroup);

    btnExpand = document.createElement("button");
    btnExpand.type = "button";
    btnExpand.className = "btn btn-ghost btn-xs";
    btnExpand.textContent = "펼침";
    btnExpand.addEventListener("click", () => {
      if (!currentTreeRoot) return;
      for (const k of collectDirKeys(currentTreeRoot)) expandedDirs.set(k, true);
      renderBodyOnly();
    });

    btnCollapse = document.createElement("button");
    btnCollapse.type = "button";
    btnCollapse.className = "btn btn-ghost btn-xs";
    btnCollapse.textContent = "접음";
    btnCollapse.addEventListener("click", () => {
      if (!currentTreeRoot) return;
      for (const k of collectDirKeys(currentTreeRoot)) expandedDirs.set(k, false);
      renderBodyOnly();
    });
    toolbarHost.append(btnExpand, btnCollapse);

    typeBtns.length = 0;
    for (const [val, lbl] of [
      ["all", "전체"],
      ["api", "API"],
      ["script", "JS · HTML"],
      ["errors", "4xx·5xx"],
      ["analyzing", "분석중·오류"],
    ]) {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "chip";
      chip.dataset.captureType = val;
      chip.textContent = lbl;
      chip.addEventListener("click", () => {
        state.captureFilters.type = val;
        renderBodyOnly();
      });
      typeBtns.push(chip);
      toolbarHost.appendChild(chip);
    }

    searchInput = document.createElement("input");
    searchInput.type = "search";
    searchInput.id = "captureSearchInput";
    searchInput.className = "search-input";
    searchInput.placeholder = "경로, 메서드, 권한, MIME 검색 (/ )...";
    searchInput.addEventListener("input", () => {
      state.captureFilters.search = searchInput.value;
      renderBodyOnly();
    });

    btnCollapseDupJs = document.createElement("button");
    btnCollapseDupJs.type = "button";
    btnCollapseDupJs.className = "chip";
    btnCollapseDupJs.textContent = "JS 중복 접기";
    btnCollapseDupJs.title = "세션마다 반복 캡처된 동일 JS 파일을 최신 1건으로 접어 표시";
    btnCollapseDupJs.addEventListener("click", () => {
      state.captureFilters.collapseDuplicateAssets = !state.captureFilters.collapseDuplicateAssets;
      renderBodyOnly();
    });

    btnDeleteSelected = document.createElement("button");
    btnDeleteSelected.type = "button";
    btnDeleteSelected.className = "btn btn-danger-ghost btn-xs";
    btnDeleteSelected.textContent = "선택 삭제";
    btnDeleteSelected.addEventListener("click", async () => {
      if (!onDeleteRecords || selectedIds.size === 0) return;
      const ids = Array.from(selectedIds);
      await onDeleteRecords(ids, `${ids.length}건`);
    });

    btnClearAll = document.createElement("button");
    btnClearAll.type = "button";
    btnClearAll.className = "btn btn-danger-ghost btn-xs";
    btnClearAll.textContent = "전체 삭제";
    btnClearAll.title = "현재 대상 Origin의 모든 캡처 · JS 원문 · 추출 경로 · 감사 기록을 삭제합니다";
    btnClearAll.addEventListener("click", async () => {
      if (onClearSiteCaptures) await onClearSiteCaptures();
    });

    countBadge = document.createElement("span");
    countBadge.className = "badge src-STRING";

    toolbarHost.append(btnCollapseDupJs, searchInput, countBadge, btnDeleteSelected, btnClearAll);
    panel.append(summaryHost, toolbarHost, bodyHost);
  }

  function syncToolbarState(filteredCount) {
    const mode = state.captureViewMode || "list";
    const isTree = mode === "tree";
    const isDiff = mode === "diff";
    btnList.classList.toggle("active", mode === "list");
    btnTree.classList.toggle("active", isTree);
    if (btnDiff) btnDiff.classList.toggle("active", isDiff);
    btnExpand.classList.toggle("hidden", !isTree);
    btnCollapse.classList.toggle("hidden", !isTree);
    if (btnCollapseDupJs) {
      btnCollapseDupJs.classList.toggle("hidden", isDiff);
      btnCollapseDupJs.classList.toggle("active", Boolean(state.captureFilters.collapseDuplicateAssets));
    }
    if (btnDeleteSelected) {
      const selCnt = selectedIds.size;
      btnDeleteSelected.classList.toggle("hidden", isDiff || selCnt === 0);
      btnDeleteSelected.textContent = `선택 삭제 (${selCnt})`;
    }
    if (btnClearAll) {
      btnClearAll.classList.toggle("hidden", isDiff || state.records.length === 0);
    }
    for (const btn of typeBtns) {
      btn.classList.toggle("hidden", isDiff);
      btn.classList.toggle("active", btn.dataset.captureType === state.captureFilters.type);
    }
    if (document.activeElement !== searchInput && searchInput.value !== (state.captureFilters.search || "")) {
      searchInput.value = state.captureFilters.search || "";
    }
    countBadge.textContent = isDiff ? `${filteredCount}건` : `${filteredCount} / ${state.records.length}건`;
    toolbarHost.classList.toggle("hidden", !state.siteId || (state.records.length === 0 && !isDiff));
  }

  function createAuditBadgeButton(auditInfo, labelHint = "") {
    if (!auditInfo || !auditInfo.count) return null;
    const ab = document.createElement("button");
    ab.type = "button";
    ab.className = `badge sev-${auditInfo.maxSeverity || "info"} capture-audit-btn`;
    ab.textContent = `감사 ${auditInfo.count}건`;
    ab.title = `패시브 보안 감사 ${auditInfo.count}건 — 클릭하여 감사 탭에서 확인`;
    ab.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (!onOpenAudit) return;
      const distinctTargets = new Set(
        (auditInfo.findings || []).map((f) => `${f.target_kind || ""}:${f.target_id || ""}`)
      );
      if (distinctTargets.size === 1 && auditInfo.findings[0]) {
        const top = auditInfo.findings[0];
        onOpenAudit({
          findingId: auditInfo.topFindingId || "",
          targetKind: top.target_kind || "",
          targetId: top.target_id || "",
          targetLabel: labelHint || top.target_url || "",
        });
      } else {
        onOpenAudit({ findingId: auditInfo.topFindingId || "" });
      }
    });
    return ab;
  }

  function renderAuditStatusCell(host, { recId, scriptId = "", auditedAt = "", auditInfo = null, label = "", compact = false }) {
    const runKey = recId ? `record:${recId}` : "";
    const isRunningThis = Boolean(runKey && state.auditTargetRunningKey === runKey);
    const wrap = document.createElement("div");
    wrap.style.display = "inline-flex";
    wrap.style.alignItems = "center";
    wrap.style.gap = "5px";

    const ab = createAuditBadgeButton(auditInfo, label);
    if (ab) {
      wrap.appendChild(ab);
      if (!compact && onRunTargetAudit && recId) {
        const reBtn = document.createElement("button");
        reBtn.type = "button";
        reBtn.className = auditedAt ? "btn btn-ghost btn-xs" : "badge badge-audit-none capture-audit-btn";
        reBtn.disabled = Boolean(state.auditRunning || state.auditTargetRunningKey);
        reBtn.textContent = isRunningThis ? "감사중" : auditedAt ? "재감사" : "미감사";
        reBtn.title = auditedAt
          ? `마지막 감사: ${String(auditedAt).replace("T", " ").slice(0, 19)} · 클릭 시 단건 재감사`
          : "아직 패시브 감사가 실행되지 않음 (SAST 힌트만 표시) · 클릭 시 단건 감사";
        reBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          onRunTargetAudit({ targetKind: "record", targetId: recId, linkedScriptId: scriptId, label });
        });
        wrap.appendChild(reBtn);
      }
      host.appendChild(wrap);
      return;
    }

    if (auditedAt) {
      const doneEl = document.createElement(onRunTargetAudit && recId && !compact ? "button" : "span");
      if (doneEl.tagName === "BUTTON") doneEl.type = "button";
      doneEl.className = `badge badge-audit-done${onRunTargetAudit && recId && !compact ? " capture-audit-btn" : ""}`;
      doneEl.textContent = isRunningThis ? "감사중" : "감사완료";
      doneEl.title = `마지막 감사: ${String(auditedAt).replace("T", " ").slice(0, 19)} · 탐지 0건${onRunTargetAudit && !compact ? " (클릭 시 재감사)" : ""}`;
      if (onRunTargetAudit && recId && !compact) {
        doneEl.disabled = Boolean(state.auditRunning || state.auditTargetRunningKey);
        doneEl.addEventListener("click", (ev) => {
          ev.stopPropagation();
          onRunTargetAudit({ targetKind: "record", targetId: recId, linkedScriptId: scriptId, label });
        });
      }
      wrap.appendChild(doneEl);
      host.appendChild(wrap);
      return;
    }

    if (onRunTargetAudit && recId) {
      const unBtn = document.createElement("button");
      unBtn.type = "button";
      unBtn.className = "badge badge-audit-none capture-audit-btn";
      unBtn.disabled = Boolean(state.auditRunning || state.auditTargetRunningKey);
      unBtn.textContent = isRunningThis ? "감사중..." : "미감사";
      unBtn.title = "클릭하여 이 항목에 대해 단건 패시브 감사 실행";
      unBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        onRunTargetAudit({ targetKind: "record", targetId: recId, linkedScriptId: scriptId, label });
      });
      wrap.appendChild(unBtn);
    } else {
      const unSpan = document.createElement("span");
      unSpan.className = "badge badge-audit-none";
      unSpan.textContent = "미감사";
      wrap.appendChild(unSpan);
    }
    host.appendChild(wrap);
  }

  function mergeRecordAuditInfos(recordIds, auditMap) {
    if (!auditMap || auditMap.size === 0 || !Array.isArray(recordIds) || recordIds.length === 0) {
      return null;
    }
    const merged = [];
    const seen = new Set();
    for (const rid of recordIds) {
      const info = auditMap.get(rid);
      if (!info) continue;
      for (const f of info.findings || []) {
        const fid = f.id || `${f.rule_id || ""}:${f.line || 0}`;
        if (seen.has(fid)) continue;
        seen.add(fid);
        merged.push(f);
      }
    }
    if (merged.length === 0) return null;
    merged.sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
    return {
      count: merged.length,
      maxSeverity: String(merged[0].severity || "info").toLowerCase(),
      topFindingId: merged[0].id || "",
      findings: merged,
    };
  }

  function resolveLeafAuditInfo(leafItem, auditMap) {
    if (!leafItem) return null;
    const ids = Array.isArray(leafItem.recordIds) && leafItem.recordIds.length > 0
      ? leafItem.recordIds
      : leafItem.latest?.id
        ? [leafItem.latest.id]
        : [];
    return mergeRecordAuditInfos(ids, auditMap);
  }

  function renderTreeLeafRow(leaf, auditMap) {
    const it = leaf.item;
    const latest = it.latest || {};
    const row = document.createElement("div");
    row.className = "route-item tree-leaf capture-tree-leaf";

    const top = document.createElement("div");
    top.className = "route-top";

    const mB = document.createElement("span");
    mB.className = `badge m-${it.method}`;
    mB.textContent = it.method;

    const pSpan = document.createElement("span");
    pSpan.className = "route-path";
    pSpan.textContent = leaf.leafLabel;
    pSpan.title = it.path;
    top.append(mB, pSpan);

    if (Array.isArray(it.roles) && it.roles.length > 0) {
      for (const rLabel of it.roles.slice(0, 2)) {
        const rb = document.createElement("span");
        rb.className = "badge role-badge";
        rb.textContent = rLabel;
        top.appendChild(rb);
      }
      if (it.roles.length > 2) {
        const more = document.createElement("span");
        more.className = "badge role-badge";
        more.textContent = `+${it.roles.length - 2}`;
        more.title = it.roles.join(", ");
        top.appendChild(more);
      }
    }

    const statusWrap = document.createElement("div");
    statusWrap.className = "capture-leaf-meta";

    if (latest.status != null) {
      const sb = document.createElement("span");
      sb.className = `badge ${statusClass(latest.status)}`;
      sb.textContent = String(latest.status);
      statusWrap.appendChild(sb);
    }

    if (it.count > 1) {
      const hitB = document.createElement("span");
      hitB.className = "badge src-STRING";
      hitB.textContent = `${it.count}회`;
      statusWrap.appendChild(hitB);
    } else if (latest.duration_ms != null && !it.analysis_status) {
      const msSpan = document.createElement("span");
      msSpan.style.fontSize = "11px";
      msSpan.style.color = "var(--text-muted)";
      msSpan.textContent = `${Math.round(Number(latest.duration_ms || 0))}ms`;
      statusWrap.appendChild(msSpan);
    }

    renderStatusContent(statusWrap, it, { compact: true });

    const leafAuditInfo = resolveLeafAuditInfo(it, auditMap);
    renderAuditStatusCell(statusWrap, {
      recId: latest.id || "",
      scriptId: it.script_id || "",
      auditedAt: it.audited_at || latest.audited_at || "",
      auditInfo: leafAuditInfo,
      label: it.path || "",
      compact: true,
    });

    if (it.script_id && onOpenScript) {
      const srcBtn = document.createElement("button");
      srcBtn.type = "button";
      srcBtn.className = "btn btn-ghost btn-xs";
      srcBtn.textContent = "원문";
      srcBtn.title = "JS · HTML 원문 보기";
      srcBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        onOpenScript(it.script_id);
      });
      statusWrap.appendChild(srcBtn);
    }

    if (onDeleteRecords) {
      const delIds = Array.isArray(it.recordIds) && it.recordIds.length > 0
        ? it.recordIds
        : latest.id
          ? [latest.id]
          : [];
      if (delIds.length > 0) {
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn btn-danger-ghost btn-xs";
        delBtn.textContent = "삭제";
        delBtn.title = "이 캡처 항목 및 연결된 스크립트·추출 경로 삭제";
        delBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          onDeleteRecords(delIds, it.path);
        });
        statusWrap.appendChild(delBtn);
      }
    }

    top.appendChild(statusWrap);
    row.appendChild(top);
    row.addEventListener("click", () => {
      if (it.script_id && onOpenScript) onOpenScript(it.script_id);
      else if (it.route_id && onSelectRoute) onSelectRoute(it.route_id);
    });
    return row;
  }

  function renderTreeDir(dir, depth, parentEl, totalUnique, isSearching, auditMap) {
    const hasExplicit = expandedDirs.has(dir.key);
    const defaultOpen = depth === 0 || (depth === 1 && totalUnique <= 50);
    const isOpen = isSearching ? true : hasExplicit ? expandedDirs.get(dir.key) : defaultOpen;

    const dirEl = document.createElement("div");
    dirEl.className = "tree-dir";

    const header = document.createElement("div");
    header.className = "tree-dir-header";
    header.title = dir.fullPath;

    const caret = document.createElement("span");
    caret.className = "tree-caret";
    caret.textContent = isOpen ? "▾" : "▸";

    const nameSpan = document.createElement("span");
    nameSpan.className = "tree-dir-name";
    nameSpan.textContent = dir.name;

    const badges = document.createElement("span");
    badges.className = "tree-dir-badges";

    if (dir.analyzingCount > 0) {
      const ab = document.createElement("span");
      ab.className = "badge src-CALL";
      ab.textContent = `분석 ${dir.analyzingCount}`;
      badges.appendChild(ab);
    }
    if (dir.errorCount > 0) {
      const eb = document.createElement("span");
      eb.className = "badge st-4xx";
      eb.textContent = `오류 ${dir.errorCount}`;
      badges.appendChild(eb);
    }

    const cntB = document.createElement("span");
    cntB.className = "badge src-STRING";
    cntB.textContent = dir.totalHits > dir.uniqueCount ? `${dir.uniqueCount} (${dir.totalHits})` : String(dir.uniqueCount);
    badges.appendChild(cntB);

    header.append(caret, nameSpan, badges);
    header.addEventListener("click", () => {
      expandedDirs.set(dir.key, !isOpen);
      renderBodyOnly();
    });
    dirEl.appendChild(header);

    if (isOpen) {
      const childrenEl = document.createElement("div");
      childrenEl.className = "tree-dir-children";
      for (const leaf of dir.leafItems) {
        childrenEl.appendChild(renderTreeLeafRow(leaf, auditMap));
      }
      for (const sub of dir.children) {
        renderTreeDir(sub, depth + 1, childrenEl, totalUnique, isSearching, auditMap);
      }
      dirEl.appendChild(childrenEl);
    }

    parentEl.appendChild(dirEl);
  }

  function renderDiffView(rightPane, prevRightScrollTop) {
    const roles = Array.isArray(state.captureDiffRoles) ? state.captureDiffRoles : [];
    const ctrlCard = document.createElement("div");
    ctrlCard.className = "card diff-controls-card";

    const ctrlRow = document.createElement("div");
    ctrlRow.className = "diff-controls-bar";

    const formatRoleOpt = (r) => {
      const t = (r.last_seen_at || "").replace("T", " ").slice(0, 16);
      return `${r.role_label} (${r.route_count}경로 · ${r.record_count}요청 · ${r.auth_hint}${t ? ` · ${t}` : ""})`;
    };

    const lblA = document.createElement("span");
    lblA.className = "field-label";
    lblA.textContent = "권한 A";

    const selA = document.createElement("select");
    selA.className = "select select-sm";
    for (const r of roles) {
      const opt = document.createElement("option");
      opt.value = r.role_label;
      opt.textContent = formatRoleOpt(r);
      if (r.role_label === state.captureDiffRoleA) opt.selected = true;
      selA.appendChild(opt);
    }
    selA.disabled = roles.length === 0;
    selA.addEventListener("change", () => {
      state.captureDiffRoleA = selA.value;
    });

    const swapBtn = document.createElement("button");
    swapBtn.type = "button";
    swapBtn.className = "btn btn-ghost btn-xs";
    swapBtn.textContent = "⇄";
    swapBtn.title = "권한 A와 B 맞바꾸기";
    swapBtn.disabled = roles.length < 2 || state.captureDiffLoading;
    swapBtn.addEventListener("click", () => {
      const tmp = state.captureDiffRoleA;
      state.captureDiffRoleA = state.captureDiffRoleB;
      state.captureDiffRoleB = tmp;
      if (onRunRoleDiff && state.captureDiffRoleA && state.captureDiffRoleB) {
        onRunRoleDiff(state.captureDiffRoleA, state.captureDiffRoleB);
      } else {
        renderBodyOnly();
      }
    });

    const lblB = document.createElement("span");
    lblB.className = "field-label";
    lblB.textContent = "권한 B";

    const selB = document.createElement("select");
    selB.className = "select select-sm";
    for (const r of roles) {
      const opt = document.createElement("option");
      opt.value = r.role_label;
      opt.textContent = formatRoleOpt(r);
      if (r.role_label === state.captureDiffRoleB) opt.selected = true;
      selB.appendChild(opt);
    }
    selB.disabled = roles.length === 0;
    selB.addEventListener("change", () => {
      state.captureDiffRoleB = selB.value;
    });

    const runDiffBtn = document.createElement("button");
    runDiffBtn.type = "button";
    runDiffBtn.className = "btn btn-primary btn-sm";
    runDiffBtn.textContent = state.captureDiffLoading ? "비교 중..." : "비교 실행";
    runDiffBtn.disabled = roles.length < 2 || state.captureDiffLoading;
    runDiffBtn.addEventListener("click", () => {
      if (onRunRoleDiff) {
        onRunRoleDiff(selA.value || state.captureDiffRoleA, selB.value || state.captureDiffRoleB);
      }
    });

    const reloadRolesBtn = document.createElement("button");
    reloadRolesBtn.type = "button";
    reloadRolesBtn.className = "btn btn-ghost btn-sm";
    reloadRolesBtn.textContent = "권한 새로고침";
    reloadRolesBtn.addEventListener("click", () => {
      if (onLoadCaptureRoles) onLoadCaptureRoles({ forceReload: true });
    });

    ctrlRow.append(lblA, selA, swapBtn, lblB, selB, runDiffBtn, reloadRolesBtn);
    ctrlCard.appendChild(ctrlRow);
    bodyHost.appendChild(ctrlCard);

    if (roles.length < 2) {
      syncToolbarState(0);
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent =
        roles.length === 0
          ? "권한 라벨이 지정된 캡처 기록이 없습니다"
          : `권한 비교에는 2개 이상의 권한 라벨이 필요합니다 (현재: ${roles[0].role_label})`;
      const p = document.createElement("p");
      p.textContent =
        "WebMap2 CDP Capture 확장 팝업에서 '권한 라벨'(예: 관리자, 일반사용자, 비로그인)을 지정해 탐색하세요. 캡처 중에도 권한을 바꾸고 '적용'을 누르면 바로 구분되며, 미지정 일반 캡처는 여기에 표시되지 않습니다.";
      empty.append(h, p);
      bodyHost.appendChild(empty);
      return;
    }

    const diffData = state.captureDiffData;
    if (!diffData) {
      syncToolbarState(0);
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = state.captureDiffLoading
        ? "권한 비교 분석 중..."
        : "비교할 두 권한을 선택하고 '비교 실행'을 누르세요";
      empty.appendChild(h);
      bodyHost.appendChild(empty);
      return;
    }

    const roleAName = diffData.role_a || state.captureDiffRoleA || "권한 A";
    const roleBName = diffData.role_b || state.captureDiffRoleB || "권한 B";
    const sum = diffData.summary || {};
    const chipRow = document.createElement("div");
    chipRow.className = "ws-toolbar";
    for (const [kVal, kLabel] of [
      ["all", `전체 ${sum.total ?? 0}`],
      ["suspect", `점검 의심 ${sum.suspect_count ?? 0}`],
      ["status_diff", `상태 차이 ${sum.status_diff ?? 0}`],
      ["only_a", `${roleAName} 전용 ${sum.only_a ?? 0}`],
      ["only_b", `${roleBName} 전용 ${sum.only_b ?? 0}`],
      ["same_access", `동일 접근 ${sum.same_access ?? 0}`],
    ]) {
      const ch = document.createElement("button");
      ch.type = "button";
      ch.className = `chip ${state.captureDiffFilter === kVal ? "active" : ""}`;
      ch.textContent = kLabel;
      ch.addEventListener("click", () => {
        state.captureDiffFilter = kVal;
        renderBodyOnly();
      });
      chipRow.appendChild(ch);
    }
    bodyHost.appendChild(chipRow);

    const items = filterSessionDiffItems(diffData.items, {
      kind: state.captureDiffFilter,
      search: state.captureFilters.search,
    });
    syncToolbarState(items.length);

    if (items.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "조건에 맞는 비교 항목이 없습니다";
      empty.appendChild(h);
      bodyHost.appendChild(empty);
      return;
    }

    const card = document.createElement("div");
    card.className = "card";
    const table = document.createElement("table");
    table.className = "data-table";

    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    for (const colLbl of ["메서드", "경로", roleAName, roleBName, "차이 · 분석"]) {
      const th = document.createElement("th");
      th.textContent = colLbl;
      hr.appendChild(th);
    }
    thead.appendChild(hr);

    const tbody = document.createElement("tbody");
    const diffLabels = {
      only_a: [`${roleAName} 전용`, "diff-badge-only-a"],
      only_b: [`${roleBName} 전용`, "diff-badge-only-b"],
      status_diff: ["상태 차이", "diff-badge-status"],
      same_access: ["동일 접근", "src-STRING"],
    };

    for (const it of items) {
      const tr = document.createElement("tr");
      if (it.suspect) tr.classList.add("diff-row-suspect");

      const mTd = document.createElement("td");
      const mB = document.createElement("span");
      mB.className = `badge m-${it.method}`;
      mB.textContent = it.method;
      mTd.appendChild(mB);

      const pTd = document.createElement("td");
      pTd.textContent = it.path_template;

      const formatRoleCell = (st, hits, bodyLen) => {
        const td = document.createElement("td");
        if (st == null && hits === 0) {
          td.style.color = "var(--text-muted)";
          td.textContent = "-";
          return td;
        }
        const b = document.createElement("span");
        b.className = `badge ${statusClass(st)}`;
        b.textContent = st != null ? String(st) : "-";
        td.appendChild(b);
        const info = document.createElement("span");
        info.style.fontSize = "11px";
        info.style.color = "var(--text-muted)";
        info.style.marginLeft = "5px";
        info.textContent = `${hits}회 · ${bodyLen}B`;
        td.appendChild(info);
        return td;
      };

      const aTd = formatRoleCell(it.role_a_status, it.role_a_hits, it.role_a_body_len);
      const bTd = formatRoleCell(it.role_b_status, it.role_b_hits, it.role_b_body_len);

      const dTd = document.createElement("td");
      const [dLbl, dCls] = diffLabels[it.diff_kind] || [it.diff_kind, "src-STRING"];
      const dBadge = document.createElement("span");
      dBadge.className = `badge ${dCls}`;
      dBadge.textContent = dLbl;
      dTd.appendChild(dBadge);
      if (it.suspect) {
        const sb = document.createElement("span");
        sb.className = "badge diff-badge-suspect";
        sb.style.marginLeft = "5px";
        sb.textContent = "인가 점검";
        dTd.appendChild(sb);
      }
      if (it.suspect_reason) {
        const rTxt = document.createElement("span");
        rTxt.style.fontSize = "11px";
        rTxt.style.color = "var(--text-muted)";
        rTxt.style.marginLeft = "6px";
        rTxt.textContent = it.suspect_reason;
        dTd.appendChild(rTxt);
      }

      tr.append(mTd, pTd, aTd, bTd, dTd);
      if (it.route_id && onSelectRoute) {
        tr.addEventListener("click", () => onSelectRoute(it.route_id));
      }
      tbody.appendChild(tr);
    }

    table.append(thead, tbody);
    card.appendChild(table);
    bodyHost.appendChild(card);

    if (rightPane && state.activeTab === "captures") {
      rightPane.scrollTop = prevRightScrollTop;
    }
  }

  function renderBodyOnly() {
    if (!bodyHost) return;
    const rightPane = document.getElementById("rightPane");
    const prevRightScrollTop = rightPane ? rightPane.scrollTop : 0;
    const prevTableScroll = bodyHost.querySelector(".card")?.scrollTop ?? 0;
    bodyHost.textContent = "";

    if (!state.siteId) {
      syncToolbarState(0);
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "대상 Origin을 선택하세요";
      empty.appendChild(h);
      bodyHost.appendChild(empty);
      return;
    }

    if (state.captureViewMode === "diff") {
      renderDiffView(rightPane, prevRightScrollTop);
      return;
    }

    if (state.records.length === 0) {
      syncToolbarState(0);
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "캡처된 요청이 없습니다";
      const p = document.createElement("p");
      p.textContent = "선택된 사이트에 실제 HTTP 트래픽이 캡처되면 목록과 사이트맵 트리로 표시됩니다.";
      empty.append(h, p);
      bodyHost.appendChild(empty);
      return;
    }

    const auditMap = buildRecordAuditMap(state.records, state.auditFindings, {
      includeVendor: Boolean(state.auditFilters?.includeVendor),
    });
    const filtered = filterCaptureRecords(state.records, {
      ...state.captureFilters,
      auditMap,
    });
    pruneSelection();
    syncToolbarState(filtered.length);

    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "조건에 맞는 캡처 요청이 없습니다";
      const p = document.createElement("p");
      p.textContent = "검색어를 비우거나 '전체' 필터를 선택해 보세요.";
      empty.append(h, p);
      bodyHost.appendChild(empty);
      return;
    }

    if (state.captureViewMode === "tree") {
      const root = buildCaptureTree(filtered);
      currentTreeRoot = root;
      const card = document.createElement("div");
      card.className = "card capture-tree-card";
      const isSearching = Boolean(state.captureFilters.search && state.captureFilters.search.trim());

      for (const leaf of root.leafItems) {
        card.appendChild(renderTreeLeafRow(leaf, auditMap));
      }
      for (const childDir of root.children) {
        renderTreeDir(childDir, 0, card, root.uniqueCount, isSearching, auditMap);
      }
      bodyHost.appendChild(card);
    } else {
      currentTreeRoot = null;
      const card = document.createElement("div");
      card.className = "card";
      const table = document.createElement("table");
      table.className = "data-table";

      const thead = document.createElement("thead");
      const hr = document.createElement("tr");
      const chkAllTh = document.createElement("th");
      chkAllTh.style.width = "28px";
      const chkAll = document.createElement("input");
      chkAll.type = "checkbox";
      chkAll.title = "표시된 항목 전체 선택/해제";
      const visibleIds = filtered.flatMap((rec) => recordIdsForRow(rec));
      chkAll.checked = visibleIds.length > 0 && visibleIds.every((id) => selectedIds.has(id));
      chkAll.addEventListener("change", () => {
        if (chkAll.checked) {
          for (const id of visibleIds) selectedIds.add(id);
        } else {
          for (const id of visibleIds) selectedIds.delete(id);
        }
        renderBodyOnly();
      });
      chkAllTh.appendChild(chkAll);
      hr.appendChild(chkAllTh);

      const curSortKey = state.captureFilters.sortKey || "time";
      const curOrder = state.captureFilters.order === "asc" ? "asc" : "desc";
      const toggleColumnSort = (col) => {
        if (state.captureFilters.sortKey === col.key) {
          state.captureFilters.order = state.captureFilters.order === "asc" ? "desc" : "asc";
        } else {
          state.captureFilters.sortKey = col.key;
          state.captureFilters.order = col.defaultOrder;
        }
        renderBodyOnly();
      };
      for (const col of CAPTURE_TABLE_COLUMNS) {
        const th = document.createElement("th");
        const isActive = curSortKey === col.key;
        th.className = isActive ? "sortable sorted" : "sortable";
        th.tabIndex = 0;
        th.setAttribute("role", "button");
        th.setAttribute(
          "aria-sort",
          isActive ? (curOrder === "asc" ? "ascending" : "descending") : "none"
        );
        th.title = `${col.label} 기준으로 정렬`;
        th.appendChild(document.createTextNode(col.label));
        const ind = document.createElement("span");
        ind.className = "sort-ind";
        ind.textContent = isActive ? (curOrder === "asc" ? " ▲" : " ▼") : " ⇅";
        th.appendChild(ind);
        th.addEventListener("click", () => toggleColumnSort(col));
        th.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            toggleColumnSort(col);
          }
        });
        hr.appendChild(th);
      }
      const actTh = document.createElement("th");
      actTh.textContent = "작업";
      hr.appendChild(actTh);
      thead.appendChild(hr);

      const tbody = document.createElement("tbody");
      for (const rec of filtered) {
        const tr = document.createElement("tr");
        const rowIds = recordIdsForRow(rec);
        const chkTd = document.createElement("td");
        chkTd.addEventListener("click", (ev) => ev.stopPropagation());
        const chk = document.createElement("input");
        chk.type = "checkbox";
        chk.checked = rowIds.length > 0 && rowIds.every((id) => selectedIds.has(id));
        chk.addEventListener("change", () => {
          if (chk.checked) {
            for (const id of rowIds) selectedIds.add(id);
          } else {
            for (const id of rowIds) selectedIds.delete(id);
          }
          syncToolbarState(filtered.length);
          const allNow = visibleIds.length > 0 && visibleIds.every((id) => selectedIds.has(id));
          chkAll.checked = allNow;
        });
        chkTd.appendChild(chk);
        tr.appendChild(chkTd);

        for (const val of [
          String(rec.seq),
          rec.method,
          rec.status != null ? String(rec.status) : "-",
        ]) {
          const td = document.createElement("td");
          td.textContent = val;
          tr.appendChild(td);
        }

        const pathTd = document.createElement("td");
        pathTd.textContent = rec.path + (rec.query_string ? `?${rec.query_string}` : "");
        if (rec.role_label) {
          const roleB = document.createElement("span");
          roleB.className = "badge role-badge";
          roleB.style.marginLeft = "6px";
          roleB.textContent = rec.role_label;
          roleB.title = `캡처 권한: ${rec.role_label}`;
          pathTd.appendChild(roleB);
        }
        if (Number(rec._dupCount || 1) > 1) {
          const dupB = document.createElement("span");
          dupB.className = "badge src-STRING";
          dupB.style.marginLeft = "6px";
          dupB.textContent = `×${rec._dupCount}`;
          dupB.title = `동일 JS 파일 ${rec._dupCount}회 캡처됨 (최신 1건 표시)`;
          pathTd.appendChild(dupB);
        }
        tr.appendChild(pathTd);

        const mimeTd = document.createElement("td");
        mimeTd.textContent = rec.mime_type || "-";
        tr.appendChild(mimeTd);

        const statusTd = document.createElement("td");
        renderStatusContent(statusTd, rec, { compact: false });
        tr.appendChild(statusTd);

        const auditTd = document.createElement("td");
        const auditInfo = mergeRecordAuditInfos(
          Array.isArray(rec._dupIds) && rec._dupIds.length > 0 ? rec._dupIds : [rec.id],
          auditMap
        );
        renderAuditStatusCell(auditTd, {
          recId: rec.id,
          scriptId: rec.script_id || "",
          auditedAt: rec.audited_at || "",
          auditInfo,
          label: rec.path || "",
          compact: false,
        });
        tr.appendChild(auditTd);

        for (const val of [
          String(rec.duration_ms ?? 0),
          (rec.started_at || "").replace("T", " ").slice(0, 19),
        ]) {
          const td = document.createElement("td");
          td.textContent = val;
          tr.appendChild(td);
        }

        const actTd = document.createElement("td");
        actTd.style.whiteSpace = "nowrap";
        if (rec.script_id && onOpenScript) {
          const srcBtn = document.createElement("button");
          srcBtn.type = "button";
          srcBtn.className = "btn btn-ghost btn-xs";
          srcBtn.textContent = "원문";
          srcBtn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            onOpenScript(rec.script_id);
          });
          actTd.appendChild(srcBtn);
        }
        if (onDeleteRecords && rowIds.length > 0) {
          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "btn btn-danger-ghost btn-xs";
          if (actTd.childNodes.length > 0) delBtn.style.marginLeft = "5px";
          delBtn.textContent = "삭제";
          delBtn.title = "이 캡처 항목 및 연결된 스크립트·추출 경로 삭제";
          delBtn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            onDeleteRecords(rowIds, rec.path);
          });
          actTd.appendChild(delBtn);
        }
        tr.appendChild(actTd);

        tr.addEventListener("click", () => {
          if (rec.script_id && onOpenScript) onOpenScript(rec.script_id);
          else if (rec.route_id && onSelectRoute) onSelectRoute(rec.route_id);
        });
        tbody.appendChild(tr);
      }

      table.append(thead, tbody);
      card.appendChild(table);
      card.scrollTop = prevTableScroll;
      bodyHost.appendChild(card);
    }

    if (rightPane && state.activeTab === "captures") {
      rightPane.scrollTop = prevRightScrollTop;
    }
  }

  function render() {
    if (state.siteId !== lastSiteId) {
      lastSiteId = state.siteId;
      expandedDirs.clear();
      selectedIds.clear();
    }
    ensureShell();
    renderSummaryBanner(summaryHost, state.recordsAnalysisSummary, {
      onRunAudit,
      onOpenAudit,
    });
    renderBodyOnly();
  }

  return { render };
}
