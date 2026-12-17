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
  { key: "analysis", label: "분석 현황", defaultOrder: "desc" },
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
  if (status === "done") return "완료";
  if (status === "error") return "오류";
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
  aTitle.textContent = `패시브 보안 감사 · 탐지 ${auditTotal}건`;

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
    emptyHint.textContent =
      state.auditRunning
        ? "헤더·쿠키·JWT·SAST·PII·Secret 스캔 진행 중..."
        : "탐지된 항목 없음 (또는 '감사 실행'으로 최신 캡처 스캔)";
    sevRow.appendChild(emptyHint);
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
    b.textContent = "오류";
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
  b.textContent = item.analysis_limited ? "부분완료" : "완료";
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
  onOpenAudit,
  onLoadCaptureSessions,
  onRunSessionDiff,
}) {
  const panel = document.getElementById("tabCaptures");
  const expandedDirs = new Map();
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
  const typeBtns = [];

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
    btnDiff.textContent = "세션 비교";
    btnDiff.title = "서로 다른 캡처 세션 간 권한·응답 상태 차이 비교 (Role Diff)";
    btnDiff.addEventListener("click", () => {
      if (state.captureViewMode === "diff") return;
      state.captureViewMode = "diff";
      renderBodyOnly();
      if (onLoadCaptureSessions && state.siteId) {
        onLoadCaptureSessions();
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
    searchInput.placeholder = "경로, 메서드, MIME 검색 (/ )...";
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

    countBadge = document.createElement("span");
    countBadge.className = "badge src-STRING";

    toolbarHost.append(btnCollapseDupJs, searchInput, countBadge);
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

  function createAuditBadgeButton(auditInfo) {
    if (!auditInfo || !auditInfo.count) return null;
    const ab = document.createElement("button");
    ab.type = "button";
    ab.className = `badge sev-${auditInfo.maxSeverity || "info"} capture-audit-btn`;
    ab.textContent = `감사 ${auditInfo.count}`;
    ab.title = `패시브 보안 감사 ${auditInfo.count}건 — 클릭하여 감사 탭에서 확인`;
    ab.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (onOpenAudit) {
        onOpenAudit({ findingId: auditInfo.topFindingId || "" });
      }
    });
    return ab;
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

    const auditBtn = createAuditBadgeButton(resolveLeafAuditInfo(it, auditMap));
    if (auditBtn) {
      statusWrap.appendChild(auditBtn);
    }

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

    top.appendChild(statusWrap);
    row.appendChild(top);
    row.addEventListener("click", () => {
      if (it.route_id && onSelectRoute) onSelectRoute(it.route_id);
      else if (it.script_id && onOpenScript) onOpenScript(it.script_id);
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
    const sessions = Array.isArray(state.captureDiffSessions) ? state.captureDiffSessions : [];
    const ctrlCard = document.createElement("div");
    ctrlCard.className = "card diff-controls-card";

    const ctrlRow = document.createElement("div");
    ctrlRow.className = "diff-controls-bar";

    const formatSessOpt = (s) => {
      const shortId = String(s.session_id || "").slice(0, 8);
      const t = (s.last_seen_at || "").replace("T", " ").slice(0, 16);
      return `${shortId} (${s.route_count}경로 · ${s.record_count}요청 · ${s.auth_hint}${t ? ` · ${t}` : ""})`;
    };

    const lblA = document.createElement("span");
    lblA.className = "field-label";
    lblA.textContent = "기준 A";

    const selA = document.createElement("select");
    selA.className = "select select-sm";
    for (const s of sessions) {
      const opt = document.createElement("option");
      opt.value = s.session_id;
      opt.textContent = formatSessOpt(s);
      if (s.session_id === state.captureDiffSessionA) opt.selected = true;
      selA.appendChild(opt);
    }
    selA.disabled = sessions.length === 0;
    selA.addEventListener("change", () => {
      state.captureDiffSessionA = selA.value;
    });

    const swapBtn = document.createElement("button");
    swapBtn.type = "button";
    swapBtn.className = "btn btn-ghost btn-xs";
    swapBtn.textContent = "⇄";
    swapBtn.title = "세션 A와 B 맞바꾸기";
    swapBtn.disabled = sessions.length < 2 || state.captureDiffLoading;
    swapBtn.addEventListener("click", () => {
      const tmp = state.captureDiffSessionA;
      state.captureDiffSessionA = state.captureDiffSessionB;
      state.captureDiffSessionB = tmp;
      if (onRunSessionDiff && state.captureDiffSessionA && state.captureDiffSessionB) {
        onRunSessionDiff(state.captureDiffSessionA, state.captureDiffSessionB);
      } else {
        renderBodyOnly();
      }
    });

    const lblB = document.createElement("span");
    lblB.className = "field-label";
    lblB.textContent = "비교 B";

    const selB = document.createElement("select");
    selB.className = "select select-sm";
    for (const s of sessions) {
      const opt = document.createElement("option");
      opt.value = s.session_id;
      opt.textContent = formatSessOpt(s);
      if (s.session_id === state.captureDiffSessionB) opt.selected = true;
      selB.appendChild(opt);
    }
    selB.disabled = sessions.length === 0;
    selB.addEventListener("change", () => {
      state.captureDiffSessionB = selB.value;
    });

    const runDiffBtn = document.createElement("button");
    runDiffBtn.type = "button";
    runDiffBtn.className = "btn btn-primary btn-sm";
    runDiffBtn.textContent = state.captureDiffLoading ? "비교 중..." : "비교 실행";
    runDiffBtn.disabled = sessions.length < 2 || state.captureDiffLoading;
    runDiffBtn.addEventListener("click", () => {
      if (onRunSessionDiff) {
        onRunSessionDiff(selA.value || state.captureDiffSessionA, selB.value || state.captureDiffSessionB);
      }
    });

    const reloadSessBtn = document.createElement("button");
    reloadSessBtn.type = "button";
    reloadSessBtn.className = "btn btn-ghost btn-sm";
    reloadSessBtn.textContent = "세션 새로고침";
    reloadSessBtn.addEventListener("click", () => {
      if (onLoadCaptureSessions) onLoadCaptureSessions({ forceReload: true });
    });

    ctrlRow.append(lblA, selA, swapBtn, lblB, selB, runDiffBtn, reloadSessBtn);
    ctrlCard.appendChild(ctrlRow);
    bodyHost.appendChild(ctrlCard);

    if (sessions.length < 2) {
      syncToolbarState(0);
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent =
        sessions.length === 0
          ? "세션별 HTTP 캡처 기록이 없습니다"
          : "세션 비교에는 2개 이상의 캡처 세션이 필요합니다";
      const p = document.createElement("p");
      p.textContent =
        "Chrome 확장에서 1차 역할(예: 관리자)로 탐색 후 중지하고, 2차 역할(예: 일반 사용자/비로그인)로 새 캡처 세션을 실행하면 엔드포인트 노출 및 상태 코드 차이를 자동 분석합니다.";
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
      h.textContent = state.captureDiffLoading ? "세션 비교 분석 중..." : "비교할 두 세션을 선택하고 '비교 실행'을 누르세요";
      empty.appendChild(h);
      bodyHost.appendChild(empty);
      return;
    }

    const sum = diffData.summary || {};
    const chipRow = document.createElement("div");
    chipRow.className = "ws-toolbar";
    for (const [kVal, kLabel] of [
      ["all", `전체 ${sum.total ?? 0}`],
      ["suspect", `점검 의심 ${sum.suspect_count ?? 0}`],
      ["status_diff", `상태 차이 ${sum.status_diff ?? 0}`],
      ["only_a", `A 전용 ${sum.only_a ?? 0}`],
      ["only_b", `B 전용 ${sum.only_b ?? 0}`],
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
    for (const colLbl of ["메서드", "경로", "세션 A", "세션 B", "차이 · 분석"]) {
      const th = document.createElement("th");
      th.textContent = colLbl;
      hr.appendChild(th);
    }
    thead.appendChild(hr);

    const tbody = document.createElement("tbody");
    const diffLabels = {
      only_a: ["A 전용", "diff-badge-only-a"],
      only_b: ["B 전용", "diff-badge-only-b"],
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

      const formatSessCell = (st, hits, bodyLen) => {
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

      const aTd = formatSessCell(it.session_a_status, it.session_a_hits, it.session_a_body_len);
      const bTd = formatSessCell(it.session_b_status, it.session_b_hits, it.session_b_body_len);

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

    const filtered = filterCaptureRecords(state.records, state.captureFilters);
    syncToolbarState(filtered.length);
    const auditMap = buildRecordAuditMap(state.records, state.auditFindings, {
      includeVendor: Boolean(state.auditFilters?.includeVendor),
    });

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
      thead.appendChild(hr);

      const tbody = document.createElement("tbody");
      for (const rec of filtered) {
        const tr = document.createElement("tr");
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
        const auditInfo = mergeRecordAuditInfos(
          Array.isArray(rec._dupIds) && rec._dupIds.length > 0 ? rec._dupIds : [rec.id],
          auditMap
        );
        const auditBtn = createAuditBadgeButton(auditInfo);
        if (auditBtn) {
          auditBtn.style.marginLeft = "6px";
          statusTd.appendChild(auditBtn);
        }
        if (rec.script_id && onOpenScript) {
          const srcBtn = document.createElement("button");
          srcBtn.type = "button";
          srcBtn.className = "btn btn-ghost btn-xs";
          srcBtn.style.marginLeft = "6px";
          srcBtn.textContent = "원문";
          srcBtn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            onOpenScript(rec.script_id);
          });
          statusTd.appendChild(srcBtn);
        }
        tr.appendChild(statusTd);

        for (const val of [
          String(rec.duration_ms ?? 0),
          (rec.started_at || "").replace("T", " ").slice(0, 19),
        ]) {
          const td = document.createElement("td");
          td.textContent = val;
          tr.appendChild(td);
        }

        tr.addEventListener("click", () => {
          if (rec.route_id && onSelectRoute) onSelectRoute(rec.route_id);
          else if (rec.script_id && onOpenScript) onOpenScript(rec.script_id);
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
