import { copyTextToClipboard } from "./clipboard.js";
import { filterAuditFindings, filterAuditTargets } from "./format.js";
import { renderCodeHighlighted } from "./highlight.js";
import { attachHorizontalSplitter } from "./splitter.js";
import { state } from "./state.js";

const CATEGORY_CHIPS = [
  ["all", "전체"],
  ["sast", "DOM SAST"],
  ["jwt", "JWT"],
  ["cookie", "쿠키"],
  ["cors", "CORS"],
  ["http_header", "보안 헤더"],
  ["pii", "PII"],
  ["secret", "Secret"],
];

const TARGET_KIND_LABELS = {
  record: ["HTTP", "src-HTTP"],
  script: ["JS·HTML", "src-CALL"],
  sourcemap_source: ["소스맵", "src-TEMPLATE"],
};

function targetKindBadge(kind, extra = "") {
  const [lbl, cls] = TARGET_KIND_LABELS[kind] || [String(kind || "기타").toUpperCase(), "src-STRING"];
  const span = document.createElement("span");
  span.className = `badge ${cls}`;
  span.textContent = extra && kind === "script" ? extra.toUpperCase() : lbl;
  return span;
}

export function initAudit({
  onRunAudit,
  onRunTargetAudit,
  onReloadAudit,
  onJumpFromAudit,
  onUpdateAuditTriage,
  onToast,
}) {
  const panel = document.getElementById("tabAudit");

  function filterToTarget(tKind, tId, tLabel, tIds = []) {
    state.auditFilters.targetKind = tKind || "all";
    state.auditFilters.targetId = tId || "";
    state.auditFilters.targetIds = Array.isArray(tIds) ? tIds.filter(Boolean) : [];
    state.auditFilters.targetLabel = tLabel || "";
    state.auditViewMode = "findings";
    state.selectedAuditId = "";
    render();
  }

  function clearTargetFilter() {
    state.auditFilters.targetKind = "all";
    state.auditFilters.targetId = "";
    state.auditFilters.targetIds = [];
    state.auditFilters.targetLabel = "";
    render();
  }

  function render() {
    const prevListScrollTop = panel.querySelector(".audit-list-card")?.scrollTop ?? 0;
    const prevDetailCodeScrollTop = panel.querySelector(".audit-detail-snippet")?.scrollTop ?? 0;
    const rightPane = document.getElementById("rightPane");
    const prevRightScrollTop = rightPane?.scrollTop ?? 0;
    panel.textContent = "";
    if (!state.siteId) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "대상 Origin을 선택하세요";
      empty.appendChild(h);
      panel.appendChild(empty);
      return;
    }

    const targetsList = Array.isArray(state.auditTargets) ? state.auditTargets : [];
    const cov = state.auditCoverage || null;
    const viewMode = state.auditViewMode === "targets" ? "targets" : "findings";

    // 1. Mode switch, run button, coverage pill, engine badges, severity summary
    const topBar = document.createElement("div");
    topBar.className = "audit-summary-bar";

    const modeGroup = document.createElement("div");
    modeGroup.className = "view-seg-group";
    const btnFindingsMode = document.createElement("button");
    btnFindingsMode.type = "button";
    btnFindingsMode.className = `view-seg ${viewMode === "findings" ? "active" : ""}`;
    btnFindingsMode.textContent = `탐지 항목 (${Number(state.auditSummary?.total ?? (state.auditFindings || []).length)})`;
    btnFindingsMode.addEventListener("click", () => {
      if (state.auditViewMode === "findings") return;
      state.auditViewMode = "findings";
      render();
    });
    const btnTargetsMode = document.createElement("button");
    btnTargetsMode.type = "button";
    btnTargetsMode.className = `view-seg ${viewMode === "targets" ? "active" : ""}`;
    btnTargetsMode.textContent = `감사 대상 (${cov ? cov.total : targetsList.length})`;
    btnTargetsMode.title = "HTTP 요청, JS·HTML 문서, 소스맵 원본별 감사 여부 확인 및 단건 감사 실행";
    btnTargetsMode.addEventListener("click", () => {
      if (state.auditViewMode === "targets") return;
      state.auditViewMode = "targets";
      render();
    });
    modeGroup.append(btnFindingsMode, btnTargetsMode);
    topBar.appendChild(modeGroup);

    const runBtn = document.createElement("button");
    runBtn.className = "btn btn-primary btn-sm";
    runBtn.disabled = state.auditRunning;
    runBtn.textContent = state.auditRunning ? "패시브 감사 실행 중..." : "전체 패시브 감사";
    runBtn.addEventListener("click", onRunAudit);
    topBar.appendChild(runBtn);

    if (cov && Number(cov.total || 0) > 0) {
      const covBtn = document.createElement("button");
      covBtn.type = "button";
      covBtn.className = `badge capture-audit-btn ${cov.unaudited > 0 ? "st-3xx" : "st-2xx"}`;
      covBtn.textContent =
        cov.unaudited > 0
          ? `대상 ${cov.audited}/${cov.total} · 미감사 ${cov.unaudited}`
          : `대상 ${cov.audited}/${cov.total} 감사완료`;
      covBtn.title = "클릭하여 감사 대상 목록에서 미감사/완료 현황 확인";
      covBtn.addEventListener("click", () => {
        state.auditViewMode = "targets";
        state.auditTargetFilters.status = cov.unaudited > 0 ? "unaudited" : "all";
        render();
      });
      topBar.appendChild(covBtn);
    }

    const eng = state.auditEngines || {};
    const engBadge = document.createElement("span");
    engBadge.className = "badge src-STRING";
    engBadge.textContent = `엔진: SAST(${eng.sast || "babel-ast"}) · PII(${eng.pii || "builtin"}) · Secret(${eng.secret || "builtin"})`;
    topBar.appendChild(engBadge);

    const bySev = state.auditSummary?.by_severity || {};
    for (const sev of ["critical", "high", "medium", "low", "info"]) {
      const cnt = Number(bySev[sev] || 0);
      const b = document.createElement("span");
      b.className = `badge sev-${sev}`;
      b.textContent = `${sev.toUpperCase()} ${cnt}`;
      b.style.cursor = "pointer";
      b.addEventListener("click", () => {
        state.auditViewMode = "findings";
        state.auditFilters.severity = state.auditFilters.severity === sev ? "all" : sev;
        render();
      });
      topBar.appendChild(b);
    }

    const byTri = state.auditSummary?.by_triage || {};
    const confPill = document.createElement("button");
    confPill.type = "button";
    confPill.className = "badge st-2xx capture-audit-btn";
    confPill.textContent = `확정 ${Number(byTri.confirmed || 0)}`;
    confPill.title = "확정된 항목만 보기";
    confPill.addEventListener("click", () => {
      state.auditViewMode = "findings";
      state.auditFilters.triageStatus =
        state.auditFilters.triageStatus === "confirmed" ? "active" : "confirmed";
      render();
    });

    const ignPill = document.createElement("button");
    ignPill.type = "button";
    ignPill.className = "badge src-STRING capture-audit-btn";
    ignPill.textContent = `오탐 무시 ${Number(byTri.ignored || 0)}`;
    ignPill.title = "오탐 무시 처리된 항목 보기";
    ignPill.addEventListener("click", () => {
      state.auditViewMode = "findings";
      state.auditFilters.triageStatus =
        state.auditFilters.triageStatus === "ignored" ? "active" : "ignored";
      render();
    });
    topBar.append(confPill, ignPill);
    panel.appendChild(topBar);

    if (viewMode === "targets") {
      renderTargetsView(targetsList, cov);
      if (rightPane && state.activeTab === "audit") {
        rightPane.scrollTop = prevRightScrollTop;
      }
      return;
    }

    if (state.auditFilters.targetId || (state.auditFilters.targetIds || []).length > 0) {
      const targetBar = document.createElement("div");
      targetBar.className = "audit-target-filter-bar";
      targetBar.appendChild(targetKindBadge(state.auditFilters.targetKind));
      const lbl = document.createElement("span");
      lbl.className = "audit-target-filter-label";
      lbl.textContent = `대상 필터: ${state.auditFilters.targetLabel || state.auditFilters.targetId}`;
      const clrBtn = document.createElement("button");
      clrBtn.type = "button";
      clrBtn.className = "btn btn-ghost btn-xs";
      clrBtn.textContent = "필터 해제 ×";
      clrBtn.addEventListener("click", clearTargetFilter);
      targetBar.append(lbl, clrBtn);
      panel.appendChild(targetBar);
    }

    // 2. Category chips + severity select + vendor toggle + search
    const filterBar = document.createElement("div");
    filterBar.className = "ws-toolbar";

    for (const [catVal, catLbl] of CATEGORY_CHIPS) {
      const chip = document.createElement("button");
      chip.className = `chip ${state.auditFilters.category === catVal ? "active" : ""}`;
      chip.textContent = catLbl;
      chip.addEventListener("click", () => {
        state.auditFilters.category = catVal;
        render();
      });
      filterBar.appendChild(chip);
    }

    const sevSel = document.createElement("select");
    sevSel.className = "select select-sm";
    for (const [v, l] of [
      ["all", "전체 심각도"],
      ["critical", "CRITICAL"],
      ["high", "HIGH"],
      ["medium", "MEDIUM"],
      ["low", "LOW"],
      ["info", "INFO"],
    ]) {
      const opt = document.createElement("option");
      opt.value = v;
      opt.textContent = l;
      if (state.auditFilters.severity === v) opt.selected = true;
      sevSel.appendChild(opt);
    }
    sevSel.addEventListener("change", () => {
      state.auditFilters.severity = sevSel.value;
      render();
    });

    const vendorLbl = document.createElement("label");
    vendorLbl.className = "toggle-label";
    const vendorChk = document.createElement("input");
    vendorChk.type = "checkbox";
    vendorChk.checked = state.auditFilters.includeVendor;
    vendorChk.addEventListener("change", () => {
      state.auditFilters.includeVendor = vendorChk.checked;
      onReloadAudit();
    });
    vendorLbl.append(vendorChk, document.createTextNode("벤더 포함"));

    const searchInput = document.createElement("input");
    searchInput.className = "search-input";
    searchInput.type = "search";
    searchInput.placeholder = "규칙, URL, 스니펫 검색...";
    searchInput.value = state.auditFilters.search;
    searchInput.addEventListener("input", () => {
      state.auditFilters.search = searchInput.value;
      renderListAndDetail(listHost, detailHost);
    });

    const triSel = document.createElement("select");
    triSel.className = "select select-sm";
    triSel.title = "오탐/확정 트리아지 상태 필터";
    for (const [tv, tl] of [
      ["active", "활성 (무시 제외)"],
      ["confirmed", "확정됨만"],
      ["open", "미분류만"],
      ["ignored", "오탐 무시만"],
      ["all", "전체 (무시 포함)"],
    ]) {
      const opt = document.createElement("option");
      opt.value = tv;
      opt.textContent = tl;
      if ((state.auditFilters.triageStatus || "active") === tv) opt.selected = true;
      triSel.appendChild(opt);
    }
    triSel.addEventListener("change", () => {
      state.auditFilters.triageStatus = triSel.value;
      render();
    });

    filterBar.append(sevSel, triSel, vendorLbl, searchInput);
    panel.appendChild(filterBar);

    const split = document.createElement("div");
    split.className = "ws-split audit-split";
    const listHost = document.createElement("div");
    const splitterEl = document.createElement("div");
    splitterEl.className = "panel-splitter";
    const detailHost = document.createElement("div");
    split.append(listHost, splitterEl, detailHost);
    panel.appendChild(split);

    attachHorizontalSplitter({
      container: split,
      splitter: splitterEl,
      cssVar: "--audit-left-width",
      storageKey: "webmap2_audit_left_width",
      defaultWidth: 460,
      minWidth: 280,
      maxWidth: 740,
      reserveRight: 280,
    });

    renderListAndDetail(listHost, detailHost, {
      prevListScrollTop,
      prevDetailCodeScrollTop,
    });
    if (rightPane && state.activeTab === "audit") {
      rightPane.scrollTop = prevRightScrollTop;
    }
  }

  function renderTargetsView(targetsList, cov) {
    const tf = state.auditTargetFilters || { kind: "all", status: "all", search: "" };
    const tBar = document.createElement("div");
    tBar.className = "ws-toolbar";

    const byK = cov?.by_kind || {};
    const kindDefs = [
      ["all", `전체 유형 (${targetsList.length})`],
      ["record", `HTTP (${byK.record?.total ?? targetsList.filter((t) => t.target_kind === "record").length})`],
      ["script", `JS·HTML (${byK.script?.total ?? targetsList.filter((t) => t.target_kind === "script").length})`],
      ["sourcemap_source", `소스맵 (${byK.sourcemap_source?.total ?? targetsList.filter((t) => t.target_kind === "sourcemap_source").length})`],
    ];
    for (const [kVal, kLbl] of kindDefs) {
      const ch = document.createElement("button");
      ch.type = "button";
      ch.className = `chip ${tf.kind === kVal ? "active" : ""}`;
      ch.textContent = kLbl;
      ch.addEventListener("click", () => {
        state.auditTargetFilters.kind = kVal;
        render();
      });
      tBar.appendChild(ch);
    }

    const statusSel = document.createElement("select");
    statusSel.className = "select select-sm";
    for (const [sv, sl] of [
      ["all", "전체 감사 상태"],
      ["findings", "탐지 있음만"],
      ["unaudited", "미감사만"],
      ["clean", "감사완료 (0건)"],
    ]) {
      const opt = document.createElement("option");
      opt.value = sv;
      opt.textContent = sl;
      if ((tf.status || "all") === sv) opt.selected = true;
      statusSel.appendChild(opt);
    }
    statusSel.addEventListener("change", () => {
      state.auditTargetFilters.status = statusSel.value;
      render();
    });

    const vendorLbl = document.createElement("label");
    vendorLbl.className = "toggle-label";
    const vendorChk = document.createElement("input");
    vendorChk.type = "checkbox";
    vendorChk.checked = state.auditFilters.includeVendor;
    vendorChk.addEventListener("change", () => {
      state.auditFilters.includeVendor = vendorChk.checked;
      onReloadAudit();
    });
    vendorLbl.append(vendorChk, document.createTextNode("벤더 포함"));

    const searchInp = document.createElement("input");
    searchInp.type = "search";
    searchInp.className = "search-input";
    searchInp.placeholder = "대상 URL, 경로, MIME 검색...";
    searchInp.value = tf.search || "";
    searchInp.addEventListener("input", () => {
      state.auditTargetFilters.search = searchInp.value;
      renderTargetsBody(targetsHost, targetsList);
    });

    tBar.append(statusSel, vendorLbl, searchInp);
    panel.appendChild(tBar);

    const targetsHost = document.createElement("div");
    panel.appendChild(targetsHost);
    renderTargetsBody(targetsHost, targetsList);
  }

  function renderTargetsBody(host, targetsList) {
    const prevScroll = host.querySelector(".card")?.scrollTop ?? 0;
    host.textContent = "";
    const filtered = filterAuditTargets(targetsList, {
      ...state.auditTargetFilters,
      includeVendor: Boolean(state.auditFilters.includeVendor),
    });

    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = targetsList.length === 0 ? "감사 대상이 없습니다" : "조건에 맞는 감사 대상이 없습니다";
      const p = document.createElement("p");
      p.textContent =
        targetsList.length === 0
          ? "Chrome 확장을 통해 HTTP 요청·JS·소스맵을 수집하면 이곳에 감사 대상 목록이 표시됩니다."
          : "유형이나 감사 상태 필터를 변경해 보세요.";
      empty.append(h, p);
      host.appendChild(empty);
      return;
    }

    const card = document.createElement("div");
    card.className = "card";
    card.style.maxHeight = "68vh";
    card.style.overflow = "auto";
    const table = document.createElement("table");
    table.className = "data-table";

    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    for (const lbl of ["유형", "대상", "감사 상태", "마지막 감사", "작업"]) {
      const th = document.createElement("th");
      th.textContent = lbl;
      hr.appendChild(th);
    }
    thead.appendChild(hr);

    const tbody = document.createElement("tbody");
    for (const t of filtered) {
      const tr = document.createElement("tr");
      const kindTd = document.createElement("td");
      kindTd.appendChild(targetKindBadge(t.target_kind, t.source_kind || ""));
      if (t.is_vendor) {
        const vb = document.createElement("span");
        vb.className = "badge src-VENDOR";
        vb.style.marginLeft = "4px";
        vb.textContent = "벤더";
        kindTd.appendChild(vb);
      }

      const targetTd = document.createElement("td");
      const targetLine = document.createElement("div");
      targetLine.style.display = "flex";
      targetLine.style.alignItems = "center";
      targetLine.style.gap = "6px";
      const lblSpan = document.createElement("span");
      lblSpan.style.fontFamily = "var(--mono)";
      lblSpan.style.fontSize = "12px";
      lblSpan.style.overflowWrap = "anywhere";
      lblSpan.textContent = t.label || t.target_url || t.target_id;
      lblSpan.title = t.target_url || t.label || "";
      targetLine.appendChild(lblSpan);
      if (Number(t.capture_count || 1) > 1) {
        const capB = document.createElement("span");
        capB.className = "badge src-STRING";
        capB.textContent = `×${t.capture_count}`;
        capB.title = `동일 URL ${t.capture_count}회 캡처됨`;
        targetLine.appendChild(capB);
      }
      targetTd.appendChild(targetLine);

      const linkedIds = [
        t.target_id,
        ...(Array.isArray(t.linked_record_ids) ? t.linked_record_ids : []),
      ].filter(Boolean);

      const statusTd = document.createElement("td");
      const fCnt = Number(t.finding_count || 0);
      if (fCnt > 0) {
        const fb = document.createElement("button");
        fb.type = "button";
        fb.className = `badge sev-${t.max_severity || "info"} capture-audit-btn`;
        fb.textContent = `탐지 ${fCnt}건`;
        fb.title = "클릭하여 이 대상에서 탐지된 항목만 보기";
        fb.addEventListener("click", (ev) => {
          ev.stopPropagation();
          filterToTarget(t.target_kind, t.target_id, t.label || t.target_url, linkedIds);
        });
        statusTd.appendChild(fb);
        if (!t.audited_at) {
          const pb = document.createElement("span");
          pb.className = "badge badge-audit-none";
          pb.style.marginLeft = "4px";
          pb.textContent = "패시브 미실행";
          pb.title = "수집 시 자동 SAST 탐지만 있으며, Secret·PII·HTTP 헤더 패시브 감사는 미실행 상태입니다.";
          statusTd.appendChild(pb);
        }
        if (Number(t.confirmed_count || 0) > 0) {
          const cb = document.createElement("span");
          cb.className = "badge st-2xx";
          cb.style.marginLeft = "4px";
          cb.textContent = `확정 ${t.confirmed_count}`;
          statusTd.appendChild(cb);
        }
      } else if (t.audited_at) {
        const db = document.createElement("span");
        db.className = "badge badge-audit-done";
        db.textContent = "감사완료 (0건)";
        statusTd.appendChild(db);
      } else {
        const ub = document.createElement("span");
        ub.className = "badge badge-audit-none";
        ub.textContent = "미감사";
        statusTd.appendChild(ub);
      }

      const timeTd = document.createElement("td");
      timeTd.style.fontFamily = "var(--mono)";
      timeTd.style.fontSize = "11px";
      timeTd.style.color = "var(--text-muted)";
      timeTd.textContent = t.audited_at
        ? String(t.audited_at).replace("T", " ").slice(0, 19)
        : fCnt > 0
          ? "정적 SAST만"
          : "-";

      const actTd = document.createElement("td");
      actTd.style.whiteSpace = "nowrap";
      const runKey = `${t.target_kind}:${t.target_id}`;
      const isThisRunning = state.auditTargetRunningKey === runKey;
      if (onRunTargetAudit) {
        const audBtn = document.createElement("button");
        audBtn.type = "button";
        audBtn.className = t.audited_at ? "btn btn-ghost btn-xs" : "btn btn-secondary btn-xs";
        audBtn.disabled = Boolean(state.auditRunning || state.auditTargetRunningKey);
        audBtn.textContent = isThisRunning ? "감사 중..." : t.audited_at ? "재감사" : "단건 감사";
        audBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          onRunTargetAudit({
            targetKind: t.target_kind,
            targetId: t.target_id,
            linkedRecordId: t.linked_record_id || "",
            label: t.label || t.target_url,
          });
        });
        actTd.appendChild(audBtn);
      }
      if (fCnt > 0) {
        const viewBtn = document.createElement("button");
        viewBtn.type = "button";
        viewBtn.className = "btn btn-ghost btn-xs";
        viewBtn.style.marginLeft = "5px";
        viewBtn.textContent = "결과 보기";
        viewBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          filterToTarget(t.target_kind, t.target_id, t.label || t.target_url, linkedIds);
        });
        actTd.appendChild(viewBtn);
      }

      tr.append(kindTd, targetTd, statusTd, timeTd, actTd);
      tr.addEventListener("click", () => {
        if (fCnt > 0) {
          filterToTarget(t.target_kind, t.target_id, t.label || t.target_url, linkedIds);
        } else if (onRunTargetAudit && !state.auditRunning && !state.auditTargetRunningKey) {
          onRunTargetAudit({
            targetKind: t.target_kind,
            targetId: t.target_id,
            linkedRecordId: t.linked_record_id || "",
            label: t.label || t.target_url,
          });
        }
      });
      tbody.appendChild(tr);
    }

    table.append(thead, tbody);
    card.appendChild(table);
    card.scrollTop = prevScroll;
    host.appendChild(card);
  }

  function renderListAndDetail(listHost, detailHost, opts = {}) {
    const prevListScroll =
      opts.prevListScrollTop ?? listHost.querySelector(".audit-list-card")?.scrollTop ?? 0;
    const prevDetailCodeScroll = opts.prevDetailCodeScrollTop ?? 0;
    listHost.textContent = "";
    detailHost.textContent = "";

    const filtered = filterAuditFindings(state.auditFindings, state.auditFilters);
    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent =
        state.auditFindings.length === 0
          ? "아직 패시브 감사 결과가 없습니다"
          : "필터 조건에 맞는 감사 항목이 없습니다";
      const p = document.createElement("p");
      p.textContent =
        state.auditFindings.length === 0
          ? "상단 '전체 패시브 감사' 버튼이나 '감사 대상' 탭에서 개별 대상을 감사할 수 있습니다."
          : "카테고리, 심각도 또는 대상 필터를 변경해 보세요.";
      empty.append(h, p);
      listHost.appendChild(empty);
      return;
    }

    const listCard = document.createElement("div");
    listCard.className = "card audit-list-card";
    listCard.style.maxHeight = "68vh";
    listCard.style.overflow = "auto";

    for (const f of filtered) {
      const row = document.createElement("div");
      const triageSt = String(f.triage_status || "open").toLowerCase();
      row.className = `route-item${triageSt === "ignored" ? " audit-row-ignored" : ""}`;
      if (f.id === state.selectedAuditId) row.classList.add("selected");

      const top = document.createElement("div");
      top.className = "route-top";

      const sevB = document.createElement("span");
      sevB.className = `badge sev-${f.severity}`;
      sevB.textContent = f.severity.toUpperCase();

      const catB = document.createElement("span");
      catB.className = "badge src-CALL";
      catB.textContent = f.category.toUpperCase();

      const kindB = targetKindBadge(f.target_kind);

      const titleSpan = document.createElement("span");
      titleSpan.className = "route-path";
      titleSpan.style.fontFamily = "inherit";
      titleSpan.textContent = f.title;
      titleSpan.title = f.title;

      top.append(sevB, catB, kindB, titleSpan);
      if (triageSt === "confirmed") {
        const tb = document.createElement("span");
        tb.className = "badge st-2xx";
        tb.textContent = "확정";
        top.appendChild(tb);
      } else if (triageSt === "ignored") {
        const ib = document.createElement("span");
        ib.className = "badge src-STRING";
        ib.textContent = "무시됨";
        top.appendChild(ib);
      }

      const meta = document.createElement("div");
      meta.className = "route-meta";
      const targetEl = document.createElement("span");
      targetEl.style.fontFamily = "var(--mono)";
      targetEl.style.fontSize = "11px";
      targetEl.style.color = "var(--text-muted)";
      targetEl.style.overflowWrap = "anywhere";
      targetEl.style.wordBreak = "break-word";
      targetEl.textContent = `${f.target_url}${f.line > 1 ? ` : L${f.line}` : ""}`;
      meta.appendChild(targetEl);

      if (f.masked_value) {
        const mv = document.createElement("span");
        mv.className = "badge src-STRING";
        mv.textContent = f.masked_value;
        meta.appendChild(mv);
      }
      if (f.is_vendor) {
        const vb = document.createElement("span");
        vb.className = "badge src-VENDOR";
        vb.textContent = "VENDOR";
        meta.appendChild(vb);
      }

      row.append(top, meta);
      row.addEventListener("click", () => {
        state.selectedAuditId = f.id;
        renderListAndDetail(listHost, detailHost);
      });
      listCard.appendChild(row);
    }
    listHost.appendChild(listCard);
    listCard.scrollTop = prevListScroll;

    const active = filtered.find((f) => f.id === state.selectedAuditId) || filtered[0];
    if (active) {
      const card = document.createElement("div");
      card.className = "card";

      const head = document.createElement("div");
      head.className = "card-header";
      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent = `[${active.severity.toUpperCase()}] ${active.title}`;

      const btns = document.createElement("div");
      btns.style.display = "flex";
      btns.style.gap = "6px";
      btns.style.flexShrink = "0";
      btns.style.flexWrap = "wrap";

      if (active.target_id && !(state.auditFilters.targetId || (state.auditFilters.targetIds || []).length > 0)) {
        const sameTargetBtn = document.createElement("button");
        sameTargetBtn.type = "button";
        sameTargetBtn.className = "btn btn-ghost btn-sm";
        sameTargetBtn.textContent = "이 대상만 보기";
        sameTargetBtn.addEventListener("click", () => {
          filterToTarget(active.target_kind, active.target_id, active.target_url);
        });
        btns.appendChild(sameTargetBtn);
      }
      if (active.target_id && onRunTargetAudit) {
        const runKey = `${active.target_kind}:${active.target_id}`;
        const reAudBtn = document.createElement("button");
        reAudBtn.type = "button";
        reAudBtn.className = "btn btn-secondary btn-sm";
        reAudBtn.disabled = Boolean(state.auditRunning || state.auditTargetRunningKey);
        reAudBtn.textContent = state.auditTargetRunningKey === runKey ? "감사 중..." : "대상 재감사";
        reAudBtn.addEventListener("click", () => {
          onRunTargetAudit({
            targetKind: active.target_kind,
            targetId: active.target_id,
            label: active.target_url,
          });
        });
        btns.appendChild(reAudBtn);
      }

      if (active.target_id) {
        const jumpBtn = document.createElement("button");
        jumpBtn.className = "btn btn-primary btn-sm";
        jumpBtn.textContent = active.target_kind === "record" ? "경로로 이동" : "원문으로 점프";
        jumpBtn.addEventListener("click", () => onJumpFromAudit(active));
        btns.appendChild(jumpBtn);
      }
      const copyBtn = document.createElement("button");
      copyBtn.className = "btn btn-ghost btn-sm";
      copyBtn.textContent = "근거 복사";
      copyBtn.addEventListener("click", () => {
        copyTextToClipboard(active.snippet || active.detail || active.title).then(
          () => onToast("감사 근거 복사 완료"),
          () => onToast("복사 실패", true)
        );
      });
      btns.appendChild(copyBtn);

      head.append(title, btns);
      card.appendChild(head);

      const metaLine = document.createElement("div");
      metaLine.style.color = "var(--text-muted)";
      metaLine.style.fontSize = "12px";
      metaLine.style.marginBottom = "8px";
      metaLine.style.overflowWrap = "anywhere";
      metaLine.style.wordBreak = "break-word";
      metaLine.style.display = "flex";
      metaLine.style.alignItems = "center";
      metaLine.style.gap = "6px";
      metaLine.style.flexWrap = "wrap";
      metaLine.appendChild(targetKindBadge(active.target_kind));
      metaLine.appendChild(
        document.createTextNode(
          `규칙: ${active.rule_id} · 엔진: ${active.engine} · 대상: ${active.target_url} (L${active.line}:${active.col})`
        )
      );
      card.appendChild(metaLine);

      if (onUpdateAuditTriage) {
        const activeTriage = String(active.triage_status || "open").toLowerCase();
        const triageBar = document.createElement("div");
        triageBar.className = "audit-triage-bar";

        const noteInp = document.createElement("input");
        noteInp.type = "text";
        noteInp.className = "search-input";
        noteInp.placeholder = "트리아지 메모 (예: 테스트용 더미 키, 실서비스 JWT 확인)...";
        noteInp.value = active.triage_note || "";

        const makeTriageBtn = (targetStatus, label, activeCls) => {
          const b = document.createElement("button");
          b.type = "button";
          const isCur = activeTriage === targetStatus;
          b.className = isCur ? `btn ${activeCls} btn-sm` : "btn btn-ghost btn-sm";
          b.textContent = label;
          b.addEventListener("click", () => {
            onUpdateAuditTriage(active.id, targetStatus, noteInp.value);
          });
          return b;
        };

        const btnConfirm = makeTriageBtn("confirmed", "확정", "btn-primary");
        const btnIgnore = makeTriageBtn("ignored", "오탐 무시", "btn-secondary");
        const btnOpen = makeTriageBtn("open", "미분류", "btn-secondary");

        const btnSaveNote = document.createElement("button");
        btnSaveNote.type = "button";
        btnSaveNote.className = "btn btn-ghost btn-sm";
        btnSaveNote.textContent = "메모 저장";
        btnSaveNote.addEventListener("click", () => {
          onUpdateAuditTriage(active.id, activeTriage, noteInp.value);
        });

        triageBar.append(btnConfirm, btnIgnore, btnOpen, noteInp, btnSaveNote);
        card.appendChild(triageBar);
      }

      if (active.detail) {
        const desc = document.createElement("p");
        desc.style.margin = "0 0 10px";
        desc.style.lineHeight = "1.5";
        desc.style.overflowWrap = "anywhere";
        desc.style.wordBreak = "break-word";
        desc.textContent = active.detail;
        card.appendChild(desc);
      }

      if (active.snippet) {
        const snip = document.createElement("pre");
        snip.className = "code-box audit-detail-snippet";
        snip.style.maxHeight = "200px";
        snip.textContent = active.snippet;
        card.appendChild(snip);
        if (prevDetailCodeScroll > 0) {
          snip.scrollTop = prevDetailCodeScroll;
        }
      }

      if (active.category === "jwt" && active.metadata && active.metadata.payload) {
        const jwtPre = document.createElement("pre");
        jwtPre.className = "code-box";
        jwtPre.style.marginTop = "10px";
        jwtPre.style.maxHeight = "300px";
        const jwtJson = JSON.stringify(
          {
            alg: active.metadata.alg,
            is_expired: active.metadata.is_expired,
            exp_iso: active.metadata.exp_iso,
            header: active.metadata.header,
            payload: active.metadata.payload,
          },
          null,
          2
        );
        renderCodeHighlighted(jwtPre, jwtJson, "json");
        card.appendChild(jwtPre);
      }

      detailHost.appendChild(card);
    }
  }

  return { render };
}
