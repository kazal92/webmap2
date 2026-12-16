import { filterAuditFindings } from "./format.js";
import { renderCodeHighlighted } from "./highlight.js";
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

export function initAudit({ onRunAudit, onReloadAudit, onJumpFromAudit, onToast }) {
  const panel = document.getElementById("tabAudit");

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

    // 1. Run button, engine badges, severity summary
    const topBar = document.createElement("div");
    topBar.className = "audit-summary-bar";

    const runBtn = document.createElement("button");
    runBtn.className = "btn btn-primary btn-sm";
    runBtn.disabled = state.auditRunning;
    runBtn.textContent = state.auditRunning ? "패시브 감사 실행 중..." : "패시브 감사 실행";
    runBtn.addEventListener("click", onRunAudit);
    topBar.appendChild(runBtn);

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
        state.auditFilters.severity = state.auditFilters.severity === sev ? "all" : sev;
        render();
      });
      topBar.appendChild(b);
    }
    panel.appendChild(topBar);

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

    filterBar.append(sevSel, vendorLbl, searchInput);
    panel.appendChild(filterBar);

    const split = document.createElement("div");
    split.className = "ws-split";
    const listHost = document.createElement("div");
    const detailHost = document.createElement("div");
    split.append(listHost, detailHost);
    panel.appendChild(split);

    renderListAndDetail(listHost, detailHost, {
      prevListScrollTop,
      prevDetailCodeScrollTop,
    });
    if (rightPane && state.activeTab === "audit") {
      rightPane.scrollTop = prevRightScrollTop;
    }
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
          ? "상단 '패시브 감사 실행' 버튼을 클릭하면 HTTP 헤더·JWT·쿠키·CORS·PII·Secret·DOM SAST를 로컬에서 스캔합니다."
          : "카테고리 또는 심각도 필터를 변경해 보세요.";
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
      row.className = "route-item";
      if (f.id === state.selectedAuditId) row.classList.add("selected");

      const top = document.createElement("div");
      top.className = "route-top";

      const sevB = document.createElement("span");
      sevB.className = `badge sev-${f.severity}`;
      sevB.textContent = f.severity.toUpperCase();

      const catB = document.createElement("span");
      catB.className = "badge src-CALL";
      catB.textContent = f.category.toUpperCase();

      const titleSpan = document.createElement("span");
      titleSpan.className = "route-path";
      titleSpan.style.fontFamily = "inherit";
      titleSpan.textContent = f.title;
      titleSpan.title = f.title;

      top.append(sevB, catB, titleSpan);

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
        navigator.clipboard?.writeText(active.snippet || active.detail || active.title).then(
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
      metaLine.textContent = `규칙: ${active.rule_id} · 엔진: ${active.engine} · 대상: ${active.target_url} (L${active.line}:${active.col})`;
      card.appendChild(metaLine);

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
