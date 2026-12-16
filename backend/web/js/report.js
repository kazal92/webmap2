import { copyTextToClipboard } from "./clipboard.js";
import { renderMarkdownToElement } from "./markdown.js";
import { state } from "./state.js";

function makeMetricCard(label, value) {
  const card = document.createElement("div");
  card.className = "metric-card";
  const lbl = document.createElement("div");
  lbl.className = "metric-label";
  lbl.textContent = label;
  const val = document.createElement("div");
  val.className = "metric-value";
  val.textContent = String(value);
  card.append(lbl, val);
  return card;
}

export function initReport({ onLoadReport, onDownloadMd, onDownloadCsv, onToast }) {
  const panel = document.getElementById("tabReport");

  function render() {
    panel.textContent = "";
    const opts = state.reportOptions;

    // 1. Controls bar
    const ctrlCard = document.createElement("div");
    ctrlCard.className = "card";

    const head = document.createElement("div");
    head.className = "card-header";
    const title = document.createElement("div");
    title.className = "card-title";
    title.textContent = "모의해킹 증적 리포트 내보내기 (Markdown · CSV)";

    const btnGroup = document.createElement("div");
    btnGroup.style.display = "flex";
    btnGroup.style.gap = "6px";
    btnGroup.style.flexWrap = "wrap";

    const refreshBtn = document.createElement("button");
    refreshBtn.className = "btn btn-primary btn-sm";
    refreshBtn.disabled = state.reportLoading;
    refreshBtn.textContent = state.reportLoading ? "생성 중..." : "미리보기 새로고침";
    refreshBtn.addEventListener("click", onLoadReport);

    const copyBtn = document.createElement("button");
    copyBtn.className = "btn btn-secondary btn-sm";
    copyBtn.textContent = "Markdown 복사";
    copyBtn.disabled = !state.reportPreview?.markdown;
    copyBtn.addEventListener("click", () => {
      const md = state.reportPreview?.markdown || "";
      if (!md) return;
      copyTextToClipboard(md).then(
        () => onToast(`Markdown 리포트(${md.length.toLocaleString()}자) 복사 완료`),
        () => onToast("복사 실패", true)
      );
    });

    const dlMdBtn = document.createElement("button");
    dlMdBtn.className = "btn btn-secondary btn-sm";
    dlMdBtn.textContent = ".md 다운로드";
    dlMdBtn.addEventListener("click", onDownloadMd);

    const dlCsvBtn = document.createElement("button");
    dlCsvBtn.className = "btn btn-ghost btn-sm";
    dlCsvBtn.textContent = "CSV 다운로드";
    dlCsvBtn.addEventListener("click", onDownloadCsv);

    btnGroup.append(refreshBtn, copyBtn, dlMdBtn, dlCsvBtn);
    head.append(title, btnGroup);
    ctrlCard.appendChild(head);

    const optRow = document.createElement("div");
    optRow.className = "ws-toolbar";
    optRow.style.marginBottom = "0";

    const scopeSel = document.createElement("select");
    scopeSel.className = "select select-sm";
    scopeSel.id = "reportScopeSelect";
    for (const [val, lbl] of [
      ["priority", "우선순위·검토·태그 경로 (추천)"],
      ["reviewed", "검토 상태/메모/수동태그 지정 경로만"],
      ["all", "전체 활성 경로 포함"],
    ]) {
      const o = document.createElement("option");
      o.value = val;
      o.textContent = lbl;
      if (opts.scope === val) o.selected = true;
      scopeSel.appendChild(o);
    }
    scopeSel.addEventListener("change", () => {
      opts.scope = scopeSel.value;
      onLoadReport();
    });
    optRow.appendChild(scopeSel);

    const makeChk = (key, label) => {
      const lbl = document.createElement("label");
      lbl.className = "toggle-label";
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = Boolean(opts[key]);
      chk.addEventListener("change", () => {
        opts[key] = chk.checked;
        onLoadReport();
      });
      lbl.append(chk, document.createTextNode(label));
      return lbl;
    };

    optRow.append(
      makeChk("allSites", "프로젝트 전체 Origin 통합 (서브도메인 포함)"),
      makeChk("includeAudit", "패시브 감사 포함"),
      makeChk("includeHttp", "HTTP 요청/응답 요약 포함"),
      makeChk("maskSensitive", "Authorization/Cookie 마스킹"),
      makeChk("includeVendor", "벤더 항목 포함")
    );
    ctrlCard.appendChild(optRow);
    panel.appendChild(ctrlCard);

    if (!state.reportPreview) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = state.reportLoading ? "리포트 생성 중..." : "미리보기를 불러오세요";
      const p = document.createElement("p");
      p.textContent = "선택한 Origin(또는 전체 프로젝트)의 트리아지 태그·검토 메모·JS 호출 근거·패시브 감사 결과를 실전 보고서 Markdown으로 조합합니다.";
      empty.append(h, p);
      panel.appendChild(empty);
      return;
    }

    // 2. Metrics grid
    const st = state.reportPreview.stats || {};
    const metrics = document.createElement("div");
    metrics.className = "report-metrics";
    metrics.append(
      makeMetricCard("리포트 포함 경로", `${st.routes_included ?? 0} / ${st.routes_total ?? 0}`),
      makeMetricCard("미호출 API 후보", st.uninvoked_count ?? 0),
      makeMetricCard("패시브 감사 탐지", st.audit_total ?? 0),
      makeMetricCard(
        "HIGH / CRITICAL",
        `${st.audit_by_severity?.high ?? 0} / ${st.audit_by_severity?.critical ?? 0}`
      )
    );
    panel.appendChild(metrics);

    // 3. Markdown preview (safe DOM render or raw .md toggle)
    const previewCard = document.createElement("div");
    previewCard.className = "card";
    const pHead = document.createElement("div");
    pHead.className = "card-header";
    const pTitle = document.createElement("div");
    pTitle.className = "card-title";
    pTitle.textContent = `Markdown 리포트 (${(state.reportPreview.markdown || "").length.toLocaleString()}자)`;

    const modeGroup = document.createElement("div");
    modeGroup.className = "view-seg-group";
    const isRaw = state.reportViewMode === "raw";

    const btnRendered = document.createElement("button");
    btnRendered.type = "button";
    btnRendered.className = `view-seg ${!isRaw ? "active" : ""}`;
    btnRendered.textContent = "미리보기";
    btnRendered.addEventListener("click", () => {
      if (state.reportViewMode === "rendered") return;
      state.reportViewMode = "rendered";
      render();
    });

    const btnRaw = document.createElement("button");
    btnRaw.type = "button";
    btnRaw.className = `view-seg ${isRaw ? "active" : ""}`;
    btnRaw.textContent = "원문(MD)";
    btnRaw.addEventListener("click", () => {
      if (state.reportViewMode === "raw") return;
      state.reportViewMode = "raw";
      render();
    });

    modeGroup.append(btnRendered, btnRaw);
    pHead.append(pTitle, modeGroup);
    previewCard.appendChild(pHead);

    const mdText = state.reportPreview.markdown || "";
    if (isRaw) {
      const pre = document.createElement("pre");
      pre.className = "code-box minified-wrap";
      pre.style.maxHeight = "64vh";
      pre.textContent = mdText;
      previewCard.appendChild(pre);
    } else {
      const box = document.createElement("div");
      box.className = "md-preview-scroll";
      box.appendChild(renderMarkdownToElement(mdText));
      previewCard.appendChild(box);
    }
    panel.appendChild(previewCard);
  }

  return { render };
}
