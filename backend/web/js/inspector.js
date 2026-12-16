import { apiJson } from "./api.js";
import {
  TRIAGE_TAG_LABELS,
  buildCurlCommand,
  buildRouteUrl,
  formatBody,
  formatGraphqlBody,
  isSafeHttpUrl,
} from "./format.js";
import { renderCodeHighlighted } from "./highlight.js";
import { state } from "./state.js";

function copyText(text, onToast, label) {
  if (!navigator.clipboard) {
    onToast("클립보드 API를 사용할 수 없습니다.", true);
    return;
  }
  navigator.clipboard.writeText(text).then(
    () => onToast(`${label} 복사 완료`),
    () => onToast(`${label} 복사 실패`, true)
  );
}

function formatHeadersText(headersObj) {
  const entries = Object.entries(headersObj || {});
  if (entries.length === 0) return "(헤더 없음)";
  return entries.map(([k, v]) => `${k}: ${v}`).join("\n");
}

function statusBadgeClass(code) {
  if (!code) return "";
  if (code >= 500) return "st-5xx";
  if (code >= 400) return "st-4xx";
  if (code >= 300) return "st-3xx";
  return "st-2xx";
}

export function initInspector({
  onJumpToScript,
  onSelectRelatedRoute,
  onOpenPage,
  onToast,
  onReviewSaved,
}) {
  const panel = document.getElementById("tabInspector");
  let activeSubTab = "http"; // "http" | "params" | "notes"
  let selectedRecordIdx = 0;
  let reqViewMode = "body"; // "body" | "headers" | "raw"
  let respViewMode = "body"; // "body" | "headers" | "raw"
  let lastRouteId = "";

  async function saveReviewQuick(routeId, nextStatus, nextPriority, nextNote) {
    try {
      await apiJson(
        `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/routes/${encodeURIComponent(routeId)}/review?project_id=${encodeURIComponent(state.projectId)}`,
        {
          method: "PUT",
          action: "review",
          body: JSON.stringify({
            status: nextStatus,
            priority: nextPriority,
            note: nextNote,
          }),
        }
      );
      if (onReviewSaved) await onReviewSaved();
      onToast("검토 상태를 저장했습니다.");
    } catch (err) {
      onToast(`저장 실패: ${err.message}`, true);
    }
  }

  function render() {
    const rightPane = document.getElementById("rightPane");
    const prevRightScroll = rightPane ? rightPane.scrollTop : 0;
    panel.textContent = "";

    const detail = state.routeDetail;
    if (!detail) {
      lastRouteId = "";
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "경로를 선택하세요";
      const p = document.createElement("p");
      p.textContent =
        "왼쪽 목록에서 API 경로나 JS 호출식을 선택하면 요청/응답 본문, 헤더, 파라미터 키, JS/HTML 근거, 검토 메모를 바로 확인할 수 있습니다.";
      empty.append(h, p);
      panel.appendChild(empty);
      return;
    }

    const { route, records = [], locations = [], related_routes: relatedRoutes = [], pages = [], review } = detail;

    if (route.id !== lastRouteId) {
      lastRouteId = route.id;
      selectedRecordIdx = 0;
      activeSubTab = records.length > 0 ? "http" : "params";
      reqViewMode = "body";
      respViewMode = "body";
    }
    if (selectedRecordIdx >= records.length) selectedRecordIdx = 0;
    const activeRecord = records[selectedRecordIdx] || null;

    const siteOrigin = (state.sites.find((s) => s.id === state.siteId) || {}).origin || "";
    const preferredUrl =
      activeRecord?.url ||
      locations.find((loc) => isSafeHttpUrl(loc.resolved_url))?.resolved_url ||
      "";
    const routeUrl = buildRouteUrl(siteOrigin, route.path_template, preferredUrl);

    // 1. Sticky Compact Header + Quick Review + Sub-tab Switcher
    const sticky = document.createElement("div");
    sticky.className = "insp-sticky-head";

    const headRow = document.createElement("div");
    headRow.className = "insp-head-row";

    const titleWrap = document.createElement("div");
    titleWrap.className = "insp-head-title";
    titleWrap.style.flexWrap = "wrap";

    const mBadge = document.createElement("span");
    mBadge.className = `badge m-${route.method}`;
    mBadge.textContent = route.method;

    const pathEl = document.createElement("span");
    pathEl.className = "insp-path-text";
    pathEl.textContent = route.path_template;
    pathEl.title = routeUrl;

    const scoreBadge = document.createElement("span");
    scoreBadge.className = "badge tag-score";
    scoreBadge.textContent = `점수 ${route.triage_score || 0}`;

    titleWrap.append(mBadge, pathEl);
    if ((route.tags && route.tags.includes("GQL")) || (route.path_template || "").includes("#")) {
      const b = document.createElement("span");
      b.className = "badge src-GQL";
      b.textContent = "GQL";
      titleWrap.appendChild(b);
    }
    for (const [flag, label, cls] of [
      [route.has_http, "HTTP", "src-HTTP"],
      [route.has_call, "CALL", "src-CALL"],
      [route.has_template, "TEMPLATE", "src-TEMPLATE"],
      [route.has_form, "HTML 폼", "src-FORM"],
      [route.has_string, "STRING", "src-STRING"],
      [route.vendor_only, "VENDOR", "src-VENDOR"],
    ]) {
      if (!flag) continue;
      const sb = document.createElement("span");
      sb.className = `badge ${cls}`;
      sb.textContent = label;
      titleWrap.appendChild(sb);
    }
    titleWrap.appendChild(scoreBadge);

    const autoTags = Array.isArray(route.auto_tags) ? route.auto_tags : [];
    if (autoTags.includes("UNINVOKED")) {
      const ub = document.createElement("span");
      ub.className = "badge tag-UNINVOKED";
      ub.textContent = TRIAGE_TAG_LABELS.UNINVOKED || "미호출 API";
      titleWrap.appendChild(ub);
    }
    for (const t of autoTags.filter((x) => x !== "UNINVOKED").slice(0, 3)) {
      const tb = document.createElement("span");
      tb.className = `badge tag-${t}`;
      tb.textContent = TRIAGE_TAG_LABELS[t] || t;
      titleWrap.appendChild(tb);
    }

    const actions = document.createElement("div");
    actions.className = "insp-head-actions";

    const quickStatusSel = document.createElement("select");
    quickStatusSel.className = "select select-sm";
    quickStatusSel.title = "검토 상태 즉시 변경";
    for (const [val, lbl] of [
      ["todo", "확인 필요"],
      ["investigating", "점검 중"],
      ["done", "검토 완료"],
    ]) {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = lbl;
      if (review.status === val) opt.selected = true;
      quickStatusSel.appendChild(opt);
    }
    quickStatusSel.addEventListener("change", () => {
      saveReviewQuick(route.id, quickStatusSel.value, review.priority || "normal", review.note || "");
    });

    const copyUrlBtn = document.createElement("button");
    copyUrlBtn.type = "button";
    copyUrlBtn.className = "btn btn-ghost btn-sm";
    copyUrlBtn.textContent = "URL 복사";
    copyUrlBtn.title = routeUrl;
    copyUrlBtn.addEventListener("click", () => copyText(routeUrl, onToast, "URL"));

    const openPageBtn = document.createElement("button");
    openPageBtn.type = "button";
    openPageBtn.className = "btn btn-ghost btn-sm";
    openPageBtn.textContent = "새 탭";
    openPageBtn.title = `새 탭에서 열기: ${routeUrl}`;
    openPageBtn.disabled = !isSafeHttpUrl(routeUrl);
    openPageBtn.addEventListener("click", () => {
      if (!isSafeHttpUrl(routeUrl)) {
        onToast("열 수 있는 HTTP/HTTPS URL이 아닙니다.", true);
        return;
      }
      window.open(routeUrl, "_blank", "noopener,noreferrer");
    });

    actions.append(quickStatusSel, copyUrlBtn, openPageBtn);
    if (activeRecord) {
      const curlBtn = document.createElement("button");
      curlBtn.type = "button";
      curlBtn.className = "btn btn-secondary btn-sm";
      curlBtn.textContent = "cURL 복사";
      curlBtn.addEventListener("click", () => copyText(buildCurlCommand(activeRecord), onToast, "cURL"));
      actions.appendChild(curlBtn);
    }

    headRow.append(titleWrap, actions);
    sticky.appendChild(headRow);

    const paramBuckets = [
      ["Query", route.params?.query || []],
      ["Body(JSON)", route.params?.body || []],
      ["Form", route.params?.form || []],
      ["JS 추출", route.params?.js || []],
    ].filter(([, keys]) => Array.isArray(keys) && keys.length > 0);
    const totalParamKeys = paramBuckets.reduce((acc, [, arr]) => acc + arr.length, 0);

    const subTabBar = document.createElement("div");
    subTabBar.className = "insp-subtabs";
    const subTabs = [
      ["http", `HTTP 트래픽 (${records.length}건)`],
      ["params", `파라미터 · JS 근거 (${totalParamKeys}키 / ${locations.length}건)`],
      ["notes", `메모 · 태그${review.note ? " ●" : ""}`],
    ];
    for (const [tabKey, tabLabel] of subTabs) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `insp-subtab ${activeSubTab === tabKey ? "active" : ""}`;
      btn.textContent = tabLabel;
      btn.addEventListener("click", () => {
        activeSubTab = tabKey;
        render();
      });
      subTabBar.appendChild(btn);
    }
    sticky.appendChild(subTabBar);
    panel.appendChild(sticky);

    // 2. Sub-tab Bodies
    if (activeSubTab === "http") {
      renderHttpSubTab(activeRecord, records);
    } else if (activeSubTab === "params") {
      renderParamsAndEvidenceSubTab(route, paramBuckets, locations, relatedRoutes, pages);
    } else {
      renderNotesSubTab(route, review);
    }

    if (rightPane && state.activeTab === "inspector") {
      rightPane.scrollTop = prevRightScroll;
    }
  }

  function renderHttpSubTab(activeRecord, records) {
    if (!activeRecord) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "아직 실제 HTTP 요청이 캡처되지 않은 미호출 API입니다";
      const p = document.createElement("p");
      p.textContent = "JS/HTML 정적 분석으로 발굴된 경로입니다. 파라미터와 호출 코드 근거를 확인하세요.";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-primary btn-sm";
      btn.textContent = "파라미터 · JS 근거 보기";
      btn.addEventListener("click", () => {
        activeSubTab = "params";
        render();
      });
      empty.append(h, p, btn);
      panel.appendChild(empty);
      return;
    }

    // Capture history switcher
    const histBar = document.createElement("div");
    histBar.className = "insp-history-bar";
    const histLabel = document.createElement("span");
    histLabel.style.fontSize = "11px";
    histLabel.style.color = "var(--text-muted)";
    histLabel.textContent = `캡처 이력 (${records.length}건):`;
    histBar.appendChild(histLabel);

    records.slice(0, 12).forEach((rec, idx) => {
      const pill = document.createElement("button");
      pill.type = "button";
      pill.className = `chip ${idx === selectedRecordIdx ? "active" : ""}`;
      const stTxt = rec.status != null ? rec.status : "-";
      const trigTxt = rec.trigger_label ? ` · ${rec.trigger_label}` : "";
      pill.textContent = `#${rec.seq} · ${stTxt} · ${rec.duration_ms ?? 0}ms${trigTxt}`;
      pill.addEventListener("click", () => {
        selectedRecordIdx = idx;
        render();
      });
      histBar.appendChild(pill);
    });
    panel.appendChild(histBar);

    const gqlInfo = formatGraphqlBody(activeRecord.request_body || "");
    if (gqlInfo.isGraphql) {
      const gqlCard = document.createElement("div");
      gqlCard.className = "card";
      const gqlHead = document.createElement("div");
      gqlHead.className = "card-header";
      const gqlTitle = document.createElement("div");
      gqlTitle.className = "card-title";
      gqlTitle.textContent = `GraphQL 오퍼레이션 (${gqlInfo.operations.length}건)`;
      gqlHead.appendChild(gqlTitle);
      gqlCard.appendChild(gqlHead);

      for (const op of gqlInfo.operations) {
        const opBox = document.createElement("div");
        opBox.className = "evidence-item";
        const opName = document.createElement("div");
        opName.style.fontWeight = "700";
        opName.style.color = "#f472b6";
        opName.textContent = `Operation: ${op.operationName}`;
        opBox.appendChild(opName);

        const qPre = document.createElement("pre");
        qPre.className = "code-pre code-box";
        qPre.style.maxHeight = "200px";
        qPre.textContent = op.query;
        opBox.appendChild(qPre);

        if (op.variablesJson) {
          const vPre = document.createElement("pre");
          vPre.className = "code-box";
          vPre.style.maxHeight = "160px";
          renderCodeHighlighted(vPre, op.variablesJson, "json");
          opBox.appendChild(vPre);
        }
        gqlCard.appendChild(opBox);
      }
      panel.appendChild(gqlCard);
    }

    const grid = document.createElement("div");
    grid.className = "http-grid";

    // Request Pane
    const reqHeadersObj =
      activeRecord.wire_request_headers && Object.keys(activeRecord.wire_request_headers).length > 0
        ? activeRecord.wire_request_headers
        : activeRecord.request_headers;
    const reqCt = Object.entries(reqHeadersObj || {}).find(([k]) => k.toLowerCase() === "content-type")?.[1] || "";
    const reqBodyFmt = formatBody(activeRecord.request_body || "", reqCt);
    const reqRawText = `${activeRecord.method} ${activeRecord.url}\n${formatHeadersText(reqHeadersObj)}${
      activeRecord.request_body ? `\n\n${activeRecord.request_body}` : ""
    }`;

    grid.appendChild(
      buildTrafficPane({
        title: "요청 (Request)",
        mode: reqViewMode,
        onChangeMode: (m) => {
          reqViewMode = m;
          render();
        },
        copyLabel: "HTTP 요청 원문",
        copyPayload: reqRawText,
        bodyText: reqBodyFmt.formatted || "(요청 본문 없음 — Headers 탭에서 헤더 확인)",
        bodyKind: reqBodyFmt.kind,
        headersText: `${activeRecord.method} ${activeRecord.url}\n${formatHeadersText(reqHeadersObj)}`,
        rawText: reqRawText,
      })
    );

    // Response Pane
    const respFmt = formatBody(activeRecord.response_body || "", activeRecord.mime_type || "");
    const respPreview =
      respFmt.formatted.length > 50000
        ? respFmt.formatted.slice(0, 50000) + "\n\n... (50 KB 초과분 생략 — JS·HTML 원문 탭 또는 복사 사용)"
        : respFmt.formatted;
    const respHeadersText = `HTTP ${activeRecord.status ?? "-"}\n${formatHeadersText(activeRecord.response_headers)}`;
    const respRawText = `${respHeadersText}${activeRecord.response_body ? `\n\n${activeRecord.response_body}` : ""}`;

    grid.appendChild(
      buildTrafficPane({
        title: `응답 (${activeRecord.status ?? "-"} · ${activeRecord.mime_type || "unknown"}${activeRecord.body_truncated ? " · 절단됨" : ""})`,
        mode: respViewMode,
        onChangeMode: (m) => {
          respViewMode = m;
          render();
        },
        copyLabel: "HTTP 응답 원문",
        copyPayload: respRawText,
        bodyText: respPreview || "(응답 본문 없음 — Headers 탭에서 헤더 확인)",
        bodyKind: respFmt.kind,
        headersText: respHeadersText,
        rawText: respRawText,
      })
    );

    panel.appendChild(grid);
  }

  function buildTrafficPane({
    title,
    mode,
    onChangeMode,
    copyLabel,
    copyPayload,
    bodyText,
    bodyKind,
    headersText,
    rawText,
  }) {
    const card = document.createElement("div");
    card.className = "card";
    card.style.marginBottom = "0";

    const top = document.createElement("div");
    top.className = "card-header";
    const lbl = document.createElement("span");
    lbl.className = "card-title";
    lbl.textContent = title;

    const rightCtrl = document.createElement("div");
    rightCtrl.style.display = "flex";
    rightCtrl.style.alignItems = "center";
    rightCtrl.style.gap = "6px";

    const modeTabs = document.createElement("div");
    modeTabs.className = "insp-pane-tabs";
    for (const [mKey, mLbl] of [
      ["body", "Body"],
      ["headers", "Headers"],
      ["raw", "Raw"],
    ]) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `insp-pane-tab ${mode === mKey ? "active" : ""}`;
      btn.textContent = mLbl;
      btn.addEventListener("click", () => onChangeMode(mKey));
      modeTabs.appendChild(btn);
    }

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-ghost btn-sm";
    copyBtn.textContent = "복사";
    copyBtn.addEventListener("click", () => copyText(copyPayload, onToast, copyLabel));

    rightCtrl.append(modeTabs, copyBtn);
    top.append(lbl, rightCtrl);
    card.appendChild(top);

    const pre = document.createElement("pre");
    pre.className = "code-box";
    if (mode === "headers") {
      pre.textContent = headersText;
    } else if (mode === "raw") {
      pre.textContent = rawText.length > 60000 ? rawText.slice(0, 60000) + "\n\n... (60 KB 초과분 생략)" : rawText;
    } else if (bodyKind === "json" || bodyKind === "html" || bodyKind === "xml" || bodyKind === "js") {
      const lang = bodyKind === "js" ? "javascript" : bodyKind === "json" ? "json" : "markup";
      renderCodeHighlighted(pre, bodyText, lang);
    } else {
      pre.textContent = bodyText;
    }
    card.appendChild(pre);
    return card;
  }

  function renderParamsAndEvidenceSubTab(route, paramBuckets, locations, relatedRoutes, pages) {
    // 1. Parameter Summary + Related Parameter Chains
    const paramCard = document.createElement("div");
    paramCard.className = "card";
    const pHead = document.createElement("div");
    pHead.className = "card-header";
    const pTitle = document.createElement("div");
    pTitle.className = "card-title";
    pTitle.textContent = "파라미터 키 · 연관 API";
    pHead.appendChild(pTitle);
    paramCard.appendChild(pHead);

    if (paramBuckets.length > 0) {
      const groupsEl = document.createElement("div");
      groupsEl.className = "param-groups";
      const COLLAPSE_AT = 16;

      for (const [label, keys] of paramBuckets) {
        const groupRow = document.createElement("div");
        groupRow.className = "param-group";

        const bucketTag = document.createElement("span");
        bucketTag.className = "param-bucket-label";
        bucketTag.textContent = `${label} ${keys.length}`;
        groupRow.appendChild(bucketTag);

        const pills = document.createElement("div");
        pills.className = "param-pills";
        let expanded = false;

        const renderBucketPills = () => {
          pills.textContent = "";
          const visible = expanded ? keys : keys.slice(0, COLLAPSE_AT);
          for (const k of visible) {
            const pill = document.createElement("span");
            pill.className = "param-pill";
            pill.textContent = k;
            pill.title = `${label} · 클릭하여 '${k}' 복사`;
            pill.style.cursor = "pointer";
            pill.addEventListener("click", () => copyText(k, onToast, `파라미터 '${k}'`));
            pills.appendChild(pill);
          }
          if (keys.length > COLLAPSE_AT) {
            const moreBtn = document.createElement("button");
            moreBtn.type = "button";
            moreBtn.className = "btn btn-ghost btn-sm";
            moreBtn.textContent = expanded ? "접기" : `+${keys.length - COLLAPSE_AT}개 더보기`;
            moreBtn.addEventListener("click", () => {
              expanded = !expanded;
              renderBucketPills();
            });
            pills.appendChild(moreBtn);
          }
        };
        renderBucketPills();

        groupRow.appendChild(pills);
        groupsEl.appendChild(groupRow);
      }
      paramCard.appendChild(groupsEl);
    } else {
      const muted = document.createElement("div");
      muted.style.color = "var(--text-muted)";
      muted.textContent = "추출된 파라미터 키가 없습니다.";
      paramCard.appendChild(muted);
    }

    if (relatedRoutes.length > 0) {
      const relBar = document.createElement("div");
      relBar.className = "related-params-bar";
      const relLbl = document.createElement("span");
      relLbl.style.fontSize = "11px";
      relLbl.style.color = "var(--text-muted)";
      relLbl.textContent = "공유 파라미터 연결:";
      relBar.appendChild(relLbl);

      for (const rel of relatedRoutes) {
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "related-param-chip";
        chip.textContent = `${rel.param} → ${rel.method} ${rel.path_template}`;
        chip.title = `${rel.origin}${rel.path_template}`;
        chip.addEventListener("click", () => {
          if (onSelectRelatedRoute) onSelectRelatedRoute(rel);
        });
        relBar.appendChild(chip);
      }
      paramCard.appendChild(relBar);
    }

    if (pages.length > 0) {
      const pagesBar = document.createElement("div");
      pagesBar.className = "related-params-bar";
      const pLbl = document.createElement("span");
      pLbl.style.fontSize = "11px";
      pLbl.style.color = "var(--text-muted)";
      pLbl.textContent = "호출 화면 · 메뉴:";
      pagesBar.appendChild(pLbl);

      for (const pg of pages) {
        const pBtn = document.createElement("button");
        pBtn.type = "button";
        pBtn.className = "related-param-chip";
        pBtn.textContent = `${pg.display_name} [${pg.trigger_label}]`;
        pBtn.title = `${pg.origin}${pg.page_path}`;
        pBtn.addEventListener("click", () => {
          if (onOpenPage) onOpenPage(pg.page_id);
        });
        pagesBar.appendChild(pBtn);
      }
      paramCard.appendChild(pagesBar);
    }

    panel.appendChild(paramCard);

    // 2. JS / HTML Evidence Card
    const locCard = document.createElement("div");
    locCard.className = "card";
    const locHeader = document.createElement("div");
    locHeader.className = "card-header";
    const locTitle = document.createElement("div");
    locTitle.className = "card-title";
    locTitle.textContent = `JS · HTML 근거 (${locations.length}건)`;
    locHeader.appendChild(locTitle);
    locCard.appendChild(locHeader);

    if (locations.length === 0) {
      const noLoc = document.createElement("div");
      noLoc.style.color = "var(--text-muted)";
      noLoc.textContent = "연결된 JS/HTML 정적 분석 근거가 없습니다.";
      locCard.appendChild(noLoc);
    } else {
      for (const loc of locations) {
        const item = document.createElement("div");
        item.className = "evidence-item";

        const head = document.createElement("div");
        head.className = "evidence-head";

        const kindBadge = document.createElement("span");
        kindBadge.className = `badge src-${loc.ref_kind}`;
        kindBadge.textContent = loc.ref_kind === "FORM" ? "HTML 폼" : loc.ref_kind;

        const fileLabel = document.createElement("span");
        fileLabel.style.fontFamily = "var(--mono)";
        fileLabel.style.fontSize = "11px";
        fileLabel.textContent = `${loc.source_origin}${loc.script_path} : L${loc.line}:${loc.col}`;

        const jumpBtn = document.createElement("button");
        jumpBtn.type = "button";
        jumpBtn.className = "btn btn-primary btn-sm";
        jumpBtn.style.marginLeft = "auto";
        jumpBtn.textContent = "원문으로 점프";
        jumpBtn.addEventListener("click", () => onJumpToScript(loc));

        head.append(kindBadge, fileLabel);
        if (loc.callee) {
          const calleeSpan = document.createElement("span");
          calleeSpan.className = "badge src-STRING";
          calleeSpan.textContent = loc.callee;
          head.appendChild(calleeSpan);
        }
        head.appendChild(jumpBtn);

        const snip = document.createElement("div");
        snip.className = "evidence-snippet";
        snip.textContent = loc.snippet || loc.raw_target;

        item.append(head, snip);
        locCard.appendChild(item);
      }
    }
    panel.appendChild(locCard);
  }

  function renderNotesSubTab(route, review) {
    // Tags Card
    const tagCard = document.createElement("div");
    tagCard.className = "card";
    const tagHead = document.createElement("div");
    tagHead.className = "card-header";
    const tagTitle = document.createElement("div");
    tagTitle.className = "card-title";
    tagTitle.textContent = "위험 태그 · 사용자 태그";
    tagHead.appendChild(tagTitle);
    tagCard.appendChild(tagHead);

    const triageWrap = document.createElement("div");
    triageWrap.className = "tag-editor";

    for (const t of route.auto_tags || []) {
      const b = document.createElement("span");
      b.className = `badge tag-${t}`;
      b.textContent = TRIAGE_TAG_LABELS[t] || t;
      triageWrap.appendChild(b);
    }

    const saveManualTags = async (nextTags, toastMsg) => {
      try {
        await apiJson(
          `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/routes/${encodeURIComponent(route.id)}/tags?project_id=${encodeURIComponent(state.projectId)}`,
          {
            method: "PUT",
            action: "review",
            body: JSON.stringify({ manual_tags: nextTags }),
          }
        );
        if (onReviewSaved) await onReviewSaved();
        onToast(toastMsg);
      } catch (err) {
        onToast(`태그 저장 실패: ${err.message}`, true);
      }
    };

    const currentManual = Array.isArray(route.manual_tags) ? route.manual_tags : [];
    for (const mt of currentManual) {
      const pill = document.createElement("span");
      pill.className = "badge tag-manual tag-pill-rem";
      pill.appendChild(document.createTextNode(`#${mt}`));
      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "tag-remove-btn";
      rmBtn.title = `'${mt}' 태그 삭제`;
      rmBtn.textContent = "×";
      rmBtn.addEventListener("click", () => {
        saveManualTags(
          currentManual.filter((x) => x !== mt),
          `태그 '#${mt}' 삭제 완료`
        );
      });
      pill.appendChild(rmBtn);
      triageWrap.appendChild(pill);
    }

    const tagInput = document.createElement("input");
    tagInput.type = "text";
    tagInput.className = "search-input";
    tagInput.style.maxWidth = "180px";
    tagInput.style.flex = "0 1 180px";
    tagInput.style.padding = "3px 8px";
    tagInput.style.fontSize = "12px";
    tagInput.placeholder = "사용자 태그 추가...";
    const addTagAction = () => {
      const val = tagInput.value.trim();
      if (!val) return;
      if (currentManual.some((x) => x.toLowerCase() === val.toLowerCase())) {
        onToast("이미 등록된 태그입니다.");
        return;
      }
      saveManualTags([...currentManual, val], `태그 '#${val}' 추가 완료`);
    };
    tagInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        addTagAction();
      }
    });
    const addTagBtn = document.createElement("button");
    addTagBtn.type = "button";
    addTagBtn.className = "btn btn-ghost btn-sm";
    addTagBtn.textContent = "+ 태그";
    addTagBtn.addEventListener("click", addTagAction);
    triageWrap.append(tagInput, addTagBtn);
    tagCard.appendChild(triageWrap);
    panel.appendChild(tagCard);

    // Review Memo Card
    const revCard = document.createElement("div");
    revCard.className = "card";
    const revHead = document.createElement("div");
    revHead.className = "card-header";
    const revTitle = document.createElement("div");
    revTitle.className = "card-title";
    revTitle.textContent = "점검 상태 · 메모 (SQLite DB 영속 저장)";
    revHead.appendChild(revTitle);
    revCard.appendChild(revHead);

    const form = document.createElement("div");
    form.className = "review-form";
    const row = document.createElement("div");
    row.className = "review-row";

    const statusSel = document.createElement("select");
    statusSel.className = "select";
    for (const [val, lbl] of [
      ["todo", "확인 필요"],
      ["investigating", "점검 중"],
      ["done", "검토 완료"],
    ]) {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = lbl;
      if (review.status === val) opt.selected = true;
      statusSel.appendChild(opt);
    }

    const prioSel = document.createElement("select");
    prioSel.className = "select";
    for (const [val, lbl] of [
      ["low", "낮음"],
      ["normal", "보통"],
      ["high", "높음"],
      ["critical", "긴급"],
    ]) {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = `우선순위: ${lbl}`;
      if (review.priority === val) opt.selected = true;
      prioSel.appendChild(opt);
    }

    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "btn btn-primary btn-sm";
    saveBtn.textContent = "메모 저장";

    const noteArea = document.createElement("textarea");
    noteArea.className = "textarea";
    noteArea.placeholder = "취약점 가설, IDOR/권한 우회 확인 내용, Burp Repeater 검증 메모...";
    noteArea.value = review.note || "";

    saveBtn.addEventListener("click", () => {
      saveReviewQuick(route.id, statusSel.value, prioSel.value, noteArea.value);
    });

    row.append(statusSel, prioSel, saveBtn);
    form.append(row, noteArea);
    revCard.appendChild(form);
    panel.appendChild(revCard);
  }

  return { render };
}
