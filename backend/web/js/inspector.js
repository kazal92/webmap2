import { apiJson } from "./api.js";
import { copyTextToClipboard } from "./clipboard.js";
import {
  TRIAGE_TAG_LABELS,
  buildBurpRawRequest,
  buildCurlCommand,
  buildEstimatedBurpRawRequest,
  buildEstimatedCurlCommand,
  buildRouteUrl,
  formatGraphqlBody,
  formatSourceKindLabel,
  isSafeHttpUrl,
} from "./format.js";
import {
  renderCodeHighlighted,
  renderCodeLineHighlighted,
  renderHttpRawHighlighted,
} from "./highlight.js";
import { prettyFormatCode, resolvePrettyJumpOffset } from "./pretty_core.js";
import { state } from "./state.js";

function copyText(text, onToast, label) {
  copyTextToClipboard(text).then(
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
  onToggleHidden,
  onDeleteRoute,
  onToast,
  onReviewSaved,
}) {
  const panel = document.getElementById("tabInspector");
  let activeSubTab = "http"; // "http" | "params" | "notes"
  let selectedRecordIdx = 0;
  let lastRouteId = "";
  let estIncludeAuth = true;
  let estBodyMode = "auto"; // "auto" | "json" | "form"
  let rawPrettyMode = true;
  const expandedCtxMap = new Map(); // locKey -> { open, loading, data, error }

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

    const {
      route,
      records = [],
      locations = [],
      related_routes: relatedRoutes = [],
      pages = [],
      spa_page: spaPage = null,
      site_auth_headers: siteAuthHeaders = {},
      review,
    } = detail;

    if (route.id !== lastRouteId) {
      lastRouteId = route.id;
      selectedRecordIdx = 0;
      estBodyMode = "auto";
      activeSubTab = "http";
    }
    if (selectedRecordIdx >= records.length) selectedRecordIdx = 0;
    const activeRecord = records[selectedRecordIdx] || null;

    const siteOrigin = (state.sites.find((s) => s.id === state.siteId) || {}).origin || "";
    const preferredUrl =
      activeRecord?.url ||
      spaPage?.sample_url ||
      (route.sample_path ? buildRouteUrl(siteOrigin, route.sample_path) : "") ||
      locations.find((loc) => isSafeHttpUrl(loc.resolved_url))?.resolved_url ||
      "";
    const routeUrl = buildRouteUrl(siteOrigin, route.sample_path || route.path_template, preferredUrl);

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

    titleWrap.append(mBadge, pathEl);
    if (route.has_http) {
      const sb = document.createElement("span");
      sb.className = `badge ${activeRecord?.status != null ? statusBadgeClass(activeRecord.status) : "src-HTTP"}`;
      sb.textContent = activeRecord?.status != null ? `HTTP ${activeRecord.status}` : "HTTP";
      titleWrap.appendChild(sb);
    } else {
      if (route.has_page) {
        const sp = document.createElement("span");
        sp.className = "badge src-SPA";
        sp.textContent = "SPA";
        sp.title = "브라우저에서 방문한 SPA 화면 경로";
        titleWrap.appendChild(sp);
      }
      const isScreenTag = Array.isArray(route.tags) && route.tags.includes("ROUTE");
      const primarySrc =
        route.has_call || route.has_template ? ["JS", "src-CALL"] :
        route.has_form ? ["폼", "src-FORM"] :
        !route.has_page && isScreenTag ? ["화면", "src-SPA"] :
        !route.has_page && route.has_string ? ["문자", "src-STRING"] : null;
      if (primarySrc) {
        const sb = document.createElement("span");
        sb.className = `badge ${primarySrc[1]}`;
        sb.textContent = primarySrc[0];
        titleWrap.appendChild(sb);
      }
    }

    const autoTags = Array.isArray(route.auto_tags) ? route.auto_tags : [];
    if (autoTags.includes("UNINVOKED")) {
      const ub = document.createElement("span");
      ub.className = "badge tag-UNINVOKED";
      ub.textContent = TRIAGE_TAG_LABELS.UNINVOKED || "미호출";
      titleWrap.appendChild(ub);
    }
    for (const t of autoTags.filter((x) => x !== "UNINVOKED")) {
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

    actions.append(quickStatusSel);
    if (!route.has_http && (!route.has_page || route.has_call || route.has_template || route.has_form)) {
      const estQuickBtn = document.createElement("button");
      estQuickBtn.type = "button";
      estQuickBtn.className = "btn btn-secondary btn-sm";
      estQuickBtn.textContent = "추정 Raw 복사";
      estQuickBtn.title = "미호출 API 파라미터와 최근 세션 헤더를 조합한 Burp Repeater용 요청 초안 복사";
      estQuickBtn.addEventListener("click", () => {
        const estRaw = buildEstimatedBurpRawRequest(route, {
          origin: siteOrigin,
          locations,
          authHeaders: siteAuthHeaders,
          includeAuthHeaders: estIncludeAuth,
          bodyMode: estBodyMode,
        });
        copyText(estRaw, onToast, "추정 Burp Raw");
      });
      actions.appendChild(estQuickBtn);
    }
    actions.append(copyUrlBtn, openPageBtn);
    if (onToggleHidden) {
      const hideRouteBtn = document.createElement("button");
      hideRouteBtn.type = "button";
      hideRouteBtn.className = "btn btn-ghost btn-sm";
      hideRouteBtn.textContent = route.hidden ? "복원" : "숨김";
      hideRouteBtn.title = route.hidden ? "경로 숨김 해제 (재분석 후에도 유지)" : "경로 숨김 (재분석 후에도 유지)";
      hideRouteBtn.addEventListener("click", () => onToggleHidden(route));
      actions.appendChild(hideRouteBtn);
    }
    if (onDeleteRoute) {
      const delRouteBtn = document.createElement("button");
      delRouteBtn.type = "button";
      delRouteBtn.className = "btn btn-danger-ghost btn-sm";
      delRouteBtn.textContent = "삭제";
      delRouteBtn.title = "경로 영구 삭제 (원본 캡처·JS는 유지)";
      delRouteBtn.addEventListener("click", () => onDeleteRoute(route));
      actions.appendChild(delRouteBtn);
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
      renderHttpSubTab(activeRecord, records, {
        route,
        locations,
        siteOrigin,
        siteAuthHeaders,
        spaPage,
      });
    } else if (activeSubTab === "params") {
      renderParamsAndEvidenceSubTab(route, paramBuckets, locations, relatedRoutes, pages);
    } else {
      renderNotesSubTab(route, review);
    }

    if (rightPane && state.activeTab === "inspector") {
      rightPane.scrollTop = prevRightScroll;
    }
  }

  function appendMatchedPathsCard(route, siteOrigin) {
    const matched = Array.isArray(route?.matched_paths) ? route.matched_paths : [];
    if (matched.length === 0) return;

    const card = document.createElement("div");
    card.className = "card";

    const head = document.createElement("div");
    head.className = "card-header";
    const titleWrap = document.createElement("div");
    titleWrap.style.display = "flex";
    titleWrap.style.alignItems = "center";
    titleWrap.style.gap = "8px";

    const title = document.createElement("div");
    title.className = "card-title";
    title.textContent = "매칭된 실제 경로";

    const cntBadge = document.createElement("span");
    cntBadge.className = "badge src-STRING";
    cntBadge.textContent = `${matched.length}건`;
    titleWrap.append(title, cntBadge);
    head.appendChild(titleWrap);
    card.appendChild(head);

    const sub = document.createElement("div");
    sub.style.fontSize = "12px";
    sub.style.color = "var(--text-muted)";
    sub.style.marginBottom = "10px";
    sub.textContent =
      "템플릿 경로에 자동 병합된 실제 경로 목록입니다. 각 경로를 바로 복사하거나 새 탭으로 열 수 있습니다.";
    card.appendChild(sub);

    const list = document.createElement("div");
    list.className = "matched-path-list";
    for (const mp of matched) {
      const fullUrl = buildRouteUrl(siteOrigin, mp);
      const row = document.createElement("div");
      row.className = "matched-path-row";

      const left = document.createElement("div");
      left.className = "matched-path-left";

      const mBadge = document.createElement("span");
      mBadge.className = `badge m-${route.method}`;
      mBadge.textContent = route.method;

      const pathSpan = document.createElement("span");
      pathSpan.className = "matched-path-text";
      pathSpan.textContent = mp;
      pathSpan.title = fullUrl;

      left.append(mBadge, pathSpan);
      if (matched.length > 1 && mp === route.sample_path) {
        const rep = document.createElement("span");
        rep.className = "badge src-SPA";
        rep.textContent = "대표";
        left.appendChild(rep);
      }

      const right = document.createElement("div");
      right.className = "matched-path-actions";

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-ghost btn-xs";
      copyBtn.textContent = "복사";
      copyBtn.title = fullUrl;
      copyBtn.addEventListener("click", () => copyText(fullUrl, onToast, "URL"));

      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "btn btn-ghost btn-xs";
      openBtn.textContent = "새 탭";
      openBtn.title = `새 탭에서 열기: ${fullUrl}`;
      openBtn.disabled = !isSafeHttpUrl(fullUrl);
      openBtn.addEventListener("click", () => {
        if (!isSafeHttpUrl(fullUrl)) {
          onToast("열 수 있는 HTTP/HTTPS URL이 아닙니다.", true);
          return;
        }
        window.open(fullUrl, "_blank", "noopener,noreferrer");
      });

      right.append(copyBtn, openBtn);
      row.append(left, right);
      list.appendChild(row);
    }

    card.appendChild(list);
    panel.appendChild(card);
  }

  function renderHttpSubTab(activeRecord, records, ctx = {}) {
    appendMatchedPathsCard(ctx.route, ctx.siteOrigin || "");
    if (!activeRecord) {
      const { route, locations = [], siteOrigin = "", siteAuthHeaders = {}, spaPage = null } = ctx;
      const authKeys = Object.keys(siteAuthHeaders || {});
      const getEstOpts = () => ({
        origin: siteOrigin,
        locations,
        authHeaders: siteAuthHeaders,
        includeAuthHeaders: estIncludeAuth,
        bodyMode: estBodyMode,
      });

      if (spaPage) {
        const spaCard = document.createElement("div");
        spaCard.className = "card";

        const sHead = document.createElement("div");
        sHead.className = "card-header";
        const sTitleWrap = document.createElement("div");
        sTitleWrap.style.display = "flex";
        sTitleWrap.style.alignItems = "center";
        sTitleWrap.style.gap = "8px";
        sTitleWrap.style.flexWrap = "wrap";

        const sTitle = document.createElement("div");
        sTitle.className = "card-title";
        sTitle.textContent = `SPA 방문 화면 · ${spaPage.display_name || spaPage.page_path}`;

        const visitBadge = document.createElement("span");
        visitBadge.className = "badge src-SPA";
        visitBadge.textContent = `방문 ${spaPage.visit_count ?? 1}회`;
        sTitleWrap.append(sTitle, visitBadge);

        const openMapBtn = document.createElement("button");
        openMapBtn.type = "button";
        openMapBtn.className = "btn btn-secondary btn-sm";
        openMapBtn.textContent = "화면맵에서 열기";
        openMapBtn.addEventListener("click", () => {
          if (onOpenPage) onOpenPage(spaPage.id);
        });

        sHead.append(sTitleWrap, openMapBtn);
        spaCard.appendChild(sHead);

        const sMeta = document.createElement("div");
        sMeta.style.fontSize = "12px";
        sMeta.style.color = "var(--text-muted)";
        sMeta.style.marginBottom = "10px";
        sMeta.textContent = `${spaPage.sample_url || routeUrl} — SPA 클라이언트 라우팅 화면으로 별도 HTML 문서 HTTP 요청 없이 전환되었습니다. 아래에서 이 화면에서 호출한 백엔드 API로 이동할 수 있습니다.`;
        spaCard.appendChild(sMeta);

        const linkedApis = Array.isArray(spaPage.routes) ? spaPage.routes : [];
        if (linkedApis.length === 0) {
          const emptyApi = document.createElement("div");
          emptyApi.style.fontSize = "12px";
          emptyApi.style.color = "var(--text-muted)";
          emptyApi.textContent = "이 화면에서 별도 API 호출이 캡처되지 않았습니다.";
          spaCard.appendChild(emptyApi);
        } else {
          const apiList = document.createElement("div");
          apiList.style.display = "flex";
          apiList.style.flexDirection = "column";
          apiList.style.gap = "6px";
          for (const api of linkedApis) {
            const rowBtn = document.createElement("button");
            rowBtn.type = "button";
            rowBtn.className = "related-param-chip";
            rowBtn.style.display = "flex";
            rowBtn.style.alignItems = "center";
            rowBtn.style.gap = "8px";
            rowBtn.style.justifyContent = "space-between";
            rowBtn.style.width = "100%";
            rowBtn.style.textAlign = "left";
            rowBtn.style.padding = "6px 10px";
            rowBtn.title = `${api.route_origin}${api.path_template}`;

            const leftPart = document.createElement("span");
            leftPart.style.display = "flex";
            leftPart.style.alignItems = "center";
            leftPart.style.gap = "6px";
            leftPart.style.minWidth = "0";

            const trigSpan = document.createElement("span");
            trigSpan.className = "badge src-STRING";
            trigSpan.textContent = api.trigger_label || "페이지 로드";

            const mSpan = document.createElement("span");
            mSpan.className = `badge m-${api.method}`;
            mSpan.textContent = api.method;

            const pSpan = document.createElement("span");
            pSpan.style.fontFamily = "var(--mono)";
            pSpan.style.fontSize = "12px";
            pSpan.textContent = api.path_template;

            leftPart.append(trigSpan, mSpan, pSpan);

            const rightPart = document.createElement("span");
            rightPart.style.display = "flex";
            rightPart.style.alignItems = "center";
            rightPart.style.gap = "6px";
            rightPart.style.fontSize = "11px";
            rightPart.style.color = "var(--text-muted)";

            const originSpan = document.createElement("span");
            originSpan.textContent = api.route_origin;
            rightPart.appendChild(originSpan);

            if (api.last_status != null) {
              const stSpan = document.createElement("span");
              stSpan.className = `badge ${statusBadgeClass(api.last_status)}`;
              stSpan.textContent = String(api.last_status);
              rightPart.appendChild(stSpan);
            }

            rowBtn.append(leftPart, rightPart);
            rowBtn.addEventListener("click", () => {
              if (onSelectRelatedRoute) {
                onSelectRelatedRoute({
                  route_id: api.route_id,
                  site_id: api.route_site_id,
                });
              }
            });
            apiList.appendChild(rowBtn);
          }
          spaCard.appendChild(apiList);
        }

        panel.appendChild(spaCard);
        if (!route.has_call && !route.has_template && !route.has_form) {
          return;
        }
      }

      const card = document.createElement("div");
      card.className = "card";

      const head = document.createElement("div");
      head.className = "card-header";
      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent = "추정 HTTP 요청 초안 (미호출 API · Burp Repeater용)";

      const hActions = document.createElement("div");
      hActions.style.display = "flex";
      hActions.style.gap = "6px";
      hActions.style.flexWrap = "wrap";

      const copyRawBtn = document.createElement("button");
      copyRawBtn.type = "button";
      copyRawBtn.className = "btn btn-primary btn-sm";
      copyRawBtn.textContent = "Burp Raw 복사";
      copyRawBtn.addEventListener("click", () => {
        copyText(buildEstimatedBurpRawRequest(route, getEstOpts()), onToast, "추정 Burp Raw");
      });

      const copyCurlBtn = document.createElement("button");
      copyCurlBtn.type = "button";
      copyCurlBtn.className = "btn btn-secondary btn-sm";
      copyCurlBtn.textContent = "cURL 복사";
      copyCurlBtn.addEventListener("click", () => {
        copyText(buildEstimatedCurlCommand(route, getEstOpts()), onToast, "추정 cURL");
      });

      const evBtn = document.createElement("button");
      evBtn.type = "button";
      evBtn.className = "btn btn-ghost btn-sm";
      evBtn.textContent = "파라미터 · JS 근거 보기";
      evBtn.addEventListener("click", () => {
        activeSubTab = "params";
        render();
      });

      hActions.append(copyRawBtn, copyCurlBtn, evBtn);
      head.append(title, hActions);
      card.appendChild(head);

      const hint = document.createElement("div");
      hint.style.fontSize = "12px";
      hint.style.color = "var(--text-muted)";
      hint.style.marginBottom = "8px";
      hint.textContent =
        "실제 통신은 아직 캡처되지 않았습니다. JS/HTML 추출 파라미터와 동일 Origin 최근 세션 헤더를 조합한 수동 점검 초안입니다 (자동 전송 없음).";
      card.appendChild(hint);

      const bar = document.createElement("div");
      bar.className = "ws-toolbar";
      bar.style.marginBottom = "8px";

      const authLbl = document.createElement("label");
      authLbl.className = "toggle-label";
      const authChk = document.createElement("input");
      authChk.type = "checkbox";
      authChk.checked = estIncludeAuth;
      authChk.disabled = authKeys.length === 0;
      authChk.addEventListener("change", () => {
        estIncludeAuth = authChk.checked;
        updateEstPre();
      });
      authLbl.append(
        authChk,
        document.createTextNode(
          authKeys.length > 0
            ? `최근 세션 헤더 포함 (${authKeys.slice(0, 4).join(", ")}${authKeys.length > 4 ? ` 외 ${authKeys.length - 4}` : ""})`
            : "수집된 세션 헤더 없음"
        )
      );
      bar.appendChild(authLbl);

      const bodySel = document.createElement("select");
      bodySel.className = "select select-sm";
      bodySel.title = "본문 직렬화 형식";
      for (const [val, lbl] of [
        ["auto", "본문 형식: 자동"],
        ["json", "본문 형식: JSON"],
        ["form", "본문 형식: Form URL-Encoded"],
      ]) {
        const o = document.createElement("option");
        o.value = val;
        o.textContent = lbl;
        if (estBodyMode === val) o.selected = true;
        bodySel.appendChild(o);
      }
      bodySel.addEventListener("change", () => {
        estBodyMode = bodySel.value;
        updateEstPre();
      });
      bar.appendChild(bodySel);
      card.appendChild(bar);

      const pre = document.createElement("pre");
      pre.className = "code-box";
      const updateEstPre = () => {
        renderHttpRawHighlighted(pre, buildEstimatedBurpRawRequest(route, getEstOpts()), {
          prettyBody: true,
        });
      };
      updateEstPre();
      card.appendChild(pre);

      panel.appendChild(card);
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
      const roleTxt = rec.role_label ? ` · [${rec.role_label}]` : "";
      const trigTxt = rec.trigger_label ? ` · ${rec.trigger_label}` : "";
      pill.textContent = `#${rec.seq}${roleTxt} · ${stTxt} · ${rec.duration_ms ?? 0}ms${trigTxt}`;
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

    const curlText = buildCurlCommand(activeRecord);

    // Request Pane
    const reqRawText = buildBurpRawRequest(activeRecord);
    const reqHeaders = activeRecord.wire_request_headers || activeRecord.request_headers || {};
    const reqCt = Object.entries(reqHeaders).find(([k]) => k.toLowerCase() === "content-type")?.[1] || "";

    grid.appendChild(
      buildTrafficPane({
        title: "요청 (Request)",
        copyLabel: "HTTP 요청 Raw",
        copyPayload: reqRawText,
        curlPayload: curlText,
        rawText: reqRawText,
        contentType: String(reqCt || ""),
      })
    );

    // Response Pane
    const respHeadersText = `HTTP ${activeRecord.status ?? "-"}\n${formatHeadersText(activeRecord.response_headers)}`;
    const respRawText = `${respHeadersText}${activeRecord.response_body ? `\n\n${activeRecord.response_body}` : ""}`;
    const respCt =
      activeRecord.mime_type ||
      Object.entries(activeRecord.response_headers || {}).find(([k]) => k.toLowerCase() === "content-type")?.[1] ||
      "";

    grid.appendChild(
      buildTrafficPane({
        title: `응답 (${activeRecord.status ?? "-"} · ${activeRecord.mime_type || "unknown"}${activeRecord.body_truncated ? " · 절단됨" : ""})`,
        copyLabel: "HTTP 응답 Raw",
        copyPayload: respRawText,
        curlPayload: curlText,
        rawText: respRawText,
        contentType: String(respCt || ""),
      })
    );

    panel.appendChild(grid);
  }

  function buildTrafficPane({
    title,
    copyLabel,
    copyPayload,
    curlPayload,
    rawText,
    contentType = "",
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

    const prettyTabBtn = document.createElement("button");
    prettyTabBtn.type = "button";
    prettyTabBtn.className = `insp-pane-tab ${rawPrettyMode ? "active" : ""}`;
    prettyTabBtn.textContent = "Pretty Raw";
    prettyTabBtn.title = "헤더·JSON/HTML/JS 본문 자동 들여쓰기 및 색상 표시";

    const rawTabBtn = document.createElement("button");
    rawTabBtn.type = "button";
    rawTabBtn.className = `insp-pane-tab ${!rawPrettyMode ? "active" : ""}`;
    rawTabBtn.textContent = "원본 Raw";
    rawTabBtn.title = "수신된 본문 원문 그대로 색상 표시";

    modeTabs.append(prettyTabBtn, rawTabBtn);

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-ghost btn-sm";
    copyBtn.textContent = "복사";
    copyBtn.addEventListener("click", () => copyText(copyPayload, onToast, copyLabel));

    const curlBtn = document.createElement("button");
    curlBtn.type = "button";
    curlBtn.className = "btn btn-ghost btn-sm";
    curlBtn.textContent = "cURL 복사";
    curlBtn.addEventListener("click", () => copyText(curlPayload, onToast, "cURL"));

    rightCtrl.append(modeTabs, copyBtn, curlBtn);
    top.append(lbl, rightCtrl);
    card.appendChild(top);

    const pre = document.createElement("pre");
    pre.className = "code-box";
    const paintPane = () => {
      prettyTabBtn.classList.toggle("active", rawPrettyMode);
      rawTabBtn.classList.toggle("active", !rawPrettyMode);
      renderHttpRawHighlighted(pre, rawText, {
        prettyBody: rawPrettyMode,
        contentType,
      });
    };
    prettyTabBtn.addEventListener("click", () => {
      if (rawPrettyMode) return;
      rawPrettyMode = true;
      paintPane();
    });
    rawTabBtn.addEventListener("click", () => {
      if (!rawPrettyMode) return;
      rawPrettyMode = false;
      paintPane();
    });
    paintPane();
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
      const renderInlineContextBox = (host, loc, ctxState, lang) => {
        host.textContent = "";
        if (!ctxState || !ctxState.open) return;

        const box = document.createElement("div");
        box.className = "inline-ctx-box";
        if (ctxState.loading) {
          box.textContent = "원문 ±15줄 컨텍스트 불러오는 중...";
          host.appendChild(box);
          return;
        }
        if (ctxState.error) {
          box.style.color = "var(--red)";
          box.textContent = `컨텍스트 로드 실패: ${ctxState.error}`;
          host.appendChild(box);
          return;
        }

        const data = ctxState.data;
        if (!data) return;

        let displayLines = [];
        let copyBlock = "";
        let headerInfo = "";

        if (data.is_minified) {
          const snippetWin = String(data.snippet_window || "");
          const relStart = Math.max(0, Number(data.target_rel_start) || 0);
          const relEnd = Math.max(relStart, Number(data.target_rel_end) || relStart);
          const formatted = prettyFormatCode(snippetWin, lang, {
            anchorOffsets: [relStart, relEnd],
          });
          let mappedStart = 0;
          let mappedEnd = 0;
          if (Array.isArray(formatted.mappedOffsets) && formatted.mappedOffsets.length >= 2) {
            mappedStart = formatted.mappedOffsets[0];
            mappedEnd = Math.max(mappedStart + 1, formatted.mappedOffsets[1]);
          } else {
            const mapped = resolvePrettyJumpOffset(
              snippetWin,
              formatted.text,
              relStart,
              relEnd,
              formatted.checkpoints
            );
            mappedStart = mapped.start;
            mappedEnd = mapped.end;
          }
          const allLines = formatted.text.split("\n");
          const lineRanges = [];
          let pos = 0;
          let targetStartIdx = 0;
          let targetEndIdx = 0;
          let foundStart = false;
          const endAnchor = Math.max(mappedStart, mappedEnd - 1);
          for (let idx = 0; idx < allLines.length; idx += 1) {
            const lineLen = allLines[idx].length;
            const lineStart = pos;
            const lineEnd = pos + lineLen;
            lineRanges.push({ start: lineStart, end: lineEnd, len: lineLen });
            if (!foundStart && mappedStart >= lineStart && mappedStart <= lineEnd) {
              targetStartIdx = idx;
              foundStart = true;
            }
            if (endAnchor >= lineStart && endAnchor <= lineEnd) {
              targetEndIdx = idx;
            }
            pos = lineEnd + 1;
          }
          if (!foundStart) targetStartIdx = 0;
          targetEndIdx = Math.max(targetStartIdx, Math.min(allLines.length - 1, Math.min(targetStartIdx + 4, targetEndIdx)));

          const sliceFrom = Math.max(0, targetStartIdx - 15);
          const sliceTo = Math.min(allLines.length, targetEndIdx + 16);
          for (let idx = sliceFrom; idx < sliceTo; idx += 1) {
            const lr = lineRanges[idx];
            let markRange = null;
            if (idx >= targetStartIdx && idx <= targetEndIdx && lr) {
              const rStart = Math.max(0, mappedStart - lr.start);
              const rEnd = Math.min(lr.len, mappedEnd - lr.start);
              if (rEnd > rStart) {
                markRange = { start: rStart, end: rEnd };
              }
            }
            displayLines.push({
              line: idx + 1,
              text: allLines[idx],
              is_target: idx >= targetStartIdx && idx <= targetEndIdx,
              markRange,
            });
          }
          copyBlock = displayLines.map((l) => l.text).join("\n");
          headerInfo = `미니파이 자동 정렬 · ±15줄 미리보기 (원문 L${data.target_line || 1})`;
        } else {
          displayLines = Array.isArray(data.lines) ? data.lines : [];
          copyBlock = displayLines.map((l) => `${l.line}: ${l.text}`).join("\n");
          headerInfo = `원문 L${data.start_line ?? 1}–L${data.end_line ?? 1} (기준 L${data.target_line})`;
        }

        const cHead = document.createElement("div");
        cHead.className = "inline-ctx-head";
        const cTitle = document.createElement("span");
        cTitle.textContent = headerInfo;
        const cCopyBtn = document.createElement("button");
        cCopyBtn.type = "button";
        cCopyBtn.className = "btn btn-ghost btn-xs";
        cCopyBtn.textContent = "컨텍스트 복사";
        cCopyBtn.addEventListener("click", () => copyText(copyBlock, onToast, "JS 컨텍스트"));
        cHead.append(cTitle, cCopyBtn);
        box.appendChild(cHead);

        const body = document.createElement("div");
        body.className = "inline-ctx-lines code-box";
        for (const ln of displayLines) {
          const rowEl = document.createElement("div");
          rowEl.className = `inline-ctx-line${ln.is_target ? " is-target" : ""}`;
          const gEl = document.createElement("span");
          gEl.className = "inline-ctx-gutter";
          gEl.textContent = String(ln.line);
          const tEl = document.createElement("span");
          tEl.className = "inline-ctx-code";
          renderCodeLineHighlighted(tEl, ln.text || "", lang, ln.markRange || null);
          rowEl.append(gEl, tEl);
          body.appendChild(rowEl);
        }
        box.appendChild(body);
        host.appendChild(box);
        const targetRow = body.querySelector(".inline-ctx-line.is-target");
        if (targetRow) {
          requestAnimationFrame(() => {
            const top = targetRow.offsetTop - Math.max(0, (body.clientHeight - targetRow.offsetHeight) / 2);
            body.scrollTop = Math.max(0, top);
          });
        }
      };

      for (const loc of locations) {
        const locKey = loc.id || `${loc.script_id}:${loc.line}:${loc.col}:${loc.start_offset}`;
        const lang = loc.script_source_kind === "html" ? "markup" : "javascript";
        const item = document.createElement("div");
        item.className = "evidence-item";

        const head = document.createElement("div");
        head.className = "evidence-head";

        const kindBadge = document.createElement("span");
        kindBadge.className = `badge src-${loc.ref_kind}`;
        kindBadge.textContent = formatSourceKindLabel(loc.ref_kind);
        kindBadge.title = loc.ref_kind || "";

        const fileLabel = document.createElement("span");
        fileLabel.style.fontFamily = "var(--mono)";
        fileLabel.style.fontSize = "11px";
        fileLabel.textContent = `${loc.source_origin}${loc.script_path} : L${loc.line}:${loc.col}`;

        const ctxHost = document.createElement("div");
        const curCtx = expandedCtxMap.get(locKey);

        const ctxBtn = document.createElement("button");
        ctxBtn.type = "button";
        ctxBtn.className = `btn ${curCtx?.open ? "btn-secondary" : "btn-ghost"} btn-sm`;
        ctxBtn.style.marginLeft = "auto";
        ctxBtn.textContent = curCtx?.open ? "컨텍스트 접기" : "±15줄 보기";
        ctxBtn.disabled = !loc.script_id;
        ctxBtn.addEventListener("click", async () => {
          const prev = expandedCtxMap.get(locKey) || { open: false, loading: false, data: null, error: "" };
          if (prev.open) {
            prev.open = false;
            expandedCtxMap.set(locKey, prev);
            ctxBtn.className = "btn btn-ghost btn-sm";
            ctxBtn.textContent = "±15줄 보기";
            renderInlineContextBox(ctxHost, loc, prev, lang);
            return;
          }
          if (prev.data) {
            prev.open = true;
            expandedCtxMap.set(locKey, prev);
            ctxBtn.className = "btn btn-secondary btn-sm";
            ctxBtn.textContent = "컨텍스트 접기";
            renderInlineContextBox(ctxHost, loc, prev, lang);
            return;
          }
          const nextState = { open: true, loading: true, data: null, error: "" };
          expandedCtxMap.set(locKey, nextState);
          ctxBtn.className = "btn btn-secondary btn-sm";
          ctxBtn.textContent = "컨텍스트 접기";
          renderInlineContextBox(ctxHost, loc, nextState, lang);
          try {
            const qs = new URLSearchParams({
              project_id: state.projectId,
              line: String(loc.line || 1),
              start_offset: String(loc.start_offset || 0),
              end_offset: String(loc.end_offset || 0),
              radius: "15",
            });
            const data = await apiJson(
              `/api/v1/chrome/scripts/${encodeURIComponent(loc.script_id)}/context?${qs.toString()}`
            );
            nextState.loading = false;
            nextState.data = data;
          } catch (err) {
            nextState.loading = false;
            nextState.error = err?.message || "오류";
          }
          expandedCtxMap.set(locKey, nextState);
          if (document.body.contains(ctxHost)) {
            renderInlineContextBox(ctxHost, loc, nextState, lang);
          }
        });

        const jumpBtn = document.createElement("button");
        jumpBtn.type = "button";
        jumpBtn.className = "btn btn-primary btn-sm";
        jumpBtn.textContent = "원문으로 점프";
        jumpBtn.addEventListener("click", () => onJumpToScript(loc));

        head.append(kindBadge, fileLabel);
        if (loc.callee) {
          const calleeSpan = document.createElement("span");
          calleeSpan.className = "badge src-STRING";
          calleeSpan.textContent = loc.callee;
          head.appendChild(calleeSpan);
        }
        head.append(ctxBtn, jumpBtn);

        const snip = document.createElement("div");
        snip.className = "evidence-snippet";
        snip.textContent = loc.snippet || loc.raw_target;

        renderInlineContextBox(ctxHost, loc, curCtx, lang);
        item.append(head, snip, ctxHost);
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

    const scoreB = document.createElement("span");
    scoreB.className = "badge tag-score";
    scoreB.textContent = `위험점수 ${route.triage_score || 0}`;
    triageWrap.appendChild(scoreB);

    for (const [flag, label, cls] of [
      [route.has_http, "HTTP", "src-HTTP"],
      [route.has_call || route.has_template, "JS", "src-CALL"],
      [route.has_form, "폼", "src-FORM"],
      [route.has_string && !(route.has_call || route.has_template || route.has_form), "문자", "src-STRING"],
      [route.vendor_only, "벤더", "src-VENDOR"],
    ]) {
      if (!flag) continue;
      const sb = document.createElement("span");
      sb.className = `badge ${cls}`;
      sb.textContent = label;
      triageWrap.appendChild(sb);
    }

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
