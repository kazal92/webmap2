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

export function initInspector({ onJumpToScript, onToast, onReviewSaved }) {
  const panel = document.getElementById("tabInspector");
  let rawMode = false;

  function render() {
    panel.textContent = "";
    const detail = state.routeDetail;
    if (!detail) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "경로를 선택하세요";
      const p = document.createElement("p");
      p.textContent = "왼쪽 목록에서 API 경로나 JS 호출식을 선택하면 요청/응답 원문, 파라미터 키, JS/HTML 근거, 검토 메모를 확인할 수 있습니다.";
      empty.append(h, p);
      panel.appendChild(empty);
      return;
    }

    const { route, records, locations, review } = detail;

    // 1. Header & Actions Card
    const headCard = document.createElement("div");
    headCard.className = "card";
    const headRow = document.createElement("div");
    headRow.className = "card-header";
    const title = document.createElement("div");
    title.className = "card-title";
    title.textContent = `${route.method} ${route.path_template}`;

    const actions = document.createElement("div");
    actions.style.display = "flex";
    actions.style.gap = "6px";

    const latest = records[0] || null;
    const siteOrigin = (state.sites.find((s) => s.id === state.siteId) || {}).origin || "";
    const preferredUrl =
      latest?.url || locations.find((loc) => isSafeHttpUrl(loc.resolved_url))?.resolved_url || "";
    const routeUrl = buildRouteUrl(siteOrigin, route.path_template, preferredUrl);

    const copyUrlBtn = document.createElement("button");
    copyUrlBtn.type = "button";
    copyUrlBtn.className = "btn btn-ghost btn-sm";
    copyUrlBtn.textContent = "URL 복사";
    copyUrlBtn.title = routeUrl;
    copyUrlBtn.addEventListener("click", () => copyText(routeUrl, onToast, "URL"));
    actions.appendChild(copyUrlBtn);

    const openPageBtn = document.createElement("button");
    openPageBtn.type = "button";
    openPageBtn.className = "btn btn-ghost btn-sm";
    openPageBtn.textContent = "페이지 열기";
    openPageBtn.title = `새 탭에서 열기: ${routeUrl}`;
    openPageBtn.disabled = !isSafeHttpUrl(routeUrl);
    openPageBtn.addEventListener("click", () => {
      if (!isSafeHttpUrl(routeUrl)) {
        onToast("열 수 있는 HTTP/HTTPS URL이 아닙니다.", true);
        return;
      }
      window.open(routeUrl, "_blank", "noopener,noreferrer");
    });
    actions.appendChild(openPageBtn);

    const toggleBtn = document.createElement("button");
    toggleBtn.className = "btn btn-ghost btn-sm";
    toggleBtn.textContent = rawMode ? "포맷 보기" : "원본 보기";
    toggleBtn.addEventListener("click", () => {
      rawMode = !rawMode;
      render();
    });
    actions.appendChild(toggleBtn);

    if (latest) {
      const curlBtn = document.createElement("button");
      curlBtn.className = "btn btn-secondary btn-sm";
      curlBtn.textContent = "cURL 복사";
      curlBtn.addEventListener("click", () => copyText(buildCurlCommand(latest), onToast, "cURL"));
      actions.appendChild(curlBtn);
    }

    headRow.append(title, actions);
    headCard.appendChild(headRow);

    // Triage Tags + Score + User Manual Tag Editor
    const triageWrap = document.createElement("div");
    triageWrap.className = "tag-editor";
    const scorePill = document.createElement("span");
    scorePill.className = "badge tag-score";
    scorePill.textContent = `위험도 점수: ${route.triage_score || 0}`;
    triageWrap.appendChild(scorePill);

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
        onReviewSaved();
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
    tagInput.style.maxWidth = "150px";
    tagInput.style.flex = "0 1 150px";
    tagInput.style.padding = "2px 6px";
    tagInput.style.fontSize = "11px";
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
    triageWrap.style.marginBottom = "8px";
    headCard.appendChild(triageWrap);

    // Parameter Summary (grouped by source bucket with collapsible >16 limit)
    const paramWrap = document.createElement("div");
    const paramBuckets = [
      ["Query", route.params?.query || []],
      ["Body(JSON)", route.params?.body || []],
      ["Form", route.params?.form || []],
      ["JS 추출", route.params?.js || []],
    ].filter(([, keys]) => Array.isArray(keys) && keys.length > 0);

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
      paramWrap.appendChild(groupsEl);
    } else {
      const muted = document.createElement("span");
      muted.style.color = "var(--text-muted)";
      muted.textContent = "추출된 파라미터 키가 없습니다.";
      paramWrap.appendChild(muted);
    }
    headCard.appendChild(paramWrap);
    panel.appendChild(headCard);

    const gqlInfo = latest ? formatGraphqlBody(latest.request_body || "") : { isGraphql: false, operations: [] };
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
        qPre.className = "code-box";
        qPre.style.maxHeight = "220px";
        qPre.textContent = op.query;
        opBox.appendChild(qPre);

        if (op.variablesJson) {
          const vPre = document.createElement("pre");
          vPre.className = "code-box";
          vPre.style.maxHeight = "180px";
          renderCodeHighlighted(vPre, op.variablesJson, "json");
          opBox.appendChild(vPre);
        }
        gqlCard.appendChild(opBox);
      }
      panel.appendChild(gqlCard);
    }

    // 2. Side-by-side HTTP Request / Response
    const httpCard = document.createElement("div");
    httpCard.className = "card";
    const httpHeader = document.createElement("div");
    httpHeader.className = "card-header";
    const httpTitle = document.createElement("div");
    httpTitle.className = "card-title";
    httpTitle.textContent = latest
      ? `HTTP 트래픽 (${records.length}건 캡처됨 · 최신 #${latest.seq} · 상태 ${latest.status ?? "-"})`
      : "HTTP 트래픽 없음 (JS/HTML 정적 분석에서 발견된 미호출 경로)";
    httpHeader.appendChild(httpTitle);
    httpCard.appendChild(httpHeader);

    if (latest) {
      const grid = document.createElement("div");
      grid.className = "http-grid";

      // Request column
      const reqCol = document.createElement("div");
      const reqTop = document.createElement("div");
      reqTop.className = "card-header";
      const reqLbl = document.createElement("span");
      reqLbl.textContent = "요청 (CDP Wire Headers)";
      reqLbl.style.fontWeight = "600";
      const copyReqBtn = document.createElement("button");
      copyReqBtn.className = "btn btn-ghost btn-sm";
      copyReqBtn.textContent = "요청 복사";
      const reqHeadersObj =
        latest.wire_request_headers && Object.keys(latest.wire_request_headers).length > 0
          ? latest.wire_request_headers
          : latest.request_headers;
      const reqCt = Object.entries(reqHeadersObj || {}).find(([k]) => k.toLowerCase() === "content-type")?.[1] || "";
      const reqBodyFmt = rawMode ? { kind: "text", formatted: latest.request_body || "" } : formatBody(latest.request_body || "", reqCt);
      const fullReqText = `${latest.method} ${latest.url}\n${formatHeadersText(reqHeadersObj)}\n\n${latest.request_body || ""}`;
      copyReqBtn.addEventListener("click", () => copyText(fullReqText, onToast, "HTTP 요청 원문"));
      reqTop.append(reqLbl, copyReqBtn);

      const reqPre = document.createElement("pre");
      reqPre.className = "code-box";
      const displayReq = `${latest.method} ${latest.url}\n${formatHeadersText(reqHeadersObj)}${
        reqBodyFmt.formatted ? `\n\n${reqBodyFmt.formatted}` : ""
      }`;
      reqPre.textContent = displayReq;
      reqCol.append(reqTop, reqPre);

      // Response column
      const respCol = document.createElement("div");
      const respTop = document.createElement("div");
      respTop.className = "card-header";
      const respLbl = document.createElement("span");
      respLbl.textContent = `응답 (${latest.mime_type || "unknown"}${latest.body_truncated ? " · 대용량 절단됨" : ""})`;
      respLbl.style.fontWeight = "600";
      const copyRespBtn = document.createElement("button");
      copyRespBtn.className = "btn btn-ghost btn-sm";
      copyRespBtn.textContent = "응답 복사";
      const fullRespText = `HTTP ${latest.status ?? ""}\n${formatHeadersText(latest.response_headers)}\n\n${latest.response_body || ""}`;
      copyRespBtn.addEventListener("click", () => copyText(fullRespText, onToast, "HTTP 응답 원문"));
      respTop.append(respLbl, copyRespBtn);

      const respPre = document.createElement("pre");
      respPre.className = "code-box";
      const respFmt = rawMode
        ? { kind: "text", formatted: latest.response_body || "" }
        : formatBody(latest.response_body || "", latest.mime_type || "");
      const bodyPreview =
        respFmt.formatted.length > 50000
          ? respFmt.formatted.slice(0, 50000) + "\n\n... (50 KB 초과분 생략 — JS·HTML 원문 탭 또는 복사 사용)"
          : respFmt.formatted;
      const respHeaderText = `HTTP ${latest.status ?? "-"}\n${formatHeadersText(latest.response_headers)}\n\n`;
      if (respFmt.kind === "json" || respFmt.kind === "html" || respFmt.kind === "xml" || respFmt.kind === "js") {
        const lang = respFmt.kind === "js" ? "javascript" : respFmt.kind === "json" ? "json" : "markup";
        const hdrSpan = document.createElement("span");
        hdrSpan.textContent = respHeaderText;
        const bodySpan = document.createElement("span");
        renderCodeHighlighted(bodySpan, bodyPreview, lang);
        respPre.append(hdrSpan, bodySpan);
      } else {
        respPre.textContent = respHeaderText + bodyPreview;
      }
      respCol.append(respTop, respPre);

      grid.append(reqCol, respCol);
      httpCard.appendChild(grid);
    }
    panel.appendChild(httpCard);

    // 3. JS / HTML Evidence Card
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

    // 4. Review Memo Card (SQLite persisted)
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
    saveBtn.className = "btn btn-primary btn-sm";
    saveBtn.textContent = "메모 저장";

    const noteArea = document.createElement("textarea");
    noteArea.className = "textarea";
    noteArea.placeholder = "취약점 가설, IDOR/권한 우회 확인 내용, Burp Repeater 검증 메모...";
    noteArea.value = review.note || "";

    saveBtn.addEventListener("click", async () => {
      try {
        await apiJson(
          `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/routes/${encodeURIComponent(route.id)}/review?project_id=${encodeURIComponent(state.projectId)}`,
          {
            method: "PUT",
            action: "review",
            body: JSON.stringify({
              status: statusSel.value,
              priority: prioSel.value,
              note: noteArea.value,
            }),
          }
        );
        onReviewSaved();
        onToast("검토 메모를 DB에 저장했습니다.");
      } catch (err) {
        onToast(`저장 실패: ${err.message}`, true);
      }
    });

    row.append(statusSel, prioSel, saveBtn);
    form.append(row, noteArea);
    revCard.appendChild(form);
    panel.appendChild(revCard);
  }

  return { render };
}
