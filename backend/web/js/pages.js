import { TRIAGE_TAG_LABELS, buildPageMenuGroups, computeEffectivePageStats } from "./format.js";
import { attachHorizontalSplitter } from "./splitter.js";
import { state } from "./state.js";

function shortPagePath(pg, multiOrigin) {
  const pathPart = pg.page_path || "/";
  if (!multiOrigin || !pg.origin) return pathPart;
  try {
    const host = new URL(pg.origin).host;
    return host ? `${host}${pathPart}` : pathPart;
  } catch {
    return `${pg.origin}${pathPart}`;
  }
}

export function initPages({ onOpenRoute, onRenamePage, onExportMenuCsv, onToggleAllSites }) {
  const panel = document.getElementById("tabPages");
  const collapsedGroups = new Set();
  let toolbarHost = null;
  let bodyHost = null;
  let searchInput = null;
  let allSitesChk = null;
  let hideCommonChk = null;
  let onlyApiChk = null;
  let originBadgeHost = null;
  let statSpan = null;
  let editingPageId = "";

  function ensureShell() {
    if (toolbarHost && panel.contains(toolbarHost)) return;
    panel.textContent = "";

    toolbarHost = document.createElement("div");
    toolbarHost.className = "ws-toolbar";

    searchInput = document.createElement("input");
    searchInput.type = "search";
    searchInput.id = "pagesSearchInput";
    searchInput.className = "search-input";
    searchInput.placeholder = "메뉴명, 화면 경로, API 경로 검색 (/ )...";
    searchInput.value = state.pageSearch || "";
    searchInput.addEventListener("input", () => {
      state.pageSearch = searchInput.value;
      renderBodyOnly();
    });

    const allSitesLabel = document.createElement("label");
    allSitesLabel.className = "toggle-label";
    allSitesLabel.title = "체크 해제 시 상단 대상 Origin 기준으로만 화면을 표시합니다";
    allSitesChk = document.createElement("input");
    allSitesChk.type = "checkbox";
    allSitesChk.addEventListener("change", () => {
      if (onToggleAllSites) onToggleAllSites(allSitesChk.checked);
    });
    allSitesLabel.append(allSitesChk, document.createTextNode(" 전체 Origin 통합"));

    const hideCommonLabel = document.createElement("label");
    hideCommonLabel.className = "toggle-label";
    hideCommonLabel.title = "여러 화면에서 공통으로 호출되는 메뉴·푸터 등 공통 API를 숨깁니다";
    hideCommonChk = document.createElement("input");
    hideCommonChk.type = "checkbox";
    hideCommonChk.addEventListener("change", () => {
      state.pageHideCommonApis = hideCommonChk.checked;
      renderBodyOnly();
    });
    hideCommonLabel.append(hideCommonChk, document.createTextNode(" 공통 API 숨김"));

    const onlyApiLabel = document.createElement("label");
    onlyApiLabel.className = "toggle-label";
    onlyApiLabel.title = "API 호출이 1건 이상 기록된 화면만 표시합니다";
    onlyApiChk = document.createElement("input");
    onlyApiChk.type = "checkbox";
    onlyApiChk.addEventListener("change", () => {
      state.pageOnlyWithApis = onlyApiChk.checked;
      renderBodyOnly();
    });
    onlyApiLabel.append(onlyApiChk, document.createTextNode(" API 있는 화면만"));

    originBadgeHost = document.createElement("span");
    statSpan = document.createElement("span");
    statSpan.className = "badge src-STRING";

    const csvBtn = document.createElement("button");
    csvBtn.type = "button";
    csvBtn.className = "btn btn-secondary btn-sm";
    csvBtn.textContent = "메뉴구조도 CSV 내보내기";
    csvBtn.addEventListener("click", () => {
      if (onExportMenuCsv) onExportMenuCsv();
    });

    toolbarHost.append(
      searchInput,
      allSitesLabel,
      hideCommonLabel,
      onlyApiLabel,
      originBadgeHost,
      statSpan,
      csvBtn
    );
    bodyHost = document.createElement("div");
    panel.append(toolbarHost, bodyHost);
  }

  function syncToolbar() {
    if (!toolbarHost) return;
    toolbarHost.classList.toggle("hidden", !state.siteId);
    if (document.activeElement !== searchInput && searchInput.value !== (state.pageSearch || "")) {
      searchInput.value = state.pageSearch || "";
    }
    allSitesChk.checked = Boolean(state.pagesAllSites);
    hideCommonChk.checked = Boolean(state.pageHideCommonApis);
    if (onlyApiChk) onlyApiChk.checked = Boolean(state.pageOnlyWithApis);
    statSpan.textContent = `화면 · 메뉴 ${state.pages.length}개`;

    originBadgeHost.textContent = "";
    if (!state.pagesAllSites) {
      const curSite = (state.sites || []).find((s) => s.id === state.siteId);
      const isApiCallers = state.pages.some((p) => p.scope_mode === "api_callers");
      if (curSite && curSite.origin) {
        const b = document.createElement("span");
        b.className = `badge ${isApiCallers ? "src-CALL" : "src-HTTP"}`;
        b.textContent = isApiCallers ? `${curSite.origin} 호출 화면만` : curSite.origin;
        originBadgeHost.appendChild(b);
      }
    }
  }

  function renderPageRow(
    pg,
    leafName,
    { indented = false, multiOrigin = false, routeCount = null, highRiskCount = null } = {}
  ) {
    const row = document.createElement("div");
    const routeCnt = routeCount != null ? Number(routeCount) : Number(pg.route_count || 0);
    const riskCnt = highRiskCount != null ? Number(highRiskCount) : Number(pg.high_risk_count || 0);
    row.className = [
      "page-row",
      indented ? "indented" : "",
      pg.id === state.selectedPageId ? "selected" : "",
      routeCnt === 0 ? "is-empty-api" : "",
    ]
      .filter(Boolean)
      .join(" ");
    row.addEventListener("click", () => {
      state.selectedPageId = pg.id;
      editingPageId = "";
      renderBodyOnly();
    });

    const head = document.createElement("div");
    head.className = "page-row-head";

    const titleEl = document.createElement("span");
    titleEl.className = "page-title-txt";
    titleEl.textContent = leafName;
    titleEl.title = pg.display_name || pg.page_path || "/";

    const badges = document.createElement("div");
    badges.className = "page-row-badges";

    if (riskCnt > 0) {
      const riskB = document.createElement("span");
      riskB.className = "badge sev-high";
      riskB.textContent = `위험 ${riskCnt}`;
      badges.appendChild(riskB);
    }

    const apiB = document.createElement("span");
    apiB.className = `badge ${routeCnt > 0 ? "src-CALL" : "src-STRING"}`;
    apiB.textContent = `API ${routeCnt}`;
    badges.appendChild(apiB);

    head.append(titleEl, badges);

    const pathEl = document.createElement("div");
    pathEl.className = "page-path-txt";
    pathEl.textContent = shortPagePath(pg, multiOrigin);
    pathEl.title = `${pg.origin || ""}${pg.page_path || ""}`;

    row.append(head, pathEl);
    return row;
  }

  function renderBodyOnly() {
    if (!bodyHost) return;
    const prevListScroll = bodyHost.querySelector(".page-list-card")?.scrollTop ?? 0;
    const rightPane = document.getElementById("rightPane");
    const prevRightScroll = rightPane ? rightPane.scrollTop : 0;
    bodyHost.textContent = "";

    if (!state.siteId) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "대상 Origin을 선택하세요";
      empty.appendChild(h);
      bodyHost.appendChild(empty);
      return;
    }

    const hideCommon = Boolean(state.pageHideCommonApis);
    const q = (state.pageSearch || "").trim().toLowerCase();
    const visiblePages = (state.pages || []).filter((p) => {
      const stats = computeEffectivePageStats(p, { hideCommonApis: hideCommon });
      if (state.pageOnlyWithApis && stats.routeCount <= 0) return false;
      if (!q) return true;
      const hay = [
        p.display_name || "",
        p.page_path || "",
        p.origin || "",
        ...stats.shownRoutes.map((r) => `${r.trigger_label} ${r.method} ${r.path_template}`),
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });

    if (visiblePages.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent =
        state.pages.length === 0
          ? "수집된 화면 · 메뉴 매핑이 아직 없습니다"
          : "조건에 맞는 화면이 없습니다";
      const p = document.createElement("p");
      p.textContent =
        state.pages.length === 0
          ? "Chrome 확장에서 새로고침 후 페이지를 탐색하거나 '재분석'을 실행하면 화면/메뉴 → 버튼 액션 → 호출 API가 자동으로 구조화됩니다."
          : "검색어를 비우거나 'API 있는 화면만' · '공통 API 숨김' 필터를 해제해 보세요.";
      empty.append(h, p);
      bodyHost.appendChild(empty);
      return;
    }

    if (!visiblePages.some((p) => p.id === state.selectedPageId)) {
      state.selectedPageId = visiblePages[0].id;
    }

    const layout = document.createElement("div");
    layout.className = "pages-layout";

    // Left: Grouped Screen/Menu List
    const listCard = document.createElement("div");
    listCard.className = "page-list-card";
    const multiOrigin = new Set(visiblePages.map((p) => p.origin || "")).size > 1;
    const { standalone, groups } = buildPageMenuGroups(visiblePages, { hideCommonApis: hideCommon });

    for (const item of standalone) {
      listCard.appendChild(
        renderPageRow(item.page, item.leafName, {
          indented: false,
          multiOrigin,
          routeCount: item.effectiveRouteCount,
          highRiskCount: item.effectiveHighRiskCount,
        })
      );
    }

    for (const g of groups) {
      const groupWrap = document.createElement("div");
      groupWrap.className = "page-group";
      const isOpen = Boolean(q) || !collapsedGroups.has(g.name);

      const gHead = document.createElement("div");
      gHead.className = "page-group-header";

      const caret = document.createElement("span");
      caret.className = "tree-caret";
      caret.textContent = isOpen ? "▾" : "▸";

      const gName = document.createElement("span");
      gName.className = "page-group-name";
      gName.textContent = g.name;
      gName.title = g.name;

      const gMeta = document.createElement("span");
      gMeta.className = "page-group-meta";
      const cntB = document.createElement("span");
      cntB.className = "badge src-STRING";
      cntB.textContent = `${g.pageCount}`;
      gMeta.appendChild(cntB);
      if (g.totalApis > 0) {
        const apiSumB = document.createElement("span");
        apiSumB.className = "badge src-CALL";
        apiSumB.textContent = `API ${g.totalApis}`;
        gMeta.appendChild(apiSumB);
      }

      gHead.append(caret, gName, gMeta);
      gHead.addEventListener("click", () => {
        if (collapsedGroups.has(g.name)) collapsedGroups.delete(g.name);
        else collapsedGroups.add(g.name);
        renderBodyOnly();
      });
      groupWrap.appendChild(gHead);

      if (isOpen) {
        const itemsWrap = document.createElement("div");
        itemsWrap.className = "page-group-items";
        for (const item of g.items) {
          itemsWrap.appendChild(
            renderPageRow(item.page, item.leafName, {
              indented: true,
              multiOrigin,
              routeCount: item.effectiveRouteCount,
              highRiskCount: item.effectiveHighRiskCount,
            })
          );
        }
        groupWrap.appendChild(itemsWrap);
      }

      listCard.appendChild(groupWrap);
    }

    // Right: Selected Screen Detail -> Trigger -> API Table
    const detailCol = document.createElement("div");
    const activePage = visiblePages.find((p) => p.id === state.selectedPageId) || visiblePages[0];
    if (activePage) {
      const headCard = document.createElement("div");
      headCard.className = "card";
      const head = document.createElement("div");
      head.className = "card-header";

      const headInfo = document.createElement("div");
      headInfo.style.minWidth = "0";
      headInfo.style.flex = "1";

      if (editingPageId === activePage.id) {
        const form = document.createElement("form");
        form.className = "inline-rename-form";
        const inp = document.createElement("input");
        inp.type = "text";
        inp.className = "search-input";
        inp.maxLength = 120;
        inp.value = activePage.custom_menu_name || activePage.display_name || "";
        inp.placeholder = "표시할 메뉴/화면 이름 (비우면 자동 이름 사용)";

        const saveBtn = document.createElement("button");
        saveBtn.type = "submit";
        saveBtn.className = "btn btn-primary btn-sm";
        saveBtn.textContent = "저장";

        const cancelBtn = document.createElement("button");
        cancelBtn.type = "button";
        cancelBtn.className = "btn btn-ghost btn-sm";
        cancelBtn.textContent = "취소";
        cancelBtn.addEventListener("click", () => {
          editingPageId = "";
          renderBodyOnly();
        });

        inp.addEventListener("keydown", (ev) => {
          if (ev.key === "Escape") {
            ev.preventDefault();
            editingPageId = "";
            renderBodyOnly();
          }
        });
        form.addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const nextName = inp.value.trim();
          editingPageId = "";
          if (onRenamePage) await onRenamePage(activePage.id, nextName);
        });
        form.append(inp, saveBtn, cancelBtn);
        headInfo.appendChild(form);
        requestAnimationFrame(() => {
          inp.focus();
          inp.select();
        });
      } else {
        const title = document.createElement("div");
        title.className = "card-title";
        title.textContent = activePage.display_name || activePage.page_path;
        const sub = document.createElement("div");
        sub.className = "page-detail-path";
        sub.textContent = `${activePage.origin}${activePage.page_path}${
          activePage.page_title && activePage.page_title !== activePage.display_name
            ? ` · ${activePage.page_title}`
            : ""
        }`;
        headInfo.append(title, sub);
      }

      head.appendChild(headInfo);
      if (editingPageId !== activePage.id) {
        const headRight = document.createElement("div");
        headRight.style.display = "inline-flex";
        headRight.style.alignItems = "center";
        headRight.style.gap = "6px";

        const visitB = document.createElement("span");
        visitB.className = "badge src-STRING";
        visitB.textContent = `방문 ${activePage.visit_count ?? 0}회`;

        const renameBtn = document.createElement("button");
        renameBtn.type = "button";
        renameBtn.className = "btn btn-ghost btn-sm";
        renameBtn.textContent = "메뉴명 수정";
        renameBtn.addEventListener("click", () => {
          editingPageId = activePage.id;
          renderBodyOnly();
        });
        headRight.append(visitB, renameBtn);
        head.appendChild(headRight);
      }
      headCard.appendChild(head);
      detailCol.appendChild(headCard);

      const { shownRoutes, hiddenCommonCount } = computeEffectivePageStats(activePage, {
        hideCommonApis: hideCommon,
      });

      const apiCard = document.createElement("div");
      apiCard.className = "card";
      apiCard.style.padding = "0";
      const apiHead = document.createElement("div");
      apiHead.className = "card-header";
      apiHead.style.padding = "10px 12px";
      apiHead.style.borderBottom = "1px solid var(--border)";
      apiHead.style.marginBottom = "0";
      const apiTitle = document.createElement("div");
      apiTitle.className = "card-title";
      apiTitle.textContent =
        hiddenCommonCount > 0
          ? `화면 내 액션별 호출 API (${shownRoutes.length}건 · 공통 API ${hiddenCommonCount}건 숨김)`
          : `화면 내 액션별 호출 API (${shownRoutes.length}건)`;
      apiHead.appendChild(apiTitle);
      apiCard.appendChild(apiHead);

      if (shownRoutes.length === 0) {
        const noApi = document.createElement("div");
        noApi.style.padding = "16px";
        noApi.style.color = "var(--text-muted)";
        noApi.textContent =
          hiddenCommonCount > 0
            ? `이 화면의 API ${hiddenCommonCount}건이 모두 공통 API로 숨겨졌습니다. '공통 API 숨김'을 해제하면 모두 볼 수 있습니다.`
            : "이 화면에서 기록된 API 호출이나 HTML 폼이 아직 없습니다.";
        apiCard.appendChild(noApi);
      } else {
        for (const r of shownRoutes) {
          const row = document.createElement("div");
          row.className = "page-api-row";

          const left = document.createElement("div");
          left.style.minWidth = "0";
          left.style.flex = "1";

          const line1 = document.createElement("div");
          line1.className = "route-top";
          const trig = document.createElement("span");
          trig.className = "trigger-badge";
          trig.textContent = r.trigger_label || "페이지 로드";
          const mB = document.createElement("span");
          mB.className = `badge m-${r.method}`;
          mB.textContent = r.method;
          const pTxt = document.createElement("span");
          pTxt.className = "route-path";
          pTxt.textContent = r.path_template;
          pTxt.title = `${r.route_origin}${r.path_template}`;
          line1.append(trig, mB, pTxt);

          const line2 = document.createElement("div");
          line2.className = "page-api-meta";

          const origB = document.createElement("span");
          origB.className = "badge src-STRING";
          origB.textContent = r.route_origin;
          line2.appendChild(origB);

          if (r.last_status != null) {
            const stB = document.createElement("span");
            stB.className = `badge ${r.last_status >= 400 ? "st-4xx" : "st-2xx"}`;
            stB.textContent = String(r.last_status);
            line2.appendChild(stB);
          }

          if (r.shared_page_count > 1) {
            const shB = document.createElement("span");
            shB.className = "badge src-CALL";
            shB.textContent = `공통 API · ${r.shared_page_count}개 화면`;
            line2.appendChild(shB);
          }

          for (const tag of r.auto_tags || []) {
            const tb = document.createElement("span");
            tb.className = `badge tag-${tag}`;
            tb.textContent = TRIAGE_TAG_LABELS[tag] || tag;
            line2.appendChild(tb);
          }

          for (const rel of r.related_params || []) {
            const relBtn = document.createElement("button");
            relBtn.type = "button";
            relBtn.className = "related-param-chip";
            relBtn.textContent = `연관 ${rel.param} → ${rel.method} ${rel.path_template}`;
            relBtn.addEventListener("click", () => {
              if (onOpenRoute) onOpenRoute({ route_id: rel.route_id, site_id: rel.site_id });
            });
            line2.appendChild(relBtn);
          }

          left.append(line1, line2);

          const openBtn = document.createElement("button");
          openBtn.type = "button";
          openBtn.className = "btn btn-ghost btn-sm";
          openBtn.textContent = "상세";
          openBtn.addEventListener("click", () => {
            if (onOpenRoute) onOpenRoute({ route_id: r.route_id, site_id: r.route_site_id });
          });

          row.append(left, openBtn);
          apiCard.appendChild(row);
        }
      }
      detailCol.appendChild(apiCard);
    }

    const splitterEl = document.createElement("div");
    splitterEl.className = "panel-splitter";

    layout.append(listCard, splitterEl, detailCol);
    bodyHost.appendChild(layout);

    attachHorizontalSplitter({
      container: layout,
      splitter: splitterEl,
      cssVar: "--pages-left-width",
      storageKey: "webmap2_pages_left_width",
      defaultWidth: 320,
      minWidth: 220,
      maxWidth: 620,
      reserveRight: 280,
    });
    listCard.scrollTop = prevListScroll;
    if (rightPane && state.activeTab === "pages") {
      rightPane.scrollTop = prevRightScroll;
    }
  }

  function render() {
    ensureShell();
    syncToolbar();
    renderBodyOnly();
  }

  return { render };
}
