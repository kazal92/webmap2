import {
  TRIAGE_TAG_LABELS,
  buildPageActionTree,
  buildPageMenuGroups,
  computeEffectivePageStats,
} from "./format.js";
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

export function initPages({
  onOpenRoute,
  onRenamePage,
  onExportMenuCsv,
  onToggleAllSites,
  onDeletePages,
  onClearSitePages,
  onUpdatePageRouteTrigger,
  onReorganizePageTriggers,
  onDeletePageRoute,
}) {
  const panel = document.getElementById("tabPages");
  const collapsedGroups = new Set();
  const collapsedTriggers = new Set();
  const collapsedActionParents = new Set();
  const collapsedTreeNodes = new Set();
  const selectedPageIds = new Set();
  let lastSiteId = "";
  let selectedTriggerLabel = "";
  let organizingTrigger = "";
  let currentTreeNodeKeys = [];
  let toolbarHost = null;
  let bodyHost = null;
  let btnSplitView = null;
  let btnTreeView = null;
  let btnExpandAll = null;
  let btnCollapseAll = null;
  let searchInput = null;
  let allSitesChk = null;
  let hideCommonChk = null;
  let onlyApiChk = null;
  let originBadgeHost = null;
  let statSpan = null;
  let btnDeleteSelectedPages = null;
  let btnClearPages = null;
  let editingPageId = "";
  let editingLinkId = "";

  function prunePageSelection() {
    if (selectedPageIds.size === 0) return;
    const valid = new Set((state.pages || []).map((p) => p.id).filter(Boolean));
    for (const id of Array.from(selectedPageIds)) {
      if (!valid.has(id)) selectedPageIds.delete(id);
    }
  }

  function ensureShell() {
    if (toolbarHost && panel.contains(toolbarHost)) return;
    panel.textContent = "";

    toolbarHost = document.createElement("div");
    toolbarHost.className = "ws-toolbar";

    const modeGroup = document.createElement("div");
    modeGroup.className = "view-seg-group";
    btnSplitView = document.createElement("button");
    btnSplitView.type = "button";
    btnSplitView.className = "view-seg";
    btnSplitView.textContent = "분할";
    btnSplitView.title = "왼쪽 화면 목록 · 오른쪽 상세 분할 보기";
    btnSplitView.addEventListener("click", () => {
      if ((state.pageViewMode || "split") === "split") return;
      state.pageViewMode = "split";
      syncToolbar();
      renderBodyOnly();
    });
    btnTreeView = document.createElement("button");
    btnTreeView.type = "button";
    btnTreeView.className = "view-seg";
    btnTreeView.textContent = "트리";
    btnTreeView.title = "화면 → 1차 메뉴 → 2차 탭 → API 전체 계층 트리 보기";
    btnTreeView.addEventListener("click", () => {
      if (state.pageViewMode === "tree") return;
      state.pageViewMode = "tree";
      syncToolbar();
      renderBodyOnly();
    });
    modeGroup.append(btnSplitView, btnTreeView);

    btnExpandAll = document.createElement("button");
    btnExpandAll.type = "button";
    btnExpandAll.className = "btn btn-ghost btn-xs";
    btnExpandAll.textContent = "펼침";
    btnExpandAll.title = "모든 화면 · 메뉴 · 하위 탭 노드 펼치기";
    btnExpandAll.addEventListener("click", () => {
      collapsedTreeNodes.clear();
      renderBodyOnly();
    });

    btnCollapseAll = document.createElement("button");
    btnCollapseAll.type = "button";
    btnCollapseAll.className = "btn btn-ghost btn-xs";
    btnCollapseAll.textContent = "접음";
    btnCollapseAll.title = "모든 화면 · 메뉴 · 하위 탭 노드 접기";
    btnCollapseAll.addEventListener("click", () => {
      for (const k of currentTreeNodeKeys) collapsedTreeNodes.add(k);
      renderBodyOnly();
    });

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

    btnDeleteSelectedPages = document.createElement("button");
    btnDeleteSelectedPages.type = "button";
    btnDeleteSelectedPages.className = "btn btn-danger-ghost btn-sm";
    btnDeleteSelectedPages.textContent = "선택 삭제";
    btnDeleteSelectedPages.addEventListener("click", async () => {
      if (!onDeletePages || selectedPageIds.size === 0) return;
      const ids = Array.from(selectedPageIds);
      await onDeletePages(ids, `${ids.length}개 화면`);
    });

    btnClearPages = document.createElement("button");
    btnClearPages.type = "button";
    btnClearPages.className = "btn btn-danger-ghost btn-sm";
    btnClearPages.textContent = "화면맵 비우기";
    btnClearPages.title = "현재 대상 Origin의 화면 · 메뉴 매핑을 모두 삭제합니다";
    btnClearPages.addEventListener("click", async () => {
      if (onClearSitePages) await onClearSitePages();
    });

    toolbarHost.append(
      modeGroup,
      btnExpandAll,
      btnCollapseAll,
      searchInput,
      allSitesLabel,
      hideCommonLabel,
      onlyApiLabel,
      originBadgeHost,
      statSpan,
      csvBtn,
      btnDeleteSelectedPages,
      btnClearPages
    );
    bodyHost = document.createElement("div");
    panel.append(toolbarHost, bodyHost);
  }

  function syncToolbar() {
    if (!toolbarHost) return;
    toolbarHost.classList.toggle("hidden", !state.siteId);
    const isTree = state.pageViewMode === "tree";
    if (btnSplitView) btnSplitView.classList.toggle("active", !isTree);
    if (btnTreeView) btnTreeView.classList.toggle("active", isTree);
    if (btnExpandAll) btnExpandAll.classList.toggle("hidden", !isTree);
    if (btnCollapseAll) btnCollapseAll.classList.toggle("hidden", !isTree);
    if (document.activeElement !== searchInput && searchInput.value !== (state.pageSearch || "")) {
      searchInput.value = state.pageSearch || "";
    }
    allSitesChk.checked = Boolean(state.pagesAllSites);
    hideCommonChk.checked = Boolean(state.pageHideCommonApis);
    if (onlyApiChk) onlyApiChk.checked = Boolean(state.pageOnlyWithApis);
    statSpan.textContent = `화면 · 메뉴 ${state.pages.length}개`;
    if (btnDeleteSelectedPages) {
      btnDeleteSelectedPages.classList.toggle("hidden", selectedPageIds.size === 0);
      btnDeleteSelectedPages.textContent = `선택 삭제 (${selectedPageIds.size})`;
    }
    if (btnClearPages) {
      btnClearPages.classList.toggle("hidden", state.pages.length === 0);
    }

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
    {
      indented = false,
      multiOrigin = false,
      routeCount = null,
      highRiskCount = null,
      showSubActions = false,
      hideCommonApis = false,
    } = {}
  ) {
    const entryWrap = document.createElement("div");
    entryWrap.className = "page-entry";

    const row = document.createElement("div");
    const routeCnt = routeCount != null ? Number(routeCount) : Number(pg.route_count || 0);
    const riskCnt = highRiskCount != null ? Number(highRiskCount) : Number(pg.high_risk_count || 0);
    row.className = [
      "page-row",
      indented ? "indented" : "",
      pg.id === state.selectedPageId && !selectedTriggerLabel ? "selected" : "",
      pg.id === state.selectedPageId && selectedTriggerLabel ? "has-active-child" : "",
      routeCnt === 0 ? "is-empty-api" : "",
    ]
      .filter(Boolean)
      .join(" ");
    row.addEventListener("click", () => {
      state.selectedPageId = pg.id;
      selectedTriggerLabel = "";
      editingPageId = "";
      editingLinkId = "";
      renderBodyOnly();
    });

    const head = document.createElement("div");
    head.className = "page-row-head";

    const selChk = document.createElement("input");
    selChk.type = "checkbox";
    selChk.style.flexShrink = "0";
    selChk.checked = selectedPageIds.has(pg.id);
    selChk.title = "삭제할 화면 선택";
    selChk.addEventListener("click", (ev) => ev.stopPropagation());
    selChk.addEventListener("change", () => {
      if (selChk.checked) selectedPageIds.add(pg.id);
      else selectedPageIds.delete(pg.id);
      syncToolbar();
    });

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

    head.append(selChk, titleEl, badges);

    const pathEl = document.createElement("div");
    pathEl.className = "page-path-txt";
    pathEl.textContent = shortPagePath(pg, multiOrigin);
    pathEl.title = `${pg.origin || ""}${pg.page_path || ""}`;

    row.append(head, pathEl);
    entryWrap.appendChild(row);

    if (showSubActions) {
      const stats = computeEffectivePageStats(pg, { hideCommonApis });
      const actionTree = buildPageActionTree(stats.shownRoutes);
      if (actionTree.length >= 2 || actionTree.some((n) => n.children.length > 0)) {
        const subWrap = document.createElement("div");
        subWrap.className = indented ? "page-sub-actions indented" : "page-sub-actions";

        const allRow = document.createElement("button");
        allRow.type = "button";
        allRow.className = `page-sub-action-row${pg.id === state.selectedPageId && !selectedTriggerLabel ? " active" : ""}`;
        const allLbl = document.createElement("span");
        allLbl.className = "page-sub-action-label";
        allLbl.textContent = "전체 액션 보기";
        const allCnt = document.createElement("span");
        allCnt.className = "badge src-STRING";
        allCnt.textContent = String(stats.shownRoutes.length);
        allRow.append(allLbl, allCnt);
        allRow.addEventListener("click", () => {
          state.selectedPageId = pg.id;
          selectedTriggerLabel = "";
          editingPageId = "";
          editingLinkId = "";
          organizingTrigger = "";
          renderBodyOnly();
        });
        subWrap.appendChild(allRow);

        for (const node of actionTree) {
          const hasChildren = node.children.length > 0;
          const parentCollapseKey = `${pg.id}|${node.key}`;
          const isParentExpanded = !collapsedActionParents.has(parentCollapseKey);
          const isParentActive =
            pg.id === state.selectedPageId && selectedTriggerLabel === node.key;
          const hasActiveChild =
            pg.id === state.selectedPageId &&
            node.children.some((c) => c.fullLabel === selectedTriggerLabel);

          const parentWrap = document.createElement("div");
          parentWrap.className = "page-sub-action-parent-wrap";

          const actRow = document.createElement("div");
          actRow.className = [
            "page-sub-action-row",
            hasChildren ? "is-parent" : "",
            isParentActive ? "active" : "",
            hasActiveChild ? "has-active-child" : "",
          ]
            .filter(Boolean)
            .join(" ");

          if (hasChildren) {
            const caretBtn = document.createElement("button");
            caretBtn.type = "button";
            caretBtn.className = "page-sub-action-caret";
            caretBtn.textContent = isParentExpanded ? "▾" : "▸";
            caretBtn.title = isParentExpanded ? "하위 탭 접기" : "하위 탭 펼치기";
            caretBtn.addEventListener("click", (ev) => {
              ev.stopPropagation();
              if (collapsedActionParents.has(parentCollapseKey)) {
                collapsedActionParents.delete(parentCollapseKey);
              } else {
                collapsedActionParents.add(parentCollapseKey);
              }
              renderBodyOnly();
            });
            actRow.appendChild(caretBtn);
          }

          const actLbl = document.createElement("span");
          actLbl.className = "page-sub-action-label";
          actLbl.textContent = node.label;
          actLbl.title = node.label;

          const actBadges = document.createElement("span");
          actBadges.className = "page-row-badges";
          if (node.highRiskCount > 0) {
            const rb = document.createElement("span");
            rb.className = "badge sev-high";
            rb.textContent = `위험 ${node.highRiskCount}`;
            actBadges.appendChild(rb);
          }
          const cb = document.createElement("span");
          cb.className = "badge src-STRING";
          cb.textContent = String(node.routeCount);
          actBadges.appendChild(cb);

          actRow.append(actLbl, actBadges);
          actRow.addEventListener("click", () => {
            state.selectedPageId = pg.id;
            selectedTriggerLabel = node.key;
            editingPageId = "";
            editingLinkId = "";
            organizingTrigger = "";
            renderBodyOnly();
          });
          parentWrap.appendChild(actRow);

          if (hasChildren && isParentExpanded) {
            const childList = document.createElement("div");
            childList.className = "page-sub-action-children";
            for (const ch of node.children) {
              const isChildActive =
                pg.id === state.selectedPageId && selectedTriggerLabel === ch.fullLabel;
              const childRow = document.createElement("button");
              childRow.type = "button";
              childRow.className = `page-sub-action-row is-child${isChildActive ? " active" : ""}`;
              const childLbl = document.createElement("span");
              childLbl.className = "page-sub-action-label";
              childLbl.textContent = ch.label;
              childLbl.title = ch.fullLabel;
              const childBadges = document.createElement("span");
              childBadges.className = "page-row-badges";
              if (ch.highRiskCount > 0) {
                const crb = document.createElement("span");
                crb.className = "badge sev-high";
                crb.textContent = `위험 ${ch.highRiskCount}`;
                childBadges.appendChild(crb);
              }
              const ccb = document.createElement("span");
              ccb.className = "badge src-STRING";
              ccb.textContent = String(ch.routes.length);
              childBadges.appendChild(ccb);
              childRow.append(childLbl, childBadges);
              childRow.addEventListener("click", () => {
                state.selectedPageId = pg.id;
                selectedTriggerLabel = ch.fullLabel;
                editingPageId = "";
                editingLinkId = "";
                organizingTrigger = "";
                renderBodyOnly();
              });
              childList.appendChild(childRow);
            }
            parentWrap.appendChild(childList);
          }

          subWrap.appendChild(parentWrap);
        }
        entryWrap.appendChild(subWrap);
      }
    }

    return entryWrap;
  }

  function renderTreeView(visiblePages, { hideCommon, multiOrigin, isSearching }) {
    currentTreeNodeKeys = [];
    const card = document.createElement("div");
    card.className = "card pages-tree-card";

    const renderApiLeafRow = (r, activePage) => {
      const row = document.createElement("div");
      row.className = "pages-tree-api-row";

      const left = document.createElement("div");
      left.className = "pages-tree-api-main";

      const mB = document.createElement("span");
      mB.className = `badge m-${r.method}`;
      mB.textContent = r.method;

      const pTxt = document.createElement("span");
      pTxt.className = "route-path";
      pTxt.textContent = r.path_template;
      pTxt.title = `${r.route_origin}${r.path_template}`;
      left.append(mB, pTxt);

      if (r.route_origin && (multiOrigin || r.route_origin !== activePage.origin)) {
        const origB = document.createElement("span");
        origB.className = "badge src-STRING";
        origB.textContent = r.route_origin;
        left.appendChild(origB);
      }

      if (r.last_status != null) {
        const stB = document.createElement("span");
        stB.className = `badge ${r.last_status >= 400 ? "st-4xx" : "st-2xx"}`;
        stB.textContent = String(r.last_status);
        left.appendChild(stB);
      }

      if (r.shared_page_count > 1) {
        const shB = document.createElement("span");
        shB.className = "badge src-CALL";
        shB.textContent = `공통 · ${r.shared_page_count}화면`;
        left.appendChild(shB);
      } else if (Number(r.shared_trigger_count || 1) >= 3) {
        const trB = document.createElement("span");
        trB.className = "badge src-CALL";
        trB.textContent = `공통 · ${r.shared_trigger_count}액션`;
        left.appendChild(trB);
      }

      for (const tag of r.auto_tags || []) {
        const tb = document.createElement("span");
        tb.className = `badge tag-${tag}`;
        tb.textContent = TRIAGE_TAG_LABELS[tag] || tag;
        left.appendChild(tb);
      }

      const actions = document.createElement("div");
      actions.className = "pages-tree-row-actions";

      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "btn btn-ghost btn-xs";
      openBtn.textContent = "상세";
      openBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (onOpenRoute) onOpenRoute({ route_id: r.route_id, site_id: r.route_site_id });
      });
      actions.appendChild(openBtn);

      if (onDeletePageRoute) {
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn btn-danger-ghost btn-xs";
        delBtn.textContent = "×";
        delBtn.title = "이 화면에서 연결된 API 제거";
        delBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          onDeletePageRoute(r.id, r.path_template);
        });
        actions.appendChild(delBtn);
      }

      row.append(left, actions);
      row.addEventListener("click", () => {
        if (onOpenRoute) onOpenRoute({ route_id: r.route_id, site_id: r.route_site_id });
      });
      return row;
    };

    const renderPageTreeNode = (pg, leafName, { routeCount, highRiskCount }) => {
      const stats = computeEffectivePageStats(pg, { hideCommonApis: hideCommon });
      const actionTree = buildPageActionTree(stats.shownRoutes);
      const pageKey = `page:${pg.id}`;
      currentTreeNodeKeys.push(pageKey);
      const isPageOpen = isSearching || !collapsedTreeNodes.has(pageKey);

      const nodeWrap = document.createElement("div");
      nodeWrap.className = "pages-tree-node";

      const head = document.createElement("div");
      head.className = "pages-tree-head is-page";

      const caret = document.createElement("span");
      caret.className = "tree-caret";
      caret.textContent = isPageOpen ? "▾" : "▸";

      const selChk = document.createElement("input");
      selChk.type = "checkbox";
      selChk.style.flexShrink = "0";
      selChk.checked = selectedPageIds.has(pg.id);
      selChk.title = "삭제할 화면 선택";
      selChk.addEventListener("click", (ev) => ev.stopPropagation());
      selChk.addEventListener("change", () => {
        if (selChk.checked) selectedPageIds.add(pg.id);
        else selectedPageIds.delete(pg.id);
        syncToolbar();
      });

      const titleEl = document.createElement("span");
      titleEl.className = "pages-tree-title";
      titleEl.textContent = leafName;
      titleEl.title = pg.display_name || pg.page_path || "/";

      const pathEl = document.createElement("span");
      pathEl.className = "pages-tree-path";
      pathEl.textContent = shortPagePath(pg, multiOrigin);
      pathEl.title = `${pg.origin || ""}${pg.page_path || ""}`;

      const meta = document.createElement("div");
      meta.className = "pages-tree-meta";
      if (highRiskCount > 0) {
        const rb = document.createElement("span");
        rb.className = "badge sev-high";
        rb.textContent = `위험 ${highRiskCount}`;
        meta.appendChild(rb);
      }
      const apiB = document.createElement("span");
      apiB.className = `badge ${routeCount > 0 ? "src-CALL" : "src-STRING"}`;
      apiB.textContent = `API ${routeCount}`;
      meta.appendChild(apiB);
      if (stats.hiddenCommonCount > 0) {
        const hidB = document.createElement("span");
        hidB.className = "badge src-STRING";
        hidB.textContent = `공통 ${stats.hiddenCommonCount} 숨김`;
        meta.appendChild(hidB);
      }

      head.append(caret, selChk, titleEl, pathEl, meta);
      head.addEventListener("click", () => {
        if (collapsedTreeNodes.has(pageKey)) collapsedTreeNodes.delete(pageKey);
        else collapsedTreeNodes.add(pageKey);
        renderBodyOnly();
      });
      nodeWrap.appendChild(head);

      if (isPageOpen) {
        const childrenBox = document.createElement("div");
        childrenBox.className = "pages-tree-children";

        if (actionTree.length === 0) {
          const emptyRow = document.createElement("div");
          emptyRow.className = "pages-tree-empty-row";
          emptyRow.textContent =
            stats.hiddenCommonCount > 0
              ? `공통 API ${stats.hiddenCommonCount}건이 숨겨져 있습니다.`
              : "기록된 API 호출이 없습니다.";
          childrenBox.appendChild(emptyRow);
        } else {
          for (const act of actionTree) {
            const actKey = `action:${pg.id}|${act.key}`;
            currentTreeNodeKeys.push(actKey);
            const isActOpen = isSearching || !collapsedTreeNodes.has(actKey);

            const actWrap = document.createElement("div");
            actWrap.className = "pages-tree-node";

            const actHead = document.createElement("div");
            actHead.className = "pages-tree-head is-action";

            const actCaret = document.createElement("span");
            actCaret.className = "tree-caret";
            actCaret.textContent = isActOpen ? "▾" : "▸";

            const actTitle = document.createElement("span");
            actTitle.className = "trigger-badge";
            actTitle.textContent = act.label;

            const actMeta = document.createElement("div");
            actMeta.className = "pages-tree-meta";
            if (act.highRiskCount > 0) {
              const rb = document.createElement("span");
              rb.className = "badge sev-high";
              rb.textContent = `위험 ${act.highRiskCount}`;
              actMeta.appendChild(rb);
            }
            const cntB = document.createElement("span");
            cntB.className = "badge src-STRING";
            cntB.textContent = `${act.routeCount}건`;
            actMeta.appendChild(cntB);

            actHead.append(actCaret, actTitle, actMeta);
            actHead.addEventListener("click", () => {
              if (collapsedTreeNodes.has(actKey)) collapsedTreeNodes.delete(actKey);
              else collapsedTreeNodes.add(actKey);
              renderBodyOnly();
            });
            actWrap.appendChild(actHead);

            if (isActOpen) {
              const actBody = document.createElement("div");
              actBody.className = "pages-tree-children";

              for (const r of act.directRoutes) {
                actBody.appendChild(renderApiLeafRow(r, pg));
              }

              for (const ch of act.children) {
                const chKey = `child:${pg.id}|${ch.fullLabel}`;
                currentTreeNodeKeys.push(chKey);
                const isChOpen = isSearching || !collapsedTreeNodes.has(chKey);

                const chWrap = document.createElement("div");
                chWrap.className = "pages-tree-node";

                const chHead = document.createElement("div");
                chHead.className = "pages-tree-head is-child";

                const chCaret = document.createElement("span");
                chCaret.className = "tree-caret";
                chCaret.textContent = isChOpen ? "▾" : "▸";

                const chTitle = document.createElement("span");
                chTitle.className = "pages-tree-child-label";
                chTitle.textContent = ch.label;
                chTitle.title = ch.fullLabel;

                const chMeta = document.createElement("div");
                chMeta.className = "pages-tree-meta";
                if (ch.highRiskCount > 0) {
                  const crb = document.createElement("span");
                  crb.className = "badge sev-high";
                  crb.textContent = `위험 ${ch.highRiskCount}`;
                  chMeta.appendChild(crb);
                }
                const cCnt = document.createElement("span");
                cCnt.className = "badge src-STRING";
                cCnt.textContent = `${ch.routes.length}건`;
                chMeta.appendChild(cCnt);

                chHead.append(chCaret, chTitle, chMeta);
                chHead.addEventListener("click", () => {
                  if (collapsedTreeNodes.has(chKey)) collapsedTreeNodes.delete(chKey);
                  else collapsedTreeNodes.add(chKey);
                  renderBodyOnly();
                });
                chWrap.appendChild(chHead);

                if (isChOpen) {
                  const chBody = document.createElement("div");
                  chBody.className = "pages-tree-children";
                  for (const r of ch.routes) {
                    chBody.appendChild(renderApiLeafRow(r, pg));
                  }
                  chWrap.appendChild(chBody);
                }

                actBody.appendChild(chWrap);
              }

              actWrap.appendChild(actBody);
            }

            childrenBox.appendChild(actWrap);
          }
        }

        nodeWrap.appendChild(childrenBox);
      }

      return nodeWrap;
    };

    const { standalone, groups } = buildPageMenuGroups(visiblePages, { hideCommonApis: hideCommon });
    for (const item of standalone) {
      card.appendChild(
        renderPageTreeNode(item.page, item.leafName, {
          routeCount: item.effectiveRouteCount,
          highRiskCount: item.effectiveHighRiskCount,
        })
      );
    }

    for (const g of groups) {
      const grpKey = `group:${g.name}`;
      currentTreeNodeKeys.push(grpKey);
      const isGrpOpen = isSearching || !collapsedTreeNodes.has(grpKey);

      const grpWrap = document.createElement("div");
      grpWrap.className = "pages-tree-node";

      const grpHead = document.createElement("div");
      grpHead.className = "pages-tree-head is-group";

      const caret = document.createElement("span");
      caret.className = "tree-caret";
      caret.textContent = isGrpOpen ? "▾" : "▸";

      const gName = document.createElement("span");
      gName.className = "pages-tree-title";
      gName.textContent = g.name;

      const gMeta = document.createElement("div");
      gMeta.className = "pages-tree-meta";
      const cntB = document.createElement("span");
      cntB.className = "badge src-STRING";
      cntB.textContent = `${g.pageCount}화면`;
      gMeta.appendChild(cntB);
      if (g.totalApis > 0) {
        const apiSumB = document.createElement("span");
        apiSumB.className = "badge src-CALL";
        apiSumB.textContent = `API ${g.totalApis}`;
        gMeta.appendChild(apiSumB);
      }

      grpHead.append(caret, gName, gMeta);
      grpHead.addEventListener("click", () => {
        if (collapsedTreeNodes.has(grpKey)) collapsedTreeNodes.delete(grpKey);
        else collapsedTreeNodes.add(grpKey);
        renderBodyOnly();
      });
      grpWrap.appendChild(grpHead);

      if (isGrpOpen) {
        const grpBody = document.createElement("div");
        grpBody.className = "pages-tree-children";
        for (const item of g.items) {
          grpBody.appendChild(
            renderPageTreeNode(item.page, item.leafName, {
              routeCount: item.effectiveRouteCount,
              highRiskCount: item.effectiveHighRiskCount,
            })
          );
        }
        grpWrap.appendChild(grpBody);
      }

      card.appendChild(grpWrap);
    }

    return card;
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

    const multiOrigin = new Set(visiblePages.map((p) => p.origin || "")).size > 1;
    if (state.pageViewMode === "tree") {
      bodyHost.appendChild(
        renderTreeView(visiblePages, {
          hideCommon,
          multiOrigin,
          isSearching: Boolean(q),
        })
      );
      if (rightPane && state.activeTab === "pages") {
        rightPane.scrollTop = prevRightScroll;
      }
      return;
    }

    const layout = document.createElement("div");
    layout.className = "pages-layout";

    // Left: Grouped Screen/Menu List
    const listCard = document.createElement("div");
    listCard.className = "page-list-card";
    const { standalone, groups } = buildPageMenuGroups(visiblePages, { hideCommonApis: hideCommon });

    const expandSubAll = visiblePages.length <= 2;
    for (const item of standalone) {
      listCard.appendChild(
        renderPageRow(item.page, item.leafName, {
          indented: false,
          multiOrigin,
          routeCount: item.effectiveRouteCount,
          highRiskCount: item.effectiveHighRiskCount,
          showSubActions: expandSubAll || item.page.id === state.selectedPageId,
          hideCommonApis: hideCommon,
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
              showSubActions: expandSubAll || item.page.id === state.selectedPageId,
              hideCommonApis: hideCommon,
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
        if (onDeletePages) {
          const delPageBtn = document.createElement("button");
          delPageBtn.type = "button";
          delPageBtn.className = "btn btn-danger-ghost btn-sm";
          delPageBtn.textContent = "화면 삭제";
          delPageBtn.addEventListener("click", () => {
            onDeletePages([activePage.id], activePage.display_name || activePage.page_path);
          });
          headRight.appendChild(delPageBtn);
        }
        head.appendChild(headRight);
      }
      headCard.appendChild(head);
      detailCol.appendChild(headCard);

      const { shownRoutes, hiddenCommonCount } = computeEffectivePageStats(activePage, {
        hideCommonApis: hideCommon,
      });
      const actionTree = buildPageActionTree(shownRoutes);
      const allParentLabels = actionTree.map((n) => n.label);
      let selectedParentNode = null;
      let selectedChildNode = null;
      if (selectedTriggerLabel) {
        selectedParentNode = actionTree.find((n) => n.key === selectedTriggerLabel) || null;
        if (!selectedParentNode) {
          for (const n of actionTree) {
            const ch = n.children.find((c) => c.fullLabel === selectedTriggerLabel);
            if (ch) {
              selectedParentNode = n;
              selectedChildNode = ch;
              break;
            }
          }
        }
        if (!selectedParentNode && !selectedChildNode) {
          selectedTriggerLabel = "";
        }
      }
      const isDirectOnlySelected =
        Boolean(selectedParentNode && !selectedChildNode && selectedTriggerLabel === `${selectedParentNode.key}::__direct__`);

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
      const baseTitle = selectedChildNode
        ? `${selectedChildNode.parentLabel} › ${selectedChildNode.label} (${selectedChildNode.routes.length}건)`
        : selectedParentNode
          ? `${selectedParentNode.label} (${selectedParentNode.routeCount}건)`
          : `화면 내 액션별 호출 API (${shownRoutes.length}건)`;
      apiTitle.textContent =
        hiddenCommonCount > 0
          ? `${baseTitle} · 공통 API ${hiddenCommonCount}건 숨김`
          : baseTitle;
      apiHead.appendChild(apiTitle);
      apiCard.appendChild(apiHead);

      if (actionTree.length >= 2 || actionTree.some((n) => n.children.length > 0)) {
        const chipBar = document.createElement("div");
        chipBar.className = "page-trigger-chips";
        const allChip = document.createElement("button");
        allChip.type = "button";
        allChip.className = `chip${!selectedTriggerLabel ? " active" : ""}`;
        allChip.textContent = `전체 (${shownRoutes.length})`;
        allChip.addEventListener("click", () => {
          selectedTriggerLabel = "";
          organizingTrigger = "";
          renderBodyOnly();
        });
        chipBar.appendChild(allChip);

        for (const node of actionTree) {
          const isNodeActive =
            selectedParentNode && selectedParentNode.key === node.key;
          const ch = document.createElement("button");
          ch.type = "button";
          ch.className = `chip${isNodeActive ? " active" : ""}`;
          ch.textContent = `${node.label} (${node.routeCount})`;
          ch.addEventListener("click", () => {
            selectedTriggerLabel =
              selectedTriggerLabel === node.key && !selectedChildNode ? "" : node.key;
            organizingTrigger = "";
            renderBodyOnly();
          });
          chipBar.appendChild(ch);
        }
        apiCard.appendChild(chipBar);

        if (selectedParentNode && selectedParentNode.children.length > 0) {
          const subChipBar = document.createElement("div");
          subChipBar.className = "page-trigger-chips sub-tier";
          const subAll = document.createElement("button");
          subAll.type = "button";
          subAll.className = `chip${!selectedChildNode && !isDirectOnlySelected ? " active" : ""}`;
          subAll.textContent = `${selectedParentNode.label} 전체 (${selectedParentNode.routeCount})`;
          subAll.addEventListener("click", () => {
            selectedTriggerLabel = selectedParentNode.key;
            organizingTrigger = "";
            renderBodyOnly();
          });
          subChipBar.appendChild(subAll);

          for (const ch of selectedParentNode.children) {
            const subChip = document.createElement("button");
            subChip.type = "button";
            subChip.className = `chip${selectedChildNode && selectedChildNode.fullLabel === ch.fullLabel ? " active" : ""}`;
            subChip.textContent = `${ch.label} (${ch.routes.length})`;
            subChip.addEventListener("click", () => {
              selectedTriggerLabel =
                selectedChildNode && selectedChildNode.fullLabel === ch.fullLabel
                  ? selectedParentNode.key
                  : ch.fullLabel;
              organizingTrigger = "";
              renderBodyOnly();
            });
            subChipBar.appendChild(subChip);
          }
          apiCard.appendChild(subChipBar);
        }
      }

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
        const displayedSections = [];
        if (selectedChildNode) {
          displayedSections.push({
            key: selectedChildNode.fullLabel,
            displayLabel: `${selectedChildNode.parentLabel} › ${selectedChildNode.label}`,
            rawTrigger: selectedChildNode.fullLabel,
            parentLabel: selectedChildNode.parentLabel,
            isChild: true,
            routes: selectedChildNode.routes,
            highRiskCount: selectedChildNode.highRiskCount,
          });
        } else {
          const nodesToShow = selectedParentNode ? [selectedParentNode] : actionTree;
          for (const node of nodesToShow) {
            if (node.directRoutes.length > 0) {
              displayedSections.push({
                key: node.key,
                displayLabel: node.label,
                rawTrigger: node.key,
                parentLabel: "",
                isChild: false,
                routes: node.directRoutes,
                highRiskCount: node.directRoutes.filter(
                  (r) =>
                    Number(r?.triage_score || 0) >= 25 ||
                    ["high", "critical"].includes(String(r?.review_priority || "").toLowerCase())
                ).length,
              });
            }
            for (const ch of node.children) {
              displayedSections.push({
                key: ch.fullLabel,
                displayLabel: `${node.label} › ${ch.label}`,
                rawTrigger: ch.fullLabel,
                parentLabel: node.label,
                isChild: true,
                routes: ch.routes,
                highRiskCount: ch.highRiskCount,
              });
            }
          }
        }

        for (const grp of displayedSections) {
          const groupBox = document.createElement("div");
          groupBox.className = `page-trigger-group${grp.isChild ? " is-child" : ""}`;
          const colKey = `${activePage.id}|${grp.key}`;
          const isOpen =
            Boolean(selectedChildNode) ||
            organizingTrigger === grp.rawTrigger ||
            !collapsedTriggers.has(colKey);

          const gHead = document.createElement("div");
          gHead.className = "page-trigger-group-head";
          const gCaret = document.createElement("span");
          gCaret.className = "tree-caret";
          gCaret.textContent = isOpen ? "▾" : "▸";
          const gTitle = document.createElement("span");
          gTitle.className = "trigger-badge";
          gTitle.textContent = grp.displayLabel;
          const gCount = document.createElement("span");
          gCount.className = "badge src-STRING";
          gCount.textContent = `${grp.routes.length}건`;
          gHead.append(gCaret, gTitle, gCount);
          if (grp.highRiskCount > 0) {
            const gRisk = document.createElement("span");
            gRisk.className = "badge sev-high";
            gRisk.textContent = `위험 ${grp.highRiskCount}`;
            gHead.appendChild(gRisk);
          }

          if (onReorganizePageTriggers) {
            const headSpacer = document.createElement("span");
            headSpacer.style.flex = "1";
            const orgBtn = document.createElement("button");
            orgBtn.type = "button";
            orgBtn.className = "btn btn-ghost btn-xs";
            orgBtn.textContent = "정리";
            orgBtn.title = "상위 메뉴 아래로 이동하거나 그룹 이름 일괄 변경";
            orgBtn.addEventListener("click", (ev) => {
              ev.stopPropagation();
              organizingTrigger = organizingTrigger === grp.rawTrigger ? "" : grp.rawTrigger;
              renderBodyOnly();
            });
            gHead.append(headSpacer, orgBtn);
          }

          gHead.addEventListener("click", () => {
            if (selectedChildNode) return;
            if (collapsedTriggers.has(colKey)) collapsedTriggers.delete(colKey);
            else collapsedTriggers.add(colKey);
            renderBodyOnly();
          });
          groupBox.appendChild(gHead);

          if (onReorganizePageTriggers && organizingTrigger === grp.rawTrigger) {
            const orgBar = document.createElement("form");
            orgBar.className = "page-trigger-org-bar";

            const parentSel = document.createElement("select");
            parentSel.className = "select select-sm";
            const rootOpt = document.createElement("option");
            rootOpt.value = "";
            rootOpt.textContent = "(최상위로 이동 / 해제)";
            parentSel.appendChild(rootOpt);
            for (const pLbl of allParentLabels) {
              if (pLbl === grp.rawTrigger || pLbl === "페이지 로드") continue;
              const opt = document.createElement("option");
              opt.value = pLbl;
              opt.textContent = `상위: ${pLbl}`;
              if (grp.parentLabel && grp.parentLabel === pLbl) opt.selected = true;
              parentSel.appendChild(opt);
            }

            const renameInp = document.createElement("input");
            renameInp.type = "text";
            renameInp.className = "search-input";
            renameInp.maxLength = 80;
            renameInp.value = grp.rawTrigger;
            renameInp.placeholder = "예: Brand Performance > 캠페인";

            const applyMoveBtn = document.createElement("button");
            applyMoveBtn.type = "button";
            applyMoveBtn.className = "btn btn-secondary btn-xs";
            applyMoveBtn.textContent = "상위 이동";
            applyMoveBtn.addEventListener("click", async () => {
              const targetParent = parentSel.value;
              organizingTrigger = "";
              await onReorganizePageTriggers(activePage.id, {
                source_triggers: [grp.rawTrigger],
                target_parent: targetParent,
              });
            });

            const applyRenameBtn = document.createElement("button");
            applyRenameBtn.type = "submit";
            applyRenameBtn.className = "btn btn-primary btn-xs";
            applyRenameBtn.textContent = "이름 변경";

            const cancelOrgBtn = document.createElement("button");
            cancelOrgBtn.type = "button";
            cancelOrgBtn.className = "btn btn-ghost btn-xs";
            cancelOrgBtn.textContent = "취소";
            cancelOrgBtn.addEventListener("click", () => {
              organizingTrigger = "";
              renderBodyOnly();
            });

            orgBar.addEventListener("submit", async (ev) => {
              ev.preventDefault();
              const nextName = renameInp.value.trim();
              organizingTrigger = "";
              if (nextName && nextName !== grp.rawTrigger) {
                await onReorganizePageTriggers(activePage.id, {
                  source_triggers: [grp.rawTrigger],
                  rename_to: nextName,
                });
              } else {
                renderBodyOnly();
              }
            });

            orgBar.append(parentSel, applyMoveBtn, renameInp, applyRenameBtn, cancelOrgBtn);
            groupBox.appendChild(orgBar);
          }

          if (isOpen) {
            for (const r of grp.routes) {
              const row = document.createElement("div");
              row.className = "page-api-row";

              const left = document.createElement("div");
              left.style.minWidth = "0";
              left.style.flex = "1";

              const line1 = document.createElement("div");
              line1.className = "route-top";
              if (editingLinkId === r.id) {
                const trigForm = document.createElement("form");
                trigForm.className = "inline-rename-form";
                trigForm.style.display = "inline-flex";
                trigForm.style.gap = "4px";
                trigForm.style.alignItems = "center";

                const trigInp = document.createElement("input");
                trigInp.type = "text";
                trigInp.className = "search-input";
                trigInp.style.width = "160px";
                trigInp.style.padding = "2px 6px";
                trigInp.style.fontSize = "11px";
                trigInp.maxLength = 80;
                trigInp.value = r.trigger_label || "페이지 로드";

                const trigSave = document.createElement("button");
                trigSave.type = "submit";
                trigSave.className = "btn btn-primary btn-xs";
                trigSave.textContent = "저장";

                const trigCancel = document.createElement("button");
                trigCancel.type = "button";
                trigCancel.className = "btn btn-ghost btn-xs";
                trigCancel.textContent = "취소";
                trigCancel.addEventListener("click", () => {
                  editingLinkId = "";
                  renderBodyOnly();
                });

                trigInp.addEventListener("keydown", (ev) => {
                  if (ev.key === "Escape") {
                    ev.preventDefault();
                    editingLinkId = "";
                    renderBodyOnly();
                  }
                });
                trigForm.addEventListener("submit", async (ev) => {
                  ev.preventDefault();
                  const nextLbl = trigInp.value.trim();
                  editingLinkId = "";
                  if (onUpdatePageRouteTrigger) await onUpdatePageRouteTrigger(r.id, nextLbl);
                });
                trigForm.append(trigInp, trigSave, trigCancel);
                line1.appendChild(trigForm);
                requestAnimationFrame(() => {
                  trigInp.focus();
                  trigInp.select();
                });
              }
              const mB = document.createElement("span");
              mB.className = `badge m-${r.method}`;
              mB.textContent = r.method;
              const pTxt = document.createElement("span");
              pTxt.className = "route-path";
              pTxt.textContent = r.path_template;
              pTxt.title = `${r.route_origin}${r.path_template}`;
              line1.append(mB, pTxt);

              const line2 = document.createElement("div");
              line2.className = "page-api-meta";

              if (r.route_origin && (multiOrigin || r.route_origin !== activePage.origin)) {
                const origB = document.createElement("span");
                origB.className = "badge src-STRING";
                origB.textContent = r.route_origin;
                line2.appendChild(origB);
              }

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
              } else if (Number(r.shared_trigger_count || 1) >= 3) {
                const trB = document.createElement("span");
                trB.className = "badge src-CALL";
                trB.textContent = `공통 · ${r.shared_trigger_count}개 액션`;
                trB.title = "같은 화면의 여러 메뉴/액션에서 공통 호출되는 API";
                line2.appendChild(trB);
              }

              for (const tag of r.auto_tags || []) {
                const tb = document.createElement("span");
                tb.className = `badge tag-${tag}`;
                tb.textContent = TRIAGE_TAG_LABELS[tag] || tag;
                line2.appendChild(tb);
              }

              left.appendChild(line1);
              if (line2.childNodes.length > 0) {
                left.appendChild(line2);
              }

              const rowActions = document.createElement("div");
              rowActions.style.display = "inline-flex";
              rowActions.style.alignItems = "center";
              rowActions.style.gap = "4px";
              rowActions.style.flexShrink = "0";

              if (onUpdatePageRouteTrigger && editingLinkId !== r.id) {
                const editTrigBtn = document.createElement("button");
                editTrigBtn.type = "button";
                editTrigBtn.className = "btn btn-ghost btn-xs";
                editTrigBtn.textContent = "수정";
                editTrigBtn.title = "액션 라벨 수정";
                editTrigBtn.addEventListener("click", () => {
                  editingLinkId = r.id;
                  renderBodyOnly();
                });
                rowActions.appendChild(editTrigBtn);
              }

              const openBtn = document.createElement("button");
              openBtn.type = "button";
              openBtn.className = "btn btn-ghost btn-sm";
              openBtn.textContent = "상세";
              openBtn.addEventListener("click", () => {
                if (onOpenRoute) onOpenRoute({ route_id: r.route_id, site_id: r.route_site_id });
              });
              rowActions.appendChild(openBtn);

              if (onDeletePageRoute) {
                const delLinkBtn = document.createElement("button");
                delLinkBtn.type = "button";
                delLinkBtn.className = "btn btn-danger-ghost btn-xs";
                delLinkBtn.textContent = "×";
                delLinkBtn.title = "이 화면에서 잘못 연결된 API 항목 제거";
                delLinkBtn.addEventListener("click", () => {
                  onDeletePageRoute(r.id, r.path_template);
                });
                rowActions.appendChild(delLinkBtn);
              }

              row.append(left, rowActions);
              groupBox.appendChild(row);
            }
          }
          apiCard.appendChild(groupBox);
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
    if (state.siteId !== lastSiteId) {
      lastSiteId = state.siteId;
      selectedPageIds.clear();
      collapsedTriggers.clear();
      collapsedActionParents.clear();
      collapsedTreeNodes.clear();
      selectedTriggerLabel = "";
      organizingTrigger = "";
      editingPageId = "";
      editingLinkId = "";
    }
    prunePageSelection();
    ensureShell();
    syncToolbar();
    renderBodyOnly();
  }

  return { render };
}
