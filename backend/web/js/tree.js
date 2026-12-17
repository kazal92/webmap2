import { apiJson } from "./api.js";
import { copyTextToClipboard } from "./clipboard.js";
import {
  TRIAGE_TAG_LABELS,
  buildRouteTree,
  buildRouteUrl,
  filterRoutes,
  isSafeHttpUrl,
} from "./format.js";
import { state, emit } from "./state.js";

function makeBadge(text, className) {
  const span = document.createElement("span");
  span.className = `badge ${className}`;
  span.textContent = text;
  return span;
}

function statusClass(code) {
  if (!code) return "";
  if (code >= 500) return "st-5xx";
  if (code >= 400) return "st-4xx";
  if (code >= 300) return "st-3xx";
  return "st-2xx";
}

function collectAllDirKeys(dir, out = []) {
  for (const child of dir.children || []) {
    out.push(child.key);
    collectAllDirKeys(child, out);
  }
  return out;
}

function findAncestorKeys(dir, routeId, pathAcc = []) {
  if (!routeId) return null;
  for (const leaf of dir.leafRoutes || []) {
    if (leaf.route && leaf.route.id === routeId) {
      return pathAcc;
    }
  }
  for (const child of dir.children || []) {
    const hit = findAncestorKeys(child, routeId, [...pathAcc, child.key]);
    if (hit) return hit;
  }
  return null;
}

export function initTree({ onSelectRoute, onDeleteRoutes, onToast }) {
  const container = document.getElementById("routeListContainer");
  const countBadge = document.getElementById("routeCountBadge");
  const searchEl = document.getElementById("routeSearch");
  const methodEl = document.getElementById("methodFilter");
  const chipsEl = document.getElementById("sourceFilterChips");
  const secondaryChipsEl = document.getElementById("secondarySourceChips");
  const triageChipsEl = document.getElementById("triageFilterChips");
  const hideVendorEl = document.getElementById("chkHideVendor");
  const hideRoutesEl = document.getElementById("chkHideRoutes");
  const includeHiddenEl = document.getElementById("chkIncludeHidden");
  const showRouteBadgesEl = document.getElementById("chkShowRouteBadges");
  const reviewStatusEl = document.getElementById("reviewStatusFilter");
  const sortSelectEl = document.getElementById("routeSortSelect");
  const btnViewTree = document.getElementById("btnViewTree");
  const btnViewList = document.getElementById("btnViewList");
  const treeQuickActions = document.getElementById("treeQuickActions");
  const btnExpandAll = document.getElementById("btnTreeExpandAll");
  const btnCollapseAll = document.getElementById("btnTreeCollapseAll");
  const btnRouteSelectMode = document.getElementById("btnRouteSelectMode");
  const routeBulkBar = document.getElementById("routeBulkBar");
  const chkRouteSelectAll = document.getElementById("chkRouteSelectAll");
  const btnRouteDeleteSelected = document.getElementById("btnRouteDeleteSelected");
  const btnRouteSelectDone = document.getElementById("btnRouteSelectDone");

  if (sortSelectEl) {
    sortSelectEl.value = state.filters.sortBy || "path";
  }

  const expandedDirs = new Map();
  const selectedRouteIds = new Set();
  let selectMode = false;
  let lastSiteForTree = "";
  let lastAutoExpandedRouteId = "";
  let currentTreeRoot = null;

  function pruneSelectedRoutes() {
    if (selectedRouteIds.size === 0) return;
    const valid = new Set((state.routes || []).map((r) => r.id).filter(Boolean));
    for (const id of Array.from(selectedRouteIds)) {
      if (!valid.has(id)) selectedRouteIds.delete(id);
    }
  }

  function syncBulkUI(filteredRoutes = null) {
    const visible = Array.isArray(filteredRoutes)
      ? filteredRoutes
      : filterRoutes(state.routes, state.filters);
    if (btnRouteSelectMode) {
      btnRouteSelectMode.classList.toggle("active", selectMode);
      btnRouteSelectMode.disabled = !state.siteId || (state.routes || []).length === 0;
    }
    if (routeBulkBar) {
      routeBulkBar.classList.toggle("hidden", !selectMode || !state.siteId);
    }
    if (chkRouteSelectAll) {
      const visibleIds = visible.map((r) => r.id).filter(Boolean);
      chkRouteSelectAll.checked =
        visibleIds.length > 0 && visibleIds.every((id) => selectedRouteIds.has(id));
      chkRouteSelectAll.indeterminate =
        !chkRouteSelectAll.checked && visibleIds.some((id) => selectedRouteIds.has(id));
    }
    if (btnRouteDeleteSelected) {
      const cnt = selectedRouteIds.size;
      btnRouteDeleteSelected.disabled = cnt === 0;
      btnRouteDeleteSelected.textContent = `선택 삭제 (${cnt})`;
    }
  }

  function syncFilterChipsUI() {
    for (const c of document.querySelectorAll("[data-source]")) {
      c.classList.toggle("active", c.dataset.source === state.filters.source);
    }
    for (const c of document.querySelectorAll("[data-quick-tag]")) {
      c.classList.toggle("active", c.dataset.quickTag === state.filters.triageTag);
    }
    if (triageChipsEl) {
      for (const c of triageChipsEl.querySelectorAll(".chip")) {
        c.classList.toggle("active", (c.dataset.tag || "all") === state.filters.triageTag);
      }
    }
    if (sortSelectEl && sortSelectEl.value !== (state.filters.sortBy || "path")) {
      sortSelectEl.value = state.filters.sortBy || "path";
    }
    const isTree = state.routeViewMode === "tree";
    if (btnViewTree) btnViewTree.classList.toggle("active", isTree);
    if (btnViewList) btnViewList.classList.toggle("active", !isTree);
    if (treeQuickActions) treeQuickActions.classList.toggle("hidden", !isTree);
  }

  function currentSiteOrigin() {
    const site = state.sites.find((s) => s.id === state.siteId);
    return site ? site.origin || "" : "";
  }

  function copyRouteUrl(url) {
    copyTextToClipboard(url).then(
      () => onToast("URL 복사 완료"),
      () => onToast("URL 복사 실패", true)
    );
  }

  function openRouteUrl(url) {
    if (!isSafeHttpUrl(url)) {
      onToast("열 수 있는 HTTP/HTTPS URL이 아닙니다.", true);
      return;
    }
    window.open(url, "_blank", "noopener,noreferrer");
  }

  function createRouteRow(r, siteOrigin, { displayPath, compact = false } = {}) {
    const row = document.createElement("div");
    row.className = compact ? "route-item tree-leaf" : "route-item";
    if (r.id === state.selectedRouteId) row.classList.add("selected");
    if (r.hidden) row.classList.add("is-hidden");
    row.dataset.routeId = r.id;

    const top = document.createElement("div");
    top.className = "route-top";
    if (selectMode) {
      const selChk = document.createElement("input");
      selChk.type = "checkbox";
      selChk.className = "route-select-chk";
      selChk.checked = selectedRouteIds.has(r.id);
      selChk.title = "삭제 대상 선택";
      selChk.addEventListener("click", (ev) => ev.stopPropagation());
      selChk.addEventListener("change", () => {
        if (selChk.checked) selectedRouteIds.add(r.id);
        else selectedRouteIds.delete(r.id);
        syncBulkUI();
      });
      top.appendChild(selChk);
    }
    top.appendChild(makeBadge(r.method, `m-${r.method}`));

    const routeMain = document.createElement("div");
    routeMain.className = "route-main";

    const pathSpan = document.createElement("span");
    pathSpan.className = "route-path";
    pathSpan.textContent = displayPath || r.path_template;
    const matchedHint = Array.isArray(r.matched_paths) && r.matched_paths.length > 0
      ? `병합: ${r.matched_paths.join(", ")}`
      : "";
    pathSpan.title = [r.path_template, r.menu_name, matchedHint].filter(Boolean).join(" · ");
    routeMain.appendChild(pathSpan);

    if (r.menu_name) {
      const menuSpan = document.createElement("span");
      menuSpan.className = "route-menu-hint";
      menuSpan.textContent = `(${r.menu_name})`;
      menuSpan.title = r.menu_name;
      routeMain.appendChild(menuSpan);
    }
    top.appendChild(routeMain);

    const inlineBadges = document.createElement("div");
    inlineBadges.className = "route-inline-badges";

    if (state.filters.showRouteBadges) {
      if (r.param_count > 0) {
        const pB = makeBadge(`P:${r.param_count}`, "src-STRING route-param-badge");
        pB.title = `추출된 파라미터 ${r.param_count}개`;
        inlineBadges.appendChild(pB);
      }
      const autoTags = Array.isArray(r.auto_tags) ? r.auto_tags : [];
      // 1. Security auto tags (excluding UNINVOKED, which anchors on the far right)
      for (const t of autoTags) {
        if (t === "UNINVOKED") continue;
        inlineBadges.appendChild(makeBadge(TRIAGE_TAG_LABELS[t] || t, `tag-${t}`));
      }
      // 2. Manual tags
      for (const mt of r.manual_tags || []) {
        inlineBadges.appendChild(makeBadge(`#${mt}`, "tag-manual"));
      }
      // 3. Review status and note
      if (r.review_status && r.review_status !== "todo") {
        inlineBadges.appendChild(makeBadge(r.review_status === "done" ? "완료" : "점검", "st-3xx"));
      }
      if (r.review_note) {
        inlineBadges.appendChild(makeBadge("메모", "st-4xx"));
      }
      // 4. Source badges (right of tags/params, left of call status)
      if (r.vendor_only) {
        inlineBadges.appendChild(makeBadge("벤더", "src-VENDOR"));
      }
      if ((r.tags && r.tags.includes("GQL")) || /#[^/]/.test(r.path_template || "")) {
        inlineBadges.appendChild(makeBadge("GQL", "src-GQL"));
      }
      if (r.has_call || r.has_template) {
        const jsB = makeBadge("JS", "src-CALL");
        jsB.title = r.has_template && !r.has_call ? "JS 동적 URL 호출" : "JS API 호출";
        inlineBadges.appendChild(jsB);
      }
      if (r.has_form) {
        inlineBadges.appendChild(makeBadge("폼", "src-FORM"));
      }
      const isScreenTag = Array.isArray(r.tags) && r.tags.includes("ROUTE");
      if (isScreenTag && !r.has_page && !(r.has_call || r.has_template || r.has_form)) {
        const rb = makeBadge("화면", "src-SPA");
        rb.title = "프론트엔드 라우터 정의 경로";
        inlineBadges.appendChild(rb);
      } else if (r.has_string && !r.has_page && !(r.has_call || r.has_template || r.has_form)) {
        inlineBadges.appendChild(makeBadge("문자", "src-STRING"));
      }
      // 5. Far right: call status (HTTP status or 미호출 or HTTP or SPA)
      if (r.last_status) {
        inlineBadges.appendChild(makeBadge(String(r.last_status), statusClass(r.last_status)));
      } else if (autoTags.includes("UNINVOKED")) {
        inlineBadges.appendChild(makeBadge(TRIAGE_TAG_LABELS.UNINVOKED || "미호출", "tag-UNINVOKED"));
      } else if (r.has_http) {
        inlineBadges.appendChild(makeBadge("HTTP", "src-HTTP"));
      } else if (r.has_page) {
        const sp = makeBadge("SPA", "src-SPA");
        sp.title = "브라우저에서 방문한 SPA 화면 경로";
        inlineBadges.appendChild(sp);
      }
    } else if (r.last_status) {
      inlineBadges.appendChild(makeBadge(String(r.last_status), statusClass(r.last_status)));
    } else if ((r.auto_tags || []).includes("UNINVOKED")) {
      inlineBadges.appendChild(makeBadge(TRIAGE_TAG_LABELS.UNINVOKED || "미호출", "tag-UNINVOKED"));
    } else if (r.has_page && !r.has_http) {
      const sp = makeBadge("SPA", "src-SPA");
      sp.title = "브라우저에서 방문한 SPA 화면 경로";
      inlineBadges.appendChild(sp);
    }

    if (inlineBadges.childNodes.length > 0) {
      top.appendChild(inlineBadges);
    }

    const fullUrl = buildRouteUrl(siteOrigin, r.sample_path || r.path_template);
    const actionsWrap = document.createElement("div");
    actionsWrap.className = "route-actions";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-ghost btn-xs";
    copyBtn.textContent = "복사";
    copyBtn.title = `전체 URL 복사: ${fullUrl}`;
    copyBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      copyRouteUrl(fullUrl);
    });

    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.className = "btn btn-ghost btn-xs";
    openBtn.textContent = "열기";
    openBtn.title = `새 탭에서 열기: ${fullUrl}`;
    openBtn.disabled = !isSafeHttpUrl(fullUrl);
    openBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      openRouteUrl(fullUrl);
    });

    const hideBtn = document.createElement("button");
    hideBtn.type = "button";
    hideBtn.className = "btn btn-ghost btn-xs";
    hideBtn.textContent = r.hidden ? "복원" : "숨김";
    hideBtn.title = r.hidden ? "숨김 해제 (DB 저장)" : "경로 숨김 (DB 저장)";
    hideBtn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      try {
        await apiJson(
          `/api/v1/chrome/sites/${encodeURIComponent(state.siteId)}/routes/${encodeURIComponent(r.id)}/hidden?project_id=${encodeURIComponent(state.projectId)}`,
          {
            method: "PATCH",
            action: "review",
            body: JSON.stringify({ hidden: !r.hidden }),
          }
        );
        r.hidden = !r.hidden;
        emit("routes");
        onToast(r.hidden ? "경로를 숨겼습니다." : "경로를 복원했습니다.");
      } catch (err) {
        onToast(`숨김 상태 저장 실패: ${err.message}`, true);
      }
    });
    actionsWrap.append(copyBtn, openBtn, hideBtn);
    if (onDeleteRoutes) {
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger-ghost btn-xs";
      delBtn.textContent = "삭제";
      delBtn.title = "경로 영구 삭제 (원본 캡처·JS는 유지)";
      delBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        onDeleteRoutes([r.id], `${r.method} ${r.path_template}`);
      });
      actionsWrap.appendChild(delBtn);
    }
    top.appendChild(actionsWrap);

    row.appendChild(top);

    row.addEventListener("click", () => onSelectRoute(r.id));
    return row;
  }

  function renderDirNode(dir, depth, parentEl, siteOrigin, totalCount, isSearching) {
    const hasExplicit = expandedDirs.has(dir.key);
    const defaultOpen = depth === 0 || (depth === 1 && totalCount <= 50);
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
    nameSpan.textContent = depth === 0 ? `/${dir.name}` : dir.name;

    const badges = document.createElement("span");
    badges.className = "tree-dir-badges";
    badges.appendChild(makeBadge(String(dir.totalRoutes), "src-STRING"));
    if (dir.highRiskCount > 0) {
      badges.appendChild(makeBadge(`위험 ${dir.highRiskCount}`, "tag-ADMIN"));
    } else if (dir.uninvokedCount > 0) {
      badges.appendChild(makeBadge(`미호출 ${dir.uninvokedCount}`, "tag-UNINVOKED"));
    }

    header.append(caret, nameSpan, badges);
    header.addEventListener("click", () => {
      expandedDirs.set(dir.key, !isOpen);
      render();
    });
    dirEl.appendChild(header);

    if (isOpen) {
      const childWrap = document.createElement("div");
      childWrap.className = "tree-dir-children";
      for (const childDir of dir.children) {
        renderDirNode(childDir, depth + 1, childWrap, siteOrigin, totalCount, isSearching);
      }
      for (const leaf of dir.leafRoutes) {
        childWrap.appendChild(
          createRouteRow(leaf.route, siteOrigin, {
            displayPath: leaf.leafLabel,
            compact: true,
          })
        );
      }
      dirEl.appendChild(childWrap);
    }

    parentEl.appendChild(dirEl);
  }

  function render() {
    if (state.siteId !== lastSiteForTree) {
      expandedDirs.clear();
      selectedRouteIds.clear();
      selectMode = false;
      lastSiteForTree = state.siteId;
      lastAutoExpandedRouteId = "";
    }

    const prevScrollTop = container.scrollTop;
    syncFilterChipsUI();
    container.textContent = "";
    const filtered = filterRoutes(state.routes, state.filters);
    pruneSelectedRoutes();
    syncBulkUI(filtered);
    countBadge.textContent = `${filtered.length}건`;

    if (!state.siteId) {
      currentTreeRoot = null;
      const box = document.createElement("div");
      box.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "수집된 대상 사이트가 없습니다";
      const p = document.createElement("p");
      p.textContent = "Chrome 캡처 확장을 시작하면 대상 Origin이 자동으로 여기에 표시됩니다.";
      box.append(h, p);
      container.appendChild(box);
      return;
    }

    if (filtered.length === 0) {
      currentTreeRoot = null;
      const box = document.createElement("div");
      box.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = state.routes.length === 0 ? "아직 경로가 없습니다" : "필터 조건에 맞는 경로가 없습니다";
      const p = document.createElement("p");
      p.textContent =
        state.routes.length === 0
          ? "대상 페이지를 탐색하거나 '재분석'을 실행해 보세요."
          : "검색어나 소스 필터를 초기화하면 전체 경로를 볼 수 있습니다.";
      box.append(h, p);
      if (state.routes.length > 0) {
        const resetBtn = document.createElement("button");
        resetBtn.className = "btn btn-secondary btn-sm";
        resetBtn.textContent = "필터 초기화";
        resetBtn.addEventListener("click", () => {
          state.filters.source = "all";
          state.filters.method = "ALL";
          state.filters.search = "";
          state.filters.hideRoutes = false;
          state.filters.includeHidden = false;
          state.filters.triageTag = "all";
          state.filters.reviewStatus = "all";
          searchEl.value = "";
          methodEl.value = "ALL";
          if (hideRoutesEl) hideRoutesEl.checked = false;
          includeHiddenEl.checked = false;
          if (reviewStatusEl) reviewStatusEl.value = "all";
          syncFilterChipsUI();
          emit("filters");
        });
        box.appendChild(resetBtn);
      }
      container.appendChild(box);
      return;
    }

    const siteOrigin = currentSiteOrigin();
    const frag = document.createDocumentFragment();

    if (state.routeViewMode !== "tree") {
      currentTreeRoot = null;
      for (const r of filtered) {
        frag.appendChild(createRouteRow(r, siteOrigin, { displayPath: r.path_template, compact: false }));
      }
    } else {
      const root = buildRouteTree(filtered, { sortBy: state.filters.sortBy });
      currentTreeRoot = root;

      if (state.selectedRouteId && state.selectedRouteId !== lastAutoExpandedRouteId) {
        lastAutoExpandedRouteId = state.selectedRouteId;
        const ancestors = findAncestorKeys(root, state.selectedRouteId) || [];
        for (const key of ancestors) {
          expandedDirs.set(key, true);
        }
      }

      const isSearching = Boolean(state.filters.search && state.filters.search.trim());
      for (const leaf of root.leafRoutes) {
        frag.appendChild(
          createRouteRow(leaf.route, siteOrigin, {
            displayPath: leaf.leafLabel,
            compact: true,
          })
        );
      }
      for (const childDir of root.children) {
        renderDirNode(childDir, 0, frag, siteOrigin, filtered.length, isSearching);
      }
    }

    container.appendChild(frag);
    container.scrollTop = prevScrollTop;
    syncFilterChipsUI();
  }

  searchEl.addEventListener("input", () => {
    state.filters.search = searchEl.value;
    render();
  });

  if (btnViewList) {
    btnViewList.addEventListener("click", () => {
      if (state.routeViewMode === "list") return;
      state.routeViewMode = "list";
      render();
    });
  }
  if (btnViewTree) {
    btnViewTree.addEventListener("click", () => {
      if (state.routeViewMode === "tree") return;
      state.routeViewMode = "tree";
      render();
    });
  }
  if (btnExpandAll) {
    btnExpandAll.addEventListener("click", () => {
      if (!currentTreeRoot) return;
      for (const k of collectAllDirKeys(currentTreeRoot)) {
        expandedDirs.set(k, true);
      }
      render();
    });
  }
  if (btnCollapseAll) {
    btnCollapseAll.addEventListener("click", () => {
      if (!currentTreeRoot) return;
      for (const k of collectAllDirKeys(currentTreeRoot)) {
        expandedDirs.set(k, false);
      }
      render();
    });
  }

  methodEl.addEventListener("change", () => {
    state.filters.method = methodEl.value;
    render();
  });

  const handleChipGroupClick = (ev) => {
    const btn = ev.target.closest(".chip");
    if (!btn) return;
    if (btn.dataset.quickTag) {
      const qTag = btn.dataset.quickTag;
      const turningOn = state.filters.triageTag !== qTag;
      state.filters.triageTag = turningOn ? qTag : "all";
      if (turningOn && qTag === "UNINVOKED" && state.filters.source === "http_only") {
        state.filters.source = "all";
      }
      syncFilterChipsUI();
      render();
      return;
    }
    if (btn.dataset.source) {
      const nextSource = btn.dataset.source;
      state.filters.source = nextSource;
      if ((nextSource === "all" || nextSource === "http_only") && state.filters.triageTag === "UNINVOKED") {
        state.filters.triageTag = "all";
      }
      syncFilterChipsUI();
      render();
    }
  };

  chipsEl.addEventListener("click", handleChipGroupClick);
  if (secondaryChipsEl) {
    secondaryChipsEl.addEventListener("click", handleChipGroupClick);
  }

  hideVendorEl.addEventListener("change", () => {
    state.filters.hideVendor = hideVendorEl.checked;
    render();
  });

  if (hideRoutesEl) {
    hideRoutesEl.checked = Boolean(state.filters.hideRoutes);
    hideRoutesEl.addEventListener("change", () => {
      state.filters.hideRoutes = hideRoutesEl.checked;
      render();
    });
  }

  includeHiddenEl.addEventListener("change", () => {
    state.filters.includeHidden = includeHiddenEl.checked;
    render();
  });

  if (showRouteBadgesEl) {
    showRouteBadgesEl.checked = Boolean(state.filters.showRouteBadges);
    showRouteBadgesEl.addEventListener("change", () => {
      state.filters.showRouteBadges = showRouteBadgesEl.checked;
      render();
    });
  }

  if (triageChipsEl) {
    triageChipsEl.addEventListener("click", (ev) => {
      const btn = ev.target.closest(".chip");
      if (!btn) return;
      state.filters.triageTag = btn.dataset.tag || "all";
      syncFilterChipsUI();
      render();
    });
  }

  if (reviewStatusEl) {
    reviewStatusEl.addEventListener("change", () => {
      state.filters.reviewStatus = reviewStatusEl.value;
      render();
    });
  }

  if (sortSelectEl) {
    sortSelectEl.addEventListener("change", () => {
      state.filters.sortBy = sortSelectEl.value;
      render();
    });
  }

  if (btnRouteSelectMode) {
    btnRouteSelectMode.addEventListener("click", () => {
      selectMode = !selectMode;
      if (!selectMode) selectedRouteIds.clear();
      render();
    });
  }
  if (btnRouteSelectDone) {
    btnRouteSelectDone.addEventListener("click", () => {
      selectMode = false;
      selectedRouteIds.clear();
      render();
    });
  }
  if (chkRouteSelectAll) {
    chkRouteSelectAll.addEventListener("change", () => {
      const visible = filterRoutes(state.routes, state.filters);
      if (chkRouteSelectAll.checked) {
        for (const r of visible) {
          if (r.id) selectedRouteIds.add(r.id);
        }
      } else {
        for (const r of visible) {
          if (r.id) selectedRouteIds.delete(r.id);
        }
      }
      render();
    });
  }
  if (btnRouteDeleteSelected) {
    btnRouteDeleteSelected.addEventListener("click", async () => {
      if (!onDeleteRoutes || selectedRouteIds.size === 0) return;
      await onDeleteRoutes(Array.from(selectedRouteIds));
    });
  }

  function moveSelection(delta) {
    const visibleIds = Array.from(container.querySelectorAll("[data-route-id]")).map(
      (el) => el.dataset.routeId
    );
    const candidates =
      visibleIds.length > 0
        ? visibleIds
        : filterRoutes(state.routes, state.filters).map((r) => r.id);
    if (candidates.length === 0) return;
    const idx = candidates.indexOf(state.selectedRouteId);
    const nextIdx = idx === -1 ? 0 : Math.max(0, Math.min(candidates.length - 1, idx + delta));
    const nextId = candidates[nextIdx];
    onSelectRoute(nextId);
    const el = container.querySelector(`[data-route-id="${nextId}"]`);
    if (el) el.scrollIntoView({ block: "nearest" });
  }

  return { render, moveSelection };
}
