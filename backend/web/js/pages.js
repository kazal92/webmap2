import { TRIAGE_TAG_LABELS } from "./format.js";
import { state } from "./state.js";

export function initPages({ onOpenRoute, onRenamePage, onExportMenuCsv, onToggleAllSites }) {
  const panel = document.getElementById("tabPages");

  function render() {
    const prevListScroll = panel.querySelector(".page-list-card")?.scrollTop ?? 0;
    const rightPane = document.getElementById("rightPane");
    const prevRightScroll = rightPane ? rightPane.scrollTop : 0;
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

    const toolbar = document.createElement("div");
    toolbar.className = "ws-toolbar";

    const searchInput = document.createElement("input");
    searchInput.type = "search";
    searchInput.className = "search-input";
    searchInput.placeholder = "메뉴명, 화면 경로, API 경로 검색...";
    searchInput.value = state.pageSearch || "";
    searchInput.addEventListener("input", () => {
      state.pageSearch = searchInput.value;
      render();
    });

    const csvBtn = document.createElement("button");
    csvBtn.type = "button";
    csvBtn.className = "btn btn-secondary btn-sm";
    csvBtn.textContent = "메뉴구조도 CSV 내보내기";
    csvBtn.addEventListener("click", () => {
      if (onExportMenuCsv) onExportMenuCsv();
    });

    const statSpan = document.createElement("span");
    statSpan.className = "badge src-STRING";
    statSpan.textContent = `화면 · 메뉴 ${state.pages.length}개`;

    const allSitesLabel = document.createElement("label");
    allSitesLabel.className = "toggle-label";
    allSitesLabel.title = "체크 해제 시 상단 대상 Origin 기준으로만 화면을 표시합니다";
    const allSitesChk = document.createElement("input");
    allSitesChk.type = "checkbox";
    allSitesChk.checked = Boolean(state.pagesAllSites);
    allSitesChk.addEventListener("change", () => {
      if (onToggleAllSites) onToggleAllSites(allSitesChk.checked);
    });
    allSitesLabel.append(allSitesChk, document.createTextNode(" 전체 Origin 통합"));

    const scopeBadges = [];
    if (!state.pagesAllSites) {
      const curSite = (state.sites || []).find((s) => s.id === state.siteId);
      const isApiCallers = state.pages.some((p) => p.scope_mode === "api_callers");
      if (curSite && curSite.origin) {
        const originBadge = document.createElement("span");
        originBadge.className = `badge ${isApiCallers ? "src-CALL" : "src-HTTP"}`;
        originBadge.textContent = isApiCallers
          ? `${curSite.origin} 호출 화면만`
          : curSite.origin;
        scopeBadges.push(originBadge);
      }
    }

    toolbar.append(searchInput, allSitesLabel, ...scopeBadges, statSpan, csvBtn);
    panel.appendChild(toolbar);

    const q = (state.pageSearch || "").trim().toLowerCase();
    const visiblePages = (state.pages || []).filter((p) => {
      if (!q) return true;
      const hay = [
        p.display_name || "",
        p.page_path || "",
        p.origin || "",
        ...(p.routes || []).map((r) => `${r.trigger_label} ${r.method} ${r.path_template}`),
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
          : "검색 조건에 맞는 화면이 없습니다";
      const p = document.createElement("p");
      p.textContent =
        state.pages.length === 0
          ? "Chrome 확장에서 새로고침 후 페이지를 탐색하거나 '재분석'을 실행하면 화면/메뉴 → 버튼 액션 → 호출 API가 자동으로 구조화됩니다."
          : "검색어를 비우면 전체 화면 목록을 볼 수 있습니다.";
      empty.append(h, p);
      panel.appendChild(empty);
      return;
    }

    if (!visiblePages.some((p) => p.id === state.selectedPageId)) {
      state.selectedPageId = visiblePages[0].id;
    }

    const layout = document.createElement("div");
    layout.className = "pages-layout";

    // Left: Screen/Menu List
    const listCard = document.createElement("div");
    listCard.className = "page-list-card";
    for (const pg of visiblePages) {
      const row = document.createElement("div");
      row.className = `page-row ${pg.id === state.selectedPageId ? "selected" : ""}`;
      row.addEventListener("click", () => {
        state.selectedPageId = pg.id;
        render();
      });

      const titleEl = document.createElement("div");
      titleEl.className = "page-title-txt";
      titleEl.textContent = pg.display_name || pg.page_path;

      const pathEl = document.createElement("div");
      pathEl.className = "page-path-txt";
      pathEl.textContent = `${pg.origin}${pg.page_path}`;

      const meta = document.createElement("div");
      meta.className = "route-meta";
      meta.style.marginTop = "4px";

      const apiB = document.createElement("span");
      apiB.className = "badge src-CALL";
      apiB.textContent = `API ${pg.route_count}`;
      meta.appendChild(apiB);

      const visitB = document.createElement("span");
      visitB.className = "badge src-STRING";
      visitB.textContent = `방문 ${pg.visit_count}`;
      meta.appendChild(visitB);

      if (pg.high_risk_count > 0) {
        const riskB = document.createElement("span");
        riskB.className = "badge sev-high";
        riskB.textContent = `고위험 ${pg.high_risk_count}`;
        meta.appendChild(riskB);
      }

      row.append(titleEl, pathEl, meta);
      listCard.appendChild(row);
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
      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent = activePage.display_name || activePage.page_path;
      const sub = document.createElement("div");
      sub.className = "page-path-txt";
      sub.textContent = `${activePage.origin}${activePage.page_path}${
        activePage.page_title && activePage.page_title !== activePage.display_name
          ? ` · ${activePage.page_title}`
          : ""
      }`;
      headInfo.append(title, sub);

      const renameBtn = document.createElement("button");
      renameBtn.type = "button";
      renameBtn.className = "btn btn-ghost btn-sm";
      renameBtn.textContent = "메뉴명 수정";
      renameBtn.addEventListener("click", () => {
        const nextName = prompt("표시할 메뉴/화면 이름:", activePage.display_name || "");
        if (nextName === null) return;
        if (onRenamePage) onRenamePage(activePage.id, nextName.trim());
      });

      head.append(headInfo, renameBtn);
      headCard.appendChild(head);
      detailCol.appendChild(headCard);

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
      apiTitle.textContent = `화면 내 액션별 호출 API (${activePage.routes.length}건)`;
      apiHead.appendChild(apiTitle);
      apiCard.appendChild(apiHead);

      if (activePage.routes.length === 0) {
        const noApi = document.createElement("div");
        noApi.style.padding = "16px";
        noApi.style.color = "var(--text-muted)";
        noApi.textContent = "이 화면에서 기록된 API 호출이나 HTML 폼이 아직 없습니다.";
        apiCard.appendChild(noApi);
      } else {
        for (const r of activePage.routes) {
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
          line2.className = "route-meta";
          line2.style.marginTop = "5px";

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

          for (const tag of (r.auto_tags || []).slice(0, 2)) {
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
          openBtn.className = "btn btn-primary btn-sm";
          openBtn.textContent = "인스펙터";
          openBtn.addEventListener("click", () => {
            if (onOpenRoute) onOpenRoute({ route_id: r.route_id, site_id: r.route_site_id });
          });

          row.append(left, openBtn);
          apiCard.appendChild(row);
        }
      }
      detailCol.appendChild(apiCard);
    }

    layout.append(listCard, detailCol);
    panel.appendChild(layout);

    listCard.scrollTop = prevListScroll;
    if (rightPane && state.activeTab === "pages") {
      rightPane.scrollTop = prevRightScroll;
    }
  }

  return { render };
}
