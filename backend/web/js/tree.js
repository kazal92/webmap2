import { apiJson } from "./api.js";
import { TRIAGE_TAG_LABELS, buildRouteUrl, filterRoutes, isSafeHttpUrl } from "./format.js";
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

export function initTree({ onSelectRoute, onToast }) {
  const container = document.getElementById("routeListContainer");
  const countBadge = document.getElementById("routeCountBadge");
  const searchEl = document.getElementById("routeSearch");
  const methodEl = document.getElementById("methodFilter");
  const chipsEl = document.getElementById("sourceFilterChips");
  const secondaryChipsEl = document.getElementById("secondarySourceChips");
  const triageChipsEl = document.getElementById("triageFilterChips");
  const hideVendorEl = document.getElementById("chkHideVendor");
  const includeHiddenEl = document.getElementById("chkIncludeHidden");
  const reviewStatusEl = document.getElementById("reviewStatusFilter");
  const sortSelectEl = document.getElementById("routeSortSelect");
  const toggleFiltersBtn = document.getElementById("btnToggleRouteFilters");
  const advFiltersBox = document.getElementById("routeAdvancedFilters");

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
    if (toggleFiltersBtn) {
      let activeAdv = 0;
      if (state.filters.method !== "ALL") activeAdv += 1;
      if (["js_refs", "js_only", "gql_only"].includes(state.filters.source)) activeAdv += 1;
      if (state.filters.triageTag !== "all") activeAdv += 1;
      if (state.filters.reviewStatus !== "all") activeAdv += 1;
      if (state.filters.includeHidden) activeAdv += 1;
      if (!state.filters.hideVendor) activeAdv += 1;
      const open = advFiltersBox && !advFiltersBox.classList.contains("hidden");
      toggleFiltersBtn.textContent = `${activeAdv > 0 ? `필터 (${activeAdv})` : "필터"} ${open ? "▴" : "▾"}`;
      toggleFiltersBtn.classList.toggle("active", activeAdv > 0 || Boolean(open));
    }
  }

  function currentSiteOrigin() {
    const site = state.sites.find((s) => s.id === state.siteId);
    return site ? site.origin || "" : "";
  }

  function copyRouteUrl(url) {
    if (!navigator.clipboard) {
      onToast("클립보드 API를 사용할 수 없습니다.", true);
      return;
    }
    navigator.clipboard.writeText(url).then(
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

  function render() {
    const prevScrollTop = container.scrollTop;
    syncFilterChipsUI();
    container.textContent = "";
    const filtered = filterRoutes(state.routes, state.filters);
    countBadge.textContent = `${filtered.length}건`;

    if (!state.siteId) {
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
      const box = document.createElement("div");
      box.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = state.routes.length === 0 ? "아직 경로가 없습니다" : "필터 조건에 맞는 경로가 없습니다";
      const p = document.createElement("p");
      p.textContent =
        state.routes.length === 0
          ? "대상 페이지를 탐색하거나 '저장된 JS 다시 분석'을 실행해 보세요."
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
          state.filters.includeHidden = false;
          state.filters.triageTag = "all";
          state.filters.reviewStatus = "all";
          searchEl.value = "";
          methodEl.value = "ALL";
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
    for (const r of filtered) {
      const row = document.createElement("div");
      row.className = "route-item";
      if (r.id === state.selectedRouteId) row.classList.add("selected");
      if (r.hidden) row.classList.add("is-hidden");
      row.dataset.routeId = r.id;

      const top = document.createElement("div");
      top.className = "route-top";
      top.appendChild(makeBadge(r.method, `m-${r.method}`));

      const pathSpan = document.createElement("span");
      pathSpan.className = "route-path";
      pathSpan.textContent = r.path_template;
      pathSpan.title = r.path_template;
      top.appendChild(pathSpan);

      const fullUrl = buildRouteUrl(siteOrigin, r.path_template);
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
      top.appendChild(actionsWrap);

      const meta = document.createElement("div");
      meta.className = "route-meta";
      if (r.last_status) meta.appendChild(makeBadge(String(r.last_status), statusClass(r.last_status)));
      if ((r.tags && r.tags.includes("GQL")) || (r.path_template || "").includes("#")) {
        meta.appendChild(makeBadge("GQL", "src-GQL"));
      }
      if (r.has_http) meta.appendChild(makeBadge("HTTP", "src-HTTP"));
      if (r.has_call) meta.appendChild(makeBadge("CALL", "src-CALL"));
      if (r.has_template) meta.appendChild(makeBadge("TEMPLATE", "src-TEMPLATE"));
      if (r.has_form) meta.appendChild(makeBadge("HTML 폼", "src-FORM"));
      if (r.has_string) meta.appendChild(makeBadge("STRING", "src-STRING"));
      if (r.vendor_only) meta.appendChild(makeBadge("VENDOR", "src-VENDOR"));
      if (r.param_count > 0) meta.appendChild(makeBadge(`P:${r.param_count}`, "src-STRING"));
      const shownTags = (r.auto_tags || []).filter((t) => t !== "UNINVOKED").slice(0, 2);
      if ((r.auto_tags || []).includes("UNINVOKED")) {
        meta.appendChild(makeBadge(TRIAGE_TAG_LABELS.UNINVOKED || "미호출 API", "tag-UNINVOKED"));
      }
      for (const t of shownTags) {
        meta.appendChild(makeBadge(TRIAGE_TAG_LABELS[t] || t, `tag-${t}`));
      }
      for (const mt of r.manual_tags || []) {
        meta.appendChild(makeBadge(`#${mt}`, "tag-manual"));
      }
      if (r.review_status && r.review_status !== "todo") {
        meta.appendChild(makeBadge(r.review_status === "done" ? "검토완료" : "점검중", "st-3xx"));
      }
      if (r.review_note) {
        meta.appendChild(makeBadge("메모", "st-4xx"));
      }

      row.append(top, meta);
      row.addEventListener("click", () => onSelectRoute(r.id));
      frag.appendChild(row);
    }
    container.appendChild(frag);
    container.scrollTop = prevScrollTop;
    syncFilterChipsUI();
  }

  searchEl.addEventListener("input", () => {
    state.filters.search = searchEl.value;
    render();
  });

  if (toggleFiltersBtn && advFiltersBox) {
    toggleFiltersBtn.addEventListener("click", () => {
      advFiltersBox.classList.toggle("hidden");
      syncFilterChipsUI();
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
      state.filters.triageTag = state.filters.triageTag === qTag ? "all" : qTag;
      syncFilterChipsUI();
      render();
      return;
    }
    if (btn.dataset.source) {
      state.filters.source = btn.dataset.source;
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

  includeHiddenEl.addEventListener("change", () => {
    state.filters.includeHidden = includeHiddenEl.checked;
    render();
  });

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

  function moveSelection(delta) {
    const filtered = filterRoutes(state.routes, state.filters);
    if (filtered.length === 0) return;
    const idx = filtered.findIndex((r) => r.id === state.selectedRouteId);
    const nextIdx = idx === -1 ? 0 : Math.max(0, Math.min(filtered.length - 1, idx + delta));
    onSelectRoute(filtered[nextIdx].id);
    const el = container.querySelector(`[data-route-id="${filtered[nextIdx].id}"]`);
    if (el) el.scrollIntoView({ block: "nearest" });
  }

  return { render, moveSelection };
}
