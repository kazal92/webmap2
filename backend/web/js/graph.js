import { TRIAGE_TAG_LABELS, buildCytoscapeElements } from "./format.js";
import { state } from "./state.js";

function getCyStyle(isLight) {
  const labelColor = isLight ? "#0f172a" : "#e2e8f0";
  const labelBg = isLight ? "#f8fafc" : "#0b1017";
  const edgeLabelColor = isLight ? "#334155" : "#94a3b8";
  return [
    {
      selector: "node",
      style: {
        label: "data(label)",
        "font-size": 11,
        "font-family": "ui-monospace, Consolas, monospace",
        color: labelColor,
        "text-valign": "bottom",
        "text-margin-y": 5,
        "text-max-width": "150px",
        "text-wrap": "ellipsis",
        "text-background-color": labelBg,
        "text-background-opacity": 0.85,
        "text-background-padding": "2px",
        "border-width": 2,
        width: 26,
        height: 26,
      },
    },
    {
      selector: "node.kind-origin",
      style: {
        shape: "round-hexagon",
        "background-color": "#0284c7",
        "border-color": isLight ? "#0369a1" : "#7dd3fc",
        width: 38,
        height: 38,
        "font-weight": "bold",
      },
    },
    {
      selector: "node.kind-page",
      style: {
        shape: "round-rectangle",
        "background-color": "#0d9488",
        "border-color": isLight ? "#115e59" : "#5eead4",
        width: 34,
        height: 26,
        "font-weight": "bold",
      },
    },
    {
      selector: "node.kind-script",
      style: {
        shape: "round-rectangle",
        "background-color": "#7c3aed",
        "border-color": isLight ? "#5b21b6" : "#c4b5fd",
        width: 30,
        height: 24,
      },
    },
    {
      selector: "node.kind-route",
      style: {
        shape: "ellipse",
        "background-color": "#475569",
        "border-color": isLight ? "#334155" : "#94a3b8",
      },
    },
    {
      selector: "node.kind-route.risk-http",
      style: {
        "background-color": "#16a34a",
        "border-color": isLight ? "#166534" : "#86efac",
      },
    },
    {
      selector: "node.kind-route.risk-high",
      style: {
        "background-color": "#d97706",
        "border-color": isLight ? "#92400e" : "#fde68a",
        width: 30,
        height: 30,
      },
    },
    {
      selector: "node.kind-route.risk-critical",
      style: {
        "background-color": "#dc2626",
        "border-color": isLight ? "#991b1b" : "#fecaca",
        width: 34,
        height: 34,
      },
    },
    {
      selector: "node.kind-finding",
      style: {
        shape: "diamond",
        "background-color": "#e11d48",
        "border-color": isLight ? "#9f1239" : "#fda4af",
        width: 24,
        height: 24,
      },
    },
    {
      selector: "node.kind-finding.sev-medium",
      style: {
        "background-color": "#f97316",
        "border-color": isLight ? "#c2410c" : "#fed7aa",
      },
    },
    {
      selector: "node.node-collapsed",
      style: {
        "border-style": "dashed",
        "border-width": 3,
        "border-color": "#eab308",
      },
    },
    {
      selector: "node:selected",
      style: {
        "border-width": 3,
        "border-color": "#0284c7",
      },
    },
    {
      selector: "node.search-hit",
      style: {
        "border-width": 3,
        "border-color": "#eab308",
      },
    },
    {
      selector: "edge",
      style: {
        width: 1.5,
        "curve-style": "bezier",
        "target-arrow-shape": "triangle",
        "arrow-scale": 0.85,
        "line-color": isLight ? "#94a3b8" : "#475569",
        "target-arrow-color": isLight ? "#94a3b8" : "#475569",
        label: "data(label)",
        "font-size": 9,
        color: edgeLabelColor,
        "text-rotation": "autorotate",
      },
    },
    {
      selector: "edge.edge-http",
      style: {
        "line-color": "#16a34a",
        "target-arrow-color": "#16a34a",
      },
    },
    {
      selector: "edge.edge-has_page",
      style: {
        "line-color": "#0d9488",
        "target-arrow-color": "#0d9488",
      },
    },
    {
      selector: "edge.edge-triggers",
      style: {
        "line-color": "#0284c7",
        "target-arrow-color": "#0284c7",
      },
    },
    {
      selector: "edge.edge-serves",
      style: {
        "line-color": "#7c3aed",
        "target-arrow-color": "#7c3aed",
        "line-style": "dotted",
      },
    },
    {
      selector: "edge.edge-owns",
      style: {
        "line-color": "#64748b",
        "target-arrow-color": "#64748b",
        "line-style": "dotted",
        width: 1.1,
      },
    },
    {
      selector: "edge.edge-call, edge.edge-template, edge.edge-form",
      style: {
        "line-color": "#0284c7",
        "target-arrow-color": "#0284c7",
      },
    },
    {
      selector: "edge.edge-param_link",
      style: {
        "line-color": "#a855f7",
        "target-arrow-color": "#a855f7",
        "target-arrow-shape": "none",
        "line-style": "dashed",
        width: 2,
      },
    },
    {
      selector: "edge.edge-finding",
      style: {
        "line-color": "#f43f5e",
        "target-arrow-color": "#f43f5e",
        "line-style": "dotted",
        width: 1.8,
      },
    },
    {
      selector: "edge.cross-origin",
      style: {
        "line-color": "#d97706",
        "target-arrow-color": "#d97706",
        width: 2.2,
        "line-style": "dashed",
      },
    },
    {
      selector: ".search-dim",
      style: {
        opacity: 0.16,
      },
    },
  ];
}

function layoutConfig(name) {
  if (name === "concentric") {
    return {
      name: "concentric",
      animate: false,
      padding: 28,
      concentric: (node) => {
        const k = node.data("kind");
        if (k === "origin") return 4;
        if (k === "page" || k === "script") return 3;
        if (k === "route") return 2;
        return 1;
      },
      levelWidth: () => 1,
    };
  }
  if (name === "cose") {
    return {
      name: "cose",
      animate: false,
      padding: 28,
      nodeRepulsion: 5500,
    };
  }
  return {
    name: "breadthfirst",
    directed: true,
    spacingFactor: 1.25,
    padding: 24,
    animate: false,
  };
}

function makeLegendDot(color, label) {
  const wrap = document.createElement("span");
  wrap.className = "legend-item";
  const dot = document.createElement("span");
  dot.className = "legend-dot";
  dot.style.background = color;
  wrap.append(dot, document.createTextNode(label));
  return wrap;
}

function computeGraphKey(graphData) {
  if (!graphData) return "";
  const st = graphData.stats || {};
  const nodes = graphData.nodes || [];
  const edges = graphData.edges || [];
  const firstId = nodes[0]?.id || "";
  const lastId = nodes[nodes.length - 1]?.id || "";
  return `${st.mode || "js_surface"}|${nodes.length}|${edges.length}|${firstId}|${lastId}`;
}

export function initGraph({
  onReloadGraph,
  onOpenRoute,
  onOpenScript,
  onOpenPage,
  onOpenAudit,
  onSelectOrigin,
}) {
  const panel = document.getElementById("tabGraph");
  let cy = null;
  let canvasHost = null;
  let detailHost = null;
  let searchCountEl = null;
  let focusBtnTop = null;

  let collapsedIds = new Set();
  let focusNodeId = "";
  let lastGraphKey = "";

  function isCollapsibleKind(kind) {
    return kind === "origin" || kind === "page" || kind === "script";
  }

  function seedDefaultCollapse(graphData) {
    collapsedIds = new Set();
    if (!graphData) return;
    const nodes = graphData.nodes || [];
    const st = graphData.stats || {};
    const mode = st.mode || state.graphOptions.mode || "js_surface";
    if (mode === "screen_flow") {
      const pageNodes = nodes.filter((n) => n.kind === "page");
      if (pageNodes.length >= 6 || (st.route_count || 0) > 25) {
        pageNodes.sort((a, b) => (b.high_risk_count || 0) - (a.high_risk_count || 0) || (b.route_count || 0) - (a.route_count || 0));
        for (const p of pageNodes.slice(1)) {
          collapsedIds.add(p.id);
        }
      }
    } else {
      const scriptNodes = nodes.filter((n) => n.kind === "script");
      if (scriptNodes.length >= 6 || (st.route_count || 0) > 25) {
        for (const s of scriptNodes.slice(1)) {
          collapsedIds.add(s.id);
        }
      }
    }
  }

  function syncFocusTopButton() {
    if (!focusBtnTop) return;
    focusBtnTop.classList.toggle("hidden", !focusNodeId);
  }

  function renderDetailBar() {
    if (!detailHost) return;
    detailHost.textContent = "";
    const n = state.graphSelectedNode;
    const bar = document.createElement("div");
    bar.className = "card graph-detail-bar";
    bar.style.marginBottom = "0";

    if (!n) {
      const msg = document.createElement("span");
      msg.style.color = "var(--text-muted)";
      msg.textContent =
        "노드를 클릭해 상세·1-Hop 집중·접기/펼치기를 실행하고, 더블클릭으로 하위 펼치기 또는 해당 탭으로 이동할 수 있습니다.";
      bar.appendChild(msg);
      detailHost.appendChild(bar);
      return;
    }

    const left = document.createElement("div");
    left.style.minWidth = "0";
    left.style.flex = "1";

    const title = document.createElement("div");
    title.className = "card-title";
    const rawLbl = n.raw_label || n.label || "";
    if (n.kind === "origin") {
      title.textContent = `[Origin] ${n.origin}`;
    } else if (n.kind === "page") {
      title.textContent = `[화면] ${rawLbl} (${n.page_path || "/"})`;
    } else if (n.kind === "script") {
      title.textContent = `[${(n.source_kind || "js").toUpperCase()}] ${n.url}`;
    } else if (n.kind === "finding") {
      title.textContent = `[보안 단서 · ${(n.severity || "medium").toUpperCase()}] ${n.title || rawLbl}`;
    } else {
      title.textContent = `[API · 점수 ${n.triage_score || 0}] ${rawLbl}`;
    }

    const meta = document.createElement("div");
    meta.className = "route-meta";
    meta.style.marginTop = "4px";
    if (n.origin) {
      const ob = document.createElement("span");
      ob.className = "badge src-STRING";
      ob.textContent = n.origin;
      meta.appendChild(ob);
    }
    if (n.kind === "page") {
      const ab = document.createElement("span");
      ab.className = "badge src-CALL";
      ab.textContent = `연결 API ${n.route_count || 0}`;
      const vb = document.createElement("span");
      vb.className = "badge src-STRING";
      vb.textContent = `방문 ${n.visit_count || 1}`;
      meta.append(ab, vb);
      if (n.hidden_child_count > 0) {
        const cb = document.createElement("span");
        cb.className = "badge tag-UNINVOKED";
        cb.textContent = `접힘 +${n.hidden_child_count}`;
        meta.appendChild(cb);
      }
    } else if (n.kind === "finding") {
      const catB = document.createElement("span");
      catB.className = `badge sev-${n.severity || "medium"}`;
      catB.textContent = `${String(n.category || "").toUpperCase()} · ${n.count || 1}건`;
      meta.appendChild(catB);
    } else if (n.kind === "route") {
      if (n.last_status) {
        const sb = document.createElement("span");
        sb.className = `badge ${n.last_status >= 400 ? "st-4xx" : "st-2xx"}`;
        sb.textContent = String(n.last_status);
        meta.appendChild(sb);
      }
      for (const t of n.auto_tags || []) {
        const tb = document.createElement("span");
        tb.className = `badge tag-${t}`;
        tb.textContent = TRIAGE_TAG_LABELS[t] || t;
        meta.appendChild(tb);
      }
      for (const mt of n.manual_tags || []) {
        const mb = document.createElement("span");
        mb.className = "badge tag-manual";
        mb.textContent = `#${mt}`;
        meta.appendChild(mb);
      }
    }
    left.append(title, meta);

    const actions = document.createElement("div");
    actions.style.display = "flex";
    actions.style.gap = "6px";
    actions.style.flexWrap = "wrap";

    if (!focusNodeId && isCollapsibleKind(n.kind)) {
      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "btn btn-ghost btn-sm";
      const isCol = collapsedIds.has(n.id);
      toggleBtn.textContent = isCol ? "하위 펼치기" : "하위 접기";
      toggleBtn.addEventListener("click", () => {
        if (collapsedIds.has(n.id)) collapsedIds.delete(n.id);
        else collapsedIds.add(n.id);
        rebuildCanvas();
      });
      actions.appendChild(toggleBtn);
    }

    const focusBtn = document.createElement("button");
    focusBtn.type = "button";
    focusBtn.className = focusNodeId === n.id ? "btn btn-secondary btn-sm" : "btn btn-ghost btn-sm";
    focusBtn.textContent = focusNodeId === n.id ? "집중 해제" : "연결 경로만 집중";
    focusBtn.addEventListener("click", () => {
      focusNodeId = focusNodeId === n.id ? "" : n.id;
      syncFocusTopButton();
      rebuildCanvas();
    });
    actions.appendChild(focusBtn);

    const navBtn = document.createElement("button");
    navBtn.type = "button";
    navBtn.className = "btn btn-primary btn-sm";
    if (n.kind === "route") {
      navBtn.textContent = "인스펙터에서 열기";
      navBtn.addEventListener("click", () => onOpenRoute && onOpenRoute(n));
    } else if (n.kind === "page") {
      navBtn.textContent = "메뉴·화면맵에서 열기";
      navBtn.addEventListener("click", () => onOpenPage && onOpenPage(n.page_id, n.site_id));
    } else if (n.kind === "script") {
      navBtn.textContent = "JS · HTML 원문 열기";
      navBtn.addEventListener("click", () => onOpenScript && onOpenScript(n));
    } else if (n.kind === "finding") {
      navBtn.textContent = "보안 감사에서 열기";
      navBtn.addEventListener("click", () => onOpenAudit && onOpenAudit(n));
    } else {
      navBtn.textContent = "이 Origin으로 전환";
      navBtn.addEventListener("click", () => onSelectOrigin && onSelectOrigin(n.site_id));
    }
    actions.appendChild(navBtn);

    bar.append(left, actions);
    detailHost.appendChild(bar);
  }

  function applySearchOnly() {
    if (!cy || !state.graphData) return;
    const q = String(state.graphOptions.search || "").trim().toLowerCase();
    let hits = 0;
    cy.batch(() => {
      cy.elements().removeClass("search-hit search-dim");
      if (!q) return;
      const hitIds = new Set();
      cy.nodes().forEach((node) => {
        const d = node.data();
        const hay = [
          d.raw_label || d.label || "",
          d.path_template || "",
          d.page_path || "",
          d.origin || "",
          d.url || "",
          d.category || "",
          d.severity || "",
          ...(Array.isArray(d.auto_tags) ? d.auto_tags : []),
          ...(Array.isArray(d.manual_tags) ? d.manual_tags : []),
        ]
          .join(" ")
          .toLowerCase();
        if (hay.includes(q)) {
          hits += 1;
          hitIds.add(d.id);
          node.addClass("search-hit");
        } else {
          node.addClass("search-dim");
        }
      });
      cy.edges().forEach((edge) => {
        const d = edge.data();
        if (!hitIds.has(d.source) && !hitIds.has(d.target)) {
          edge.addClass("search-dim");
        }
      });
    });
    if (searchCountEl) {
      searchCountEl.textContent = q ? `검색 일치: ${hits}개` : "";
    }
  }

  function rebuildCanvas() {
    if (!canvasHost || !state.graphData || typeof window.cytoscape !== "function") return;
    if (cy) {
      cy.destroy();
      cy = null;
    }
    const opts = state.graphOptions;
    const { elements, matchCount } = buildCytoscapeElements(state.graphData, opts.search, {
      collapsedIds: Array.from(collapsedIds),
      focusNodeId,
    });
    if (opts.search && searchCountEl) {
      searchCountEl.textContent = `검색 일치: ${matchCount}개`;
    } else if (searchCountEl) {
      searchCountEl.textContent = "";
    }

    cy = window.cytoscape({
      container: canvasHost,
      elements,
      style: getCyStyle(document.documentElement.dataset.theme === "light"),
      layout: layoutConfig(focusNodeId ? "cose" : opts.layout),
    });

    if (state.graphSelectedNode) {
      const updated = cy.getElementById(state.graphSelectedNode.id);
      if (updated && updated.length > 0) {
        state.graphSelectedNode = updated.data();
        updated.select();
      } else {
        state.graphSelectedNode = null;
      }
    }
    renderDetailBar();
    syncFocusTopButton();

    cy.on("tap", (ev) => {
      if (ev.target === cy) {
        state.graphSelectedNode = null;
        renderDetailBar();
      }
    });

    cy.on("tap", "node", (ev) => {
      state.graphSelectedNode = ev.target.data();
      renderDetailBar();
    });

    cy.on("dbltap", "node", (ev) => {
      const d = ev.target.data();
      if (!focusNodeId && isCollapsibleKind(d.kind)) {
        if (collapsedIds.has(d.id)) collapsedIds.delete(d.id);
        else collapsedIds.add(d.id);
        state.graphSelectedNode = d;
        rebuildCanvas();
        return;
      }
      if (d.kind === "route" && onOpenRoute) onOpenRoute(d);
      else if (d.kind === "page" && onOpenPage) onOpenPage(d.page_id, d.site_id);
      else if (d.kind === "script" && onOpenScript) onOpenScript(d);
      else if (d.kind === "finding" && onOpenAudit) onOpenAudit(d);
      else if (onSelectOrigin) onSelectOrigin(d.site_id);
    });
  }

  function render() {
    if (cy) {
      cy.destroy();
      cy = null;
    }
    panel.textContent = "";

    const nextKey = computeGraphKey(state.graphData);
    if (nextKey !== lastGraphKey) {
      lastGraphKey = nextKey;
      focusNodeId = "";
      seedDefaultCollapse(state.graphData);
    }

    if (!state.siteId && !state.sites.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "대상 Origin을 선택하세요";
      empty.appendChild(h);
      panel.appendChild(empty);
      return;
    }

    const opts = state.graphOptions;
    const ctrlCard = document.createElement("div");
    ctrlCard.className = "card";
    ctrlCard.style.marginBottom = "10px";

    const bar = document.createElement("div");
    bar.className = "ws-toolbar";
    bar.style.marginBottom = "8px";

    const modeGroup = document.createElement("div");
    modeGroup.className = "view-seg-group";
    modeGroup.setAttribute("role", "group");
    modeGroup.setAttribute("aria-label", "그래프 보기 모드");
    for (const [mVal, mLbl] of [
      ["screen_flow", "화면·메뉴 흐름"],
      ["js_surface", "JS 호출 구조"],
    ]) {
      const mBtn = document.createElement("button");
      mBtn.type = "button";
      mBtn.className = `view-seg ${opts.mode === mVal ? "active" : ""}`;
      mBtn.textContent = mLbl;
      mBtn.addEventListener("click", () => {
        if (opts.mode === mVal) return;
        opts.mode = mVal;
        onReloadGraph();
      });
      modeGroup.appendChild(mBtn);
    }
    bar.appendChild(modeGroup);

    const layoutSel = document.createElement("select");
    layoutSel.className = "select select-sm";
    layoutSel.id = "graphLayoutSelect";
    for (const [val, lbl] of [
      ["breadthfirst", "계층형 레이아웃"],
      ["concentric", "방사형 레이아웃"],
      ["cose", "포스 레이아웃"],
    ]) {
      const o = document.createElement("option");
      o.value = val;
      o.textContent = lbl;
      if (opts.layout === val) o.selected = true;
      layoutSel.appendChild(o);
    }
    layoutSel.addEventListener("change", () => {
      opts.layout = layoutSel.value;
      if (cy) cy.layout(layoutConfig(opts.layout)).run();
    });
    bar.appendChild(layoutSel);

    const makeChk = (key, label) => {
      const lbl = document.createElement("label");
      lbl.className = "toggle-label";
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = Boolean(opts[key]);
      chk.addEventListener("change", () => {
        opts[key] = chk.checked;
        onReloadGraph();
      });
      lbl.append(chk, document.createTextNode(label));
      return lbl;
    };

    bar.append(
      makeChk("allSites", "전체 Origin 통합"),
      makeChk("includeParamLinks", "공유 파라미터 연결"),
      makeChk("includeFindings", "보안 단서 앵커"),
      makeChk("highRiskOnly", "고위험/태그만")
    );
    if (opts.mode === "js_surface") {
      bar.append(makeChk("includeString", "STRING 포함"), makeChk("includeVendor", "벤더 포함"));
    }

    const searchInput = document.createElement("input");
    searchInput.className = "search-input";
    searchInput.type = "search";
    searchInput.id = "graphSearchInput";
    searchInput.placeholder = "노드 검색 (/admin, fileId, UNINVOKED)...";
    searchInput.value = opts.search || "";
    searchInput.addEventListener("input", () => {
      opts.search = searchInput.value;
      applySearchOnly();
    });

    searchCountEl = document.createElement("span");
    searchCountEl.style.fontSize = "11px";
    searchCountEl.style.color = "var(--accent)";

    const expandAllBtn = document.createElement("button");
    expandAllBtn.type = "button";
    expandAllBtn.className = "btn btn-ghost btn-sm";
    expandAllBtn.textContent = "전체 펼치기";
    expandAllBtn.addEventListener("click", () => {
      collapsedIds.clear();
      focusNodeId = "";
      rebuildCanvas();
    });

    const collapseTopBtn = document.createElement("button");
    collapseTopBtn.type = "button";
    collapseTopBtn.className = "btn btn-ghost btn-sm";
    collapseTopBtn.textContent = "상위만 접기";
    collapseTopBtn.addEventListener("click", () => {
      focusNodeId = "";
      collapsedIds.clear();
      const nodes = state.graphData?.nodes || [];
      const targetKind = opts.mode === "screen_flow" ? "page" : "script";
      for (const n of nodes) {
        if (n.kind === targetKind) collapsedIds.add(n.id);
      }
      rebuildCanvas();
    });

    focusBtnTop = document.createElement("button");
    focusBtnTop.type = "button";
    focusBtnTop.className = `btn btn-secondary btn-sm ${focusNodeId ? "" : "hidden"}`;
    focusBtnTop.textContent = "집중 해제";
    focusBtnTop.addEventListener("click", () => {
      focusNodeId = "";
      rebuildCanvas();
    });

    const reloadBtn = document.createElement("button");
    reloadBtn.className = "btn btn-primary btn-sm";
    reloadBtn.disabled = state.graphLoading;
    reloadBtn.textContent = state.graphLoading ? "불러오는 중..." : "새로고침";
    reloadBtn.addEventListener("click", onReloadGraph);

    const fitBtn = document.createElement("button");
    fitBtn.className = "btn btn-ghost btn-sm";
    fitBtn.textContent = "화면 맞춤";
    fitBtn.addEventListener("click", () => {
      if (cy) cy.fit(undefined, 24);
    });

    bar.append(searchInput, searchCountEl, expandAllBtn, collapseTopBtn, focusBtnTop, reloadBtn, fitBtn);
    ctrlCard.appendChild(bar);

    const legend = document.createElement("div");
    legend.className = "graph-legend";
    legend.style.marginBottom = "0";
    legend.append(makeLegendDot("#0284c7", "Origin"));
    if (opts.mode === "screen_flow") {
      legend.append(makeLegendDot("#0d9488", "화면·메뉴"));
    } else {
      legend.append(makeLegendDot("#7c3aed", "JS·HTML 문서"));
    }
    legend.append(
      makeLegendDot("#dc2626", "고위험(>=50)"),
      makeLegendDot("#d97706", "미호출/IDOR/FILE"),
      makeLegendDot("#16a34a", "HTTP 관측"),
      makeLegendDot("#a855f7", "공유 파라미터 체인"),
      makeLegendDot("#e11d48", "보안 단서 앵커")
    );

    const st = state.graphData?.stats;
    if (st) {
      const statSpan = document.createElement("span");
      statSpan.style.marginLeft = "auto";
      statSpan.style.fontFamily = "var(--mono)";
      const midStat =
        st.mode === "screen_flow"
          ? `화면 ${st.page_count || 0}`
          : `JS ${st.script_count || 0}`;
      statSpan.textContent =
        `Origin ${st.origin_count} · ${midStat} · API ${st.route_count}` +
        (st.param_link_edges ? ` · 파라미터체인 ${st.param_link_edges}` : "") +
        (st.finding_count ? ` · 보안단서 ${st.finding_count}` : "");
      legend.appendChild(statSpan);
    }
    ctrlCard.appendChild(legend);
    panel.appendChild(ctrlCard);

    if (st?.truncated) {
      const warn = document.createElement("div");
      warn.className = "slice-banner";
      warn.textContent = `성능 보호를 위해 상위 ${st.route_count}개 경로만 표시 중입니다 (전체 ${st.total_routes_before_cap}개 중 위험도 우선 선택).`;
      panel.appendChild(warn);
    }

    if (!state.graphData) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = state.graphLoading ? "공격 표면 그래프 생성 중..." : "공격 표면 그래프를 불러오세요";
      empty.appendChild(h);
      panel.appendChild(empty);
      return;
    }

    if ((state.graphData.nodes || []).length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent =
        opts.mode === "screen_flow"
          ? "아직 수집된 화면·메뉴 흐름 노드가 없습니다"
          : "표시할 그래프 노드가 없습니다";
      const p = document.createElement("p");
      p.textContent =
        opts.mode === "screen_flow"
          ? "Chrome 확장에서 페이지를 탐색하거나 JS 호출 구조 보기로 전환해 정적 분석 결과를 확인하세요."
          : "'STRING 포함' 또는 '전체 Origin 통합' 옵션을 켜거나 대상 페이지를 탐색해 보세요.";
      empty.append(h, p);
      if (opts.mode === "screen_flow") {
        const switchBtn = document.createElement("button");
        switchBtn.type = "button";
        switchBtn.className = "btn btn-primary btn-sm";
        switchBtn.style.marginTop = "10px";
        switchBtn.textContent = "JS 호출 구조 보기로 전환";
        switchBtn.addEventListener("click", () => {
          opts.mode = "js_surface";
          onReloadGraph();
        });
        empty.appendChild(switchBtn);
      }
      panel.appendChild(empty);
      return;
    }

    if (typeof window.cytoscape !== "function") {
      const errBox = document.createElement("div");
      errBox.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "Cytoscape 라이브러리를 불러올 수 없습니다";
      errBox.appendChild(h);
      panel.appendChild(errBox);
      return;
    }

    canvasHost = document.createElement("div");
    canvasHost.className = "graph-canvas";
    canvasHost.id = "cyGraphCanvas";
    panel.appendChild(canvasHost);

    detailHost = document.createElement("div");
    panel.appendChild(detailHost);
    rebuildCanvas();
  }

  function resize() {
    if (cy) {
      cy.resize();
      cy.fit(undefined, 24);
    }
  }

  function applyTheme() {
    if (cy) {
      cy.style(getCyStyle(document.documentElement.dataset.theme === "light"));
    }
  }

  return { render, resize, applyTheme };
}
