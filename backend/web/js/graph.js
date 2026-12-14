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
        if (k === "origin") return 3;
        if (k === "script") return 2;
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

export function initGraph({ onReloadGraph, onOpenRoute, onOpenScript, onSelectOrigin }) {
  const panel = document.getElementById("tabGraph");
  let cy = null;
  let canvasHost = null;
  let detailHost = null;
  let searchCountEl = null;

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
      msg.textContent = "노드를 클릭해 상세 정보를 보고, 더블클릭 또는 버튼으로 인스펙터 · 원문으로 바로 이동할 수 있습니다.";
      bar.appendChild(msg);
      detailHost.appendChild(bar);
      return;
    }

    const left = document.createElement("div");
    left.style.minWidth = "0";
    left.style.flex = "1";

    const title = document.createElement("div");
    title.className = "card-title";
    title.textContent =
      n.kind === "origin"
        ? `[Origin] ${n.origin}`
        : n.kind === "script"
          ? `[${(n.source_kind || "js").toUpperCase()}] ${n.url}`
          : `[API · 점수 ${n.triage_score || 0}] ${n.label}`;

    const meta = document.createElement("div");
    meta.className = "route-meta";
    meta.style.marginTop = "4px";
    if (n.origin) {
      const ob = document.createElement("span");
      ob.className = "badge src-STRING";
      ob.textContent = n.origin;
      meta.appendChild(ob);
    }
    if (n.kind === "route") {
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

    const btn = document.createElement("button");
    btn.className = "btn btn-primary btn-sm";
    if (n.kind === "route") {
      btn.textContent = "인스펙터에서 열기";
      btn.addEventListener("click", () => onOpenRoute(n));
    } else if (n.kind === "script") {
      btn.textContent = "JS · HTML 원문 열기";
      btn.addEventListener("click", () => onOpenScript(n));
    } else {
      btn.textContent = "이 Origin으로 전환";
      btn.addEventListener("click", () => onSelectOrigin(n.site_id));
    }

    bar.append(left, btn);
    detailHost.appendChild(bar);
  }

  function applySearchOnly() {
    if (!cy || !state.graphData) return;
    const q = String(state.graphOptions.search || "").trim().toLowerCase();
    const { matchCount } = buildCytoscapeElements(state.graphData, q);
    cy.batch(() => {
      cy.elements().removeClass("search-hit search-dim");
      if (!q) return;
      const hitIds = new Set();
      cy.nodes().forEach((node) => {
        const d = node.data();
        const hay = [
          d.label || "",
          d.path_template || "",
          d.origin || "",
          d.url || "",
          ...(Array.isArray(d.auto_tags) ? d.auto_tags : []),
          ...(Array.isArray(d.manual_tags) ? d.manual_tags : []),
        ]
          .join(" ")
          .toLowerCase();
        if (hay.includes(q)) {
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
      searchCountEl.textContent = q ? `검색 일치: ${matchCount}개` : "";
    }
  }

  function render() {
    if (cy) {
      cy.destroy();
      cy = null;
    }
    panel.textContent = "";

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
      makeChk("highRiskOnly", "고위험/태그만"),
      makeChk("includeString", "STRING 포함"),
      makeChk("includeVendor", "벤더 포함")
    );

    const searchInput = document.createElement("input");
    searchInput.className = "search-input";
    searchInput.type = "search";
    searchInput.id = "graphSearchInput";
    searchInput.placeholder = "노드 검색 (/admin, stream, UNINVOKED)...";
    searchInput.value = opts.search || "";
    searchInput.addEventListener("input", () => {
      opts.search = searchInput.value;
      applySearchOnly();
    });

    searchCountEl = document.createElement("span");
    searchCountEl.style.fontSize = "11px";
    searchCountEl.style.color = "var(--accent)";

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

    bar.append(searchInput, searchCountEl, reloadBtn, fitBtn);
    ctrlCard.appendChild(bar);

    const legend = document.createElement("div");
    legend.className = "graph-legend";
    legend.style.marginBottom = "0";
    legend.append(
      makeLegendDot("#0284c7", "Origin"),
      makeLegendDot("#7c3aed", "JS·HTML 문서"),
      makeLegendDot("#dc2626", "ADMIN/401·403/고위험(>=50)"),
      makeLegendDot("#d97706", "미호출/IDOR/FILE(>=25)"),
      makeLegendDot("#15803d", "HTTP 관측"),
      makeLegendDot("#f59e0b", "크로스 Origin 호출 점선")
    );

    const st = state.graphData?.stats;
    if (st) {
      const statSpan = document.createElement("span");
      statSpan.style.marginLeft = "auto";
      statSpan.style.fontFamily = "var(--mono)";
      statSpan.textContent =
        `Origin ${st.origin_count} · JS ${st.script_count} · API ${st.route_count} · 엣지 ${st.edge_count}` +
        (st.cross_origin_edges ? ` · 크로스Origin ${st.cross_origin_edges}` : "");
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
      h.textContent = "표시할 그래프 노드가 없습니다";
      const p = document.createElement("p");
      p.textContent = "'STRING 포함' 또는 '전체 Origin 통합' 옵션을 켜거나 대상 페이지를 탐색해 보세요.";
      empty.append(h, p);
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
    renderDetailBar();

    const { elements, matchCount } = buildCytoscapeElements(state.graphData, opts.search);
    if (opts.search && searchCountEl) {
      searchCountEl.textContent = `검색 일치: ${matchCount}개`;
    }

    cy = window.cytoscape({
      container: canvasHost,
      elements,
      style: getCyStyle(document.documentElement.dataset.theme === "light"),
      layout: layoutConfig(opts.layout),
    });

    cy.on("tap", "node", (ev) => {
      state.graphSelectedNode = ev.target.data();
      renderDetailBar();
    });

    cy.on("dbltap", "node", (ev) => {
      const d = ev.target.data();
      if (d.kind === "route") onOpenRoute(d);
      else if (d.kind === "script") onOpenScript(d);
      else onSelectOrigin(d.site_id);
    });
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
