import { WINDOW_BYTES, buildSourceTree, formatBody, inspectCodeChunk, remapRange, sliceWindow } from "./format.js";
import { renderCodeHighlighted } from "./highlight.js";
import { state } from "./state.js";

function langForPath(filePath) {
  const lower = (filePath || "").toLowerCase();
  if (lower.endsWith(".json")) return "json";
  if (lower.endsWith(".html") || lower.endsWith(".htm") || lower.endsWith(".vue") || lower.endsWith(".xml")) {
    return "markup";
  }
  return "javascript";
}

function renderTreeNodes(parentEl, dirNode, onSelectSource) {
  for (const child of dirNode.children || []) {
    if (child.type === "dir") {
      const det = document.createElement("details");
      det.className = "sm-tree-dir";
      det.open = true;
      const sum = document.createElement("summary");
      sum.textContent = `${child.name}/ (${child.children.length})`;
      det.appendChild(sum);
      renderTreeNodes(det, child, onSelectSource);
      parentEl.appendChild(det);
    } else {
      const src = child.source;
      const item = document.createElement("div");
      item.className = "sm-tree-file";
      if (src.id === state.selectedSourceId) item.classList.add("selected");
      const nameSpan = document.createElement("span");
      nameSpan.textContent = child.name;
      const sizeSpan = document.createElement("span");
      sizeSpan.style.color = "var(--text-muted)";
      sizeSpan.textContent = src.has_content ? `${Math.max(1, Math.round(src.size_bytes / 1024))}K` : "빈";
      item.append(nameSpan, sizeSpan);
      item.title = src.source_path;
      item.addEventListener("click", () => onSelectSource(src.id, null));
      parentEl.appendChild(item);
    }
  }
}

export function initScripts({
  onSelectScript,
  onSelectSourcemap,
  onSelectSource,
  onSearchSources,
  onToggleNodeModules,
  onToast,
}) {
  const panel = document.getElementById("tabScripts");
  let lastRenderedDocKey = "";

  function currentDocKey() {
    if (state.scriptsSubTab === "sourcemaps") {
      const srcId = state.selectedSource?.id || "";
      const j = state.sourceJumpTarget;
      const jumpKey = j && j.sourceId === srcId ? `${j.line}:${j.startOffset}:${j.endOffset}` : "";
      return `sm:${srcId}:${state.showFullScript ? 1 : 0}:${jumpKey}`;
    }
    const scId = state.selectedScript?.id || "";
    const j = state.jumpTarget;
    const jumpKey = j && j.scriptId === scId ? `${j.line}:${j.startOffset}:${j.endOffset}` : "";
    return `doc:${scId}:${state.showFullScript ? 1 : 0}:${jumpKey}`;
  }

  function render({ preserveScroll = false } = {}) {
    const prevSubTab = panel.dataset.renderedSubTab || "";
    const prevListScrollTop = panel.querySelector(".script-list")?.scrollTop ?? 0;
    const prevCodeBox = panel.querySelector(".code-box");
    const prevCodeScrollTop = prevCodeBox?.scrollTop ?? 0;
    const prevCodeScrollLeft = prevCodeBox?.scrollLeft ?? 0;
    const prevUnresolvedDetails = panel.querySelector(".unresolved-sinks-box");
    const prevUnresolvedOpen = Boolean(prevUnresolvedDetails?.open);
    const prevUnresolvedListScrollTop = panel.querySelector(".unresolved-sinks-list")?.scrollTop ?? 0;
    const rightPane = document.getElementById("rightPane");
    const prevRightScrollTop = rightPane?.scrollTop ?? 0;
    const nextDocKey = currentDocKey();

    panel.textContent = "";
    if (!state.siteId) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "대상 Origin을 선택하세요";
      empty.appendChild(h);
      panel.appendChild(empty);
      panel.dataset.renderedSubTab = "";
      lastRenderedDocKey = "";
      return;
    }

    // Sub-mode switcher: Captured Docs vs SourceMap Original Tree
    const modeBar = document.createElement("div");
    modeBar.className = "submode-bar";

    const btnDocs = document.createElement("button");
    btnDocs.className = `chip ${state.scriptsSubTab === "docs" ? "active" : ""}`;
    btnDocs.textContent = `캡처된 JS · HTML (${state.scripts.length})`;
    btnDocs.addEventListener("click", () => {
      state.scriptsSubTab = "docs";
      render();
    });

    const btnMaps = document.createElement("button");
    btnMaps.className = `chip ${state.scriptsSubTab === "sourcemaps" ? "active" : ""}`;
    btnMaps.textContent = `소스맵 원본 트리 (${state.sourcemaps.length})`;
    btnMaps.addEventListener("click", () => {
      state.scriptsSubTab = "sourcemaps";
      render();
    });

    modeBar.append(btnDocs, btnMaps);
    panel.appendChild(modeBar);

    if (state.scriptsSubTab === "sourcemaps") {
      renderSourcemapMode(panel);
    } else {
      renderDocsMode(panel);
    }

    const sameSubTab = prevSubTab === state.scriptsSubTab;
    if (sameSubTab) {
      const listBox = panel.querySelector(".script-list");
      if (listBox) listBox.scrollTop = prevListScrollTop;
    }

    const sameDoc = sameSubTab && nextDocKey === lastRenderedDocKey;
    if (preserveScroll || sameDoc) {
      const unresolvedDetails = panel.querySelector(".unresolved-sinks-box");
      if (unresolvedDetails) unresolvedDetails.open = prevUnresolvedOpen;
      const unresolvedList = panel.querySelector(".unresolved-sinks-list");
      if (unresolvedList) unresolvedList.scrollTop = prevUnresolvedListScrollTop;

      const codeBox = panel.querySelector(".code-box");
      if (codeBox && sameDoc) {
        codeBox.scrollTop = prevCodeScrollTop;
        codeBox.scrollLeft = prevCodeScrollLeft;
      }
      if (rightPane && state.activeTab === "scripts") {
        rightPane.scrollTop = prevRightScrollTop;
      }
    }

    panel.dataset.renderedSubTab = state.scriptsSubTab;
    lastRenderedDocKey = nextDocKey;
  }

  function renderWindowedCodeBox(viewerBox, { rawText, lang, jump, allowPretty }) {
    const center = jump ? jump.startOffset : 0;
    const sliced = state.showFullScript
      ? { text: rawText, windowStart: 0, windowEnd: rawText.length, totalLength: rawText.length, sliced: false }
      : sliceWindow(rawText, center, WINDOW_BYTES);

    if (jump) {
      const jumpBanner = document.createElement("div");
      jumpBanner.className = "slice-banner";
      jumpBanner.style.background = "rgba(56, 189, 248, 0.14)";
      jumpBanner.style.borderColor = "rgba(56, 189, 248, 0.45)";
      jumpBanner.style.color = "#bae6fd";
      jumpBanner.textContent = `점프 위치: L${jump.line}:${jump.col ?? 0} (오프셋 ${jump.startOffset}..${jump.endOffset})`;
      viewerBox.appendChild(jumpBanner);
    }

    const markRange = jump
      ? remapRange(jump.startOffset, jump.endOffset, sliced.windowStart, sliced.windowEnd)
      : null;
    const displayText =
      allowPretty && !sliced.sliced && rawText.length < 150000 && !jump
        ? formatBody(sliced.text, lang === "markup" ? "text/html" : "application/javascript").formatted
        : sliced.text;
    const chunkInfo = inspectCodeChunk(displayText);

    if (rawText.length > WINDOW_BYTES) {
      const banner = document.createElement("div");
      banner.className = "slice-banner";
      const msg = document.createElement("span");
      const baseMsg = state.showFullScript
        ? `전체 원문 표시 중 (${Math.round(rawText.length / 1024)} KB)`
        : `대용량 파일(${Math.round(rawText.length / 1024)} KB) — 성능 보호를 위해 200 KB 윈도우만 렌더링 중`;
      msg.textContent = chunkInfo.wrapMinified ? `${baseMsg} · 미니파이 줄바꿈 고속 모드` : baseMsg;
      const toggleFullBtn = document.createElement("button");
      toggleFullBtn.className = "btn btn-ghost btn-sm";
      toggleFullBtn.textContent = state.showFullScript ? "200 KB 윈도우로 돌아가기" : "전체 보기";
      toggleFullBtn.addEventListener("click", () => {
        state.showFullScript = !state.showFullScript;
        render();
      });
      banner.append(msg, toggleFullBtn);
      viewerBox.appendChild(banner);
    } else if (!chunkInfo.usePrism) {
      const banner = document.createElement("div");
      banner.className = "slice-banner";
      const msg = document.createElement("span");
      msg.textContent = chunkInfo.wrapMinified
        ? "미니파이 긴 줄 감지 — UI 프리징 방지를 위해 고속 줄바꿈 텍스트 모드로 표시 중"
        : "대용량 청크 — UI 프리징 방지를 위해 고속 텍스트 모드로 표시 중";
      banner.appendChild(msg);
      viewerBox.appendChild(banner);
    }

    const codePre = document.createElement("pre");
    codePre.className = "code-box";
    codePre.style.maxHeight = "68vh";

    renderCodeHighlighted(codePre, displayText, lang, markRange);
    viewerBox.appendChild(codePre);
  }

  function renderDocsMode(rootEl) {
    const layout = document.createElement("div");
    layout.className = "scripts-layout";

    const listBox = document.createElement("div");
    listBox.className = "script-list";

    const listItems = [...state.scripts];
    if (state.selectedScript && !listItems.some((s) => s.id === state.selectedScript.id)) {
      listItems.unshift(state.selectedScript);
    }

    if (listItems.length === 0) {
      const msg = document.createElement("div");
      msg.style.padding = "12px";
      msg.style.color = "var(--text-muted)";
      msg.textContent = "저장된 JS/HTML 문서가 없습니다.";
      listBox.appendChild(msg);
    } else {
      for (const sc of listItems) {
        const row = document.createElement("div");
        row.className = "script-row";
        if (sc.id === state.selectedScriptId) row.classList.add("selected");

        const urlEl = document.createElement("div");
        urlEl.className = "script-url";
        urlEl.textContent = `${sc.origin ? `[${sc.origin}] ` : ""}${sc.path || sc.url}`;

        const meta = document.createElement("div");
        meta.className = "route-meta";
        meta.style.marginTop = "4px";
        const kindB = document.createElement("span");
        kindB.className = `badge ${sc.source_kind === "html" ? "src-FORM" : "src-CALL"}`;
        kindB.textContent = sc.source_kind.toUpperCase();
        meta.appendChild(kindB);

        const sizeB = document.createElement("span");
        sizeB.className = "badge src-STRING";
        sizeB.textContent = `${Math.max(1, Math.round(sc.size_bytes / 1024))} KB`;
        meta.appendChild(sizeB);

        if (sc.is_vendor) {
          const vb = document.createElement("span");
          vb.className = "badge src-VENDOR";
          vb.textContent = "VENDOR";
          meta.appendChild(vb);
        }
        if (sc.analysis_limited) {
          const lb = document.createElement("span");
          lb.className = "badge st-4xx";
          lb.textContent = "문자열 상한";
          meta.appendChild(lb);
        }
        if (sc.analysis_status === "error") {
          const eb = document.createElement("span");
          eb.className = "badge st-5xx";
          eb.textContent = "분석 오류";
          meta.appendChild(eb);
        }

        row.append(urlEl, meta);
        row.addEventListener("click", () => onSelectScript(sc.id));
        listBox.appendChild(row);
      }
    }

    const viewerBox = document.createElement("div");
    const sc = state.selectedScript;
    if (!sc) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "JS · HTML 문서를 선택하세요";
      const p = document.createElement("p");
      p.textContent = "인스펙터의 '원문으로 점프' 또는 왼쪽 문서 목록에서 항목을 선택하면 200 KB 고속 슬라이싱과 구문 강조로 표시됩니다.";
      empty.append(h, p);
      viewerBox.appendChild(empty);
    } else {
      const head = document.createElement("div");
      head.className = "card-header";
      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent = `${sc.url} (${Math.round(sc.size_bytes / 1024)} KB)`;

      const btns = document.createElement("div");
      btns.style.display = "flex";
      btns.style.gap = "6px";

      const copyFullBtn = document.createElement("button");
      copyFullBtn.className = "btn btn-secondary btn-sm";
      copyFullBtn.textContent = "전체 원문 복사";
      copyFullBtn.addEventListener("click", () => {
        navigator.clipboard?.writeText(sc.content || "").then(
          () => onToast(`전체 원문(${sc.content.length.toLocaleString()}자) 복사 완료`),
          () => onToast("복사 실패", true)
        );
      });
      btns.appendChild(copyFullBtn);

      head.append(title, btns);
      viewerBox.appendChild(head);

      if (sc.analysis_status === "error" && sc.error_text) {
        const errBanner = document.createElement("div");
        errBanner.className = "slice-banner";
        errBanner.style.background = "rgba(239, 68, 68, 0.16)";
        errBanner.style.borderColor = "rgba(239, 68, 68, 0.5)";
        errBanner.style.color = "#fecaca";
        errBanner.textContent = `분석 오류: ${sc.error_text}`;
        viewerBox.appendChild(errBanner);
      }

      if (sc.analysis_limited) {
        const warn = document.createElement("div");
        warn.className = "slice-banner";
        warn.textContent = "이 번들은 경로 후보 문자열이 많아 상한에서 일부 STRING 후보가 생략되었습니다 (CALL/TEMPLATE 호출식은 전체 분석됨).";
        viewerBox.appendChild(warn);
      }

      const unresolved = Array.isArray(sc.analysis?.unresolved_sinks) ? sc.analysis.unresolved_sinks : [];
      if (unresolved.length > 0) {
        const det = document.createElement("details");
        det.className = "unresolved-sinks-box";
        const sum = document.createElement("summary");
        sum.textContent = `미해결 동적 HTTP 싱크/래퍼 ${unresolved.length}건 (클릭 시 원문 점프)`;
        det.appendChild(sum);

        const list = document.createElement("div");
        list.className = "unresolved-sinks-list";
        for (const item of unresolved) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "unresolved-sink-item";
          const m = document.createElement("span");
          m.className = `badge m-${item.method || "GET"}`;
          m.textContent = item.method || "GET";
          const calleeEl = document.createElement("span");
          calleeEl.className = "unresolved-sink-callee";
          calleeEl.textContent = `${item.callee || "http"} @ L${item.line}:${item.col ?? 0}`;
          const snipEl = document.createElement("span");
          snipEl.className = "unresolved-sink-snippet";
          snipEl.textContent = item.snippet || "";
          btn.append(m, calleeEl, snipEl);
          btn.addEventListener("click", () => {
            state.showFullScript = false;
            state.jumpTarget = {
              scriptId: sc.id,
              line: item.line,
              col: item.col ?? 0,
              startOffset: item.start_offset,
              endOffset: item.end_offset,
            };
            render();
          });
          list.appendChild(btn);
        }
        det.appendChild(list);
        viewerBox.appendChild(det);
      }

      const rawText = sc.content || "";
      const jump = state.jumpTarget && state.jumpTarget.scriptId === sc.id ? state.jumpTarget : null;
      const lang = sc.source_kind === "html" ? "markup" : "javascript";
      renderWindowedCodeBox(viewerBox, {
        rawText,
        lang,
        jump,
        allowPretty: true,
      });
    }

    layout.append(listBox, viewerBox);
    rootEl.appendChild(layout);
  }

  function renderSourcemapMode(rootEl) {
    if (state.sourcemaps.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "수집된 소스맵(.map)이 없습니다";
      const p = document.createElement("p");
      p.textContent = "대상 앱이 .map 파일 또는 JS 인라인 sourceMappingURL을 제공하면 원본 TypeScript/Vue/React 파일 트리가 자동으로 열립니다.";
      empty.append(h, p);
      rootEl.appendChild(empty);
      return;
    }

    // Controls: sourcemap select, node_modules toggle, search
    const ctrl = document.createElement("div");
    ctrl.className = "ws-toolbar";

    const smSel = document.createElement("select");
    smSel.className = "select select-wide";
    for (const sm of state.sourcemaps) {
      const opt = document.createElement("option");
      opt.value = sm.id;
      opt.textContent = `${sm.url} (앱 ${sm.app_source_count} / 전체 ${sm.source_count})`;
      if (sm.id === state.selectedSourcemapId) opt.selected = true;
      smSel.appendChild(opt);
    }
    smSel.addEventListener("change", () => onSelectSourcemap(smSel.value));

    const nmLabel = document.createElement("label");
    nmLabel.className = "toggle-label";
    const nmChk = document.createElement("input");
    nmChk.type = "checkbox";
    nmChk.checked = state.includeNodeModules;
    nmChk.addEventListener("change", () => onToggleNodeModules(nmChk.checked));
    nmLabel.append(nmChk, document.createTextNode("node_modules 포함"));

    const searchInput = document.createElement("input");
    searchInput.className = "search-input";
    searchInput.type = "search";
    searchInput.placeholder = "원본 소스 키워드 검색 (예: admin, secret, deleteUser)";
    searchInput.value = state.sourcemapSearchQuery;

    const searchBtn = document.createElement("button");
    searchBtn.className = "btn btn-secondary btn-sm";
    searchBtn.textContent = "원본 검색";
    const doSearch = () => onSearchSources(searchInput.value);
    searchBtn.addEventListener("click", doSearch);
    searchInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") doSearch();
    });

    ctrl.append(smSel, nmLabel, searchInput, searchBtn);
    if (state.sourcemapSearchResults !== null) {
      const clearBtn = document.createElement("button");
      clearBtn.className = "btn btn-ghost btn-sm";
      clearBtn.textContent = "트리로 돌아가기";
      clearBtn.addEventListener("click", () => {
        state.sourcemapSearchQuery = "";
        state.sourcemapSearchResults = null;
        render();
      });
      ctrl.appendChild(clearBtn);
    }
    rootEl.appendChild(ctrl);

    const layout = document.createElement("div");
    layout.className = "scripts-layout";

    // Left: search results OR folder tree
    const listBox = document.createElement("div");
    listBox.className = "script-list";

    if (state.sourcemapSearchResults !== null) {
      const matches = state.sourcemapSearchResults;
      if (matches.length === 0) {
        const m = document.createElement("div");
        m.style.padding = "12px";
        m.style.color = "var(--text-muted)";
        m.textContent = `'${state.sourcemapSearchQuery}' 검색 결과가 없습니다.`;
        listBox.appendChild(m);
      } else {
        for (const hit of matches) {
          const row = document.createElement("div");
          row.className = "script-row";
          if (hit.id === state.selectedSourceId) row.classList.add("selected");
          const pEl = document.createElement("div");
          pEl.className = "script-url";
          pEl.textContent = `${hit.source_path} (L${hit.line})`;
          const snip = document.createElement("div");
          snip.style.fontSize = "11px";
          snip.style.color = "var(--text-muted)";
          snip.style.fontFamily = "var(--mono)";
          snip.textContent = hit.snippet;
          row.append(pEl, snip);
          row.addEventListener("click", () =>
            onSelectSource(hit.id, {
              sourceId: hit.id,
              line: hit.line,
              startOffset: hit.start_offset,
              endOffset: hit.end_offset,
            })
          );
          listBox.appendChild(row);
        }
      }
    } else if (state.sourcemapSources.length === 0) {
      const m = document.createElement("div");
      m.style.padding = "12px";
      m.style.color = "var(--text-muted)";
      m.textContent = "표시할 원본 파일이 없습니다. ('node_modules 포함'을 확인해 보세요.)";
      listBox.appendChild(m);
    } else {
      const treeRoot = buildSourceTree(state.sourcemapSources);
      renderTreeNodes(listBox, treeRoot, onSelectSource);
    }

    // Right: source file viewer
    const viewerBox = document.createElement("div");
    const src = state.selectedSource;
    if (!src) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "원본 소스 파일을 선택하세요";
      const p = document.createElement("p");
      p.textContent = "소스맵에 포함된 원본 TypeScript / React / Vue 파일을 200 KB 슬라이싱과 구문 강조로 열람할 수 있습니다.";
      empty.append(h, p);
      viewerBox.appendChild(empty);
    } else {
      const head = document.createElement("div");
      head.className = "card-header";
      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent = `${src.source_path} (${Math.max(1, Math.round(src.size_bytes / 1024))} KB)`;

      const copyBtn = document.createElement("button");
      copyBtn.className = "btn btn-secondary btn-sm";
      copyBtn.textContent = "원본 파일 복사";
      copyBtn.addEventListener("click", () => {
        navigator.clipboard?.writeText(src.content || "").then(
          () => onToast("원본 소스 복사 완료"),
          () => onToast("복사 실패", true)
        );
      });
      head.append(title, copyBtn);
      viewerBox.appendChild(head);

      if (!src.has_content) {
        const warn = document.createElement("div");
        warn.className = "slice-banner";
        warn.textContent = "이 소스맵 항목에는 sourcesContent 원문이 포함되어 있지 않습니다.";
        viewerBox.appendChild(warn);
      } else {
        const rawText = src.content || "";
        const jump =
          state.sourceJumpTarget && state.sourceJumpTarget.sourceId === src.id
            ? state.sourceJumpTarget
            : null;
        renderWindowedCodeBox(viewerBox, {
          rawText,
          lang: langForPath(src.source_path),
          jump,
          allowPretty: false,
        });
      }
    }

    layout.append(listBox, viewerBox);
    rootEl.appendChild(layout);
  }

  return { render };
}
