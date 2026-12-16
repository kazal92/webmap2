import { copyTextToClipboard } from "./clipboard.js";
import {
  buildSourceTree,
  findAllTextMatches,
  inspectCodeChunk,
} from "./format.js";
import { prettyFormatCode, resolvePrettyJumpOffset } from "./pretty_core.js";
import { attachHorizontalSplitter } from "./splitter.js";
import { state } from "./state.js";
import { mountVirtualCodeViewer } from "./virtual_code.js";

const MAX_PRETTY_CACHE_ENTRIES = 6;

function langForPath(filePath) {
  const lower = (filePath || "").toLowerCase();
  if (lower.endsWith(".json")) return "json";
  if (lower.endsWith(".css")) return "css";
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
  let docFindQuery = "";
  let docFindMatches = [];
  let docFindIdx = -1;
  let docFindDocKey = "";
  let docLastJumpSig = "";
  let docSearchMark = null;
  let activeViewer = null;
  let activeInspector = null;

  // Background Web Worker + LRU Pretty Print cache
  let prettyWorker = null;
  let workerUnavailable = false;
  let prettyReqSeq = 0;
  const pendingReqs = new Map();
  const inFlightKeys = new Map();
  const prettyCache = new Map();
  const prettyPrefMap = new Map();

  function cachePrettyResult(cacheKey, value) {
    if (prettyCache.has(cacheKey)) {
      prettyCache.delete(cacheKey);
    }
    prettyCache.set(cacheKey, value);
    while (prettyCache.size > MAX_PRETTY_CACHE_ENTRIES) {
      const oldest = prettyCache.keys().next().value;
      prettyCache.delete(oldest);
    }
  }

  function ensurePrettyWorker() {
    if (workerUnavailable || typeof Worker !== "function") return null;
    if (prettyWorker) return prettyWorker;
    try {
      prettyWorker = new Worker(new URL("./pretty-worker.js", import.meta.url), {
        type: "module",
      });
      prettyWorker.onmessage = (ev) => {
        const msg = ev?.data || {};
        const waiter = pendingReqs.get(msg.reqId);
        if (!waiter) return;
        pendingReqs.delete(msg.reqId);
        inFlightKeys.delete(waiter.cacheKey);
        if (msg.ok) {
          cachePrettyResult(waiter.cacheKey, {
            text: msg.text,
            checkpoints: msg.checkpoints || [],
            lineCount: msg.lineCount || 0,
            elapsedMs: msg.elapsedMs ?? 0,
          });
        }
        waiter.resolve(msg);
      };
      prettyWorker.onerror = () => {
        workerUnavailable = true;
        prettyWorker = null;
        for (const [id, waiter] of pendingReqs.entries()) {
          inFlightKeys.delete(waiter.cacheKey);
          waiter.reject(new Error("Pretty Worker failed"));
          pendingReqs.delete(id);
        }
      };
      return prettyWorker;
    } catch {
      workerUnavailable = true;
      return null;
    }
  }

  function requestPrettyFormat(cacheKey, rawText, lang) {
    if (prettyCache.has(cacheKey)) {
      return Promise.resolve(prettyCache.get(cacheKey));
    }
    if (inFlightKeys.has(cacheKey)) {
      return inFlightKeys.get(cacheKey);
    }

    const promise = new Promise((resolve) => {
      const w = ensurePrettyWorker();
      if (!w) {
        try {
          const started = performance.now();
          const res = prettyFormatCode(rawText, lang);
          const entry = {
            text: res.text,
            checkpoints: res.checkpoints || [],
            lineCount: res.lineCount || 0,
            elapsedMs: Math.round(performance.now() - started),
          };
          cachePrettyResult(cacheKey, entry);
          inFlightKeys.delete(cacheKey);
          resolve(entry);
        } catch {
          inFlightKeys.delete(cacheKey);
          resolve(null);
        }
        return;
      }

      const reqId = ++prettyReqSeq;
      pendingReqs.set(reqId, {
        cacheKey,
        resolve: () => resolve(prettyCache.get(cacheKey) || null),
        reject: () => {
          // Fallback to sync formatter on worker error
          try {
            const res = prettyFormatCode(rawText, lang);
            const entry = {
              text: res.text,
              checkpoints: res.checkpoints || [],
              lineCount: res.lineCount || 0,
              elapsedMs: 0,
            };
            cachePrettyResult(cacheKey, entry);
            resolve(entry);
          } catch {
            resolve(null);
          }
        },
      });
      w.postMessage({ reqId, rawText, lang });
    });

    inFlightKeys.set(cacheKey, promise);
    return promise;
  }

  function wantsPrettyFor(docKey, rawText, autoPrettyOnMinified) {
    if (prettyPrefMap.has(docKey)) {
      return Boolean(prettyPrefMap.get(docKey));
    }
    if (!autoPrettyOnMinified) return false;
    const text = typeof rawText === "string" ? rawText : "";
    if (!text) return false;
    if (inspectCodeChunk(text).wrapMinified) return true;
    // Also auto-pretty compact single-line or dense HTML/JS/JSON files (like SPA index.html)
    const lines = text.split("\n");
    const avgLen = text.length / Math.max(1, lines.length);
    if (text.length >= 160 && avgLen > 160) return true;
    if (text.trimStart().startsWith("<") && lines.length <= 6 && text.length >= 120) return true;
    return false;
  }

  function currentDocKey() {
    if (state.scriptsSubTab === "sourcemaps") {
      const srcId = state.selectedSource?.id || "";
      const j = state.sourceJumpTarget;
      const jumpKey = j && j.sourceId === srcId ? `${j.line}:${j.startOffset}:${j.endOffset}` : "";
      return `sm:${srcId}:${jumpKey}`;
    }
    const scId = state.selectedScript?.id || "";
    const j = state.jumpTarget;
    const jumpKey = j && j.scriptId === scId ? `${j.line}:${j.startOffset}:${j.endOffset}` : "";
    return `doc:${scId}:${jumpKey}`;
  }

  function render({ preserveScroll = false } = {}) {
    const prevSubTab = panel.dataset.renderedSubTab || "";
    const prevListScrollTop = panel.querySelector(".script-list")?.scrollTop ?? 0;
    const prevScroller = panel.querySelector(".vcode-viewport") || panel.querySelector(".code-box");
    const prevCodeScrollTop = prevScroller?.scrollTop ?? 0;
    const prevCodeScrollLeft = prevScroller?.scrollLeft ?? 0;
    const prevUnresolvedDetails = panel.querySelector(".unresolved-sinks-box");
    const prevUnresolvedOpen = Boolean(prevUnresolvedDetails?.open);
    const prevUnresolvedListScrollTop = panel.querySelector(".unresolved-sinks-list")?.scrollTop ?? 0;
    const rightPane = document.getElementById("rightPane");
    const prevRightScrollTop = rightPane?.scrollTop ?? 0;
    const nextDocKey = currentDocKey();

    if (activeInspector) {
      activeInspector.dispose();
      activeInspector = null;
    }
    if (activeViewer) {
      activeViewer.destroy();
      activeViewer = null;
    }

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

    const sameSubTab = prevSubTab === state.scriptsSubTab;
    const sameDoc = sameSubTab && nextDocKey === lastRenderedDocKey;
    const scrollRestore =
      (preserveScroll || sameDoc)
        ? { scrollTop: prevCodeScrollTop, scrollLeft: prevCodeScrollLeft }
        : { scrollTop: 0, scrollLeft: 0 };

    if (state.scriptsSubTab === "sourcemaps") {
      renderSourcemapMode(panel, scrollRestore);
    } else {
      renderDocsMode(panel, scrollRestore);
    }

    if (sameSubTab) {
      const listBox = panel.querySelector(".script-list");
      if (listBox) listBox.scrollTop = prevListScrollTop;
    }

    if (preserveScroll || sameDoc) {
      const unresolvedDetails = panel.querySelector(".unresolved-sinks-box");
      if (unresolvedDetails) unresolvedDetails.open = prevUnresolvedOpen;
      const unresolvedList = panel.querySelector(".unresolved-sinks-list");
      if (unresolvedList) unresolvedList.scrollTop = prevUnresolvedListScrollTop;

      if (rightPane && state.activeTab === "scripts") {
        rightPane.scrollTop = prevRightScrollTop;
      }
    }

    panel.dataset.renderedSubTab = state.scriptsSubTab;
    lastRenderedDocKey = nextDocKey;
  }

  function mountCodeInspector(
    viewerBox,
    {
      docKey,
      rawText,
      lang,
      jump,
      autoPrettyOnMinified,
      initialScroll = { scrollTop: 0, scrollLeft: 0 },
      headerButtonsEl,
      beforeCodeHostEl = null,
    }
  ) {
    const cacheKey = `${docKey}:${rawText.length}:${lang}`;
    const nextJumpSig = jump ? `${jump.line}:${jump.startOffset}:${jump.endOffset}` : "";
    if (docFindDocKey !== docKey || docLastJumpSig !== nextJumpSig) {
      docFindDocKey = docKey;
      docLastJumpSig = nextJumpSig;
      docSearchMark = null;
      docFindIdx = -1;
    }

    const prettyBtn = document.createElement("button");
    prettyBtn.type = "button";
    prettyBtn.className = "btn btn-ghost btn-sm btn-pretty";
    prettyBtn.textContent = "{} 들여쓰기";
    prettyBtn.title = "미니파이 JS/HTML 코드를 백그라운드 Web Worker로 가독성 있게 정렬합니다";

    const copyPrettyBtn = document.createElement("button");
    copyPrettyBtn.type = "button";
    copyPrettyBtn.className = "btn btn-ghost btn-sm hidden";
    copyPrettyBtn.textContent = "정렬본 복사";

    headerButtonsEl.prepend(copyPrettyBtn);
    headerButtonsEl.prepend(prettyBtn);

    // Search + Line Jump Bar
    const findBar = document.createElement("div");
    findBar.className = "code-find-bar";

    const findInp = document.createElement("input");
    findInp.type = "search";
    findInp.id = state.scriptsSubTab === "sourcemaps" ? "sourcemapCodeFindInput" : "scriptFindInput";
    findInp.className = "search-input";
    findInp.placeholder = "본문 키워드 찾기 (Enter 다음)...";
    findInp.value = docFindQuery;

    const prevBtn = document.createElement("button");
    prevBtn.type = "button";
    prevBtn.className = "btn btn-ghost btn-xs";
    prevBtn.textContent = "▲ 이전";

    const nextBtn = document.createElement("button");
    nextBtn.type = "button";
    nextBtn.className = "btn btn-ghost btn-xs";
    nextBtn.textContent = "▼ 다음";

    const matchCountEl = document.createElement("span");
    matchCountEl.className = "code-find-count";

    const lineInp = document.createElement("input");
    lineInp.type = "number";
    lineInp.min = "1";
    lineInp.className = "search-input line-jump-input";
    lineInp.placeholder = "줄 번호";

    const lineGoBtn = document.createElement("button");
    lineGoBtn.type = "button";
    lineGoBtn.className = "btn btn-ghost btn-xs";
    lineGoBtn.textContent = "L:이동";

    findBar.append(findInp, prevBtn, nextBtn, matchCountEl, lineInp, lineGoBtn);
    viewerBox.appendChild(findBar);

    if (beforeCodeHostEl) {
      viewerBox.appendChild(beforeCodeHostEl);
    }

    const statusBar = document.createElement("div");
    statusBar.className = "vcode-status-bar";
    viewerBox.appendChild(statusBar);

    const codeHost = document.createElement("div");
    viewerBox.appendChild(codeHost);

    let disposed = false;

    const getActiveText = () => {
      const wantsPretty = wantsPrettyFor(docKey, rawText, autoPrettyOnMinified);
      const cached = prettyCache.get(cacheKey);
      return wantsPretty && cached ? cached.text : rawText;
    };

    const syncFindMatches = () => {
      const text = getActiveText();
      docFindMatches = findAllTextMatches(text, docFindQuery);
      if (!docFindQuery.trim()) {
        docFindIdx = -1;
        docSearchMark = null;
        matchCountEl.textContent = "";
        prevBtn.disabled = true;
        nextBtn.disabled = true;
      } else if (docFindMatches.length === 0) {
        docFindIdx = -1;
        docSearchMark = null;
        matchCountEl.textContent = "0건";
        prevBtn.disabled = true;
        nextBtn.disabled = true;
      } else {
        if (docFindIdx < 0 || docFindIdx >= docFindMatches.length) docFindIdx = 0;
        matchCountEl.textContent = `${docFindIdx + 1} / ${docFindMatches.length}${docFindMatches.length >= 500 ? "+" : ""}`;
        prevBtn.disabled = false;
        nextBtn.disabled = false;
      }
    };

    const paintCode = ({ preserveCurrentScroll = false } = {}) => {
      if (disposed) return;
      const savedScroll =
        preserveCurrentScroll && activeViewer
          ? activeViewer.getScrollState()
          : initialScroll;
      if (activeViewer) {
        activeViewer.destroy();
        activeViewer = null;
      }

      const wantsPretty = wantsPrettyFor(docKey, rawText, autoPrettyOnMinified);
      const cached = prettyCache.get(cacheKey) || null;
      const isWorkerPending = wantsPretty && !cached;
      const displayText = wantsPretty && cached ? cached.text : rawText;

      prettyBtn.classList.toggle("active", wantsPretty);
      prettyBtn.textContent = isWorkerPending ? "{} 정렬 중..." : "{} 들여쓰기";
      copyPrettyBtn.classList.toggle("hidden", !(wantsPretty && cached));
      copyPrettyBtn.onclick = () => {
        if (!cached) return;
        copyTextToClipboard(cached.text).then(
          () => onToast(`정렬본(${cached.text.length.toLocaleString()}자) 복사 완료`),
          () => onToast("복사 실패", true)
        );
      };

      // Resolve markRange in active displayText
      let markRange = null;
      if (docSearchMark) {
        markRange = docSearchMark;
      } else if (jump) {
        if (wantsPretty && cached) {
          markRange = resolvePrettyJumpOffset(
            rawText,
            cached.text,
            jump.startOffset,
            jump.endOffset,
            cached.checkpoints
          );
        } else {
          markRange = { start: jump.startOffset, end: jump.endOffset };
        }
      }

      activeViewer = mountVirtualCodeViewer(codeHost, {
        text: displayText,
        lang,
        markRange,
        initialScrollTop: markRange ? 0 : savedScroll.scrollTop,
        initialScrollLeft: markRange ? 0 : savedScroll.scrollLeft,
      });

      const kb = Math.max(1, Math.round(rawText.length / 1024));
      const modeBadge = isWorkerPending
        ? "Web Worker 들여쓰기 변환 중... (원문 가상 스크롤 우선 표시)"
        : wantsPretty && cached
          ? `Pretty Print (Web Worker · ${cached.elapsedMs}ms)`
          : "원문(Raw) 모드";
      statusBar.textContent =
        `전체 ${activeViewer.lineCount.toLocaleString()}줄 · ${kb.toLocaleString()} KB 가상 스크롤 · ${modeBadge}` +
        (jump ? ` · 점프 L${jump.line}:${jump.col ?? 0}` : "");

      if (isWorkerPending) {
        requestPrettyFormat(cacheKey, rawText, lang).then((entry) => {
          if (disposed || !entry || !document.body.contains(codeHost)) return;
          if (!wantsPrettyFor(docKey, rawText, autoPrettyOnMinified)) return;
          syncFindMatches();
          if (docFindIdx >= 0 && docFindMatches[docFindIdx]) {
            const m = docFindMatches[docFindIdx];
            docSearchMark = { start: m.start, end: m.end };
          }
          paintCode({ preserveCurrentScroll: false });
        });
      }
    };

    prettyBtn.addEventListener("click", () => {
      const next = !wantsPrettyFor(docKey, rawText, autoPrettyOnMinified);
      prettyPrefMap.set(docKey, next);
      docSearchMark = null;
      syncFindMatches();
      if (docFindIdx >= 0 && docFindMatches[docFindIdx]) {
        const m = docFindMatches[docFindIdx];
        docSearchMark = { start: m.start, end: m.end };
      }
      paintCode({ preserveCurrentScroll: true });
    });

    const stepMatch = (delta) => {
      if (docFindMatches.length === 0) return;
      docFindIdx = (docFindIdx + delta + docFindMatches.length) % docFindMatches.length;
      const m = docFindMatches[docFindIdx];
      docSearchMark = { start: m.start, end: m.end };
      syncFindMatches();
      paintCode({ preserveCurrentScroll: false });
    };

    findInp.addEventListener("input", () => {
      docFindQuery = findInp.value;
      docFindIdx = 0;
      syncFindMatches();
      if (docFindIdx >= 0 && docFindMatches[docFindIdx]) {
        const m = docFindMatches[docFindIdx];
        docSearchMark = { start: m.start, end: m.end };
      } else {
        docSearchMark = null;
      }
      paintCode({ preserveCurrentScroll: true });
    });

    findInp.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        stepMatch(ev.shiftKey ? -1 : 1);
      }
    });
    prevBtn.addEventListener("click", () => stepMatch(-1));
    nextBtn.addEventListener("click", () => stepMatch(1));

    const goToLine = () => {
      const ln = Number(lineInp.value);
      if (!Number.isFinite(ln) || ln < 1) return;
      activeViewer?.scrollToLine(Math.floor(ln));
    };
    lineGoBtn.addEventListener("click", goToLine);
    lineInp.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        goToLine();
      }
    });

    syncFindMatches();
    paintCode({ preserveCurrentScroll: false });
    return {
      repaint: () => {
        docSearchMark = null;
        syncFindMatches();
        paintCode({ preserveCurrentScroll: false });
      },
      dispose: () => {
        disposed = true;
      },
    };
  }

  function renderDocsListItems(listBox) {
    listBox.textContent = "";
    let listItems = [...state.scripts];
    if (state.selectedScript && !listItems.some((s) => s.id === state.selectedScript.id)) {
      listItems.unshift(state.selectedScript);
    }
    const q = (state.scriptFilters?.search || "").trim().toLowerCase();
    const hideVendor = Boolean(state.scriptFilters?.hideVendor);
    listItems = listItems.filter((sc) => {
      if (hideVendor && sc.is_vendor && sc.id !== state.selectedScriptId) return false;
      if (q) {
        const hay = `${sc.origin || ""} ${sc.path || ""} ${sc.url || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (listItems.length === 0) {
      const msg = document.createElement("div");
      msg.style.padding = "12px";
      msg.style.color = "var(--text-muted)";
      msg.textContent =
        state.scripts.length === 0
          ? "저장된 JS/HTML 문서가 없습니다."
          : "조건에 맞는 JS/HTML 문서가 없습니다.";
      listBox.appendChild(msg);
      return;
    }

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

  function renderDocsMode(rootEl, initialScroll) {
    const layout = document.createElement("div");
    layout.className = "scripts-layout";

    const leftCol = document.createElement("div");
    leftCol.className = "scripts-left-col";

    const listFilterBar = document.createElement("div");
    listFilterBar.className = "scripts-list-filters";

    const fileSearchInp = document.createElement("input");
    fileSearchInp.type = "search";
    fileSearchInp.id = "scriptListSearchInput";
    fileSearchInp.className = "search-input";
    fileSearchInp.placeholder = "파일명/경로 검색...";
    fileSearchInp.value = state.scriptFilters?.search || "";

    const vendorLbl = document.createElement("label");
    vendorLbl.className = "toggle-label";
    const vendorChk = document.createElement("input");
    vendorChk.type = "checkbox";
    vendorChk.checked = Boolean(state.scriptFilters?.hideVendor);
    vendorLbl.append(vendorChk, document.createTextNode(" 벤더 제외"));

    listFilterBar.append(fileSearchInp, vendorLbl);

    const listBox = document.createElement("div");
    listBox.className = "script-list";

    fileSearchInp.addEventListener("input", () => {
      state.scriptFilters.search = fileSearchInp.value;
      renderDocsListItems(listBox);
    });
    vendorChk.addEventListener("change", () => {
      state.scriptFilters.hideVendor = vendorChk.checked;
      renderDocsListItems(listBox);
    });

    renderDocsListItems(listBox);
    leftCol.append(listFilterBar, listBox);

    const viewerBox = document.createElement("div");
    const docsSplitter = document.createElement("div");
    docsSplitter.className = "panel-splitter";

    layout.append(leftCol, docsSplitter, viewerBox);
    rootEl.appendChild(layout);

    attachHorizontalSplitter({
      container: layout,
      splitter: docsSplitter,
      cssVar: "--scripts-left-width",
      storageKey: "webmap2_scripts_left_width",
      defaultWidth: 310,
      minWidth: 220,
      maxWidth: 600,
      reserveRight: 280,
    });

    const sc = state.selectedScript;
    if (!sc) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "JS · HTML 문서를 선택하세요";
      const p = document.createElement("p");
      p.textContent =
        "인스펙터의 '원문으로 점프' 또는 왼쪽 문서 목록에서 항목을 선택하면 Web Worker Pretty Print와 가상 스크롤로 전체 파일을 끊김 없이 열람할 수 있습니다.";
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
      btns.style.flexWrap = "wrap";

      const copyFullBtn = document.createElement("button");
      copyFullBtn.className = "btn btn-secondary btn-sm";
      copyFullBtn.textContent = "전체 원문 복사";
      copyFullBtn.addEventListener("click", () => {
        copyTextToClipboard(sc.content || "").then(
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
        warn.textContent =
          "이 번들은 경로 후보 문자열이 많아 상한에서 일부 STRING 후보가 생략되었습니다 (CALL/TEMPLATE 호출식은 전체 분석됨).";
        viewerBox.appendChild(warn);
      }

      const rawText = sc.content || "";
      const lang = sc.source_kind === "html" ? "markup" : "javascript";
      const jump = state.jumpTarget && state.jumpTarget.scriptId === sc.id ? state.jumpTarget : null;

      let sinkDetails = null;
      const unresolved = Array.isArray(sc.analysis?.unresolved_sinks) ? sc.analysis.unresolved_sinks : [];
      if (unresolved.length > 0) {
        sinkDetails = document.createElement("details");
        sinkDetails.className = "unresolved-sinks-box";
        const sum = document.createElement("summary");
        sum.textContent = `미해결 동적 HTTP 싱크/래퍼 ${unresolved.length}건 (클릭 시 원문 점프)`;
        sinkDetails.appendChild(sum);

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
        sinkDetails.appendChild(list);
      }

      activeInspector = mountCodeInspector(viewerBox, {
        docKey: `doc:${sc.id}`,
        rawText,
        lang,
        jump,
        autoPrettyOnMinified: true,
        initialScroll,
        headerButtonsEl: btns,
        beforeCodeHostEl: sinkDetails,
      });
    }
  }

  function renderSourcemapMode(rootEl, initialScroll) {
    if (state.sourcemaps.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "수집된 소스맵(.map)이 없습니다";
      const p = document.createElement("p");
      p.textContent =
        "대상 앱이 .map 파일 또는 JS 인라인 sourceMappingURL을 제공하면 원본 TypeScript/Vue/React 파일 트리가 자동으로 열립니다.";
      empty.append(h, p);
      rootEl.appendChild(empty);
      return;
    }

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

    const listBox = document.createElement("div");
    listBox.className = "script-list";

    if (state.sourcemapSearchResults !== null) {
      const matches = state.sourcemapSearchResults;
      if (matches.length === 0) {
        const m = document.createElement("div");
        m.style.padding = "12px";
        m.style.color = "var(--text-muted)";
        m.textContent = "검색 결과가 없습니다.";
        listBox.appendChild(m);
      } else {
        for (const m of matches) {
          const item = document.createElement("div");
          item.className = "sm-search-item";
          const pathEl = document.createElement("div");
          pathEl.className = "script-url";
          pathEl.textContent = `${m.source_path} : L${m.line}`;
          const snip = document.createElement("div");
          snip.className = "evidence-snippet";
          snip.style.marginTop = "4px";
          snip.textContent = m.snippet;
          item.append(pathEl, snip);
          item.addEventListener("click", () => {
            onSelectSource(m.source_id, {
              sourceId: m.source_id,
              line: m.line,
              startOffset: m.match_start,
              endOffset: m.match_end,
            });
          });
          listBox.appendChild(item);
        }
      }
    } else {
      const treeRoot = buildSourceTree(state.sourcemapSources);
      renderTreeNodes(listBox, treeRoot, onSelectSource);
    }

    const viewerBox = document.createElement("div");
    const smSplitter = document.createElement("div");
    smSplitter.className = "panel-splitter";

    layout.append(listBox, smSplitter, viewerBox);
    rootEl.appendChild(layout);

    attachHorizontalSplitter({
      container: layout,
      splitter: smSplitter,
      cssVar: "--scripts-left-width",
      storageKey: "webmap2_scripts_left_width",
      defaultWidth: 310,
      minWidth: 220,
      maxWidth: 600,
      reserveRight: 280,
    });

    const src = state.selectedSource;
    if (!src) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "원본 소스 파일을 선택하세요";
      const p = document.createElement("p");
      p.textContent =
        "소스맵에 포함된 원본 TypeScript / React / Vue 파일을 전체 가상 스크롤과 구문 강조로 열람할 수 있습니다.";
      empty.append(h, p);
      viewerBox.appendChild(empty);
    } else {
      const head = document.createElement("div");
      head.className = "card-header";
      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent = `${src.source_path} (${Math.max(1, Math.round(src.size_bytes / 1024))} KB)`;

      const btns = document.createElement("div");
      btns.style.display = "flex";
      btns.style.gap = "6px";
      btns.style.flexWrap = "wrap";

      const copyBtn = document.createElement("button");
      copyBtn.className = "btn btn-secondary btn-sm";
      copyBtn.textContent = "원본 파일 복사";
      copyBtn.addEventListener("click", () => {
        copyTextToClipboard(src.content || "").then(
          () => onToast("원본 소스 복사 완료"),
          () => onToast("복사 실패", true)
        );
      });
      btns.appendChild(copyBtn);
      head.append(title, btns);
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
        activeInspector = mountCodeInspector(viewerBox, {
          docKey: `sm:${src.id}`,
          rawText,
          lang: langForPath(src.source_path),
          jump,
          autoPrettyOnMinified: false,
          initialScroll,
          headerButtonsEl: btns,
        });
      }
    }
  }

  return { render };
}
