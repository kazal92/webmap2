/**
 * Zero-innerHTML virtualized code viewer supporting multi-MB files without UI freezing.
 */
import { renderCodeLineHighlighted } from "./highlight.js";

export function buildVirtualRows(text, { maxChunkChars = 2000 } = {}) {
  const src = typeof text === "string" ? text : "";
  const rows = [];
  if (!src) {
    return { rows, totalChars: 0, lineCount: 0 };
  }

  let lineNumber = 1;
  let pos = 0;
  const len = src.length;
  const chunkLimit = Math.max(120, Number(maxChunkChars) || 2000);

  while (pos <= len) {
    const nl = src.indexOf("\n", pos);
    const rawLineEnd = nl === -1 ? len : nl;
    const lineEnd =
      rawLineEnd > pos && src.charCodeAt(rawLineEnd - 1) === 13 ? rawLineEnd - 1 : rawLineEnd;
    const lineLen = lineEnd - pos;

    if (lineLen <= chunkLimit) {
      rows.push({
        rowIndex: rows.length,
        lineNumber,
        isContinuation: false,
        text: src.slice(pos, lineEnd),
        startOffset: pos,
        endOffset: lineEnd,
      });
    } else {
      let cPos = pos;
      let chunkIdx = 0;
      while (cPos < lineEnd) {
        const cEnd = Math.min(lineEnd, cPos + chunkLimit);
        rows.push({
          rowIndex: rows.length,
          lineNumber,
          isContinuation: chunkIdx > 0,
          text: src.slice(cPos, cEnd),
          startOffset: cPos,
          endOffset: cEnd,
        });
        cPos = cEnd;
        chunkIdx += 1;
      }
    }

    if (nl === -1) break;
    pos = nl + 1;
    lineNumber += 1;
  }

  return { rows, totalChars: len, lineCount: lineNumber };
}

export function findRowIndexForOffset(rows, offset) {
  if (!Array.isArray(rows) || rows.length === 0) return -1;
  const target = Number(offset) || 0;
  if (target <= rows[0].startOffset) return 0;
  let lo = 0;
  let hi = rows.length - 1;
  let best = 0;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const r = rows[mid];
    if (target < r.startOffset) {
      hi = mid - 1;
    } else if (target >= r.endOffset && mid < rows.length - 1 && target >= rows[mid + 1].startOffset) {
      best = mid + 1;
      lo = mid + 1;
    } else {
      return mid;
    }
  }
  return Math.max(0, Math.min(rows.length - 1, best));
}

export function computeVisibleRange(
  scrollTop,
  viewportHeight,
  totalRows,
  { rowHeight = 20, overscan = 15 } = {}
) {
  const count = Math.max(0, Number(totalRows) || 0);
  const rh = Math.max(12, Number(rowHeight) || 20);
  const totalHeight = count * rh;
  if (count === 0) {
    return { startRow: 0, endRow: -1, offsetY: 0, totalHeight: 0 };
  }
  const top = Math.max(0, Number(scrollTop) || 0);
  const vh = Math.max(rh, Number(viewportHeight) || 480);
  const firstVisible = Math.floor(top / rh);
  const visibleCount = Math.ceil(vh / rh);
  const startRow = Math.max(0, firstVisible - overscan);
  const endRow = Math.min(count - 1, firstVisible + visibleCount + overscan);
  return {
    startRow,
    endRow,
    offsetY: startRow * rh,
    totalHeight,
  };
}

export function mountVirtualCodeViewer(
  host,
  {
    text = "",
    lang = "javascript",
    markRange = null,
    rowHeight = 20,
    initialScrollTop = 0,
    initialScrollLeft = 0,
  } = {}
) {
  host.textContent = "";
  const { rows, lineCount } = buildVirtualRows(text);

  const viewport = document.createElement("div");
  viewport.className = "vcode-viewport code-box";
  viewport.tabIndex = 0;

  if (rows.length === 0) {
    const empty = document.createElement("div");
    empty.className = "vcode-empty";
    empty.textContent = "(내용 없음)";
    viewport.appendChild(empty);
    host.appendChild(viewport);
    return {
      lineCount: 0,
      scrollToOffset: () => {},
      scrollToLine: () => {},
      getScrollState: () => ({ scrollTop: 0, scrollLeft: 0 }),
      destroy: () => {},
    };
  }

  const spacer = document.createElement("div");
  spacer.className = "vcode-spacer";

  const winEl = document.createElement("div");
  winEl.className = "vcode-window";

  spacer.appendChild(winEl);
  viewport.appendChild(spacer);
  host.appendChild(viewport);

  let renderedStart = -1;
  let renderedEnd = -1;
  let rafId = 0;
  let destroyed = false;

  const paintVisible = (force = false) => {
    if (destroyed) return;
    const vh = viewport.clientHeight || 520;
    const range = computeVisibleRange(viewport.scrollTop, vh, rows.length, { rowHeight });
    spacer.style.height = `${range.totalHeight}px`;

    if (!force && range.startRow === renderedStart && range.endRow === renderedEnd) {
      return;
    }
    renderedStart = range.startRow;
    renderedEnd = range.endRow;
    winEl.style.transform = `translateY(${range.offsetY}px)`;

    const frag = document.createDocumentFragment();
    for (let idx = range.startRow; idx <= range.endRow; idx += 1) {
      const r = rows[idx];
      const rowEl = document.createElement("div");
      rowEl.className = "vcode-line";
      rowEl.style.height = `${rowHeight}px`;

      let localMark = null;
      if (markRange && r.endOffset > markRange.start && r.startOffset < markRange.end) {
        rowEl.classList.add("has-mark");
        localMark = {
          start: Math.max(0, markRange.start - r.startOffset),
          end: Math.min(r.text.length, markRange.end - r.startOffset),
        };
      }

      const gutter = document.createElement("span");
      gutter.className = "vcode-gutter";
      gutter.textContent = r.isContinuation ? "↳" : String(r.lineNumber);

      const content = document.createElement("span");
      content.className = "vcode-content";
      renderCodeLineHighlighted(content, r.text, lang, localMark);

      rowEl.append(gutter, content);
      frag.appendChild(rowEl);
    }

    winEl.textContent = "";
    winEl.appendChild(frag);
  };

  const onScroll = () => {
    if (rafId || destroyed) return;
    rafId = requestAnimationFrame(() => {
      rafId = 0;
      paintVisible(false);
    });
  };
  viewport.addEventListener("scroll", onScroll, { passive: true });

  const scrollToRow = (rowIdx, { center = true } = {}) => {
    if (destroyed || rowIdx < 0 || rowIdx >= rows.length) return;
    const vh = viewport.clientHeight || 520;
    const topPos = center
      ? Math.max(0, rowIdx * rowHeight - Math.floor(vh / 2) + Math.floor(rowHeight / 2))
      : rowIdx * rowHeight;
    viewport.scrollTop = topPos;
    paintVisible(true);
  };

  const scrollToOffset = (offset) => {
    const idx = findRowIndexForOffset(rows, offset);
    if (idx >= 0) scrollToRow(idx, { center: true });
  };

  const scrollToLine = (lineNum) => {
    const targetLine = Math.max(1, Number(lineNum) || 1);
    const idx = rows.findIndex((r) => r.lineNumber >= targetLine);
    scrollToRow(idx >= 0 ? idx : rows.length - 1, { center: true });
  };

  // Initial scroll / jump positioning
  spacer.style.height = `${rows.length * rowHeight}px`;
  if (markRange) {
    const targetRow = findRowIndexForOffset(rows, markRange.start);
    const vh = viewport.clientHeight || 520;
    viewport.scrollTop = Math.max(0, targetRow * rowHeight - Math.floor(vh / 2) + Math.floor(rowHeight / 2));
  } else {
    if (initialScrollTop > 0) viewport.scrollTop = initialScrollTop;
    if (initialScrollLeft > 0) viewport.scrollLeft = initialScrollLeft;
  }
  paintVisible(true);
  // Re-measure once after layout settle so actual viewport height fills smoothly
  requestAnimationFrame(() => {
    if (destroyed) return;
    if (markRange) {
      const targetRow = findRowIndexForOffset(rows, markRange.start);
      const vh = viewport.clientHeight || 520;
      viewport.scrollTop = Math.max(0, targetRow * rowHeight - Math.floor(vh / 2) + Math.floor(rowHeight / 2));
    }
    paintVisible(true);
  });

  return {
    lineCount,
    scrollToOffset,
    scrollToLine,
    getScrollState: () => ({
      scrollTop: viewport.scrollTop,
      scrollLeft: viewport.scrollLeft,
    }),
    destroy: () => {
      destroyed = true;
      if (rafId) cancelAnimationFrame(rafId);
      viewport.removeEventListener("scroll", onScroll);
    },
  };
}
