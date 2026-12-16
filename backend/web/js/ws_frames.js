import { copyTextToClipboard } from "./clipboard.js";
import { formatWsPayload } from "./format.js";
import { renderCodeHighlighted } from "./highlight.js";
import { state } from "./state.js";

export function initWsFrames({ onReloadWs, onToast }) {
  const panel = document.getElementById("tabWs");

  function render() {
    const prevListScrollTop = panel.querySelector(".ws-frame-list")?.scrollTop ?? 0;
    const prevDetailScrollTop = panel.querySelector(".ws-payload-code")?.scrollTop ?? 0;
    const prevFrameId = panel.dataset.renderedFrameId || "";
    const rightPane = document.getElementById("rightPane");
    const prevRightScrollTop = rightPane?.scrollTop ?? 0;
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

    // Toolbar: connection selector, protocol/direction chips, payload search
    const bar = document.createElement("div");
    bar.className = "ws-toolbar";

    const connSel = document.createElement("select");
    connSel.className = "select select-wide";
    const allOpt = document.createElement("option");
    allOpt.value = "";
    allOpt.textContent = `전체 연결 (${state.wsConnections.length})`;
    connSel.appendChild(allOpt);
    for (const c of state.wsConnections) {
      const opt = document.createElement("option");
      opt.value = c.connection_id;
      opt.textContent = `[${c.protocol.toUpperCase()}] ${c.url} (S:${c.sent_count} / R:${c.received_count})`;
      if (c.connection_id === state.wsFilters.connectionId) opt.selected = true;
      connSel.appendChild(opt);
    }
    connSel.addEventListener("change", () => {
      state.wsFilters.connectionId = connSel.value;
      onReloadWs();
    });

    for (const [val, lbl] of [
      ["all", "전체 프로토콜"],
      ["ws", "WS"],
      ["sse", "SSE"],
    ]) {
      const btn = document.createElement("button");
      btn.className = `chip ${state.wsFilters.protocol === val ? "active" : ""}`;
      btn.textContent = lbl;
      btn.addEventListener("click", () => {
        state.wsFilters.protocol = val;
        onReloadWs();
      });
      bar.appendChild(btn);
    }

    for (const [val, lbl] of [
      ["all", "전체 방향"],
      ["sent", "SENT"],
      ["received", "RECV"],
    ]) {
      const btn = document.createElement("button");
      btn.className = `chip ${state.wsFilters.direction === val ? "active" : ""}`;
      btn.textContent = lbl;
      btn.addEventListener("click", () => {
        state.wsFilters.direction = val;
        onReloadWs();
      });
      bar.appendChild(btn);
    }

    const searchInput = document.createElement("input");
    searchInput.className = "search-input";
    searchInput.type = "search";
    searchInput.placeholder = "프레임 페이로드 검색...";
    searchInput.value = state.wsFilters.search;
    searchInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        state.wsFilters.search = searchInput.value;
        onReloadWs();
      }
    });

    const searchBtn = document.createElement("button");
    searchBtn.className = "btn btn-secondary btn-sm";
    searchBtn.textContent = "검색";
    searchBtn.addEventListener("click", () => {
      state.wsFilters.search = searchInput.value;
      onReloadWs();
    });

    bar.prepend(connSel);
    bar.append(searchInput, searchBtn);
    panel.appendChild(bar);

    if (state.wsFrames.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "수집된 WebSocket · SSE 프레임이 없습니다";
      const p = document.createElement("p");
      p.textContent = "실시간 채팅·알림·스트리밍(WS/SSE) 트래픽이 캡처되면 송수신 프레임이 시간순으로 표시됩니다.";
      empty.append(h, p);
      panel.appendChild(empty);
      return;
    }

    const split = document.createElement("div");
    split.className = "ws-split";

    // Frame table
    const listCard = document.createElement("div");
    listCard.className = "card ws-frame-list";
    listCard.style.maxHeight = "70vh";
    listCard.style.overflow = "auto";
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const hrow = document.createElement("tr");
    for (const col of ["방향", "프로토콜", "이벤트/URL", "크기", "페이로드 미리보기"]) {
      const th = document.createElement("th");
      th.textContent = col;
      hrow.appendChild(th);
    }
    thead.appendChild(hrow);

    const tbody = document.createElement("tbody");
    for (const f of state.wsFrames) {
      const tr = document.createElement("tr");
      if (f.id === state.selectedWsFrameId) {
        tr.style.background = "var(--accent-dim)";
      }

      const tdDir = document.createElement("td");
      const dBadge = document.createElement("span");
      dBadge.className = `badge ${f.direction === "sent" ? "ws-sent" : "ws-recv"}`;
      dBadge.textContent = f.direction === "sent" ? "SENT" : "RECV";
      tdDir.appendChild(dBadge);

      const tdProto = document.createElement("td");
      tdProto.textContent = f.protocol.toUpperCase();

      const tdUrl = document.createElement("td");
      tdUrl.textContent = f.event_type ? `[${f.event_type}] ${f.url}` : f.url;

      const tdSize = document.createElement("td");
      tdSize.textContent = `${f.payload_size} B`;

      const tdPrev = document.createElement("td");
      tdPrev.style.fontFamily = "var(--mono)";
      tdPrev.style.fontSize = "11px";
      tdPrev.textContent = (f.payload || "").slice(0, 72);

      tr.append(tdDir, tdProto, tdUrl, tdSize, tdPrev);
      tr.addEventListener("click", () => {
        state.selectedWsFrameId = f.id;
        render();
      });
      tbody.appendChild(tr);
    }
    table.append(thead, tbody);
    listCard.appendChild(table);

    // Payload inspector
    const detailCard = document.createElement("div");
    detailCard.className = "card";
    const activeFrame =
      state.wsFrames.find((f) => f.id === state.selectedWsFrameId) || state.wsFrames[0];
    if (activeFrame) {
      const head = document.createElement("div");
      head.className = "card-header";
      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent = `${activeFrame.protocol.toUpperCase()} ${activeFrame.direction.toUpperCase()} (${activeFrame.payload_size} B${activeFrame.payload_truncated ? " · 절단됨" : ""})`;
      const copyBtn = document.createElement("button");
      copyBtn.className = "btn btn-secondary btn-sm";
      copyBtn.textContent = "페이로드 복사";
      copyBtn.addEventListener("click", () => {
        copyTextToClipboard(activeFrame.payload || "").then(
          () => onToast("프레임 페이로드 복사 완료"),
          () => onToast("복사 실패", true)
        );
      });
      head.append(title, copyBtn);
      detailCard.appendChild(head);

      const meta = document.createElement("div");
      meta.style.color = "var(--text-muted)";
      meta.style.fontSize = "11px";
      meta.style.marginBottom = "8px";
      meta.textContent = `${activeFrame.url} · ${activeFrame.timestamp_iso}`;
      detailCard.appendChild(meta);

      const fmt = formatWsPayload(activeFrame.payload || "");
      const pre = document.createElement("pre");
      pre.className = "code-box ws-payload-code";
      pre.style.maxHeight = "60vh";
      if (fmt.kind === "json") {
        renderCodeHighlighted(pre, fmt.formatted, "json");
      } else {
        pre.textContent = fmt.formatted;
      }
      detailCard.appendChild(pre);
    }

    split.append(listCard, detailCard);
    panel.appendChild(split);
    listCard.scrollTop = prevListScrollTop;
    const detailPre = detailCard.querySelector(".ws-payload-code");
    if (detailPre && activeFrame && String(activeFrame.id) === prevFrameId) {
      detailPre.scrollTop = prevDetailScrollTop;
    }
    panel.dataset.renderedFrameId = activeFrame ? String(activeFrame.id) : "";
    if (rightPane && state.activeTab === "ws") {
      rightPane.scrollTop = prevRightScrollTop;
    }
  }

  return { render };
}
