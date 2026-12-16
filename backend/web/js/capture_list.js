import { state } from "./state.js";

export function initCaptureList({ onSelectRoute }) {
  const panel = document.getElementById("tabCaptures");

  function render() {
    const rightPane = document.getElementById("rightPane");
    const prevScrollTop = rightPane ? rightPane.scrollTop : 0;
    panel.textContent = "";
    if (!state.siteId || state.records.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const h = document.createElement("h3");
      h.textContent = "시간순 캡처 요청이 없습니다";
      const p = document.createElement("p");
      p.textContent = "선택된 사이트에 실제 HTTP 트래픽이 캡처되면 시간순으로 표시됩니다.";
      empty.append(h, p);
      panel.appendChild(empty);
      return;
    }

    const card = document.createElement("div");
    card.className = "card";
    const table = document.createElement("table");
    table.className = "data-table";

    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    for (const col of ["#", "메서드", "상태", "경로", "MIME", "지연(ms)", "시각"]) {
      const th = document.createElement("th");
      th.textContent = col;
      hr.appendChild(th);
    }
    thead.appendChild(hr);

    const tbody = document.createElement("tbody");
    for (const rec of state.records) {
      const tr = document.createElement("tr");
      const cells = [
        String(rec.seq),
        rec.method,
        rec.status != null ? String(rec.status) : "-",
        rec.path + (rec.query_string ? `?${rec.query_string}` : ""),
        rec.mime_type || "-",
        String(rec.duration_ms ?? 0),
        (rec.started_at || "").replace("T", " ").slice(0, 19),
      ];
      for (const val of cells) {
        const td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      }
      tr.addEventListener("click", () => {
        if (rec.route_id) onSelectRoute(rec.route_id);
      });
      tbody.appendChild(tr);
    }

    table.append(thead, tbody);
    card.appendChild(table);
    panel.appendChild(card);
    if (rightPane && state.activeTab === "captures") {
      rightPane.scrollTop = prevScrollTop;
    }
  }

  return { render };
}
