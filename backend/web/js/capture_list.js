import { state } from "./state.js";

function formatBytesShort(bytes) {
  const n = Number(bytes || 0);
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  if (n >= 1024) return `${Math.round(n / 1024)} KB`;
  return `${n} B`;
}

function stageText(stage, status) {
  if (stage === "parsing") return "AST 파싱 중";
  if (stage === "persisting") return "DB 저장 중";
  if (status === "running") return "분석 중";
  if (status === "pending") return "대기 중";
  if (status === "done") return "완료";
  if (status === "error") return "오류";
  return "";
}

function createMiniProgress(pct, label, elapsedSec) {
  const wrap = document.createElement("div");
  wrap.className = "mini-progress-wrap";

  const bar = document.createElement("div");
  bar.className = "mini-progress-bar";
  const fill = document.createElement("div");
  fill.className = "mini-progress-fill";
  fill.style.width = `${Math.max(4, Math.min(100, Number(pct || 0)))}%`;
  bar.appendChild(fill);

  const txt = document.createElement("span");
  txt.style.fontSize = "11px";
  txt.style.color = "var(--accent)";
  txt.textContent =
    `${label} ${Number(pct || 0)}%` + (elapsedSec != null ? ` (${elapsedSec}s)` : "");

  wrap.append(bar, txt);
  return wrap;
}

function renderSummaryBanner(panel, summary) {
  if (!summary || Number(summary.total_scripts || 0) === 0) return;
  const total = Number(summary.total_scripts || 0);
  const done = Number(summary.done || 0);
  const running = Number(summary.running || 0);
  const pending = Number(summary.pending || 0);
  const error = Number(summary.error || 0);
  const pct = Number(summary.overall_percent ?? 100);
  const hasActive = running > 0 || pending > 0;

  const card = document.createElement("div");
  card.className = "card analysis-summary-card";

  const head = document.createElement("div");
  head.className = "analysis-summary-head";

  const title = document.createElement("div");
  title.className = "card-title";
  title.textContent = `JS · HTML 정적 분석 현황 · 완료 ${done}/${total} (${pct}%)`;

  const badges = document.createElement("div");
  badges.style.display = "flex";
  badges.style.gap = "6px";
  badges.style.alignItems = "center";

  if (running > 0) {
    const rb = document.createElement("span");
    rb.className = "badge src-CALL";
    rb.textContent = `분석 중 ${running}건`;
    badges.appendChild(rb);
  }
  if (pending > 0) {
    const pb = document.createElement("span");
    pb.className = "badge st-3xx";
    pb.textContent = `대기 ${pending}건`;
    badges.appendChild(pb);
  }
  if (error > 0) {
    const eb = document.createElement("span");
    eb.className = "badge st-5xx";
    eb.textContent = `오류 ${error}건`;
    badges.appendChild(eb);
  }
  if (!hasActive && error === 0) {
    const db = document.createElement("span");
    db.className = "badge st-2xx";
    db.textContent = "모두 완료";
    badges.appendChild(db);
  }

  head.append(title, badges);
  card.appendChild(head);

  const track = document.createElement("div");
  track.className = "analysis-bar-track";
  const fill = document.createElement("div");
  fill.className = `analysis-bar-fill ${hasActive ? "active" : ""}`;
  fill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
  track.appendChild(fill);
  card.appendChild(track);

  const activeItems = Array.isArray(summary.active_items) ? summary.active_items : [];
  if (activeItems.length > 0) {
    const list = document.createElement("div");
    list.className = "analysis-active-list";
    for (const item of activeItems) {
      const row = document.createElement("div");
      row.className = "analysis-active-row";

      const fileEl = document.createElement("span");
      fileEl.className = "analysis-active-file";
      fileEl.textContent = `${item.path || item.url || item.script_id} (${formatBytesShort(item.size_bytes)})`;
      fileEl.title = item.url || item.path || "";

      row.appendChild(fileEl);
      if (item.status === "running") {
        row.appendChild(
          createMiniProgress(
            item.progress,
            stageText(item.stage, item.status),
            item.elapsed_sec
          )
        );
      } else {
        const pb = document.createElement("span");
        pb.className = "badge st-3xx";
        pb.textContent = "대기 중";
        row.appendChild(pb);
      }
      list.appendChild(row);
    }
    card.appendChild(list);
  }

  panel.appendChild(card);
}

function renderStatusCell(td, rec) {
  const st = rec.analysis_status || "";
  if (!st) {
    td.style.color = "var(--text-muted)";
    td.textContent = "수집됨";
    return;
  }
  if (st === "running") {
    td.appendChild(
      createMiniProgress(
        rec.analysis_progress ?? 20,
        stageText(rec.analysis_stage, st),
        rec.analysis_elapsed_sec
      )
    );
    return;
  }
  if (st === "pending") {
    const b = document.createElement("span");
    b.className = "badge st-3xx";
    b.textContent = "대기 중";
    td.appendChild(b);
    return;
  }
  if (st === "error") {
    const b = document.createElement("span");
    b.className = "badge st-5xx";
    b.textContent = "오류";
    b.title = rec.analysis_error || "정적 분석 오류";
    td.appendChild(b);
    return;
  }

  const wrap = document.createElement("div");
  wrap.style.display = "inline-flex";
  wrap.style.alignItems = "center";
  wrap.style.gap = "5px";

  const b = document.createElement("span");
  b.className = `badge ${rec.analysis_limited ? "st-3xx" : "st-2xx"}`;
  b.textContent = rec.analysis_limited ? "부분완료" : "완료";
  wrap.appendChild(b);

  if (Number(rec.script_location_count || 0) > 0) {
    const cnt = document.createElement("span");
    cnt.style.fontSize = "11px";
    cnt.style.color = "var(--text-muted)";
    cnt.textContent = `참조 ${rec.script_location_count}건`;
    wrap.appendChild(cnt);
  }
  td.appendChild(wrap);
}

export function initCaptureList({ onSelectRoute }) {
  const panel = document.getElementById("tabCaptures");

  function render() {
    const rightPane = document.getElementById("rightPane");
    const prevScrollTop = rightPane ? rightPane.scrollTop : 0;
    panel.textContent = "";

    renderSummaryBanner(panel, state.recordsAnalysisSummary);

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
    for (const col of ["#", "메서드", "상태", "경로", "MIME", "분석 현황", "지연(ms)", "시각"]) {
      const th = document.createElement("th");
      th.textContent = col;
      hr.appendChild(th);
    }
    thead.appendChild(hr);

    const tbody = document.createElement("tbody");
    for (const rec of state.records) {
      const tr = document.createElement("tr");
      const textCells = [
        String(rec.seq),
        rec.method,
        rec.status != null ? String(rec.status) : "-",
        rec.path + (rec.query_string ? `?${rec.query_string}` : ""),
        rec.mime_type || "-",
      ];
      for (const val of textCells) {
        const td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      }

      const statusTd = document.createElement("td");
      renderStatusCell(statusTd, rec);
      tr.appendChild(statusTd);

      for (const val of [
        String(rec.duration_ms ?? 0),
        (rec.started_at || "").replace("T", " ").slice(0, 19),
      ]) {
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
