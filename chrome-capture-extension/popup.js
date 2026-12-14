"use strict";

const els = {
  serverUrl: document.getElementById("serverUrl"),
  projectId: document.getElementById("projectId"),
  scopeOrigin: document.getElementById("scopeOrigin"),
  includeSubdomains: document.getElementById("includeSubdomains"),
  btnStart: document.getElementById("btnStart"),
  btnPause: document.getElementById("btnPause"),
  btnStop: document.getElementById("btnStop"),
  statusBox: document.getElementById("statusBox"),
  errBox: document.getElementById("errBox"),
};

function send(msg) {
  return new Promise((resolve) => chrome.runtime.sendMessage(msg, resolve));
}

function render(res) {
  if (!res || !res.ok) {
    els.errBox.textContent = (res && res.error) || "연결 실패";
    return;
  }
  els.errBox.textContent = res.state.lastError || "";
  const st = res.state;
  const q = res.queue || { active: 0, queued: 0 };
  if (st.serverUrl) els.serverUrl.value = st.serverUrl;
  if (st.projectId) els.projectId.value = st.projectId;
  if (st.scopeOrigin) els.scopeOrigin.value = st.scopeOrigin;
  els.includeSubdomains.checked = Boolean(st.includeSubdomains);

  els.btnStart.disabled = st.status === "active" || st.status === "paused";
  els.btnPause.disabled = st.status !== "active" && st.status !== "paused";
  els.btnPause.textContent = st.status === "paused" ? "재개" : "일시중지";
  els.btnStop.disabled = st.status !== "active" && st.status !== "paused";

  els.statusBox.textContent =
    `상태: ${st.status} | 수집: ${st.captured} | 큐: ${q.active}/${q.queued} | 오류: ${st.errors}`;
}

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab && tab.url && !els.scopeOrigin.value) {
    try {
      const u = new URL(tab.url);
      if (u.protocol === "http:" || u.protocol === "https:") {
        els.scopeOrigin.value = u.origin;
      }
    } catch {
      // ignore
    }
  }
  const res = await send({ type: "GET_STATE" });
  render(res);
}

els.btnStart.addEventListener("click", async () => {
  const res = await send({
    type: "START",
    serverUrl: els.serverUrl.value.trim(),
    projectId: els.projectId.value.trim() || "default",
    scopeOrigin: els.scopeOrigin.value.trim(),
    includeSubdomains: els.includeSubdomains.checked,
  });
  render(res);
});

els.btnPause.addEventListener("click", async () => {
  const cur = await send({ type: "GET_STATE" });
  const action = cur && cur.state && cur.state.status === "paused" ? "RESUME" : "PAUSE";
  const res = await send({ type: action });
  render(res);
});

els.btnStop.addEventListener("click", async () => {
  const res = await send({ type: "STOP" });
  render(res);
});

init();
