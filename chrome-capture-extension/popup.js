"use strict";

const els = {
  serverUrl: document.getElementById("serverUrl"),
  projectSelect: document.getElementById("projectSelect"),
  btnRefreshProjects: document.getElementById("btnRefreshProjects"),
  btnToggleNewProject: document.getElementById("btnToggleNewProject"),
  newProjectBox: document.getElementById("newProjectBox"),
  newProjectId: document.getElementById("newProjectId"),
  newProjectName: document.getElementById("newProjectName"),
  btnCreateProject: document.getElementById("btnCreateProject"),
  btnCancelNewProject: document.getElementById("btnCancelNewProject"),
  scopeOrigin: document.getElementById("scopeOrigin"),
  roleLabel: document.getElementById("roleLabel"),
  btnApplyRole: document.getElementById("btnApplyRole"),
  roleChips: Array.from(document.querySelectorAll(".role-chip")),
  includeSubdomains: document.getElementById("includeSubdomains"),
  autoAttachNewTabs: document.getElementById("autoAttachNewTabs"),
  btnStart: document.getElementById("btnStart"),
  btnPause: document.getElementById("btnPause"),
  btnStop: document.getElementById("btnStop"),
  tabControlsBox: document.getElementById("tabControlsBox"),
  currentTabHint: document.getElementById("currentTabHint"),
  attachedCountHint: document.getElementById("attachedCountHint"),
  btnAttachTab: document.getElementById("btnAttachTab"),
  btnSwitchTab: document.getElementById("btnSwitchTab"),
  btnDetachTab: document.getElementById("btnDetachTab"),
  statusBox: document.getElementById("statusBox"),
  errBox: document.getElementById("errBox"),
};

let lastRuntimeState = null;
let loadedProjects = [];
let currentActiveTabId = null;

function send(msg) {
  return new Promise((resolve) => chrome.runtime.sendMessage(msg, resolve));
}

function formatProjectLabel(p) {
  const id = String(p && p.id ? p.id : "").trim();
  const name = String(p && p.name ? p.name : "").trim();
  const routes = Number(p && p.counts && p.counts.routes != null ? p.counts.routes : 0);
  const base = name && name !== id ? `${name} (${id})` : id;
  return `${base} · 경로 ${routes}`;
}

function getAttachedTabIds(st) {
  if (!st) return [];
  if (Array.isArray(st.attachedTabIds)) return st.attachedTabIds.filter((id) => id != null);
  return st.tabId != null ? [st.tabId] : [];
}

function syncRoleChips(currentRole) {
  const norm = String(currentRole || "").trim();
  for (const chip of els.roleChips) {
    chip.classList.toggle("active", (chip.dataset.role || "") === norm);
  }
}

async function applyRoleLabel(roleText) {
  const clean = String(roleText || "").replace(/\s+/g, " ").trim().slice(0, 40);
  if (els.roleLabel) els.roleLabel.value = clean;
  syncRoleChips(clean);
  if (els.btnApplyRole) els.btnApplyRole.disabled = true;
  try {
    const res = await send({ type: "SET_ROLE", roleLabel: clean });
    render(res);
  } finally {
    if (els.btnApplyRole) els.btnApplyRole.disabled = false;
  }
}

function updateButtons() {
  const st = lastRuntimeState || { status: "idle" };
  const busy = st.status === "active" || st.status === "paused";
  const hasSelectedProject = Boolean(els.projectSelect.value);
  const attachedIds = getAttachedTabIds(st);
  const isCurrentAttached = currentActiveTabId != null && attachedIds.includes(currentActiveTabId);

  els.serverUrl.disabled = busy;
  els.projectSelect.disabled = busy || loadedProjects.length === 0;
  els.btnToggleNewProject.disabled = busy;
  els.btnStart.disabled = busy || !hasSelectedProject;
  els.btnPause.disabled = !busy;
  els.btnPause.textContent = st.status === "paused" ? "재개" : "일시중지";
  els.btnStop.disabled = !busy;

  if (els.tabControlsBox) {
    els.tabControlsBox.classList.toggle("hidden", !busy);
    if (busy) {
      els.currentTabHint.textContent = isCurrentAttached ? "현재 탭: 캡처 중" : "현재 탭: 미부착";
      els.attachedCountHint.textContent = `연결 탭 ${attachedIds.length}개`;
      els.btnAttachTab.disabled = currentActiveTabId == null || isCurrentAttached;
      els.btnSwitchTab.disabled = currentActiveTabId == null || (isCurrentAttached && attachedIds.length <= 1);
      els.btnDetachTab.disabled = currentActiveTabId == null || !isCurrentAttached;
    }
  }
}

function populateProjects(projects, preferredId, fallbackError = "") {
  loadedProjects = Array.isArray(projects) ? projects : [];
  els.projectSelect.textContent = "";

  if (fallbackError) {
    const opt = document.createElement("option");
    const savedId = String(preferredId || "").trim();
    opt.value = savedId;
    opt.textContent = savedId
      ? `${savedId} (목록 조회 실패)`
      : "(서버 연결 실패 — ↻ 재시도)";
    opt.selected = true;
    els.projectSelect.appendChild(opt);
    updateButtons();
    return;
  }

  if (loadedProjects.length === 0) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "(프로젝트 없음 — + 버튼으로 생성)";
    opt.selected = true;
    els.projectSelect.appendChild(opt);
    updateButtons();
    return;
  }

  const targetId =
    preferredId && loadedProjects.some((p) => p.id === preferredId)
      ? preferredId
      : loadedProjects[0].id;

  for (const p of loadedProjects) {
    const opt = document.createElement("option");
    opt.value = p.id;
    opt.textContent = formatProjectLabel(p);
    if (p.id === targetId) opt.selected = true;
    els.projectSelect.appendChild(opt);
  }
  updateButtons();
}

async function refreshProjects(preferredId) {
  const serverUrl = els.serverUrl.value.trim();
  const targetPref =
    preferredId !== undefined
      ? preferredId
      : els.projectSelect.value || (lastRuntimeState && lastRuntimeState.projectId) || "";

  els.btnRefreshProjects.disabled = true;
  try {
    const res = await send({ type: "LIST_PROJECTS", serverUrl });
    if (!res || !res.ok) {
      const msg = (res && res.error) || "서버에 연결할 수 없습니다.";
      els.errBox.textContent = `프로젝트 목록 조회 실패: ${msg}`;
      populateProjects([], targetPref, msg);
      return;
    }
    if (lastRuntimeState && lastRuntimeState.lastError) {
      els.errBox.textContent = lastRuntimeState.lastError;
    } else {
      els.errBox.textContent = "";
    }
    populateProjects(res.projects || [], targetPref);
  } finally {
    els.btnRefreshProjects.disabled = false;
  }
}

function render(res) {
  if (!res || !res.ok) {
    if (res && res.state) {
      lastRuntimeState = res.state;
    }
    els.errBox.textContent = (res && res.error) || "연결 실패";
    updateButtons();
    return;
  }
  lastRuntimeState = res.state;
  els.errBox.textContent = res.state.lastError || "";
  const st = res.state;
  const q = res.queue || { active: 0, queued: 0 };
  if (st.serverUrl) els.serverUrl.value = st.serverUrl;
  if (st.scopeOrigin) els.scopeOrigin.value = st.scopeOrigin;
  const savedRole = typeof st.roleLabel === "string" ? st.roleLabel : "";
  if (els.roleLabel && document.activeElement !== els.roleLabel) {
    els.roleLabel.value = savedRole;
  }
  syncRoleChips(savedRole);
  els.includeSubdomains.checked = Boolean(st.includeSubdomains);
  if (els.autoAttachNewTabs) els.autoAttachNewTabs.checked = Boolean(st.autoAttachNewTabs);

  if (st.projectId && loadedProjects.some((p) => p.id === st.projectId)) {
    els.projectSelect.value = st.projectId;
  }
  updateButtons();

  const tabCount = getAttachedTabIds(st).length;
  const rolePart = savedRole ? `권한: ${savedRole} | ` : "";
  els.statusBox.textContent =
    `${rolePart}상태: ${st.status} | 탭 ${tabCount}개 | 수집: ${st.captured} | 큐: ${q.active}/${q.queued} | 오류: ${st.errors}`;
}

function setNewProjectBoxOpen(open) {
  els.newProjectBox.classList.toggle("hidden", !open);
  if (open) {
    els.newProjectId.value = "";
    els.newProjectName.value = "";
    els.newProjectId.focus();
  }
}

async function handleCreateProject() {
  const id = els.newProjectId.value.trim();
  const name = els.newProjectName.value.trim();
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(id)) {
    els.errBox.textContent = "프로젝트 ID는 영문, 숫자, '-', '_'만 사용할 수 있습니다 (1~64자).";
    els.newProjectId.focus();
    return;
  }
  els.btnCreateProject.disabled = true;
  els.errBox.textContent = "";
  try {
    const res = await send({
      type: "CREATE_PROJECT",
      serverUrl: els.serverUrl.value.trim(),
      id,
      name: name || id,
    });
    if (!res || !res.ok) {
      els.errBox.textContent = (res && res.error) || "프로젝트 생성 실패";
      return;
    }
    if (res.state) lastRuntimeState = res.state;
    setNewProjectBoxOpen(false);
    await refreshProjects(res.project.id);
  } finally {
    els.btnCreateProject.disabled = false;
  }
}

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentActiveTabId = tab && tab.id != null ? tab.id : null;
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
  const preferredId = res && res.ok && res.state ? res.state.projectId : "";
  await refreshProjects(preferredId);
}

els.btnRefreshProjects.addEventListener("click", () => refreshProjects());
els.serverUrl.addEventListener("change", () => refreshProjects());

els.btnToggleNewProject.addEventListener("click", () => {
  const isHidden = els.newProjectBox.classList.contains("hidden");
  setNewProjectBoxOpen(isHidden);
});

els.btnCancelNewProject.addEventListener("click", () => {
  setNewProjectBoxOpen(false);
});

els.btnCreateProject.addEventListener("click", handleCreateProject);
els.newProjectId.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") handleCreateProject();
});
els.newProjectName.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") handleCreateProject();
});

els.btnStart.addEventListener("click", async () => {
  const projectId = els.projectSelect.value.trim();
  if (!projectId) {
    els.errBox.textContent = "먼저 프로젝트를 선택하거나 생성하세요.";
    return;
  }
  const res = await send({
    type: "START",
    serverUrl: els.serverUrl.value.trim(),
    projectId,
    scopeOrigin: els.scopeOrigin.value.trim(),
    roleLabel: els.roleLabel ? els.roleLabel.value.trim() : "",
    includeSubdomains: els.includeSubdomains.checked,
    autoAttachNewTabs: Boolean(els.autoAttachNewTabs && els.autoAttachNewTabs.checked),
  });
  render(res);
});

if (els.btnApplyRole) {
  els.btnApplyRole.addEventListener("click", () => {
    applyRoleLabel(els.roleLabel ? els.roleLabel.value : "");
  });
}

if (els.roleLabel) {
  els.roleLabel.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      applyRoleLabel(els.roleLabel.value);
    }
  });
  els.roleLabel.addEventListener("input", () => {
    syncRoleChips(els.roleLabel.value);
  });
}

for (const chip of els.roleChips) {
  chip.addEventListener("click", () => {
    applyRoleLabel(chip.dataset.role || "");
  });
}

if (els.autoAttachNewTabs) {
  els.autoAttachNewTabs.addEventListener("change", async () => {
    const res = await send({
      type: "SET_OPTIONS",
      autoAttachNewTabs: els.autoAttachNewTabs.checked,
    });
    if (res && res.ok) render(res);
  });
}

if (els.btnAttachTab) {
  els.btnAttachTab.addEventListener("click", async () => {
    const res = await send({ type: "ATTACH_CURRENT_TAB" });
    render(res);
  });
}

if (els.btnSwitchTab) {
  els.btnSwitchTab.addEventListener("click", async () => {
    const res = await send({ type: "SWITCH_TO_CURRENT_TAB" });
    render(res);
  });
}

if (els.btnDetachTab) {
  els.btnDetachTab.addEventListener("click", async () => {
    const res = await send({ type: "DETACH_CURRENT_TAB" });
    render(res);
  });
}

els.btnPause.addEventListener("click", async () => {
  const cur = await send({ type: "GET_STATE" });
  const action = cur && cur.state && cur.state.status === "paused" ? "RESUME" : "PAUSE";
  const res = await send({ type: action });
  render(res);
});

els.btnStop.addEventListener("click", async () => {
  els.btnStop.disabled = true;
  els.btnStop.textContent = "중지 중...";
  try {
    const res = await send({ type: "STOP" });
    render(res);
  } finally {
    els.btnStop.textContent = "중지";
    updateButtons();
  }
});

init();
