"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  UPLOAD_CONCURRENCY,
  RECORD_TIMEOUT_MS,
  DEFAULT_SERVER_URL,
  validateProjectId,
  formatProjectOptionLabel,
  pickSelectedProjectId,
  sanitizeTriggerLabel,
  composeHierarchicalTrigger,
  hasActiveClassToken,
  detectSiblingClassToggle,
  sanitizeRoleLabel,
  normalizePageKey,
  isNavigationTargetUrl,
  transitionPageContext,
  deriveMenuName,
  resolvePageContextForRequest,
  siteDomain,
  inCaptureScope,
  addAttachedTabId,
  removeAttachedTabId,
  shouldAutoAttachNewTab,
  createUploadQueue,
  stopCaptureSession,
  RequestTracker,
  WebSocketTracker,
} = require("../../chrome-capture-extension/worker.js");

test("2-level ccTLD siteDomain and inCaptureScope", () => {
  assert.equal(siteDomain("app.example.co.kr"), "example.co.kr");
  assert.equal(siteDomain("auth.gov.uk"), "auth.gov.uk");
  assert.equal(siteDomain("api.corp.co.jp"), "corp.co.jp");
  assert.equal(siteDomain("127.0.0.1"), "127.0.0.1");

  assert.equal(
    inCaptureScope("https://api.example.co.kr/v2/users", "https://app.example.co.kr", true),
    true
  );
  assert.equal(
    inCaptureScope("https://evil-example.co.kr/v2/users", "https://app.example.co.kr", true),
    false
  );
  assert.equal(
    inCaptureScope("https://api.example.co.kr/v2/users", "https://app.example.co.kr", false),
    false
  );
  assert.equal(
    inCaptureScope("https://co.kr/evil", "https://co.kr", true),
    true
  );
  assert.equal(
    inCaptureScope("https://other.co.kr/evil", "https://co.kr", true),
    false
  );
});

test("uploadQueue enforces UPLOAD_CONCURRENCY=4 and timeoutMs", async () => {
  assert.equal(UPLOAD_CONCURRENCY, 4);
  assert.equal(RECORD_TIMEOUT_MS, 30000);

  let current = 0;
  let maxSeen = 0;
  const queue = createUploadQueue({
    concurrency: UPLOAD_CONCURRENCY,
    timeoutMs: 2000,
    uploader: async (payload) => {
      current += 1;
      if (current > maxSeen) maxSeen = current;
      await new Promise((r) => setTimeout(r, 25));
      current -= 1;
      return payload.id;
    },
  });

  const jobs = Array.from({ length: 12 }, (_, i) => queue.enqueue({ id: i }));
  const results = await Promise.all(jobs);
  await queue.drain();

  assert.equal(maxSeen <= 4, true);
  assert.equal(maxSeen >= 2, true);
  assert.equal(results.length, 12);
  assert.equal(queue.stats().completed, 12);

  // Timeout abort check
  const slowQueue = createUploadQueue({
    concurrency: 2,
    timeoutMs: 30,
    uploader: (_payload, { signal }) =>
      new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => reject(new Error("aborted")));
      }),
  });
  await assert.rejects(() => slowQueue.enqueue({ id: 1 }), /aborted/);
});

test("RequestTracker correlates wire_request_headers and redirect hops", () => {
  const tracker = new RequestTracker();

  tracker.onRequestWillBeSent({
    requestId: "req-1",
    timestamp: 100.0,
    type: "Document",
    initiator: { url: "https://app.example.co.kr/" },
    request: {
      url: "https://app.example.co.kr/login",
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      postData: "user=admin",
    },
  });

  tracker.onRequestWillBeSentExtraInfo({
    requestId: "req-1",
    headers: { Cookie: "SESSION=secret123", "X-Real-Wire": "1" },
  });

  tracker.onRequestWillBeSent({
    requestId: "req-1",
    timestamp: 100.05,
    type: "Document",
    redirectResponse: {
      status: 302,
      headers: { Location: "https://app.example.co.kr/dashboard" },
    },
    request: {
      url: "https://app.example.co.kr/dashboard",
      method: "GET",
      headers: {},
    },
  });

  tracker.onResponseReceived({
    requestId: "req-1",
    timestamp: 100.12,
    type: "Document",
    response: {
      status: 200,
      mimeType: "text/html",
      headers: { "Content-Type": "text/html; charset=utf-8" },
    },
  });

  const rec = tracker.consumeRecord("req-1", "<html>OK</html>");
  assert.equal(rec.url, "https://app.example.co.kr/dashboard");
  assert.equal(rec.method, "GET");
  assert.equal(rec.status, 200);
  assert.equal(rec.wire_request_headers.Cookie, "SESSION=secret123");
  assert.equal(rec.redirect_chain.length, 1);
  assert.equal(rec.redirect_chain[0].status, 302);
  assert.equal(rec.redirect_chain[0].url, "https://app.example.co.kr/login");
});

test("ws:// and wss:// scope and WebSocketTracker CDP frame correlation", () => {
  assert.equal(
    inCaptureScope("wss://app.example.co.kr/ws", "https://app.example.co.kr", false),
    true
  );
  assert.equal(
    inCaptureScope("wss://chat.example.co.kr/ws", "https://app.example.co.kr", true),
    true
  );
  assert.equal(
    inCaptureScope("wss://evil-example.co.kr/ws", "https://app.example.co.kr", true),
    false
  );

  const wsTracker = new WebSocketTracker();
  wsTracker.onWebSocketCreated({ requestId: "ws-9", url: "wss://chat.example.co.kr/live" });
  const sent = wsTracker.onWebSocketFrameSent({
    requestId: "ws-9",
    response: { opcode: 1, payloadData: '{"type":"auth","token":"x"}' },
  });
  assert.equal(sent.protocol, "ws");
  assert.equal(sent.direction, "sent");
  assert.equal(sent.url, "wss://chat.example.co.kr/live");

  const recv = wsTracker.onWebSocketFrameReceived({
    requestId: "ws-9",
    response: { opcode: 1, payloadData: '{"ok":true}' },
  });
  assert.equal(recv.direction, "received");

  wsTracker.onWebSocketClosed({ requestId: "ws-9" });
  assert.equal(
    wsTracker.onWebSocketFrameSent({ requestId: "ws-9", response: { opcode: 1, payloadData: "x" } }),
    null
  );

  const sse = wsTracker.onEventSourceMessageReceived(
    { requestId: "sse-1", eventName: "update", data: '{"v":2}' },
    "https://chat.example.co.kr/stream"
  );
  assert.equal(sse.protocol, "sse");
  assert.equal(sse.event_type, "update");
});

test("project dropdown helpers: validateProjectId, formatProjectOptionLabel, pickSelectedProjectId", () => {
  assert.deepEqual(validateProjectId(" target-app_1 "), {
    ok: true,
    id: "target-app_1",
    error: "",
  });
  assert.equal(validateProjectId("").ok, false);
  assert.equal(validateProjectId("../escape").ok, false);
  assert.equal(validateProjectId("한글").ok, false);

  assert.equal(
    formatProjectOptionLabel({ id: "cuberefund", name: "CubeRefund 운영", counts: { routes: 97 } }),
    "CubeRefund 운영 (cuberefund) · 경로 97"
  );
  assert.equal(
    formatProjectOptionLabel({ id: "default", name: "default", counts: { routes: 0 } }),
    "default · 경로 0"
  );
  assert.equal(formatProjectOptionLabel({ id: "p1" }), "p1 · 경로 0");

  const projects = [{ id: "default" }, { id: "cuberefund" }];
  assert.equal(pickSelectedProjectId(projects, "cuberefund"), "cuberefund");
  assert.equal(pickSelectedProjectId(projects, "deleted-id"), "default");
  assert.equal(pickSelectedProjectId([], "default"), "");
});

test("page context helpers: deriveMenuName and 3s trigger attribution window", () => {
  assert.equal(sanitizeTriggerLabel("  환급   신청하기 \n "), "환급 신청하기");
  assert.equal(
    deriveMenuName({
      breadcrumb: ["홈", "여행객", "환급 신청"],
      activeNav: "안내",
      heading: "제목",
      title: "타이틀",
      pagePath: "/ko/apply",
    }),
    "홈 > 여행객 > 환급 신청"
  );
  assert.equal(
    deriveMenuName({
      breadcrumb: [],
      activeNav: "",
      heading: "신규 주문 등록",
      title: "시스템",
      pagePath: "/order/form.do",
    }),
    "신규 주문 등록"
  );

  const pageCtx = {
    page_url: "https://www.example.co.kr/ko/apply",
    page_path: "/ko/apply",
    page_title: "환급 신청",
    heading: "환급 신청",
    breadcrumb: ["여행객", "환급 신청"],
  };
  const freshTrig = { label: "신청하기", kind: "submit", ts: 10000 };
  const xhrRes = resolvePageContextForRequest(pageCtx, freshTrig, 11500, { resourceType: "XHR" });
  assert.equal(xhrRes.menu_name, "여행객 > 환급 신청");
  assert.equal(xhrRes.trigger_label, "신청하기");
  assert.equal(xhrRes.trigger_kind, "submit");

  // Expired trigger (>3000ms) falls back to 페이지 로드
  const expiredRes = resolvePageContextForRequest(pageCtx, freshTrig, 14500, { resourceType: "XHR" });
  assert.equal(expiredRes.trigger_label, "페이지 로드");
  assert.equal(expiredRes.trigger_kind, "load");

  // Document navigation resets trigger to 페이지 로드
  const docRes = resolvePageContextForRequest(pageCtx, freshTrig, 10500, { resourceType: "Document" });
  assert.equal(docRes.trigger_label, "페이지 로드");
});

test("SPA navigation boundary resets previous menu and blocks nav trigger leakage", () => {
  // normalizePageKey strips query/trailing slash, ignores #section, keeps hash SPA #/routes
  assert.equal(
    normalizePageKey("https://www.example.co.kr/ko/traveler/refund-methods/?tab=step1#top"),
    "https://www.example.co.kr/ko/traveler/refund-methods"
  );
  assert.equal(
    normalizePageKey("https://spa.example.co.kr/app/#/orders/list?page=2"),
    "https://spa.example.co.kr/app#/orders/list"
  );

  // isNavigationTargetUrl distinguishes cross-page navigation from same-page triggers
  assert.equal(
    isNavigationTargetUrl(
      "https://www.example.co.kr/ko/traveler/announcement",
      "https://www.example.co.kr/ko/traveler/refund-methods"
    ),
    true
  );
  assert.equal(
    isNavigationTargetUrl("#", "https://www.example.co.kr/ko/traveler/announcement"),
    false
  );
  assert.equal(
    isNavigationTargetUrl(
      "/ko/traveler/announcement?city=seoul",
      "https://www.example.co.kr/ko/traveler/announcement"
    ),
    false
  );
  assert.equal(
    isNavigationTargetUrl("javascript:void(0)", "https://www.example.co.kr/ko/traveler/announcement"),
    false
  );

  // Transitioning between SPA screens clears previous menu_name/breadcrumb AND previous trigger
  const prevPage = {
    page_url: "https://www.example.co.kr/ko/traveler/refund-methods",
    page_path: "/ko/traveler/refund-methods",
    page_key: "https://www.example.co.kr/ko/traveler/refund-methods",
    page_title: "CubeRefund",
    heading: "환급 절차 안내",
    active_nav: "환급 절차 안내",
    breadcrumb: ["Tourist", "환급 절차 안내"],
    menu_name: "Tourist > 환급 절차 안내",
  };
  const prevTrig = {
    label: "환급 창구 안내",
    kind: "nav",
    ts: 20000,
    page_key: "https://www.example.co.kr/ko/traveler/refund-methods",
  };

  const trans = transitionPageContext(
    prevPage,
    prevTrig,
    "https://www.example.co.kr/ko/traveler/announcement"
  );
  assert.equal(trans.changed, true);
  assert.equal(trans.triggerCtx, null);
  assert.equal(trans.pageCtx.menu_name, "");
  assert.deepEqual(trans.pageCtx.breadcrumb, []);
  assert.equal(trans.pageCtx.page_path, "/ko/traveler/announcement");

  // Even if an old trigger still exists in memory, resolvePageContextForRequest blocks cross-page leakage
  const crossPageReq = resolvePageContextForRequest(
    trans.pageCtx,
    prevTrig,
    20100,
    { resourceType: "XHR" }
  );
  assert.equal(crossPageReq.menu_name, "");
  assert.equal(crossPageReq.trigger_label, "페이지 로드");
  assert.equal(crossPageReq.trigger_kind, "load");

  // Same-page button click after DOM settles attributes trigger properly
  const settledPage = {
    page_url: "https://www.example.co.kr/ko/traveler/announcement",
    page_path: "/ko/traveler/announcement",
    page_key: "https://www.example.co.kr/ko/traveler/announcement",
    page_title: "CubeRefund",
    heading: "환급 창구 안내",
    breadcrumb: ["Tourist", "환급 창구 안내"],
    menu_name: "Tourist > 환급 창구 안내",
  };
  const cityBtnTrig = {
    label: "서울",
    kind: "click",
    ts: 22000,
    page_key: "https://www.example.co.kr/ko/traveler/announcement",
  };
  const samePageReq = resolvePageContextForRequest(settledPage, cityBtnTrig, 22120, {
    resourceType: "XHR",
    documentUrl: "https://www.example.co.kr/ko/traveler/announcement",
  });
  assert.equal(samePageReq.menu_name, "Tourist > 환급 창구 안내");
  assert.equal(samePageReq.trigger_label, "서울");

  // Stale pageCtx overridden by CDP params.documentURL pointing to a new SPA screen
  const docUrlOverride = resolvePageContextForRequest(settledPage, cityBtnTrig, 22200, {
    resourceType: "Fetch",
    documentUrl: "https://www.example.co.kr/ko/company/history",
  });
  assert.equal(docUrlOverride.page_url, "https://www.example.co.kr/ko/company/history");
  assert.equal(docUrlOverride.menu_name, "");
  assert.equal(docUrlOverride.trigger_label, "페이지 로드");
});

test("DEFAULT_SERVER_URL uses default port 9000", () => {
  assert.equal(DEFAULT_SERVER_URL, "http://127.0.0.1:9000");
});

test("uploadQueue.drain aborts stalled in-flight and queued uploads on timeout", async () => {
  let abortedCount = 0;
  const queue = createUploadQueue({
    concurrency: 1,
    timeoutMs: 5000,
    uploader: (_payload, { signal }) =>
      new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => {
          abortedCount += 1;
          reject(new Error("aborted"));
        });
      }),
  });

  const p1 = queue.enqueue({ id: 1 }).catch((err) => err);
  const p2 = queue.enqueue({ id: 2 }).catch((err) => err);

  const drainRes = await queue.drain({ maxWaitMs: 40, abortOnTimeout: true });
  assert.equal(drainRes.timedOut, true);
  await Promise.all([p1, p2]);
  assert.equal(abortedCount, 1);
  assert.equal(queue.stats().active, 0);
  assert.equal(queue.stats().queued, 0);
});

test("stopCaptureSession stops cleanly when server is down (Failed to fetch)", async () => {
  const state = {
    status: "active",
    tabId: 77,
    sessionId: "sess-1",
    browserToken: "tok-1",
    lastError: "",
  };
  let detachedTab = null;
  let cleared = false;
  let saved = false;
  const queue = createUploadQueue({
    concurrency: 1,
    timeoutMs: 5000,
    uploader: (_payload, { signal }) =>
      new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => reject(new Error("aborted")));
      }),
  });
  const stalled = queue.enqueue({ id: 1 }).catch(() => {});

  const res = await stopCaptureSession({
    state,
    drainMaxWaitMs: 25,
    clearLocalContext: () => {
      cleared = true;
    },
    detachDebugger: async (tabId) => {
      detachedTab = tabId;
    },
    uploadQueue: queue,
    stopRemoteSession: async () => {
      throw new TypeError("Failed to fetch");
    },
    saveState: async () => {
      saved = true;
    },
  });
  await stalled;

  assert.equal(res.ok, true);
  assert.equal(cleared, true);
  assert.equal(detachedTab, 77);
  assert.equal(saved, true);
  assert.equal(state.status, "stopped");
  assert.equal(state.tabId, null);
  assert.equal(state.sessionId, null);
  assert.equal(state.browserToken, null);
  assert.match(state.lastError, /서버 연결이 끊겨 로컬 캡처만 중지했습니다/);
  assert.match(state.lastError, /Failed to fetch/);
});

test("stopCaptureSession stops cleanly when server restarted (HTTP 404)", async () => {
  const state = {
    status: "paused",
    tabId: null,
    sessionId: "sess-old",
    browserToken: "tok-old",
    lastError: "",
  };
  let saved = false;

  const res = await stopCaptureSession({
    state,
    stopRemoteSession: async () => {
      throw new Error("HTTP 404: Session not found");
    },
    saveState: async () => {
      saved = true;
    },
  });

  assert.equal(res.ok, true);
  assert.equal(saved, true);
  assert.equal(state.status, "stopped");
  assert.equal(state.sessionId, null);
  assert.equal(state.browserToken, null);
  assert.match(state.lastError, /HTTP 404/);
});

test("stopCaptureSession clears lastError when remote /stop succeeds cleanly", async () => {
  const state = {
    status: "active",
    tabId: 12,
    sessionId: "sess-ok",
    browserToken: "tok-ok",
    lastError: "이전 경고",
  };
  let stoppedSid = "";

  const res = await stopCaptureSession({
    state,
    detachDebugger: async () => {},
    uploadQueue: createUploadQueue({ concurrency: 1, timeoutMs: 1000, uploader: async () => ({ ok: true }) }),
    stopRemoteSession: async (sid) => {
      stoppedSid = sid;
    },
    saveState: async () => {},
  });

  assert.equal(res.ok, true);
  assert.equal(stoppedSid, "sess-ok");
  assert.equal(state.status, "stopped");
  assert.equal(state.lastError, "");
});

test("addAttachedTabId, removeAttachedTabId, and shouldAutoAttachNewTab enforce safe multi-tab rules", () => {
  const st = { tabId: null, attachedTabIds: [] };
  addAttachedTabId(st, 101);
  assert.deepEqual(st.attachedTabIds, [101]);
  assert.equal(st.tabId, 101);

  addAttachedTabId(st, 101);
  addAttachedTabId(st, 202);
  assert.deepEqual(st.attachedTabIds, [101, 202]);
  assert.equal(st.tabId, 101);

  removeAttachedTabId(st, 101);
  assert.deepEqual(st.attachedTabIds, [202]);
  assert.equal(st.tabId, 202);

  removeAttachedTabId(st, 202);
  assert.deepEqual(st.attachedTabIds, []);
  assert.equal(st.tabId, null);

  const base = {
    status: "active",
    autoAttachNewTabs: true,
    tabId: 303,
    url: "https://api.example.co.kr/v1/users",
    isNewTab: true,
    attachedTabIds: [101],
    scopeOrigin: "https://www.example.co.kr",
    includeSubdomains: true,
  };
  assert.equal(shouldAutoAttachNewTab(base), true);
  assert.equal(shouldAutoAttachNewTab({ ...base, autoAttachNewTabs: false }), false);
  assert.equal(shouldAutoAttachNewTab({ ...base, isNewTab: false }), false);
  assert.equal(shouldAutoAttachNewTab({ ...base, status: "paused" }), false);
  assert.equal(shouldAutoAttachNewTab({ ...base, tabId: 101 }), false);
  assert.equal(shouldAutoAttachNewTab({ ...base, url: "https://evil.com/phish" }), false);
  assert.equal(shouldAutoAttachNewTab({ ...base, url: "chrome://extensions/" }), false);
});

test("stopCaptureSession detaches all attached tabs even if one tab fails to detach", async () => {
  const state = {
    status: "active",
    tabId: 11,
    attachedTabIds: [11, 22, 33],
    sessionId: "sess-multi",
    browserToken: "tok-multi",
    lastError: "",
  };
  const detached = [];

  const res = await stopCaptureSession({
    state,
    detachDebugger: async (tid) => {
      detached.push(tid);
      if (tid === 22) throw new Error("Tab was closed");
    },
    uploadQueue: createUploadQueue({ concurrency: 1, timeoutMs: 1000, uploader: async () => ({ ok: true }) }),
    stopRemoteSession: async () => {},
    saveState: async () => {},
  });

  assert.equal(res.ok, true);
  assert.deepEqual(detached, [11, 22, 33]);
  assert.deepEqual(state.attachedTabIds, []);
  assert.equal(state.tabId, null);
  assert.equal(state.status, "stopped");
  assert.equal(state.lastError, "");
});

test("sanitizeRoleLabel trims, collapses spaces, handles empty/non-string, and caps at 40 chars", () => {
  assert.equal(sanitizeRoleLabel("  관리자   계정  "), "관리자 계정");
  assert.equal(sanitizeRoleLabel(""), "");
  assert.equal(sanitizeRoleLabel(null), "");
  assert.equal(sanitizeRoleLabel(undefined), "");
  const long = "A".repeat(60);
  assert.equal(sanitizeRoleLabel(long).length, 40);
});

test("composeHierarchicalTrigger and resolvePageContextForRequest build 2-level SPA action labels", () => {
  assert.equal(
    composeHierarchicalTrigger("Brand Performance", "캠페인"),
    "Brand Performance > 캠페인"
  );
  assert.equal(
    composeHierarchicalTrigger("Brand Performance", "Brand Performance", { isPrimaryView: true }),
    "Brand Performance"
  );
  assert.equal(
    composeHierarchicalTrigger("Brand Performance", "Brand Performance", { isPrimaryView: false }),
    "Brand Performance"
  );
  assert.equal(
    composeHierarchicalTrigger("Brand Performance", "플랫폼·콘텐츠유형"),
    "Brand Performance > 플랫폼·콘텐츠유형"
  );
  assert.equal(
    composeHierarchicalTrigger("환급 창구 안내", "서울", { pageMenuName: "Tourist > 환급 창구 안내" }),
    "서울"
  );
  assert.equal(composeHierarchicalTrigger("", "로그인"), "로그인");

  const spaPage = {
    page_url: "https://dash.example.co.kr/",
    page_key: "https://dash.example.co.kr/",
    page_title: "Advocacy Dashboard",
    heading: "Advocacy Dashboard",
    active_view: "Brand Performance",
    menu_name: "Advocacy Dashboard",
  };
  const subClick = resolvePageContextForRequest(
    spaPage,
    { label: "캠페인", kind: "click", is_primary_view: false, active_view: "Brand Performance", ts: 1000, page_key: "https://dash.example.co.kr/" },
    1200,
    { resourceType: "Fetch", documentUrl: "https://dash.example.co.kr/" }
  );
  assert.equal(subClick.trigger_label, "Brand Performance > 캠페인");
  assert.equal(subClick.menu_name, "Advocacy Dashboard");

  const primaryClick = resolvePageContextForRequest(
    spaPage,
    { label: "Brand Performance", kind: "nav", is_primary_view: true, active_view: "Brand Performance", ts: 1000, page_key: "https://dash.example.co.kr/" },
    1150,
    { resourceType: "Fetch", documentUrl: "https://dash.example.co.kr/" }
  );
  assert.equal(primaryClick.trigger_label, "Brand Performance");
});

test("hasActiveClassToken matches UI library active classes without false positives", () => {
  assert.equal(hasActiveClassToken("MuiTab-root Mui-selected"), true);
  assert.equal(hasActiveClassToken("ant-menu-item ant-menu-item-selected"), true);
  assert.equal(hasActiveClassToken("ant-tabs-tab ant-tabs-tab-active"), true);
  assert.equal(hasActiveClassToken("el-menu-item is-active"), true);
  assert.equal(hasActiveClassToken("tab on"), true);
  assert.equal(hasActiveClassToken("nav-item active"), true);
  assert.equal(hasActiveClassToken("item--current"), true);

  assert.equal(hasActiveClassToken("inactive"), false);
  assert.equal(hasActiveClassToken("tab is-inactive"), false);
  assert.equal(hasActiveClassToken("ant-menu-item-unselected"), false);
  assert.equal(hasActiveClassToken("btn-primary"), false);
  assert.equal(hasActiveClassToken("active-users-count"), false);
  assert.equal(hasActiveClassToken(""), false);
  assert.equal(hasActiveClassToken(null), false);
});

test("detectSiblingClassToggle learns Tailwind mutual tab toggles and rejects noise", () => {
  const before = ["bg-blue-600 text-white", "text-gray-500", "text-gray-500"];
  const after = ["text-gray-500", "bg-blue-600 text-white", "text-gray-500"];
  assert.equal(detectSiblingClassToggle(before, after, 1), true);

  // No class change
  assert.equal(detectSiblingClassToggle(before, before, 1), false);
  // Single standalone toggle (no sibling changed)
  assert.equal(
    detectSiblingClassToggle(before, ["bg-blue-600 text-white", "bg-blue-600 text-white", "text-gray-500"], 1),
    false
  );
  // Bulk change affecting >2 siblings (e.g. theme/select-all)
  assert.equal(
    detectSiblingClassToggle(
      ["a", "a", "a", "a"],
      ["b", "b", "b", "b"],
      0
    ),
    false
  );
  // Invalid length
  assert.equal(detectSiblingClassToggle(["a"], ["b"], 0), false);
});
