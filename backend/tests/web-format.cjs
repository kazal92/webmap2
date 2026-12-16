"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

async function loadFormatModule() {
  const fullPath = path.resolve(__dirname, "../web/js/format.js");
  return import(pathToFileURL(fullPath).href);
}

test("sliceWindow and remapRange handle 200 KB windows accurately", async () => {
  const { WINDOW_BYTES, sliceWindow, remapRange } = await loadFormatModule();
  assert.equal(WINDOW_BYTES, 204800);

  const small = "console.log('hi');";
  const smallSlice = sliceWindow(small, 5);
  assert.equal(smallSlice.sliced, false);
  assert.equal(smallSlice.text, small);

  // Build 600 KB JS text with marker near offset 420,000
  const prefix = "a".repeat(420000);
  const marker = 'fetch("/api/v2/hidden");';
  const suffix = "b".repeat(200000);
  const bigText = prefix + marker + suffix;

  const win = sliceWindow(bigText, 420000);
  assert.equal(win.sliced, true);
  assert.ok(win.text.length <= WINDOW_BYTES + 800);
  assert.ok(win.text.includes(marker));

  const remapped = remapRange(420000, 420000 + marker.length, win.windowStart, win.windowEnd);
  assert.ok(remapped !== null);
  assert.equal(win.text.slice(remapped.start, remapped.end), marker);

  // Out-of-window range returns null
  assert.equal(remapRange(10, 20, win.windowStart, win.windowEnd), null);
});

test("formatBody handles JSON, x-www-form-urlencoded, HTML/XML, and JS", async () => {
  const { formatBody, buildCurlCommand } = await loadFormatModule();

  const jsonRes = formatBody('{"a":1,"b":{"c":2}}', "application/json");
  assert.equal(jsonRes.kind, "json");
  assert.ok(jsonRes.formatted.includes('\n  "a": 1'));

  const formRes = formatBody("userId=hong&note=hello+world%21", "application/x-www-form-urlencoded");
  assert.equal(formRes.kind, "form");
  assert.equal(formRes.pairs.length, 2);
  assert.equal(formRes.pairs[1].value, "hello world!");

  const htmlRes = formatBody("<div><form><input name='x'></form></div>", "text/html");
  assert.equal(htmlRes.kind, "html");
  assert.ok(htmlRes.formatted.includes("\n  <form>"));

  const jsRes = formatBody("function a(){const x=1;return x;}", "application/javascript");
  assert.equal(jsRes.kind, "js");
  assert.ok(jsRes.formatted.includes("{\n"));

  const curl = buildCurlCommand({
    method: "POST",
    url: "https://api.example.co.kr/v1/login",
    wire_request_headers: { Cookie: "sid=99", "Content-Type": "application/json" },
    request_body: '{"id":"test"}',
  });
  assert.ok(curl.includes("Cookie: sid=99"));
  assert.ok(curl.includes("--data-raw"));
});

test("filterRoutes handles source chips, vendor exclusion, hidden flag, and search", async () => {
  const { filterRoutes } = await loadFormatModule();

  const routes = [
    { id: "1", method: "GET", path_template: "/api/http", has_http: true, has_call: false, has_template: false, has_form: false, has_string: false, hidden: false, vendor_only: false, params: {} },
    { id: "2", method: "POST", path_template: "/api/call", has_http: false, has_call: true, has_template: false, has_form: false, has_string: false, hidden: false, vendor_only: false, params: { js: ["adminFlag"] } },
    { id: "3", method: "GET", path_template: "/only-str", has_http: false, has_call: false, has_template: false, has_form: false, has_string: true, hidden: false, vendor_only: false, params: {} },
    { id: "4", method: "GET", path_template: "/vendor-only", has_http: false, has_call: false, has_template: false, has_form: false, has_string: true, hidden: false, vendor_only: true, params: {} },
    { id: "5", method: "POST", path_template: "/hidden-route", has_http: false, has_call: true, has_template: false, has_form: false, has_string: false, hidden: true, vendor_only: false, params: {} },
  ];

  assert.deepEqual(filterRoutes(routes, { source: "all" }).map((r) => r.id), ["1", "2", "3"]);
  assert.deepEqual(filterRoutes(routes, { source: "http_only" }).map((r) => r.id), ["1"]);
  assert.deepEqual(filterRoutes(routes, { source: "js_call_only" }).map((r) => r.id), ["2"]);
  assert.deepEqual(filterRoutes(routes, { source: "js_only" }).map((r) => r.id), ["2", "3"]);
  assert.deepEqual(filterRoutes(routes, { source: "all", hideVendor: false }).map((r) => r.id), ["1", "2", "3", "4"]);
  assert.deepEqual(filterRoutes(routes, { source: "all", includeHidden: true }).map((r) => r.id), ["1", "2", "3", "5"]);
  assert.deepEqual(filterRoutes(routes, { source: "all", search: "adminFlag" }).map((r) => r.id), ["2"]);
});

test("Round 2: >1MB 200KB slicing & Korean UTF-8 form body formatting", async () => {
  const { WINDOW_BYTES, sliceWindow, remapRange, formatBody } = await loadFormatModule();
  const huge = "x".repeat(1_200_000) + 'axios.post("/api/korean-test")' + "y".repeat(200_000);
  const win = sliceWindow(huge, 1_200_005, WINDOW_BYTES);
  assert.equal(win.sliced, true);
  assert.ok(win.text.includes('axios.post("/api/korean-test")'));
  const remapped = remapRange(1_200_000, 1_200_030, win.windowStart, win.windowEnd);
  assert.equal(win.text.slice(remapped.start, remapped.end), 'axios.post("/api/korean-test")');

  const krForm = formatBody("user=%ED%99%8D%EA%B8%B8%EB%8F%99&memo=%EA%B4%80%EB%A6%AC%EC%9E%90+%EC%A0%90%EA%B2%80", "application/x-www-form-urlencoded");
  assert.equal(krForm.kind, "form");
  assert.equal(krForm.pairs[0].value, "홍길동");
  assert.equal(krForm.pairs[1].value, "관리자 점검");
});

test("Phase 2: buildSourceTree, formatGraphqlBody, and formatWsPayload", async () => {
  const { buildSourceTree, formatGraphqlBody, formatWsPayload } = await loadFormatModule();

  const tree = buildSourceTree([
    { id: "1", source_path: "src/api/admin.ts", is_node_modules: false, has_content: true, size_bytes: 500 },
    { id: "2", source_path: "src/App.tsx", is_node_modules: false, has_content: true, size_bytes: 1200 },
  ]);
  assert.equal(tree.children.length, 1);
  assert.equal(tree.children[0].name, "src");
  assert.equal(tree.children[0].children[0].type, "dir"); // api/ before App.tsx

  const gql = formatGraphqlBody(
    JSON.stringify({
      operationName: "GetUser",
      variables: { id: 7 },
      query: "query GetUser($id: ID!) { user(id: $id) { name } }",
    })
  );
  assert.equal(gql.isGraphql, true);
  assert.equal(gql.operations[0].operationName, "GetUser");
  assert.ok(gql.operations[0].variablesJson.includes('"id": 7'));

  const sio = formatWsPayload('42["chat",{"room":3}]');
  assert.equal(sio.kind, "json");
  assert.ok(sio.formatted.includes("Packet 42"));
  assert.ok(sio.formatted.includes('"room": 3'));

  const { filterRoutes } = await loadFormatModule();
  const sample = [
    { id: "a", method: "POST", path_template: "/graphql#Me", has_http: true, tags: ["GQL"] },
    { id: "b", method: "GET", path_template: "/api/ping", has_http: true, tags: [] },
  ];
  assert.deepEqual(filterRoutes(sample, { source: "gql_only" }).map((r) => r.id), ["a"]);
});

test("Phase 3: filterAuditFindings and severityRank", async () => {
  const { filterAuditFindings, severityRank } = await loadFormatModule();
  assert.ok(severityRank("critical") < severityRank("high"));
  assert.ok(severityRank("high") < severityRank("medium"));

  const items = [
    { id: "1", category: "pii", severity: "low", title: "Email exposed", is_vendor: false, target_url: "/a" },
    { id: "2", category: "secret", severity: "critical", title: "AWS Key", is_vendor: false, target_url: "/b" },
    { id: "3", category: "sast", severity: "high", title: "innerHTML sink", is_vendor: true, target_url: "/vendor.js" },
  ];

  const sorted = filterAuditFindings(items, {});
  assert.deepEqual(sorted.map((x) => x.id), ["2", "1"]);
  assert.deepEqual(filterAuditFindings(items, { includeVendor: true, category: "sast" }).map((x) => x.id), ["3"]);
  assert.deepEqual(filterAuditFindings(items, { search: "AWS" }).map((x) => x.id), ["2"]);
});

test("Round 3: inspectCodeChunk disables Prism & enables wrap on huge/minified lines", async () => {
  const { inspectCodeChunk } = await loadFormatModule();

  const normal = inspectCodeChunk("function hello() {\n  return 42;\n}\n");
  assert.equal(normal.usePrism, true);
  assert.equal(normal.wrapMinified, false);

  const minified = inspectCodeChunk("var a=1;" + "b=2;".repeat(2500));
  assert.equal(minified.usePrism, false);
  assert.equal(minified.wrapMinified, true);
  assert.ok(minified.maxLineLength > 2000);

  const bigFormatted = inspectCodeChunk(("const line = 1234567890;\n").repeat(3500));
  assert.equal(bigFormatted.usePrism, false);
  assert.equal(bigFormatted.wrapMinified, false);
});

test("Phase 4: filterRoutes triageTag, reviewStatus, and triage sorting", async () => {
  const { TRIAGE_TAG_LABELS, filterRoutes, reviewPriorityRank } = await loadFormatModule();
  assert.equal(TRIAGE_TAG_LABELS.UNINVOKED, "미호출 API");
  assert.ok(reviewPriorityRank("critical") < reviewPriorityRank("high"));

  const routes = [
    {
      id: "low",
      method: "GET",
      path_template: "/a-public",
      has_http: true,
      tags: [],
      triage_score: 0,
      review_status: "todo",
      review_priority: "normal",
      review_note: "",
    },
    {
      id: "admin",
      method: "DELETE",
      path_template: "/z-admin/{id}",
      has_http: false,
      has_call: true,
      tags: ["UNINVOKED", "ADMIN", "IDOR"],
      triage_score: 85,
      review_status: "investigating",
      review_priority: "high",
      review_note: "check role",
    },
    {
      id: "crit",
      method: "POST",
      path_template: "/m-file/upload",
      has_http: true,
      tags: ["FILE", "권한체크"],
      triage_score: 30,
      review_status: "done",
      review_priority: "critical",
      review_note: "confirmed",
    },
  ];

  const sorted = filterRoutes(routes, { sortBy: "triage" });
  assert.deepEqual(sorted.map((r) => r.id), ["crit", "admin", "low"]);
  assert.deepEqual(filterRoutes(routes, { triageTag: "ADMIN" }).map((r) => r.id), ["admin"]);
  assert.deepEqual(filterRoutes(routes, { triageTag: "권한체크" }).map((r) => r.id), ["crit"]);
  assert.deepEqual(filterRoutes(routes, { reviewStatus: "has_note" }).map((r) => r.id), ["admin", "crit"]);
  assert.deepEqual(filterRoutes(routes, { search: "UNINVOKED" }).map((r) => r.id), ["admin"]);
});

test("Graph: buildCytoscapeElements maps classes, cross-origin, and search highlights", async () => {
  const { buildCytoscapeElements } = await loadFormatModule();
  const graphData = {
    nodes: [
      { id: "origin:a", kind: "origin", label: "app.example.co.kr", origin: "https://app.example.co.kr" },
      { id: "script:s1", kind: "script", label: "/assets/app.js", url: "https://app.example.co.kr/assets/app.js", is_vendor: false },
      {
        id: "route:r1",
        kind: "route",
        label: "DELETE /admin/users/{id}",
        path_template: "/admin/users/{id}",
        risk_level: "critical",
        auto_tags: ["UNINVOKED", "ADMIN"],
        manual_tags: [],
      },
    ],
    edges: [
      { id: "serves:a:s1", source: "origin:a", target: "script:s1", edge_kind: "serves", cross_origin: false },
      { id: "ref:s1:r1", source: "script:s1", target: "route:r1", edge_kind: "template", cross_origin: true },
    ],
  };

  const full = buildCytoscapeElements(graphData, "");
  assert.equal(full.elements.length, 5);
  assert.equal(full.matchCount, 0);
  const crossEdge = full.elements.find((e) => e.data.id === "ref:s1:r1");
  assert.ok(crossEdge.classes.includes("cross-origin"));

  const searched = buildCytoscapeElements(graphData, "ADMIN");
  assert.equal(searched.matchCount, 1);
  const routeNode = searched.elements.find((e) => e.data.id === "route:r1");
  const originNode = searched.elements.find((e) => e.data.id === "origin:a");
  assert.ok(routeNode.classes.includes("search-hit"));
  assert.ok(originNode.classes.includes("search-dim"));
});

test("URL helpers: isSafeHttpUrl and buildRouteUrl handle paths, GraphQL, preferredUrl, and unsafe schemes", async () => {
  const { buildRouteUrl, isSafeHttpUrl } = await loadFormatModule();

  assert.equal(isSafeHttpUrl("https://api.example.com/v1/users"), true);
  assert.equal(isSafeHttpUrl("http://localhost:8080/login"), true);
  assert.equal(isSafeHttpUrl("javascript:alert(1)"), false);
  assert.equal(isSafeHttpUrl("data:text/html,hi"), false);
  assert.equal(isSafeHttpUrl(""), false);

  assert.equal(
    buildRouteUrl("https://api.example.com/", "/v1/users"),
    "https://api.example.com/v1/users"
  );
  assert.equal(
    buildRouteUrl("https://api.example.com", "/graphql#GetUser"),
    "https://api.example.com/graphql"
  );
  assert.equal(
    buildRouteUrl("https://api.example.com", "/v1/terms", "https://api.example.com/v1/terms?termType=privacy"),
    "https://api.example.com/v1/terms?termType=privacy"
  );
  assert.equal(
    buildRouteUrl("https://api.example.com", "/v1/safe", "javascript:alert(1)"),
    "https://api.example.com/v1/safe"
  );
});

test("Polling signatures: detect changes without false positives on identical snapshots", async () => {
  const {
    buildSessionPollSignature,
    buildSitesSignature,
    buildRoutesSignature,
    buildScriptsSignature,
    buildSourcemapsSignature,
    buildRecordsSignature,
    buildWsSignature,
    buildAuditSignature,
  } = await loadFormatModule();

  assert.equal(buildSessionPollSignature("default", null), "default|none");
  assert.notEqual(
    buildSessionPollSignature("p1", null),
    buildSessionPollSignature("p2", null)
  );

  const sessBase = {
    id: "s1",
    status: "active",
    counters: {
      captured: 5,
      deduped: 2,
      skipped_scope: 1,
      skipped_static: 3,
      queued_scripts: 2,
      pending_analysis: 1,
      analyzed_scripts: 1,
      analysis_errors: 0,
      sourcemaps_captured: 0,
      ws_frames: 0,
    },
  };
  const sessClone = JSON.parse(JSON.stringify(sessBase));
  assert.equal(
    buildSessionPollSignature("default", sessBase),
    buildSessionPollSignature("default", sessClone)
  );
  assert.notEqual(
    buildSessionPollSignature("default", sessBase),
    buildSessionPollSignature("default", {
      ...sessBase,
      counters: { ...sessBase.counters, analyzed_scripts: 2, pending_analysis: 0 },
    })
  );
  assert.notEqual(
    buildSessionPollSignature("default", sessBase),
    buildSessionPollSignature("default", { ...sessBase, status: "paused" })
  );

  const sites = [{ id: "site1", origin: "https://example.com", route_count: 10 }];
  assert.equal(buildSitesSignature(sites), buildSitesSignature([{ ...sites[0] }]));
  assert.notEqual(
    buildSitesSignature(sites),
    buildSitesSignature([{ ...sites[0], route_count: 11 }])
  );

  const routes = [
    {
      id: "r1",
      method: "POST",
      path_template: "/v1/login",
      last_status: 200,
      hit_count: 1,
      has_http: true,
      has_call: true,
      has_template: false,
      has_form: false,
      has_string: false,
      vendor_only: false,
      hidden: false,
      param_count: 2,
      triage_score: 40,
      review_status: "todo",
      review_priority: "normal",
      review_note: "",
      auto_tags: ["AUTH"],
      manual_tags: [],
    },
  ];
  assert.equal(buildRoutesSignature(routes), buildRoutesSignature(JSON.parse(JSON.stringify(routes))));
  assert.notEqual(
    buildRoutesSignature(routes),
    buildRoutesSignature([{ ...routes[0], hidden: true }])
  );
  assert.notEqual(
    buildRoutesSignature(routes),
    buildRoutesSignature([{ ...routes[0], review_note: "checked" }])
  );

  const scripts = [{ id: "sc1", analysis_status: "pending", analysis_limited: false, location_count: 0, size_bytes: 1024, updated_at: "t1" }];
  assert.equal(buildScriptsSignature(scripts), buildScriptsSignature([{ ...scripts[0] }]));
  assert.notEqual(
    buildScriptsSignature(scripts),
    buildScriptsSignature([{ ...scripts[0], analysis_status: "done", location_count: 12 }])
  );

  const sms = [{ id: "sm1", app_source_count: 3, source_count: 10 }];
  const srcs = [{ id: "src1", source_path: "src/app.ts", size_bytes: 500 }];
  assert.equal(buildSourcemapsSignature(sms, srcs), buildSourcemapsSignature([...sms], [...srcs]));
  assert.notEqual(
    buildSourcemapsSignature(sms, srcs),
    buildSourcemapsSignature(sms, [...srcs, { id: "src2", source_path: "src/api.ts", size_bytes: 300 }])
  );

  const recs = [{ id: "rec1", seq: 1, status: 200 }];
  assert.equal(buildRecordsSignature(recs), buildRecordsSignature([{ ...recs[0] }]));
  assert.notEqual(
    buildRecordsSignature(recs),
    buildRecordsSignature([...recs, { id: "rec2", seq: 2, status: 201 }])
  );

  const conns = [{ connection_id: "c1", sent_count: 1, received_count: 2 }];
  const frames = [{ id: "f1", payload_size: 20 }];
  assert.equal(buildWsSignature(conns, frames), buildWsSignature([...conns], [...frames]));
  assert.notEqual(
    buildWsSignature(conns, frames),
    buildWsSignature(
      [{ connection_id: "c1", sent_count: 1, received_count: 3 }],
      [...frames, { id: "f2", payload_size: 40 }]
    )
  );

  const findings = [{ id: "a1", severity: "high", category: "sast", line: 12 }];
  const summary = { total: 1, by_severity: { high: 1 } };
  assert.equal(buildAuditSignature(findings, summary), buildAuditSignature([...findings], { ...summary }));
  assert.notEqual(
    buildAuditSignature(findings, summary),
    buildAuditSignature(
      [...findings, { id: "a2", severity: "medium", category: "pii", line: 30 }],
      { total: 2, by_severity: { high: 1, medium: 1 } }
    )
  );

  const { buildPagesSignature } = await loadFormatModule();
  const pages = [
    { id: "p1", display_name: "환급 신청", visit_count: 1, route_count: 2, high_risk_count: 1, last_seen_at: "t1" },
  ];
  assert.equal(buildPagesSignature(pages), buildPagesSignature([{ ...pages[0] }]));
  assert.notEqual(
    buildPagesSignature(pages),
    buildPagesSignature([{ ...pages[0], display_name: "세금 환급 신청" }])
  );
});

test("buildRouteTree compacts single-child folders, handles root, GraphQL, and rollup stats", async () => {
  const { buildRouteTree } = await loadFormatModule();
  const routes = [
    { id: "r0", method: "GET", path_template: "/", triage_score: 0, auto_tags: [] },
    { id: "r1", method: "POST", path_template: "/v1/front/auth/login", triage_score: 50, auto_tags: ["AUTH", "UNINVOKED"] },
    { id: "r2", method: "POST", path_template: "/v1/front/auth/logout", triage_score: 40, auto_tags: ["AUTH", "UNINVOKED"] },
    { id: "r3", method: "GET", path_template: "/v1/front/company/notices", triage_score: 10, auto_tags: [] },
    { id: "r4", method: "GET", path_template: "/v1/front/company/notices/{n}", triage_score: 30, auto_tags: ["IDOR", "UNINVOKED"] },
    { id: "r5", method: "POST", path_template: "/v1/front/file/create", triage_score: 45, auto_tags: ["FILE"] },
    { id: "r6", method: "POST", path_template: "/graphql#GetUser", triage_score: 20, auto_tags: [] },
    { id: "r7", method: "POST", path_template: "/graphql#UpdateUser", triage_score: 60, auto_tags: ["ADMIN"] },
    { id: "r8", method: "POST", path_template: "/order/save.do", triage_score: 15, auto_tags: [] },
  ];

  const treePath = buildRouteTree(routes, { sortBy: "path" });
  assert.equal(treePath.totalRoutes, 9);
  assert.equal(treePath.leafRoutes.length, 1);
  assert.equal(treePath.leafRoutes[0].leafLabel, "/");

  const v1Front = treePath.children.find((d) => d.name === "v1/front");
  assert.ok(v1Front);
  assert.equal(v1Front.totalRoutes, 5);
  assert.equal(v1Front.highRiskCount, 4);
  assert.equal(v1Front.uninvokedCount, 3);

  const authDir = v1Front.children.find((d) => d.name === "auth");
  assert.ok(authDir);
  assert.deepEqual(authDir.leafRoutes.map((l) => l.leafLabel), ["login", "logout"]);

  const noticesDir = v1Front.children.find((d) => d.name === "company/notices");
  assert.ok(noticesDir);
  assert.deepEqual(noticesDir.leafRoutes.map((l) => l.leafLabel), ["/", "{n}"]);

  const fileDir = v1Front.children.find((d) => d.name === "file");
  assert.ok(fileDir);
  assert.deepEqual(fileDir.leafRoutes.map((l) => l.leafLabel), ["create"]);

  const gqlDir = treePath.children.find((d) => d.name === "graphql");
  assert.ok(gqlDir);
  assert.deepEqual(gqlDir.leafRoutes.map((l) => l.leafLabel), ["#GetUser", "#UpdateUser"]);

  const orderDir = treePath.children.find((d) => d.name === "order");
  assert.ok(orderDir);
  assert.deepEqual(orderDir.leafRoutes.map((l) => l.leafLabel), ["save.do"]);

  const treeTriage = buildRouteTree(routes, { sortBy: "triage" });
  const gqlTriage = treeTriage.children.find((d) => d.name === "graphql");
  assert.deepEqual(gqlTriage.leafRoutes.map((l) => l.route.id), ["r7", "r6"]);
  assert.equal(treeTriage.children[0].name, "graphql");
});

test("filterGraphByCollapseAndFocus and buildCytoscapeElements support collapse (+N) and 1-hop focus", async () => {
  const { filterGraphByCollapseAndFocus, buildCytoscapeElements } = await loadFormatModule();

  const graphData = {
    nodes: [
      { id: "origin:www", kind: "origin", label: "www.example.com" },
      { id: "page:p1", kind: "page", label: "환급 신청", page_path: "/ko/apply" },
      { id: "page:p2", kind: "page", label: "공지사항", page_path: "/ko/notice" },
      { id: "route:r1", kind: "route", label: "POST /v1/apply", risk_level: "critical", auto_tags: ["AUTH"] },
      { id: "route:r2", kind: "route", label: "GET /v1/shared", risk_level: "http", auto_tags: [] },
      { id: "finding:f1", kind: "finding", label: "[HIGH] CORS", anchor_node_id: "route:r1", category: "http", severity: "high" },
    ],
    edges: [
      { id: "e1", source: "origin:www", target: "page:p1", edge_kind: "has_page", label: "화면" },
      { id: "e2", source: "origin:www", target: "page:p2", edge_kind: "has_page", label: "화면" },
      { id: "e3", source: "page:p1", target: "route:r1", edge_kind: "triggers", label: "신청하기", cross_origin: true },
      { id: "e4", source: "page:p1", target: "route:r2", edge_kind: "triggers", label: "페이지 로드", cross_origin: true },
      { id: "e5", source: "page:p2", target: "route:r2", edge_kind: "triggers", label: "페이지 로드", cross_origin: true },
      { id: "e6", source: "route:r1", target: "route:r2", edge_kind: "param_link", label: "param: fileId" },
      { id: "e7", source: "route:r1", target: "finding:f1", edge_kind: "finding", label: "HTTP" },
    ],
  };

  // Collapsing p1 hides exclusive r1 and its anchored f1, while shared r2 remains via expanded p2
  const collapsed = filterGraphByCollapseAndFocus(graphData, { collapsedIds: ["page:p1"] });
  const cIds = new Set(collapsed.nodes.map((n) => n.id));
  assert.equal(cIds.has("page:p1"), true);
  assert.equal(cIds.has("route:r1"), false);
  assert.equal(cIds.has("finding:f1"), false);
  assert.equal(cIds.has("route:r2"), true);
  const p1Collapsed = collapsed.nodes.find((n) => n.id === "page:p1");
  assert.equal(p1Collapsed.hidden_child_count, 1);

  const builtCollapsed = buildCytoscapeElements(graphData, "", { collapsedIds: ["page:p1"] });
  const cyP1 = builtCollapsed.elements.find((el) => el.group === "nodes" && el.data.id === "page:p1");
  assert.equal(cyP1.data.label, "환급 신청 (+1)");
  assert.ok(cyP1.classes.includes("node-collapsed"));

  // 1-hop focus on route:r1 surfaces page:p1, param peer route:r2, and finding:f1 even if collapsed
  const focused = filterGraphByCollapseAndFocus(graphData, {
    collapsedIds: ["page:p1"],
    focusNodeId: "route:r1",
  });
  assert.equal(focused.focused, true);
  const fIds = new Set(focused.nodes.map((n) => n.id));
  assert.deepEqual([...fIds].sort(), ["finding:f1", "page:p1", "route:r1", "route:r2"]);
  assert.equal(fIds.has("origin:www"), false);
  assert.equal(fIds.has("page:p2"), false);
});

test("filterRoutes searches menu_name and signature helpers detect menu_name and analysis progress changes", async () => {
  const { filterRoutes, buildRoutesSignature, buildRecordsSignature } = await loadFormatModule();

  const routes = [
    { id: "r1", method: "GET", path_template: "/v1/counter", menu_name: "환급 창구 안내", params: {}, tags: [], has_http: true },
    { id: "r2", method: "GET", path_template: "/v1/other", menu_name: "", params: {}, tags: [], has_http: true },
  ];
  const byMenu = filterRoutes(routes, { search: "환급 창구" });
  assert.deepEqual(byMenu.map((r) => r.id), ["r1"]);

  assert.notEqual(
    buildRoutesSignature(routes),
    buildRoutesSignature([{ ...routes[0], menu_name: "환급 절차 안내" }, routes[1]])
  );

  const recs = [{ id: "rec1", seq: 1, status: 200, analysis_status: "running", analysis_progress: 35, script_location_count: 0 }];
  const sum1 = { total_scripts: 1, done: 0, running: 1, pending: 0, error: 0, overall_percent: 35 };
  const sum2 = { total_scripts: 1, done: 1, running: 0, pending: 0, error: 0, overall_percent: 100 };
  assert.notEqual(
    buildRecordsSignature(recs, sum1),
    buildRecordsSignature(
      [{ ...recs[0], analysis_status: "done", analysis_progress: 100, script_location_count: 14 }],
      sum2
    )
  );
});
