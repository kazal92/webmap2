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
  const { filterRoutes, TRIAGE_TAG_LABELS, formatSourceKindLabel } = await loadFormatModule();

  assert.deepEqual(TRIAGE_TAG_LABELS, {
    UNINVOKED: "미호출",
    ADMIN: "관리자",
    AUTH: "인증",
    FILE: "파일",
    IDOR: "IDOR",
    AUTHZ_DENIED: "차단",
  });
  assert.equal(formatSourceKindLabel("CALL"), "JS");
  assert.equal(formatSourceKindLabel("TEMPLATE"), "JS");
  assert.equal(formatSourceKindLabel("FORM"), "폼");
  assert.equal(formatSourceKindLabel("STRING"), "문자");

  const routes = [
    { id: "1", method: "GET", path_template: "/api/http", has_http: true, has_call: false, has_template: false, has_form: false, has_string: false, hidden: false, vendor_only: false, params: {} },
    { id: "2", method: "POST", path_template: "/api/call", has_http: false, has_call: true, has_template: false, has_form: false, has_string: false, hidden: false, vendor_only: false, params: { js: ["adminFlag"] } },
    { id: "3", method: "GET", path_template: "/only-str", has_http: false, has_call: false, has_template: false, has_form: false, has_string: true, hidden: false, vendor_only: false, params: {} },
    { id: "4", method: "GET", path_template: "/vendor-only", has_http: false, has_call: false, has_template: false, has_form: false, has_string: true, hidden: false, vendor_only: true, params: {} },
    { id: "5", method: "POST", path_template: "/hidden-route", has_http: false, has_call: true, has_template: false, has_form: false, has_string: false, hidden: true, vendor_only: false, params: {} },
    { id: "6", method: "POST", path_template: "/login.do", has_http: false, has_call: false, has_template: false, has_form: true, has_string: false, hidden: false, vendor_only: false, params: {} },
  ];

  assert.deepEqual(filterRoutes(routes, { source: "all" }).map((r) => r.id), ["2", "1", "6", "3"]);
  assert.deepEqual(filterRoutes(routes, { source: "http_only" }).map((r) => r.id), ["1"]);
  assert.deepEqual(filterRoutes(routes, { source: "js_call_only" }).map((r) => r.id), ["2", "6"]);
  assert.deepEqual(filterRoutes(routes, { source: "string_only" }).map((r) => r.id), ["3"]);
  assert.deepEqual(filterRoutes(routes, { source: "js_only" }).map((r) => r.id), ["2", "6", "3"]);
  assert.deepEqual(filterRoutes(routes, { source: "all", hideVendor: false }).map((r) => r.id), ["2", "1", "6", "3", "4"]);
  assert.deepEqual(filterRoutes(routes, { source: "all", includeHidden: true }).map((r) => r.id), ["2", "1", "5", "6", "3"]);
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
  assert.equal(TRIAGE_TAG_LABELS.UNINVOKED, "미호출");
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
  assert.deepEqual(filterRoutes(routes, { reviewStatus: "has_note" }).map((r) => r.id), ["crit", "admin"]);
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

test("buildBurpRawRequest, filterCaptureRecords, buildCaptureTree, and findAllTextMatches", async () => {
  const {
    buildBurpRawRequest,
    filterCaptureRecords,
    buildCaptureTree,
    findAllTextMatches,
  } = await loadFormatModule();

  // 1. Burp Raw HTTP request formatting
  const rawReq = buildBurpRawRequest({
    method: "POST",
    url: "https://api.example.co.kr/v1/apply?lang=ko",
    wire_request_headers: {
      ":method": "POST",
      ":authority": "api.example.co.kr",
      "Content-Type": "application/json",
      "Authorization": "Bearer abc",
    },
    request_body: '{"fileId": 10}',
  });
  assert.ok(rawReq.startsWith("POST /v1/apply?lang=ko HTTP/1.1\r\nHost: api.example.co.kr\r\n"));
  assert.ok(!rawReq.includes(":authority"));
  assert.ok(rawReq.includes("Authorization: Bearer abc\r\n"));
  assert.ok(rawReq.endsWith('\r\n\r\n{"fileId": 10}'));

  // 2. Capture record filtering & ordering
  const recs = [
    { id: "c1", seq: 1, method: "GET", path: "/assets/app.js", mime_type: "application/javascript", resource_type: "Script", status: 200, analysis_status: "running", analysis_progress: 40 },
    { id: "c2", seq: 2, method: "POST", path: "/v1/front/apply", mime_type: "application/json", resource_type: "XHR", status: 500, analysis_status: "" },
    { id: "c3", seq: 3, method: "GET", path: "/v1/front/city", mime_type: "application/json", resource_type: "Fetch", status: 200, analysis_status: "" },
  ];
  assert.deepEqual(filterCaptureRecords(recs, { order: "desc" }).map((r) => r.id), ["c3", "c2", "c1"]);
  assert.deepEqual(filterCaptureRecords(recs, { type: "api" }).map((r) => r.id), ["c3", "c2"]);
  assert.deepEqual(filterCaptureRecords(recs, { type: "script" }).map((r) => r.id), ["c1"]);
  assert.deepEqual(filterCaptureRecords(recs, { type: "errors" }).map((r) => r.id), ["c2"]);
  assert.deepEqual(filterCaptureRecords(recs, { type: "analyzing" }).map((r) => r.id), ["c1"]);
  assert.deepEqual(filterCaptureRecords(recs, { search: "apply" }).map((r) => r.id), ["c2"]);

  // 2b. 8-column header sorting (asc / desc)
  const sortRecs = [
    {
      id: "s1",
      seq: 1,
      method: "POST",
      status: 201,
      path: "/z-last",
      mime_type: "text/html",
      analysis_status: "done",
      script_location_count: 10,
      duration_ms: 45,
      started_at: "2026-12-16T10:00:01Z",
    },
    {
      id: "s2",
      seq: 2,
      method: "DELETE",
      status: 500,
      path: "/a-first",
      mime_type: "application/json",
      analysis_status: "",
      duration_ms: 210,
      started_at: "2026-12-16T10:00:03Z",
    },
    {
      id: "s3",
      seq: 3,
      method: "GET",
      status: 404,
      path: "/m-mid",
      mime_type: "application/javascript",
      analysis_status: "running",
      analysis_progress: 30,
      duration_ms: 12,
      started_at: "2026-12-16T10:00:02Z",
    },
  ];
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "seq", order: "asc" }).map((r) => r.id), ["s1", "s2", "s3"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "seq", order: "desc" }).map((r) => r.id), ["s3", "s2", "s1"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "method", order: "asc" }).map((r) => r.id), ["s2", "s3", "s1"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "method", order: "desc" }).map((r) => r.id), ["s1", "s3", "s2"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "status", order: "asc" }).map((r) => r.id), ["s1", "s3", "s2"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "status", order: "desc" }).map((r) => r.id), ["s2", "s3", "s1"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "path", order: "asc" }).map((r) => r.id), ["s2", "s3", "s1"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "path", order: "desc" }).map((r) => r.id), ["s1", "s3", "s2"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "mime", order: "asc" }).map((r) => r.id), ["s3", "s2", "s1"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "mime", order: "desc" }).map((r) => r.id), ["s1", "s2", "s3"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "analysis", order: "desc" }).map((r) => r.id), ["s3", "s1", "s2"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "analysis", order: "asc" }).map((r) => r.id), ["s2", "s1", "s3"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "duration", order: "asc" }).map((r) => r.id), ["s3", "s1", "s2"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "duration", order: "desc" }).map((r) => r.id), ["s2", "s1", "s3"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "time", order: "asc" }).map((r) => r.id), ["s1", "s3", "s2"]);
  assert.deepEqual(filterCaptureRecords(sortRecs, { sortKey: "time", order: "desc" }).map((r) => r.id), ["s2", "s3", "s1"]);

  // 3. Capture site-map tree grouping and compaction
  const dupRecs = [
    ...recs,
    { id: "c4", seq: 4, method: "GET", path: "/v1/front/city", mime_type: "application/json", resource_type: "Fetch", status: 200, analysis_status: "" },
  ];
  const tree = buildCaptureTree(dupRecs);
  assert.equal(tree.uniqueCount, 3);
  assert.equal(tree.totalHits, 4);
  assert.equal(tree.analyzingCount, 1);
  assert.equal(tree.errorCount, 1);
  const frontDir = tree.children.find((d) => d.name === "v1/front");
  assert.ok(frontDir);
  const cityLeaf = frontDir.leafItems.find((l) => l.leafLabel === "city");
  assert.equal(cityLeaf.item.count, 2);

  // 4. In-document keyword matcher (1-based line calculation)
  const sampleText = "line1\nconst url = '/api/ADMIN/users';\n// admin check\n";
  const hits = findAllTextMatches(sampleText, "admin");
  assert.equal(hits.length, 2);
  assert.equal(hits[0].line, 2);
  assert.equal(hits[1].line, 3);
});

test("buildPageMenuGroups groups top-level menus and computes aggregates", async () => {
  const { buildPageMenuGroups } = await loadFormatModule();
  const samplePages = [
    { id: "p1", display_name: "홈", page_path: "/ko", route_count: 3, high_risk_count: 0 },
    { id: "p2", display_name: "가맹고객 > 정산 절차 안내", page_path: "/ko/franchise/settlement-process", route_count: 0, high_risk_count: 0 },
    { id: "p3", display_name: "Tourist > 환급 조회 및 신청", page_path: "/ko/traveler/apply-refund", route_count: 3, high_risk_count: 1 },
    { id: "p4", display_name: "가맹고객 > Why CubeRefund?", page_path: "/ko/franchise/locations", route_count: 3, high_risk_count: 0 },
    { id: "p5", display_name: "Tourist > 환급 창구 안내", page_path: "/ko/traveler/announcement", route_count: 2, high_risk_count: 0 },
    { id: "p6", display_name: "Company > 연혁", page_path: "/ko/company/history", route_count: 0, high_risk_count: 0 },
  ];

  const grouped = buildPageMenuGroups(samplePages);
  assert.deepEqual(grouped.standalone.map((x) => [x.page.id, x.leafName]), [["p1", "홈"]]);
  assert.deepEqual(grouped.groups.map((g) => g.name), ["Tourist", "가맹고객", "Company"]);

  const tourist = grouped.groups[0];
  assert.equal(tourist.pageCount, 2);
  assert.equal(tourist.totalApis, 5);
  assert.equal(tourist.highRiskCount, 1);
  assert.deepEqual(tourist.items.map((x) => x.leafName), ["환급 조회 및 신청", "환급 창구 안내"]);

  const franchise = grouped.groups[1];
  assert.equal(franchise.pageCount, 2);
  assert.equal(franchise.totalApis, 3);
  assert.deepEqual(franchise.items.map((x) => x.leafName), ["Why CubeRefund?", "정산 절차 안내"]);
});

test("groupSitesForSelect partitions activeTraffic, staticOnly, and hidden sites", async () => {
  const { groupSitesForSelect } = await loadFormatModule();
  const sampleSites = [
    { id: "s1", origin: "https://www.example.com", route_count: 50, has_traffic: true, hidden: false },
    { id: "s2", origin: "https://dev-api.example.com", route_count: 1, has_traffic: false, record_count: 0, http_route_count: 0, script_count: 0, hidden: false },
    { id: "s3", origin: "https://office.example.com", route_count: 1, has_traffic: false, hidden: true },
    { id: "s4", origin: "https://api.example.com", route_count: 10, record_count: 3, hidden: false },
  ];
  const g = groupSitesForSelect(sampleSites);
  assert.deepEqual(g.activeTraffic.map((s) => s.id), ["s1", "s4"]);
  assert.deepEqual(g.staticOnly.map((s) => s.id), ["s2"]);
  assert.deepEqual(g.hidden.map((s) => s.id), ["s3"]);
});

test("parseHashRoute and buildHashRoute handle hash tabs and queries cleanly", async () => {
  const { VALID_TABS, parseHashRoute, buildHashRoute } = await loadFormatModule();
  assert.ok(VALID_TABS.includes("inspector") && VALID_TABS.includes("report"));
  assert.deepEqual(parseHashRoute(""), { tab: "", params: {} });
  assert.deepEqual(parseHashRoute("#/scripts"), { tab: "scripts", params: {} });
  assert.deepEqual(parseHashRoute("#/PAGES/?site=123"), { tab: "pages", params: { site: "123" } });
  assert.deepEqual(parseHashRoute("#/unknown/path"), { tab: "", params: {} });

  assert.equal(buildHashRoute("inspector"), "#/inspector");
  assert.equal(buildHashRoute("graph"), "#/graph");
  assert.equal(buildHashRoute("invalid-tab"), "#/inspector");
  assert.equal(buildHashRoute("scripts", { site: "abc" }), "#/scripts?site=abc");
});

test("buildRecordAuditMap links record/script findings and computes max severity", async () => {
  const { buildRecordAuditMap } = await loadFormatModule();
  const records = [
    { id: "r1", url: "https://app.example/api/login", script_id: "" },
    { id: "r2", url: "https://app.example/app.js", script_id: "s1" },
    { id: "r3", url: "https://app.example/vendor.js", script_id: "s2" },
    { id: "r4", url: "https://app.example/clean", script_id: "" },
  ];
  const findings = [
    { id: "f1", target_kind: "record", target_id: "r1", severity: "medium", is_vendor: false },
    { id: "f2", target_kind: "record", target_id: "r1", severity: "critical", is_vendor: false },
    { id: "f3", target_kind: "script", target_id: "s1", severity: "high", is_vendor: false },
    { id: "f4", target_kind: "script", target_id: "s2", severity: "low", is_vendor: true },
  ];

  const defaultMap = buildRecordAuditMap(records, findings, { includeVendor: false });
  assert.equal(defaultMap.get("r1").count, 2);
  assert.equal(defaultMap.get("r1").maxSeverity, "critical");
  assert.equal(defaultMap.get("r1").topFindingId, "f2");
  assert.equal(defaultMap.get("r2").count, 1);
  assert.equal(defaultMap.get("r2").maxSeverity, "high");
  assert.equal(defaultMap.has("r3"), false);
  assert.equal(defaultMap.has("r4"), false);

  const vendorMap = buildRecordAuditMap(records, findings, { includeVendor: true });
  assert.equal(vendorMap.get("r3").count, 1);
  assert.equal(vendorMap.get("r3").maxSeverity, "low");
});

test("markdown parser parses headings, pipe tables, lists, code fences, and rejects unsafe links", async () => {
  const mdPath = path.resolve(__dirname, "../web/js/markdown.js");
  const { parseMarkdownBlocks, parseInlineTokens, isSafeMarkdownLinkUrl } = await import(
    pathToFileURL(mdPath).href
  );

  assert.equal(isSafeMarkdownLinkUrl("https://example.com/a"), true);
  assert.equal(isSafeMarkdownLinkUrl("#section"), true);
  assert.equal(isSafeMarkdownLinkUrl("/api/v1"), true);
  assert.equal(isSafeMarkdownLinkUrl("//evil.example"), false);
  assert.equal(isSafeMarkdownLinkUrl("javascript:alert(1)"), false);
  assert.equal(isSafeMarkdownLinkUrl("data:text/html,hi"), false);

  const md = [
    "# 제목",
    "",
    "> 요약 **강조** `code`",
    "",
    "| Method | Path |",
    "| --- | ---: |",
    "| POST | /api/login |",
    "",
    "- 항목 1",
    "- 항목 2",
    "",
    "```http",
    "POST /api/login HTTP/1.1",
    "```",
  ].join("\n");

  const blocks = parseMarkdownBlocks(md);
  assert.equal(blocks[0].type, "heading");
  assert.equal(blocks[0].level, 1);
  assert.equal(blocks[1].type, "blockquote");
  assert.equal(blocks[2].type, "table");
  assert.deepEqual(blocks[2].headers, ["Method", "Path"]);
  assert.deepEqual(blocks[2].alignments, ["", "right"]);
  assert.deepEqual(blocks[2].rows, [["POST", "/api/login"]]);
  assert.equal(blocks[3].type, "list");
  assert.equal(blocks[3].ordered, false);
  assert.equal(blocks[4].type, "code");
  assert.equal(blocks[4].lang, "http");

  const inline = parseInlineTokens("Hello [ok](https://safe.test) and [bad](javascript:alert(1))");
  assert.equal(inline.some((t) => t.type === "link" && t.href === "https://safe.test"), true);
  assert.equal(inline.some((t) => t.type === "link" && t.href.includes("javascript:")), false);
});

test("clampSplitterWidth constrains width within min, max, and container bounds", async () => {
  const spPath = path.resolve(__dirname, "../web/js/splitter.js");
  const { clampSplitterWidth } = await import(pathToFileURL(spPath).href);

  assert.equal(clampSplitterWidth(NaN, { defaultWidth: 320, minWidth: 220, maxWidth: 600 }), 320);
  assert.equal(clampSplitterWidth(120, { defaultWidth: 320, minWidth: 220, maxWidth: 600 }), 220);
  assert.equal(clampSplitterWidth(900, { defaultWidth: 320, minWidth: 220, maxWidth: 600 }), 600);
  assert.equal(
    clampSplitterWidth(550, { defaultWidth: 320, minWidth: 220, maxWidth: 600, containerWidth: 700, reserveRight: 280 }),
    420
  );
});


test("prettyFormatCode formats minified JS/HTML cleanly, preserves strings/regex/for-loops, and maps jump offsets", async () => {
  const prettyPath = path.resolve(__dirname, "../web/js/pretty_core.js");
  const { prettyFormatCode, resolvePrettyJumpOffset } = await import(pathToFileURL(prettyPath).href);

  const rawJs =
    'const re=/\\/api\\/v1\\/[0-9]+/gi;const msg="a;b{c}";for(let i=0;i<3;i++){fetch("/api/secret/run",{method:"POST"});}';
  const fetchPos = rawJs.indexOf("fetch(");
  const res = prettyFormatCode(rawJs, "javascript", {
    anchorOffsets: [fetchPos, fetchPos + 24],
  });
  assert.equal(res.formatted, true);
  assert.ok(res.text.includes("for(let i=0;i<3;i++){\n"));
  assert.ok(res.text.includes('const msg="a;b{c}";'));
  assert.ok(res.text.includes("const re=/\\/api\\/v1\\/[0-9]+/gi;"));
  assert.ok(res.lineCount >= 4);

  const mappedStart = res.mappedOffsets[0];
  assert.ok(res.text.slice(mappedStart).startsWith('fetch("/api/secret/run"'));

  const resolved = resolvePrettyJumpOffset(rawJs, res.text, fetchPos, fetchPos + 24, res.checkpoints);
  assert.ok(res.text.slice(resolved.start, resolved.end).includes("/api/secret/run"));

  const rawHtml = '<div id="app"><form action="/login"><input name="id"></form></div>';
  const hRes = prettyFormatCode(rawHtml, "markup");
  assert.ok(hRes.text.includes('  <form action="/login">'));
  assert.ok(hRes.text.includes('    <input name="id">'));

  // Large 500 KB minified JS formatting performance & safety check
  const big = 'function f(x){return fetch("/api/item?id="+x);}'.repeat(10000);
  const t0 = Date.now();
  const bigRes = prettyFormatCode(big, "javascript");
  assert.ok(bigRes.lineCount > 20000);
  assert.ok(Date.now() - t0 < 2000);
});

test("virtual_code helpers split long lines, binary-search offsets, and compute visible window", async () => {
  const vcPath = path.resolve(__dirname, "../web/js/virtual_code.js");
  const { buildVirtualRows, findRowIndexForOffset, computeVisibleRange } = await import(
    pathToFileURL(vcPath).href
  );

  const longLine = "x".repeat(4500);
  const sample = `line1\n${longLine}\nline3`;
  const { rows, lineCount } = buildVirtualRows(sample, { maxChunkChars: 2000 });
  assert.equal(lineCount, 3);
  assert.equal(rows.length, 5); // line1, 3 chunks of line2 (2000+2000+500), line3
  assert.equal(rows[1].lineNumber, 2);
  assert.equal(rows[1].isContinuation, false);
  assert.equal(rows[2].lineNumber, 2);
  assert.equal(rows[2].isContinuation, true);
  assert.equal(rows[4].lineNumber, 3);

  const offLine3 = sample.indexOf("line3");
  assert.equal(findRowIndexForOffset(rows, offLine3), 4);
  assert.equal(findRowIndexForOffset(rows, 2), 0);

  const range = computeVisibleRange(400, 300, 1000, { rowHeight: 20, overscan: 5 });
  assert.equal(range.startRow, 15);
  assert.equal(range.endRow, 40);
  assert.equal(range.offsetY, 300);
  assert.equal(range.totalHeight, 20000);
});

test("buildEstimatedBurpRawRequest and buildEstimatedCurlCommand synthesize uninvoked HTTP drafts", async () => {
  const {
    inferParamSampleValue,
    buildEstimatedBurpRawRequest,
    buildEstimatedCurlCommand,
  } = await loadFormatModule();

  assert.equal(inferParamSampleValue("userId", { asJson: true }), 1);
  assert.equal(inferParamSampleValue("userId", { asJson: false }), "1");
  assert.equal(inferParamSampleValue("isAdmin", { asJson: true }), true);
  assert.equal(inferParamSampleValue("userEmail"), "test@example.com");

  const getRoute = {
    method: "GET",
    path_template: "/api/users/{userId}/orders",
    has_http: false,
    has_form: false,
    params: { query: [], body: [], form: [], js: ["status", "pageNum"] },
  };
  const getRaw = buildEstimatedBurpRawRequest(getRoute, {
    origin: "https://api.example.test",
    authHeaders: { Authorization: "Bearer tok123", Cookie: "sid=abc" },
    includeAuthHeaders: true,
  });
  assert.ok(getRaw.startsWith("GET /api/users/1/orders?status=test&pageNum=1 HTTP/1.1\r\n"));
  assert.ok(getRaw.includes("Host: api.example.test\r\n"));
  assert.ok(getRaw.includes("Authorization: Bearer tok123\r\n"));
  assert.ok(getRaw.includes("Cookie: sid=abc\r\n"));

  const getNoAuth = buildEstimatedBurpRawRequest(getRoute, {
    origin: "https://api.example.test",
    authHeaders: { Authorization: "Bearer tok123" },
    includeAuthHeaders: false,
  });
  assert.equal(getNoAuth.includes("Authorization:"), false);

  const postRoute = {
    method: "POST",
    path_template: "/api/admin/create",
    has_http: false,
    has_form: false,
    params: { query: ["orgId"], body: [], form: [], js: ["email", "isAdmin", "한글키"] },
  };
  const postJsonRaw = buildEstimatedBurpRawRequest(postRoute, {
    origin: "https://app.example.test",
    authHeaders: { "X-CSRF-Token": "csrf1" },
  });
  assert.ok(postJsonRaw.startsWith("POST /api/admin/create?orgId=1 HTTP/1.1\r\n"));
  assert.ok(postJsonRaw.includes("Content-Type: application/json\r\n"));
  const bodyPart = postJsonRaw.split("\r\n\r\n")[1];
  const clMatch = postJsonRaw.match(/Content-Length: (\d+)/);
  assert.ok(clMatch);
  assert.equal(Number(clMatch[1]), Buffer.byteLength(bodyPart, "utf8"));

  const postFormRaw = buildEstimatedBurpRawRequest(postRoute, {
    origin: "https://app.example.test",
    bodyMode: "form",
  });
  assert.ok(postFormRaw.includes("Content-Type: application/x-www-form-urlencoded\r\n"));
  assert.ok(postFormRaw.includes("email=test%40example.com"));

  const curlCmd = buildEstimatedCurlCommand(postRoute, {
    origin: "https://app.example.test",
    authHeaders: { Cookie: "a=b" },
  });
  assert.ok(curlCmd.includes("'POST'"));
  assert.ok(curlCmd.includes("'https://app.example.test/api/admin/create?orgId=1'"));
  assert.ok(curlCmd.includes("--data-raw"));
});


test("audit triage filtering and buildRecordAuditMap exclude ignored findings cleanly", async () => {
  const { filterAuditFindings, buildRecordAuditMap } = await loadFormatModule();
  const findings = [
    { id: "f1", category: "sast", severity: "high", triage_status: "open", target_kind: "record", target_id: "r1", title: "Open XSS" },
    { id: "f2", category: "sast", severity: "medium", triage_status: "confirmed", target_kind: "record", target_id: "r1", title: "Confirmed Bug", triage_note: "poc ok" },
    { id: "f3", category: "secret", severity: "critical", triage_status: "ignored", target_kind: "record", target_id: "r2", title: "False Positive" },
  ];

  const active = filterAuditFindings(findings, { triageStatus: "active" });
  assert.deepEqual(
    active.map((f) => f.id),
    ["f2", "f1"] // confirmed prioritized, ignored excluded
  );

  const ignoredOnly = filterAuditFindings(findings, { triageStatus: "ignored" });
  assert.deepEqual(ignoredOnly.map((f) => f.id), ["f3"]);

  const all = filterAuditFindings(findings, { triageStatus: "all" });
  assert.equal(all.length, 3);
  assert.equal(all[2].id, "f3");

  const recMap = buildRecordAuditMap([{ id: "r1" }, { id: "r2" }], findings);
  assert.equal(recMap.get("r1").count, 2);
  assert.equal(recMap.has("r2"), false);
});

test("filterSessionDiffItems filters by diff kind, suspect flag, and keyword search", async () => {
  const { filterSessionDiffItems } = await loadFormatModule();
  const items = [
    { method: "GET", path_template: "/api/admin/users", diff_kind: "only_a", suspect: true, suspect_reason: "권한 분리", auto_tags: ["ADMIN"] },
    { method: "POST", path_template: "/api/settings", diff_kind: "status_diff", suspect: true, suspect_reason: "200 vs 403", auto_tags: [] },
    { method: "GET", path_template: "/api/public", diff_kind: "same_access", suspect: false, suspect_reason: "", auto_tags: [] },
  ];

  assert.equal(filterSessionDiffItems(items, { kind: "all" }).length, 3);
  assert.equal(filterSessionDiffItems(items, { kind: "suspect" }).length, 2);
  assert.deepEqual(
    filterSessionDiffItems(items, { kind: "status_diff" }).map((x) => x.path_template),
    ["/api/settings"]
  );
  assert.deepEqual(
    filterSessionDiffItems(items, { kind: "all", search: "admin" }).map((x) => x.path_template),
    ["/api/admin/users"]
  );
});

test("filterRoutes, buildRoutesSignature, and buildRouteTree handle SPA pages and HashRouter paths", async () => {
  const { filterRoutes, buildRoutesSignature, buildRouteTree } = await loadFormatModule();
  const routes = [
    { id: "r1", method: "GET", path_template: "/ko", has_http: true, has_page: true, has_string: true, auto_tags: [], tags: [] },
    { id: "r2", method: "GET", path_template: "/ko/company/notice", has_http: false, has_page: true, has_string: false, vendor_only: false, auto_tags: [], tags: [] },
    { id: "r3", method: "GET", path_template: "/#/admin/users", has_http: false, has_page: true, has_string: false, auto_tags: ["ADMIN"], tags: ["ADMIN"] },
    { id: "r4", method: "POST", path_template: "/graphql#GetUser", has_http: true, has_page: false, auto_tags: [], tags: ["GQL"] },
    { id: "r5", method: "GET", path_template: "/vendor/chunk", has_http: false, has_page: true, vendor_only: true, auto_tags: [], tags: [] },
  ];

  const spaOnly = filterRoutes(routes, { source: "spa_only", hideVendor: true });
  assert.deepEqual(spaOnly.map((r) => r.id), ["r3", "r2", "r5"]);

  const gqlOnly = filterRoutes(routes, { source: "gql_only" });
  assert.deepEqual(gqlOnly.map((r) => r.id), ["r4"]);

  const sigBefore = buildRoutesSignature([routes[1]]);
  const sigAfter = buildRoutesSignature([{ ...routes[1], has_page: false }]);
  assert.notEqual(sigBefore, sigAfter);

  const tree = buildRouteTree([routes[2], routes[3]], { sortBy: "path" });
  const hashDir = tree.children.find((d) => d.name === "#/admin");
  assert.ok(hashDir);
  assert.deepEqual(hashDir.leafRoutes.map((l) => l.leafLabel), ["users"]);
  const gqlDir = tree.children.find((d) => d.name === "graphql");
  assert.ok(gqlDir);
  assert.deepEqual(gqlDir.leafRoutes.map((l) => l.leafLabel), ["#GetUser"]);
});

test("filterRoutes and buildRouteTree support path (natural), triage, status, and method sorting", async () => {
  const { filterRoutes, buildRouteTree } = await loadFormatModule();
  const routes = [
    { id: "r10", method: "GET", path_template: "/items/item10", has_http: false, has_page: false, has_string: true, triage_score: 0, auto_tags: [] },
    { id: "r2", method: "POST", path_template: "/items/item2", has_http: true, last_status: 200, has_page: false, triage_score: 25, auto_tags: ["ADMIN"] },
    { id: "r2get", method: "GET", path_template: "/items/item2", has_http: false, has_page: true, triage_score: 5, auto_tags: [] },
    { id: "rcall", method: "DELETE", path_template: "/items/item1", has_http: false, has_page: false, has_call: true, triage_score: 40, auto_tags: ["ADMIN"] },
  ];

  assert.deepEqual(
    filterRoutes(routes, { sortBy: "path" }).map((r) => r.id),
    ["rcall", "r2get", "r2", "r10"]
  );
  assert.deepEqual(
    filterRoutes(routes, { sortBy: "triage" }).map((r) => r.id),
    ["rcall", "r2", "r2get", "r10"]
  );
  assert.deepEqual(
    filterRoutes(routes, { sortBy: "status" }).map((r) => r.id),
    ["r2", "r2get", "rcall", "r10"]
  );
  assert.deepEqual(
    filterRoutes(routes, { sortBy: "method" }).map((r) => r.id),
    ["r2get", "r10", "r2", "rcall"]
  );

  const treeStatus = buildRouteTree(routes, { sortBy: "status" });
  const itemsDir = treeStatus.children.find((d) => d.name === "items");
  assert.ok(itemsDir);
  assert.deepEqual(itemsDir.leafRoutes.map((l) => l.route.id), ["r2", "r2get", "rcall", "r10"]);

  const treeMethod = buildRouteTree(routes, { sortBy: "method" });
  const itemsMethodDir = treeMethod.children.find((d) => d.name === "items");
  assert.deepEqual(itemsMethodDir.leafRoutes.map((l) => l.route.id), ["r2get", "r10", "r2", "rcall"]);
});

test("copyTextToClipboard uses Clipboard API and falls back to textarea execCommand in HTTP LAN/mobile contexts", async () => {
  const mod = await import(pathToFileURL(path.resolve(__dirname, "../web/js/clipboard.js")).href);
  const { copyTextToClipboard } = mod;

  // 1. Secure Context Clipboard API succeeds
  let copiedViaApi = "";
  await copyTextToClipboard("https://example.test/api", {
    navigator: {
      clipboard: {
        writeText: async (txt) => {
          copiedViaApi = txt;
        },
      },
    },
  });
  assert.equal(copiedViaApi, "https://example.test/api");

  // 2. Fallback when navigator.clipboard is absent (HTTP LAN / mobile)
  const makeMockDoc = (execOk) => {
    const children = [];
    const created = [];
    return {
      created,
      children,
      activeElement: { focused: false, focus() { this.focused = true; } },
      getSelection: () => null,
      createElement: (tag) => {
        const el = {
          tag,
          value: "",
          style: {},
          attrs: {},
          selected: false,
          range: null,
          setAttribute(k, v) { this.attrs[k] = v; },
          focus() {},
          select() { this.selected = true; },
          setSelectionRange(s, e) { this.range = [s, e]; },
        };
        created.push(el);
        return el;
      },
      body: {
        appendChild(el) { el.parentNode = this; children.push(el); },
        removeChild(el) { const i = children.indexOf(el); if (i !== -1) children.splice(i, 1); },
      },
      execCommand(cmd) {
        return cmd === "copy" && execOk;
      },
    };
  };

  const docOk = makeMockDoc(true);
  await copyTextToClipboard("GET /v1/test HTTP/1.1", { navigator: {}, document: docOk });
  assert.equal(docOk.created[0].value, "GET /v1/test HTTP/1.1");
  assert.deepEqual(docOk.created[0].range, [0, 21]);
  assert.equal(docOk.children.length, 0);

  // 3. Fallback when Clipboard API rejects
  const docRejectFallback = makeMockDoc(true);
  await copyTextToClipboard("fallback-text", {
    navigator: { clipboard: { writeText: async () => { throw new Error("NotAllowedError"); } } },
    document: docRejectFallback,
  });
  assert.equal(docRejectFallback.created[0].value, "fallback-text");

  // 4. Rejects when both Clipboard API and execCommand fail
  const docFail = makeMockDoc(false);
  await assert.rejects(
    () => copyTextToClipboard("fail", { navigator: {}, document: docFail }),
    /클립보드 복사 실패/
  );
});

test("buildPageMenuGroups and computeEffectivePageStats recompute left counts when hideCommonApis is enabled", async () => {
  const { buildPageMenuGroups, computeEffectivePageStats } = await loadFormatModule();
  const pages = [
    {
      id: "p1",
      display_name: "Company > 연혁",
      page_path: "/ko/company/history",
      route_count: 3,
      high_risk_count: 1,
      routes: [
        { route_id: "c1", shared_page_count: 9, triage_score: 30 },
        { route_id: "c2", shared_page_count: 9, triage_score: 0 },
        { route_id: "c3", shared_page_count: 9, triage_score: 0 },
      ],
    },
    {
      id: "p2",
      display_name: "Company > 공지사항",
      page_path: "/ko/company/notice",
      route_count: 4,
      high_risk_count: 1,
      routes: [
        { route_id: "c1", shared_page_count: 9, triage_score: 0 },
        { route_id: "u1", shared_page_count: 1, triage_score: 35 },
      ],
    },
  ];

  const statsRaw = computeEffectivePageStats(pages[0], { hideCommonApis: false });
  assert.equal(statsRaw.routeCount, 3);
  const statsHidden = computeEffectivePageStats(pages[0], { hideCommonApis: true });
  assert.equal(statsHidden.routeCount, 0);
  assert.equal(statsHidden.highRiskCount, 0);
  assert.equal(statsHidden.hiddenCommonCount, 3);

  const grouped = buildPageMenuGroups(pages, { hideCommonApis: true });
  assert.equal(grouped.groups[0].totalApis, 1);
  assert.equal(grouped.groups[0].highRiskCount, 1);
  assert.deepEqual(
    grouped.groups[0].items.map((it) => [it.page.id, it.effectiveRouteCount]),
    [["p2", 1], ["p1", 0]]
  );
});

test("prettyFormatCode formats nested call callbacks/objects, arrays, else blocks, and inline script/style", async () => {
  const prettyPath = path.resolve(__dirname, "../web/js/pretty_core.js");
  const { prettyFormatCode } = await import(pathToFileURL(prettyPath).href);

  const callJs = 'fn({a:1,b:2},()=>{if(ok){x();y();}else{z();}});const arr=[{k:1},{k:2}];';
  const res = prettyFormatCode(callJs, "javascript");
  assert.ok(res.text.includes("a:1,\n"), res.text);
  assert.ok(res.text.includes("x();\n"), res.text);
  assert.ok(res.text.includes("} else {"), res.text);
  assert.ok(res.text.includes("const arr=[\n"), res.text);
  assert.ok(res.text.includes("  {\n"), res.text);

  const html = '<html><head><style>.btn{color:red;margin:0;}</style></head><body><script>app({url:"/api/test",ok:true});</script></body></html>';
  const hRes = prettyFormatCode(html, "markup");
  assert.ok(hRes.text.includes("color: red;\n"), hRes.text);
  assert.ok(hRes.text.includes('url:"/api/test",\n'), hRes.text);
});

test("detectHttpBodyFormat formats JSON, form-urlencoded, HTML, CSS, and JS bodies safely", async () => {
  const hlPath = path.resolve(__dirname, "../web/js/highlight.js");
  const { detectHttpBodyFormat } = await import(pathToFileURL(hlPath).href);

  const jsonRes = detectHttpBodyFormat('{"a":1,"b":[2,3]}', "application/json; charset=utf-8");
  assert.equal(jsonRes.kind, "json");
  assert.ok(jsonRes.formattedText.includes('\n  "a": 1,'));

  const formRes = detectHttpBodyFormat("user=alice&role=admin", "application/x-www-form-urlencoded");
  assert.equal(formRes.kind, "form");
  assert.equal(formRes.formattedText, "user=alice\nrole=admin");

  const htmlRes = detectHttpBodyFormat("<div><span>hi</span></div>", "text/html");
  assert.equal(htmlRes.kind, "markup");
  assert.ok(htmlRes.formattedText.includes("\n  <span>hi\n"));

  const cssRes = detectHttpBodyFormat("body{color:red;background:#fff}", "text/css");
  assert.equal(cssRes.kind, "css");
  assert.ok(cssRes.formattedText.includes("color: red;"));
});

test("filterRoutes supports route_only, hideRoutes, and search matching merged matched_paths", async () => {
  const { filterRoutes, buildRoutesSignature } = await loadFormatModule();
  const routes = [
    {
      id: "r-lang",
      method: "GET",
      path_template: "/{lang}/traveler/refund-methods",
      sample_path: "/ko/traveler/refund-methods",
      matched_paths: ["/ko/traveler/refund-methods", "/en/traveler/refund-methods"],
      has_http: false,
      has_call: false,
      has_template: false,
      has_form: false,
      has_string: true,
      has_page: true,
      tags: ["ROUTE"],
      auto_tags: [],
      manual_tags: [],
    },
    {
      id: "r-api",
      method: "POST",
      path_template: "/v1/admin/export",
      has_http: false,
      has_call: true,
      has_template: false,
      has_form: false,
      has_string: false,
      has_page: false,
      tags: ["ADMIN", "UNINVOKED"],
      auto_tags: ["ADMIN", "UNINVOKED"],
      manual_tags: [],
    },
  ];

  assert.deepEqual(
    filterRoutes(routes, { source: "route_only" }).map((r) => r.id),
    ["r-lang"]
  );
  assert.deepEqual(
    filterRoutes(routes, { hideRoutes: true }).map((r) => r.id),
    ["r-api"]
  );
  assert.deepEqual(
    filterRoutes(routes, { search: "/ko/traveler/refund-methods" }).map((r) => r.id),
    ["r-lang"]
  );
  assert.notEqual(
    buildRoutesSignature([routes[0]]),
    buildRoutesSignature([{ ...routes[0], matched_paths: ["/ko/traveler/refund-methods"] }])
  );
});

test("prettyFormatCode anchorOffsets locates exact minified target call line for context preview", async () => {
  const prettyPath = path.resolve(__dirname, "../web/js/pretty_core.js");
  const { prettyFormatCode } = await import(pathToFileURL(prettyPath).href);

  const snippetWin =
    'function a(){const x=1;return x;}function b(l,L){return mn.post(l+"v1/front/captcha/verify-captcha",{captcha:L},{withCredentials:!0});}const tail=true;';
  const targetCall = 'mn.post(l+"v1/front/captcha/verify-captcha",{captcha:L},{withCredentials:!0})';
  const relStart = snippetWin.indexOf(targetCall);
  const relEnd = relStart + targetCall.length;

  const formatted = prettyFormatCode(snippetWin, "javascript", { anchorOffsets: [relStart, relEnd] });
  assert.ok(formatted.lineCount > 5);
  assert.equal(formatted.mappedOffsets.length, 2);

  const mappedStart = formatted.mappedOffsets[0];
  const mappedEnd = formatted.mappedOffsets[1];
  const slice = formatted.text.slice(mappedStart, mappedEnd);
  assert.ok(slice.includes("v1/front/captcha/verify-captcha"), slice);
});

test("filterCaptureRecords folds duplicate JS assets and orders multi-session records chronologically", async () => {
  const { filterCaptureRecords } = await loadFormatModule();
  const multiRecs = [
    {
      id: "js-old",
      seq: 9,
      method: "GET",
      url: "https://app.example/assets/bi-user.js",
      path: "/assets/bi-user.js",
      mime_type: "application/javascript",
      script_source_kind: "js",
      status: 200,
      analysis_status: "done",
      started_at: "2026-12-17T03:46:04Z",
    },
    {
      id: "api-1",
      seq: 1,
      method: "GET",
      url: "https://app.example/api/profile",
      path: "/api/profile",
      mime_type: "application/json",
      resource_type: "Fetch",
      status: 200,
      analysis_status: "",
      started_at: "2026-12-17T03:54:02Z",
    },
    {
      id: "js-mid",
      seq: 6,
      method: "GET",
      url: "https://app.example/assets/bi-user.js",
      path: "/assets/bi-user.js",
      mime_type: "application/javascript",
      script_source_kind: "js",
      status: 200,
      analysis_status: "done",
      started_at: "2026-12-17T03:48:42Z",
    },
    {
      id: "api-2",
      seq: 2,
      method: "GET",
      url: "https://app.example/api/profile",
      path: "/api/profile",
      mime_type: "application/json",
      resource_type: "Fetch",
      status: 200,
      analysis_status: "",
      started_at: "2026-12-17T03:55:13Z",
    },
    {
      id: "js-new",
      seq: 3,
      method: "GET",
      url: "https://app.example/assets/bi-user.js",
      path: "/assets/bi-user.js",
      mime_type: "application/javascript",
      script_source_kind: "js",
      status: 200,
      analysis_status: "done",
      started_at: "2026-12-17T03:55:10Z",
    },
  ];

  const folded = filterCaptureRecords(multiRecs, {
    sortKey: "time",
    order: "desc",
    collapseDuplicateAssets: true,
  });
  // API rows stay separate; 3 identical JS rows collapse to newest 1 with _dupCount=3
  assert.deepEqual(
    folded.map((r) => r.id),
    ["api-2", "js-new", "api-1"]
  );
  const jsRow = folded.find((r) => r.id === "js-new");
  assert.equal(jsRow._dupCount, 3);
  assert.deepEqual(jsRow._dupIds, ["js-new", "js-mid", "js-old"]);

  const unfolded = filterCaptureRecords(multiRecs, {
    sortKey: "time",
    order: "desc",
    collapseDuplicateAssets: false,
  });
  assert.deepEqual(
    unfolded.map((r) => r.id),
    ["api-2", "js-new", "api-1", "js-mid", "js-old"]
  );
});

test("filterAuditTargets, target-filtered findings, and audit column sorting work cleanly", async () => {
  const {
    filterAuditFindings,
    filterAuditTargets,
    filterCaptureRecords,
    buildRecordAuditMap,
  } = await loadFormatModule();

  const findings = [
    { id: "f1", category: "sast", severity: "high", triage_status: "open", target_kind: "script", target_id: "s1", target_url: "https://ex/app.js", title: "XSS" },
    { id: "f2", category: "cors", severity: "medium", triage_status: "open", target_kind: "record", target_id: "r1", target_url: "https://ex/api/me", title: "Wildcard CORS" },
  ];
  assert.deepEqual(
    filterAuditFindings(findings, { targetKind: "script", targetId: "s1" }).map((f) => f.id),
    ["f1"]
  );
  assert.deepEqual(
    filterAuditFindings(findings, { targetIds: ["s1", "r1"] }).map((f) => f.id),
    ["f1", "f2"]
  );

  const targets = [
    { target_kind: "record", target_id: "r1", label: "GET /api/me", target_url: "https://ex/api/me", audited_at: "2026-12-17T01:00:00Z", audit_status: "findings", finding_count: 1, is_vendor: false },
    { target_kind: "record", target_id: "r2", label: "GET /api/health", target_url: "https://ex/api/health", audited_at: "2026-12-17T01:00:00Z", audit_status: "clean", finding_count: 0, is_vendor: false },
    { target_kind: "script", target_id: "s1", label: "/app.js", target_url: "https://ex/app.js", audited_at: "", audit_status: "unaudited", finding_count: 0, is_vendor: false },
    { target_kind: "script", target_id: "s2", label: "/vendor.js", target_url: "https://ex/vendor.js", audited_at: "", audit_status: "unaudited", finding_count: 0, is_vendor: true },
  ];
  assert.deepEqual(
    filterAuditTargets(targets, { status: "unaudited", includeVendor: false }).map((t) => t.target_id),
    ["s1"]
  );
  assert.deepEqual(
    filterAuditTargets(targets, { kind: "record", status: "findings" }).map((t) => t.target_id),
    ["r1"]
  );
  assert.deepEqual(
    filterAuditTargets(targets, { includeVendor: true, search: "vendor" }).map((t) => t.target_id),
    ["s2"]
  );

  const capRecs = [
    { id: "r2", seq: 1, method: "GET", path: "/api/health", audited_at: "2026-12-17T01:00:00Z" },
    { id: "r3", seq: 2, method: "GET", path: "/api/new", audited_at: "" },
    { id: "r1", seq: 3, method: "GET", path: "/api/me", audited_at: "2026-12-17T01:00:00Z" },
  ];
  const auditMap = buildRecordAuditMap(capRecs, findings);
  assert.deepEqual(
    filterCaptureRecords(capRecs, { sortKey: "audit", order: "desc", auditMap }).map((r) => r.id),
    ["r1", "r2", "r3"]
  );
  assert.deepEqual(
    filterCaptureRecords(capRecs, { sortKey: "audit", order: "asc", auditMap }).map((r) => r.id),
    ["r3", "r2", "r1"]
  );
});

test("groupPageRoutesByTrigger groups actions cleanly and hideCommonApis hides >=3 shared triggers", async () => {
  const { computeEffectivePageStats, groupPageRoutesByTrigger } = await loadFormatModule();
  const page = {
    route_count: 6,
    high_risk_count: 1,
    routes: [
      { id: "l1", trigger_label: "KPI Detail", trigger_kind: "click", method: "POST", path_template: "/api/page", shared_page_count: 1, shared_trigger_count: 3, triage_score: 5 },
      { id: "l2", trigger_label: "Advocacy Overview", trigger_kind: "click", method: "GET", path_template: "/api/p/overview", shared_page_count: 1, shared_trigger_count: 1, triage_score: 5 },
      { id: "l3", trigger_label: "페이지 로드", trigger_kind: "load", method: "GET", path_template: "/api/me", shared_page_count: 1, shared_trigger_count: 2, triage_score: 30 },
      { id: "l4", trigger_label: "KPI Detail", trigger_kind: "click", method: "GET", path_template: "/api/p/kpi", shared_page_count: 1, shared_trigger_count: 1, triage_score: 5 },
      { id: "l5", trigger_label: "Advocacy Overview", trigger_kind: "click", method: "POST", path_template: "/api/page", shared_page_count: 1, shared_trigger_count: 3, triage_score: 5 },
      { id: "l6", trigger_label: "Brand Ranking", trigger_kind: "click", method: "POST", path_template: "/api/page", shared_page_count: 1, shared_trigger_count: 3, triage_score: 5 },
    ],
  };

  const groups = groupPageRoutesByTrigger(page.routes);
  assert.deepEqual(
    groups.map((g) => g.triggerLabel),
    ["페이지 로드", "Advocacy Overview", "KPI Detail", "Brand Ranking"]
  );
  assert.equal(groups[0].highRiskCount, 1);
  assert.deepEqual(
    groups[1].routes.map((r) => r.path_template),
    ["/api/p/overview", "/api/page"]
  );

  const stats = computeEffectivePageStats(page, { hideCommonApis: true });
  assert.equal(stats.hiddenCommonCount, 3);
  assert.equal(stats.routeCount, 3);
  assert.deepEqual(
    stats.shownRoutes.map((r) => r.path_template).sort(),
    ["/api/me", "/api/p/kpi", "/api/p/overview"]
  );
});

test("role_label support across filterCaptureRecords, signatures, and buildCaptureTree", async () => {
  const {
    buildCaptureTree,
    buildRecordsSignature,
    buildSessionPollSignature,
    filterCaptureRecords,
  } = await loadFormatModule();

  const records = [
    { id: "r1", seq: 1, method: "GET", path: "/api/me", status: 200, role_label: "관리자" },
    { id: "r2", seq: 2, method: "GET", path: "/api/me", status: 200, role_label: "일반사용자" },
    { id: "r3", seq: 3, method: "GET", path: "/api/public", status: 200, role_label: "" },
  ];

  assert.deepEqual(
    filterCaptureRecords(records, { search: "관리자" }).map((r) => r.id),
    ["r1"]
  );
  assert.notEqual(
    buildRecordsSignature([records[0]]),
    buildRecordsSignature([{ ...records[0], role_label: "일반사용자" }])
  );
  assert.notEqual(
    buildSessionPollSignature("default", { id: "s1", status: "active", role_label: "관리자", counters: {} }),
    buildSessionPollSignature("default", { id: "s1", status: "active", role_label: "일반사용자", counters: {} })
  );

  const tree = buildCaptureTree(records);
  const apiDir = tree.children.find((d) => d.name === "api");
  assert.ok(apiDir);
  const meLeaf = apiDir.leafItems.find((l) => l.leafLabel === "me");
  assert.ok(meLeaf);
  assert.deepEqual(meLeaf.item.roles.sort(), ["관리자", "일반사용자"]);
});

test("buildPageActionTree organizes Parent > Child sub-tabs under single top-level menu", async () => {
  const { buildPageActionTree } = await loadFormatModule();
  const routes = [
    { id: "l1", trigger_label: "페이지 로드", method: "GET", path_template: "/api/me", triage_score: 30 },
    { id: "l2", trigger_label: "Brand Performance", method: "POST", path_template: "/api/page", triage_score: 5 },
    { id: "l3", trigger_label: "Brand Performance", method: "GET", path_template: "/api/p/brand", triage_score: 5 },
    { id: "l4", trigger_label: "Brand Performance > 캠페인", method: "GET", path_template: "/api/p/perf", triage_score: 5 },
    { id: "l5", trigger_label: "Brand Performance > 티어", method: "GET", path_template: "/api/p/perf", triage_score: 30 },
    { id: "l6", trigger_label: "Brand Ranking", method: "GET", path_template: "/api/p/top10", triage_score: 5 },
  ];

  const tree = buildPageActionTree(routes);
  assert.deepEqual(tree.map((n) => n.label), ["페이지 로드", "Brand Performance", "Brand Ranking"]);

  const bp = tree[1];
  assert.equal(bp.routeCount, 4);
  assert.equal(bp.highRiskCount, 1);
  assert.deepEqual(bp.directRoutes.map((r) => r.path_template), ["/api/p/brand", "/api/page"]);
  assert.deepEqual(bp.children.map((c) => c.label), ["캠페인", "티어"]);
  assert.equal(bp.children[1].fullLabel, "Brand Performance > 티어");
  assert.equal(bp.children[1].highRiskCount, 1);
});
