/**
 * Pure formatting, 200 KB window slicing, route filtering, and cURL utilities.
 * Shared by the browser UI and `node --test` unit suite.
 */

export const WINDOW_BYTES = 204800; // 200 KB
export const MAX_PRISM_CHARS = 65536; // 64 KB
export const MAX_PRISM_LINE_CHARS = 4000;
export const MINIFIED_WRAP_LINE_CHARS = 2000;

export function inspectCodeChunk(text) {
  const source = typeof text === "string" ? text : "";
  let maxLineLength = 0;
  let pos = 0;
  const len = source.length;
  while (pos < len) {
    const nl = source.indexOf("\n", pos);
    const end = nl === -1 ? len : nl;
    const lineLen = end - pos;
    if (lineLen > maxLineLength) maxLineLength = lineLen;
    if (nl === -1) break;
    pos = nl + 1;
  }
  return {
    maxLineLength,
    wrapMinified: maxLineLength > MINIFIED_WRAP_LINE_CHARS,
    usePrism: source.length <= MAX_PRISM_CHARS && maxLineLength <= MAX_PRISM_LINE_CHARS,
  };
}

export function sliceWindow(text, centerOffset = 0, windowBytes = WINDOW_BYTES) {
  const source = typeof text === "string" ? text : "";
  const totalLength = source.length;
  if (totalLength <= windowBytes) {
    return {
      text: source,
      windowStart: 0,
      windowEnd: totalLength,
      totalLength,
      sliced: false,
    };
  }

  const safeCenter = Math.max(0, Math.min(totalLength, Number(centerOffset) || 0));
  const half = Math.floor(windowBytes / 2);
  let start = Math.max(0, safeCenter - half);
  let end = start + windowBytes;
  if (end > totalLength) {
    end = totalLength;
    start = Math.max(0, end - windowBytes);
  }

  // Align to nearest line boundaries so we don't split lines mid-token
  if (start > 0) {
    const nl = source.indexOf("\n", start);
    if (nl !== -1 && nl - start < 400) start = nl + 1;
  }
  if (end < totalLength) {
    const nl = source.lastIndexOf("\n", end);
    if (nl !== -1 && end - nl < 400) end = nl;
  }

  return {
    text: source.slice(start, end),
    windowStart: start,
    windowEnd: end,
    totalLength,
    sliced: true,
  };
}

export function remapRange(rawStart, rawEnd, windowStart, windowEnd) {
  const s = Number(rawStart) || 0;
  const e = Math.max(s, Number(rawEnd) || s);
  if (e <= windowStart || s >= windowEnd) {
    return null;
  }
  return {
    start: Math.max(0, s - windowStart),
    end: Math.min(windowEnd - windowStart, e - windowStart),
  };
}

export function parseFormEncodedPairs(text) {
  const raw = (text || "").trim();
  if (!raw) return [];
  return raw.split("&").map((part) => {
    const eq = part.indexOf("=");
    const rawKey = eq === -1 ? part : part.slice(0, eq);
    const rawVal = eq === -1 ? "" : part.slice(eq + 1);
    const decode = (s) => {
      try {
        return decodeURIComponent(s.replace(/\+/g, " "));
      } catch {
        return s;
      }
    };
    return { key: decode(rawKey), value: decode(rawVal) };
  });
}

function formatXmlOrHtml(raw) {
  const cleaned = raw.replace(/>\s*</g, ">\n<").trim();
  const lines = cleaned.split("\n");
  let indent = 0;
  const out = [];
  for (const line of lines) {
    const t = line.trim();
    if (!t) continue;
    if (/^<\/[^>]+>/.test(t)) {
      indent = Math.max(0, indent - 1);
    }
    out.push("  ".repeat(indent) + t);
    if (
      /^<[^!?/][^>]*[^/]>$/.test(t) &&
      !/^<(?:br|hr|img|input|meta|link)\b/i.test(t) &&
      !/<\/[^>]+>$/.test(t)
    ) {
      indent += 1;
    }
  }
  return out.join("\n");
}

function formatMinifiedJs(raw) {
  // Lightweight readable break on top-level/statement boundaries when single-line minified
  if (raw.includes("\n") && raw.split("\n").length > 5) return raw;
  let indent = 0;
  let out = "";
  let quote = null;
  let escaped = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === "{") {
      indent += 1;
      out += "{\n" + "  ".repeat(indent);
    } else if (ch === "}") {
      indent = Math.max(0, indent - 1);
      out += "\n" + "  ".repeat(indent) + "}";
    } else if (ch === ";") {
      out += ";\n" + "  ".repeat(indent);
    } else {
      out += ch;
    }
  }
  return out.trim();
}

export function formatBody(text, contentType = "") {
  const raw = typeof text === "string" ? text : "";
  if (!raw.trim()) {
    return { kind: "empty", formatted: "", pairs: [] };
  }
  const ct = (contentType || "").toLowerCase();
  const trimmed = raw.trim();

  if (ct.includes("json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed);
      return { kind: "json", formatted: JSON.stringify(parsed, null, 2), pairs: [] };
    } catch {
      // fall through
    }
  }

  if (ct.includes("x-www-form-urlencoded") || (!ct && trimmed.includes("=") && !trimmed.startsWith("<"))) {
    const pairs = parseFormEncodedPairs(trimmed);
    const formatted = pairs.map((p) => `${p.key} = ${p.value}`).join("\n");
    return { kind: "form", formatted, pairs };
  }

  if (ct.includes("xml") || ct.includes("html") || trimmed.startsWith("<")) {
    return { kind: ct.includes("xml") ? "xml" : "html", formatted: formatXmlOrHtml(raw), pairs: [] };
  }

  if (ct.includes("javascript") || ct.includes("ecmascript")) {
    return { kind: "js", formatted: formatMinifiedJs(raw), pairs: [] };
  }

  return { kind: "text", formatted: raw, pairs: [] };
}

export const TRIAGE_TAG_LABELS = {
  UNINVOKED: "미호출",
  ADMIN: "관리자",
  AUTH: "인증",
  FILE: "파일",
  IDOR: "IDOR",
  AUTHZ_DENIED: "차단",
};

export function formatSourceKindLabel(kind) {
  const k = String(kind || "").toUpperCase();
  if (k === "CALL" || k === "TEMPLATE") return "JS";
  if (k === "FORM") return "폼";
  if (k === "STRING") return "문자";
  if (k === "HTTP") return "HTTP";
  if (k === "VENDOR") return "벤더";
  if (k === "GQL") return "GQL";
  return k || "";
}

export function reviewPriorityRank(priority) {
  const order = { critical: 0, high: 1, normal: 2, low: 3 };
  return order[String(priority || "normal").toLowerCase()] ?? 2;
}

const METHOD_SORT_ORDER = {
  GET: 0,
  POST: 1,
  PUT: 2,
  PATCH: 3,
  DELETE: 4,
  OPTIONS: 5,
  HEAD: 6,
};

function comparePathNatural(a, b) {
  return String(a || "").localeCompare(String(b || ""), undefined, {
    numeric: true,
    sensitivity: "base",
  });
}

function methodSortRank(method) {
  return METHOD_SORT_ORDER[String(method || "GET").toUpperCase()] ?? 9;
}

function routeStatusRank(r) {
  if (r?.has_http) return r.last_status != null ? 0 : 0.5;
  if (r?.has_page) return 1;
  if (r?.has_call || r?.has_template || r?.has_form) return 2;
  return 3;
}

export function filterRoutes(routes, opts = {}) {
  const {
    source = "all",
    method = "ALL",
    search = "",
    includeHidden = false,
    hideVendor = true,
    hideRoutes = false,
    triageTag = "all",
    reviewStatus = "all",
    sortBy = "path",
  } = opts;
  const q = (search || "").trim().toLowerCase();
  const normMethod = (method || "ALL").toUpperCase();
  const normTag = String(triageTag || "all").toLowerCase();
  const normReview = String(reviewStatus || "all").toLowerCase();

  const matched = (routes || []).filter((r) => {
    if (!includeHidden && r.hidden) return false;
    if (hideVendor && r.vendor_only && !r.has_http && !r.has_page) return false;
    if (normMethod !== "ALL" && (r.method || "").toUpperCase() !== normMethod) return false;

    const hasJsAny = Boolean(r.has_call || r.has_template || r.has_form || r.has_string);
    const hasJsCall = Boolean(r.has_call || r.has_template || r.has_form);
    const routeTags = Array.isArray(r.tags) ? r.tags : [];
    const isGql = Boolean(routeTags.includes("GQL") || /#[^/]/.test(r.path_template || ""));
    const isScreenRoute = Boolean(r.has_page || routeTags.includes("ROUTE"));

    if (hideRoutes && isScreenRoute && !r.has_http && !hasJsCall) return false;

    if (source === "http_only" && !r.has_http) return false;
    if (source === "spa_only" && (!r.has_page || r.has_http)) return false;
    if (source === "route_only" && !isScreenRoute) return false;
    if (source === "js_refs" && !hasJsAny) return false;
    if (source === "js_call_only" && !hasJsCall) return false;
    if (source === "string_only" && (!r.has_string || hasJsCall)) return false;
    if (source === "js_only" && (r.has_http || !hasJsAny)) return false;
    if (source === "gql_only" && !isGql) return false;

    if (normTag !== "all") {
      if (!routeTags.some((t) => String(t).toLowerCase() === normTag)) return false;
    }

    if (normReview !== "all") {
      if (normReview === "has_note") {
        if (!String(r.review_note || "").trim()) return false;
      } else if ((r.review_status || "todo") !== normReview) {
        return false;
      }
    }

    if (q) {
      const paramStr = JSON.stringify(r.params || {}).toLowerCase();
      const noteStr = (r.review_note || "").toLowerCase();
      const pathStr = (r.path_template || "").toLowerCase();
      const matchedStr = (Array.isArray(r.matched_paths) ? r.matched_paths.join(" ") : "").toLowerCase();
      const menuStr = (r.menu_name || "").toLowerCase();
      const tagStr = routeTags.join(" ").toLowerCase();
      if (
        !pathStr.includes(q) &&
        !matchedStr.includes(q) &&
        !menuStr.includes(q) &&
        !paramStr.includes(q) &&
        !noteStr.includes(q) &&
        !tagStr.includes(q)
      ) {
        return false;
      }
    }
    return true;
  });

  return matched.slice().sort((a, b) => {
    if (sortBy === "triage") {
      const pr = reviewPriorityRank(a.review_priority) - reviewPriorityRank(b.review_priority);
      if (pr !== 0) return pr;
      const sc = Number(b.triage_score || 0) - Number(a.triage_score || 0);
      if (sc !== 0) return sc;
      return (
        comparePathNatural(a.path_template, b.path_template) ||
        methodSortRank(a.method) - methodSortRank(b.method)
      );
    }
    if (sortBy === "status") {
      const sr = routeStatusRank(a) - routeStatusRank(b);
      if (sr !== 0) return sr;
      return (
        comparePathNatural(a.path_template, b.path_template) ||
        methodSortRank(a.method) - methodSortRank(b.method)
      );
    }
    if (sortBy === "method") {
      const mr = methodSortRank(a.method) - methodSortRank(b.method);
      if (mr !== 0) return mr;
      return comparePathNatural(a.path_template, b.path_template);
    }
    return (
      comparePathNatural(a.path_template, b.path_template) ||
      methodSortRank(a.method) - methodSortRank(b.method)
    );
  });
}

export function buildCurlCommand(record) {
  if (!record) return "";
  const escapeSq = (s) => String(s).replace(/'/g, "'\\''");
  const parts = [`curl -X ${record.method || "GET"} '${escapeSq(record.url || "")}'`];
  const headers =
    record.wire_request_headers && Object.keys(record.wire_request_headers).length > 0
      ? record.wire_request_headers
      : record.request_headers || {};
  for (const [k, v] of Object.entries(headers)) {
    const kl = k.toLowerCase();
    if (kl === "content-length" || kl === "host" || kl.startsWith(":")) continue;
    parts.push(`-H '${escapeSq(`${k}: ${v}`)}'`);
  }
  if (record.request_body) {
    parts.push(`--data-raw '${escapeSq(record.request_body)}'`);
  }
  return parts.join(" \\\n  ");
}

export function buildSourceTree(sources) {
  const root = { name: "", path: "", type: "dir", children: [], _childMap: new Map() };
  for (const src of sources || []) {
    const cleanPath = String(src.source_path || "unknown").replace(/^\/+/, "");
    const segments = cleanPath.split("/").filter(Boolean);
    let node = root;
    for (let i = 0; i < segments.length; i++) {
      const seg = segments[i];
      const isLast = i === segments.length - 1;
      if (isLast) {
        node.children.push({
          name: seg,
          path: cleanPath,
          type: "file",
          source: src,
        });
      } else {
        if (!node._childMap.has(seg)) {
          const dirNode = {
            name: seg,
            path: segments.slice(0, i + 1).join("/"),
            type: "dir",
            children: [],
            _childMap: new Map(),
          };
          node._childMap.set(seg, dirNode);
          node.children.push(dirNode);
        }
        node = node._childMap.get(seg);
      }
    }
  }

  function finalize(dir) {
    delete dir._childMap;
    dir.children.sort((a, b) => {
      if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
    for (const child of dir.children) {
      if (child.type === "dir") finalize(child);
    }
    return dir;
  }

  return finalize(root);
}

export function formatGraphqlBody(bodyText) {
  const raw = typeof bodyText === "string" ? bodyText.trim() : "";
  if (!raw || (!raw.startsWith("{") && !raw.startsWith("["))) {
    return { isGraphql: false, operations: [] };
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { isGraphql: false, operations: [] };
  }
  const items = Array.isArray(parsed) ? parsed : [parsed];
  const ops = [];
  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    const hasQuery = typeof item.query === "string";
    const hasPersisted = item.extensions && typeof item.extensions === "object" && "persistedQuery" in item.extensions;
    if (!hasQuery && !hasPersisted) continue;
    let varsJson = "";
    if (item.variables !== undefined && item.variables !== null) {
      try {
        varsJson =
          typeof item.variables === "string"
            ? JSON.stringify(JSON.parse(item.variables), null, 2)
            : JSON.stringify(item.variables, null, 2);
      } catch {
        varsJson = String(item.variables);
      }
    }
    ops.push({
      operationName: item.operationName || "(anonymous)",
      query: hasQuery ? item.query : "(Persisted Query)",
      variablesJson: varsJson,
    });
  }
  return { isGraphql: ops.length > 0, operations: ops };
}

export function formatWsPayload(payload) {
  const raw = typeof payload === "string" ? payload : "";
  const trimmed = raw.trim();
  if (!trimmed) return { kind: "empty", formatted: "" };

  // Plain JSON
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      return { kind: "json", formatted: JSON.stringify(JSON.parse(trimmed), null, 2) };
    } catch {
      // fall through
    }
  }

  // Socket.IO framing e.g. 42["message",{"room":1}]
  const sioMatch = trimmed.match(/^(\d+)([\[{].*)$/s);
  if (sioMatch) {
    try {
      const parsed = JSON.parse(sioMatch[2]);
      return {
        kind: "json",
        formatted: `// Packet ${sioMatch[1]}\n${JSON.stringify(parsed, null, 2)}`,
      };
    } catch {
      // fall through
    }
  }

  return { kind: "text", formatted: raw };
}

export function severityRank(sev) {
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  return order[String(sev || "info").toLowerCase()] ?? 4;
}

export function filterAuditFindings(findings, opts = {}) {
  const {
    category = "all",
    severity = "all",
    triageStatus = "active",
    targetKind = "all",
    targetId = "",
    targetIds = [],
    search = "",
    includeVendor = false,
  } = opts;
  const cat = String(category || "all").toLowerCase();
  const sev = String(severity || "all").toLowerCase();
  const tri = String(triageStatus || "active").toLowerCase();
  const tKind = String(targetKind || "all").toLowerCase();
  const tId = String(targetId || "").trim();
  const tIds = Array.isArray(targetIds)
    ? targetIds.map((x) => String(x || "").trim()).filter(Boolean)
    : [];
  const q = String(search || "").trim().toLowerCase();

  return (findings || [])
    .filter((f) => {
      if (!includeVendor && f.is_vendor) return false;
      const fst = String(f.triage_status || "open").toLowerCase();
      if (tri === "active") {
        if (fst === "ignored") return false;
      } else if (tri !== "all") {
        if (fst !== tri) return false;
      }
      if (cat !== "all" && String(f.category || "").toLowerCase() !== cat) return false;
      if (sev !== "all" && String(f.severity || "").toLowerCase() !== sev) return false;
      if (tIds.length > 0) {
        if (!tIds.includes(String(f.target_id || "").trim())) return false;
      } else {
        if (tKind !== "all" && String(f.target_kind || "").toLowerCase() !== tKind) return false;
        if (tId && String(f.target_id || "").trim() !== tId) return false;
      }
      if (q) {
        const hay = `${f.title || ""} ${f.detail || ""} ${f.rule_id || ""} ${f.target_url || ""} ${f.snippet || ""} ${f.masked_value || ""} ${f.triage_note || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    })
    .slice()
    .sort((a, b) => {
      const aIgn = String(a.triage_status || "open").toLowerCase() === "ignored" ? 1 : 0;
      const bIgn = String(b.triage_status || "open").toLowerCase() === "ignored" ? 1 : 0;
      if (aIgn !== bIgn) return aIgn - bIgn;
      const aConf = String(a.triage_status || "open").toLowerCase() === "confirmed" ? 0 : 1;
      const bConf = String(b.triage_status || "open").toLowerCase() === "confirmed" ? 0 : 1;
      if (aConf !== bConf) return aConf - bConf;
      return severityRank(a.severity) - severityRank(b.severity);
    });
}

export function filterAuditTargets(targets, opts = {}) {
  const {
    kind = "all",
    status = "all",
    search = "",
    includeVendor = false,
  } = opts;
  const normKind = String(kind || "all").toLowerCase();
  const normStatus = String(status || "all").toLowerCase();
  const q = String(search || "").trim().toLowerCase();

  return (targets || []).filter((t) => {
    if (!t || typeof t !== "object") return false;
    if (!includeVendor && t.is_vendor) return false;
    if (normKind !== "all" && String(t.target_kind || "").toLowerCase() !== normKind) {
      return false;
    }
    const fCnt = Number(t.finding_count || 0);
    const tStatus = t.audit_status || (fCnt > 0 ? "findings" : t.audited_at ? "clean" : "unaudited");
    if (normStatus !== "all" && tStatus !== normStatus) {
      return false;
    }
    if (q) {
      const hay = `${t.label || ""} ${t.target_url || ""} ${t.method || ""} ${t.mime_type || ""} ${t.source_kind || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

export function filterGraphByCollapseAndFocus(
  graphData,
  { collapsedIds = [], focusNodeId = "" } = {}
) {
  const nodesRaw = Array.isArray(graphData?.nodes) ? graphData.nodes : [];
  const edgesRaw = Array.isArray(graphData?.edges) ? graphData.edges : [];
  const nodeById = new Map(nodesRaw.map((n) => [n.id, n]));

  const focusId = String(focusNodeId || "").trim();
  if (focusId && nodeById.has(focusId)) {
    const keepIds = new Set([focusId]);
    for (const e of edgesRaw) {
      if (e.source === focusId) keepIds.add(e.target);
      else if (e.target === focusId) keepIds.add(e.source);
    }
    const visNodes = nodesRaw
      .filter((n) => keepIds.has(n.id))
      .map((n) => ({ ...n, collapsed: false, hidden_child_count: 0 }));
    const visEdges = edgesRaw.filter((e) => keepIds.has(e.source) && keepIds.has(e.target));
    return {
      nodes: visNodes,
      edges: visEdges,
      focused: true,
      hiddenCount: Math.max(0, nodesRaw.length - visNodes.length),
    };
  }

  const collapsedSet = new Set(collapsedIds || []);
  const pageOwnersByRoute = new Map();
  const scriptOwnersByRoute = new Map();
  const originOwnersByPage = new Map();
  const originOwnersByScript = new Map();
  const originOwnersByRoute = new Map();
  const findingAnchor = new Map();
  const childIdsByContainer = new Map();

  const addOwner = (map, childId, parentId) => {
    if (!map.has(childId)) map.set(childId, new Set());
    map.get(childId).add(parentId);
    if (!childIdsByContainer.has(parentId)) childIdsByContainer.set(parentId, new Set());
    childIdsByContainer.get(parentId).add(childId);
  };

  for (const e of edgesRaw) {
    const k = e.edge_kind || "";
    if (k === "triggers") {
      addOwner(pageOwnersByRoute, e.target, e.source);
    } else if (k === "call" || k === "template" || k === "form" || k === "string") {
      addOwner(scriptOwnersByRoute, e.target, e.source);
    } else if (k === "has_page") {
      addOwner(originOwnersByPage, e.target, e.source);
    } else if (k === "serves") {
      addOwner(originOwnersByScript, e.target, e.source);
    } else if (k === "http" || k === "owns") {
      addOwner(originOwnersByRoute, e.target, e.source);
    } else if (k === "finding") {
      findingAnchor.set(e.target, e.source);
    }
  }

  const hasExpandedOwner = (ownersSet, parentVisibleSet) => {
    if (!ownersSet || ownersSet.size === 0) return true;
    for (const pid of ownersSet) {
      if (parentVisibleSet.has(pid) && !collapsedSet.has(pid)) return true;
    }
    return false;
  };

  const visibleIds = new Set();
  for (const n of nodesRaw) {
    if (n.kind === "origin") visibleIds.add(n.id);
  }
  for (const n of nodesRaw) {
    if (n.kind === "page") {
      if (hasExpandedOwner(originOwnersByPage.get(n.id), visibleIds)) {
        visibleIds.add(n.id);
      }
    } else if (n.kind === "script") {
      if (hasExpandedOwner(originOwnersByScript.get(n.id), visibleIds)) {
        visibleIds.add(n.id);
      }
    }
  }
  for (const n of nodesRaw) {
    if (n.kind !== "route") continue;
    const pOwners = pageOwnersByRoute.get(n.id);
    if (pOwners && pOwners.size > 0) {
      if (hasExpandedOwner(pOwners, visibleIds)) visibleIds.add(n.id);
      continue;
    }
    const sOwners = scriptOwnersByRoute.get(n.id);
    if (sOwners && sOwners.size > 0) {
      if (hasExpandedOwner(sOwners, visibleIds)) visibleIds.add(n.id);
      continue;
    }
    const oOwners = originOwnersByRoute.get(n.id);
    if (hasExpandedOwner(oOwners, visibleIds)) {
      visibleIds.add(n.id);
    }
  }
  for (const n of nodesRaw) {
    if (n.kind !== "finding") continue;
    const anchor = findingAnchor.get(n.id) || n.anchor_node_id;
    if (!anchor || visibleIds.has(anchor)) visibleIds.add(n.id);
  }

  const visNodes = [];
  for (const n of nodesRaw) {
    if (!visibleIds.has(n.id)) continue;
    const children = childIdsByContainer.get(n.id);
    let hiddenChildCount = 0;
    if (children) {
      for (const cid of children) {
        if (!visibleIds.has(cid)) hiddenChildCount += 1;
      }
    }
    visNodes.push({
      ...n,
      collapsed: collapsedSet.has(n.id),
      hidden_child_count: hiddenChildCount,
    });
  }
  const visEdges = edgesRaw.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target));
  return {
    nodes: visNodes,
    edges: visEdges,
    focused: false,
    hiddenCount: Math.max(0, nodesRaw.length - visNodes.length),
  };
}

export function buildCytoscapeElements(graphData, searchQuery = "", viewOpts = {}) {
  const { nodes: nodesRaw, edges: edgesRaw, focused, hiddenCount } =
    filterGraphByCollapseAndFocus(graphData, viewOpts);
  const q = String(searchQuery || "").trim().toLowerCase();

  const elements = [];
  const matchedIds = new Set();

  for (const n of nodesRaw) {
    const classes = [`kind-${n.kind || "route"}`];
    if (n.kind === "route") {
      classes.push(`risk-${n.risk_level || "normal"}`);
      if (Array.isArray(n.auto_tags) && n.auto_tags.includes("UNINVOKED")) {
        classes.push("node-uninvoked");
      }
    }
    if (n.kind === "script" && n.is_vendor) {
      classes.push("node-vendor");
    }
    if (n.kind === "finding" && n.severity) {
      classes.push(`sev-${n.severity}`);
    }
    if (n.collapsed && n.hidden_child_count > 0) {
      classes.push("node-collapsed");
    }

    const rawLabel = String(n.label || "");
    const displayLabel =
      n.collapsed && n.hidden_child_count > 0
        ? `${rawLabel} (+${n.hidden_child_count})`
        : rawLabel;

    if (q) {
      const hay = [
        rawLabel,
        n.path_template || "",
        n.page_path || "",
        n.origin || "",
        n.url || "",
        n.category || "",
        n.severity || "",
        ...(Array.isArray(n.auto_tags) ? n.auto_tags : []),
        ...(Array.isArray(n.manual_tags) ? n.manual_tags : []),
      ]
        .join(" ")
        .toLowerCase();
      if (hay.includes(q)) {
        matchedIds.add(n.id);
        classes.push("search-hit");
      } else {
        classes.push("search-dim");
      }
    }

    elements.push({
      group: "nodes",
      data: { ...n, raw_label: rawLabel, label: displayLabel },
      classes: classes.join(" "),
    });
  }

  for (const e of edgesRaw) {
    const classes = [`edge-${e.edge_kind || "call"}`];
    if (e.cross_origin) classes.push("cross-origin");
    if (q && !matchedIds.has(e.source) && !matchedIds.has(e.target)) {
      classes.push("search-dim");
    }
    elements.push({
      group: "edges",
      data: { ...e },
      classes: classes.join(" "),
    });
  }

  return { elements, matchCount: matchedIds.size, focused, hiddenCount };
}

export function isSafeHttpUrl(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return false;
  try {
    const parsed = new URL(s);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function buildRouteUrl(origin, pathTemplate, preferredUrl = "") {
  const pref = String(preferredUrl || "").trim();
  if (pref && isSafeHttpUrl(pref)) {
    return pref;
  }
  const cleanOrigin = String(origin || "").trim().replace(/\/+$/, "");
  const cleanPath = String(pathTemplate || "/").split("#", 1)[0].trim() || "/";
  if (isSafeHttpUrl(cleanPath)) {
    return cleanPath;
  }
  const normPath = cleanPath.startsWith("/") ? cleanPath : `/${cleanPath}`;
  if (cleanOrigin && isSafeHttpUrl(cleanOrigin)) {
    return `${cleanOrigin}${normPath}`;
  }
  return normPath;
}

export function buildSessionPollSignature(projectId, session) {
  const pid = String(projectId || "");
  if (!session || typeof session !== "object") {
    return `${pid}|none`;
  }
  const c = session.counters || {};
  return [
    pid,
    session.id || "",
    session.status || "",
    session.role_label || "",
    Number(c.captured || 0),
    Number(c.deduped || 0),
    Number(c.skipped_scope || 0),
    Number(c.skipped_static || 0),
    Number(c.queued_scripts || 0),
    Number(c.pending_analysis || 0),
    Number(c.analyzed_scripts || 0),
    Number(c.analysis_errors || 0),
    Number(c.sourcemaps_captured || 0),
    Number(c.ws_frames || 0),
  ].join("|");
}

export function buildCollectionSignature(items, keyFn) {
  const list = Array.isArray(items) ? items : [];
  const mapper = typeof keyFn === "function" ? keyFn : (item) => String(item?.id ?? "");
  return `${list.length}|${list.map((item, idx) => mapper(item, idx)).join("\n")}`;
}

export function buildSitesSignature(sites) {
  return buildCollectionSignature(
    sites,
    (s) => `${s?.id || ""}:${s?.origin || ""}:${s?.route_count ?? 0}:${s?.hidden ? 1 : 0}:${s?.has_traffic ? 1 : 0}`
  );
}

export function groupSitesForSelect(sites) {
  const activeTraffic = [];
  const staticOnly = [];
  const hidden = [];
  for (const s of sites || []) {
    if (!s || typeof s !== "object") continue;
    if (s.hidden) {
      hidden.push(s);
    } else if (
      s.has_traffic ||
      Number(s.record_count || 0) > 0 ||
      Number(s.http_route_count || 0) > 0 ||
      Number(s.script_count || 0) > 0 ||
      Number(s.ws_frame_count || 0) > 0
    ) {
      activeTraffic.push(s);
    } else {
      staticOnly.push(s);
    }
  }
  return { activeTraffic, staticOnly, hidden };
}

export function buildRoutesSignature(routes) {
  return buildCollectionSignature(routes, (r) => {
    const flags = `${r?.has_http ? 1 : 0}${r?.has_call ? 1 : 0}${r?.has_template ? 1 : 0}${r?.has_form ? 1 : 0}${r?.has_string ? 1 : 0}${r?.has_page ? 1 : 0}`;
    const autoTags = Array.isArray(r?.auto_tags) ? r.auto_tags.join(",") : "";
    const manualTags = Array.isArray(r?.manual_tags) ? r.manual_tags.join(",") : "";
    const matchedCnt = Array.isArray(r?.matched_paths) ? r.matched_paths.length : 0;
    const isRouteTag = Array.isArray(r?.tags) && r.tags.includes("ROUTE") ? 1 : 0;
    return [
      r?.id || "",
      r?.method || "",
      r?.path_template || "",
      r?.sample_path || "",
      matchedCnt,
      isRouteTag,
      r?.menu_name || "",
      r?.last_status ?? "",
      r?.hit_count ?? 0,
      flags,
      r?.vendor_only ? 1 : 0,
      r?.hidden ? 1 : 0,
      r?.param_count ?? 0,
      r?.triage_score ?? 0,
      r?.review_status || "",
      r?.review_priority || "",
      r?.review_note || "",
      autoTags,
      manualTags,
    ].join(":");
  });
}

export function buildScriptsSignature(scripts) {
  return buildCollectionSignature(
    scripts,
    (s) =>
      `${s?.id || ""}:${s?.analysis_status || ""}:${s?.analysis_limited ? 1 : 0}:${s?.location_count ?? 0}:${s?.size_bytes ?? 0}:${s?.updated_at || ""}`
  );
}

export function buildSourcemapsSignature(sourcemaps, sources = []) {
  const smSig = buildCollectionSignature(
    sourcemaps,
    (sm) => `${sm?.id || ""}:${sm?.app_source_count ?? 0}:${sm?.source_count ?? 0}`
  );
  const srcSig = buildCollectionSignature(
    sources,
    (src) => `${src?.id || ""}:${src?.source_path || ""}:${src?.size_bytes ?? 0}`
  );
  return `${smSig}||${srcSig}`;
}

export function buildRecordsSignature(records, analysisSummary = null) {
  const listSig = buildCollectionSignature(
    records,
    (r) =>
      `${r?.id || ""}:${r?.seq ?? 0}:${r?.status ?? ""}:${r?.role_label || ""}:${r?.analysis_status || ""}:${r?.analysis_progress ?? ""}:${r?.script_location_count ?? 0}:${r?.audited_at || ""}`
  );
  if (!analysisSummary) return listSig;
  const s = analysisSummary;
  return `${s.total_scripts ?? 0}:${s.done ?? 0}:${s.running ?? 0}:${s.pending ?? 0}:${s.error ?? 0}:${s.overall_percent ?? 100}||${listSig}`;
}

export function buildWsSignature(connections, frames) {
  const connSig = buildCollectionSignature(
    connections,
    (c) => `${c?.connection_id || ""}:${c?.sent_count ?? 0}:${c?.received_count ?? 0}`
  );
  const frameSig = buildCollectionSignature(frames, (f) => `${f?.id || ""}:${f?.payload_size ?? 0}`);
  return `${connSig}||${frameSig}`;
}

export function buildAuditSignature(findings, summary, coverage = null) {
  const bySev = summary?.by_severity || {};
  const sevPart = ["critical", "high", "medium", "low", "info"]
    .map((k) => `${k}=${Number(bySev[k] || 0)}`)
    .join(",");
  const covPart = coverage
    ? `${coverage.total ?? 0}:${coverage.audited ?? 0}:${coverage.with_findings ?? 0}:${coverage.last_audited_at || ""}`
    : "";
  const listSig = buildCollectionSignature(
    findings,
    (f) =>
      `${f?.id || ""}:${f?.severity || ""}:${f?.category || ""}:${f?.line ?? 0}:${f?.triage_status || "open"}:${f?.triage_note || ""}`
  );
  return `${Number(summary?.total || 0)}|${sevPart}|${covPart}||${listSig}`;
}

export function buildPagesSignature(pages) {
  return buildCollectionSignature(
    pages,
    (p) =>
      `${p?.id || ""}:${p?.display_name || ""}:${p?.visit_count ?? 0}:${p?.route_count ?? 0}:${p?.high_risk_count ?? 0}:${p?.last_seen_at || ""}`
  );
}

export function buildRouteTree(routes, { sortBy = "path" } = {}) {
  function makeTrieNode(segment, key) {
    return {
      segment,
      key,
      children: new Map(),
      ownRoutes: [],
    };
  }

  const trieRoot = makeTrieNode("", "/");
  for (const r of routes || []) {
    const rawTpl = String(r?.path_template || "/");
    const hashIdx = rawTpl.indexOf("#");
    const basePart = hashIdx === -1 ? rawTpl : rawTpl.slice(0, hashIdx);
    const fragPart = hashIdx === -1 ? "" : rawTpl.slice(hashIdx + 1).trim();

    const segs = basePart.split("/").filter(Boolean);
    if (fragPart) {
      if (fragPart.startsWith("/")) {
        segs.push("#", ...fragPart.split("/").filter(Boolean));
      } else {
        segs.push(`#${fragPart}`);
      }
    }
    if (segs.length === 0) {
      trieRoot.ownRoutes.push(r);
      continue;
    }

    let cur = trieRoot;
    let accKey = "";
    for (const seg of segs) {
      accKey = `${accKey}/${seg}`;
      if (!cur.children.has(seg)) {
        cur.children.set(seg, makeTrieNode(seg, accKey));
      }
      cur = cur.children.get(seg);
    }
    cur.ownRoutes.push(r);
  }

  function toDirNode(trieNode, isRoot = false) {
    const dir = {
      type: "dir",
      key: trieNode.key,
      name: trieNode.segment,
      fullPath: trieNode.key,
      children: [],
      leafRoutes: [],
      totalRoutes: 0,
      highRiskCount: 0,
      uninvokedCount: 0,
      maxScore: 0,
      minStatusRank: 99,
    };

    for (const r of trieNode.ownRoutes) {
      dir.leafRoutes.push({
        type: "leaf",
        leafLabel: "/",
        route: r,
      });
    }

    for (const child of trieNode.children.values()) {
      if (child.children.size === 0) {
        for (const r of child.ownRoutes) {
          dir.leafRoutes.push({
            type: "leaf",
            leafLabel: child.segment,
            route: r,
          });
        }
      } else {
        dir.children.push(toDirNode(child, false));
      }
    }

    if (!isRoot) {
      while (dir.leafRoutes.length === 0 && dir.children.length === 1) {
        const only = dir.children[0];
        dir.name = dir.name ? `${dir.name}/${only.name}` : only.name;
        dir.fullPath = only.fullPath;
        dir.key = only.key;
        dir.children = only.children;
        dir.leafRoutes = only.leafRoutes;
      }
    }

    return dir;
  }

  function finalizeAndSort(dir) {
    let total = 0;
    let high = 0;
    let uninv = 0;
    let maxScore = 0;
    let minStatusRank = 99;

    for (const leaf of dir.leafRoutes) {
      const r = leaf.route;
      total += 1;
      const sc = Number(r?.triage_score || 0);
      if (sc > maxScore) maxScore = sc;
      const sr = routeStatusRank(r);
      if (sr < minStatusRank) minStatusRank = sr;
      const prio = String(r?.review_priority || "normal").toLowerCase();
      if (sc >= 25 || prio === "high" || prio === "critical") {
        high += 1;
      }
      if (Array.isArray(r?.auto_tags) && r.auto_tags.includes("UNINVOKED")) {
        uninv += 1;
      }
    }

    for (const sub of dir.children) {
      finalizeAndSort(sub);
      total += sub.totalRoutes;
      high += sub.highRiskCount;
      uninv += sub.uninvokedCount;
      if (sub.maxScore > maxScore) maxScore = sub.maxScore;
      if (sub.minStatusRank < minStatusRank) minStatusRank = sub.minStatusRank;
    }

    dir.totalRoutes = total;
    dir.highRiskCount = high;
    dir.uninvokedCount = uninv;
    dir.maxScore = maxScore;
    dir.minStatusRank = minStatusRank;

    if (sortBy === "triage") {
      dir.leafRoutes.sort(
        (a, b) =>
          Number(b.route?.triage_score || 0) - Number(a.route?.triage_score || 0) ||
          comparePathNatural(a.leafLabel, b.leafLabel) ||
          methodSortRank(a.route?.method) - methodSortRank(b.route?.method)
      );
      dir.children.sort(
        (a, b) => b.maxScore - a.maxScore || comparePathNatural(a.name, b.name)
      );
    } else if (sortBy === "status") {
      dir.leafRoutes.sort(
        (a, b) =>
          routeStatusRank(a.route) - routeStatusRank(b.route) ||
          comparePathNatural(a.leafLabel, b.leafLabel) ||
          methodSortRank(a.route?.method) - methodSortRank(b.route?.method)
      );
      dir.children.sort(
        (a, b) => a.minStatusRank - b.minStatusRank || comparePathNatural(a.name, b.name)
      );
    } else if (sortBy === "method") {
      dir.leafRoutes.sort(
        (a, b) =>
          methodSortRank(a.route?.method) - methodSortRank(b.route?.method) ||
          comparePathNatural(a.leafLabel, b.leafLabel)
      );
      dir.children.sort((a, b) => comparePathNatural(a.name, b.name));
    } else {
      dir.leafRoutes.sort(
        (a, b) =>
          (a.leafLabel === "/" ? -1 : b.leafLabel === "/" ? 1 : 0) ||
          comparePathNatural(a.leafLabel, b.leafLabel) ||
          methodSortRank(a.route?.method) - methodSortRank(b.route?.method)
      );
      dir.children.sort((a, b) => comparePathNatural(a.name, b.name));
    }
  }

  const rootDir = toDirNode(trieRoot, true);
  finalizeAndSort(rootDir);
  return rootDir;
}

export function buildBurpRawRequest(record) {
  if (!record) return "";
  const method = String(record.method || "GET").toUpperCase();
  let requestTarget = record.path || "/";
  if (record.query_string && !String(requestTarget).includes("?")) {
    requestTarget = `${requestTarget}?${record.query_string}`;
  }
  let hostHeader = "";
  if (record.url) {
    try {
      const u = new URL(record.url);
      requestTarget = `${u.pathname || "/"}${u.search || ""}`;
      hostHeader = u.host || "";
    } catch {
      // fall back to stored path/query_string
    }
  }

  const rawHeaders =
    record.wire_request_headers && Object.keys(record.wire_request_headers).length > 0
      ? record.wire_request_headers
      : record.request_headers || {};

  const headerLines = [];
  let hasHost = false;
  for (const [k, v] of Object.entries(rawHeaders)) {
    const cleanKey = String(k || "").trim();
    if (!cleanKey || cleanKey.startsWith(":")) continue;
    if (cleanKey.toLowerCase() === "host") hasHost = true;
    headerLines.push(`${cleanKey}: ${v == null ? "" : v}`);
  }
  if (!hasHost && hostHeader) {
    headerLines.unshift(`Host: ${hostHeader}`);
  }

  const body = typeof record.request_body === "string" ? record.request_body : "";
  const lines = [`${method} ${requestTarget} HTTP/1.1`, ...headerLines, ""];
  return `${lines.join("\r\n")}\r\n${body}`;
}

export function inferParamSampleValue(paramName, { asJson = true } = {}) {
  const clean = String(paramName || "").trim();
  const lower = clean.toLowerCase();
  if (!clean) return "test";
  if (/email/.test(lower)) {
    return "test@example.com";
  }
  if (/(date|day)/.test(lower)) {
    return "2026-01-01";
  }
  if (/(time|created|updated)/.test(lower)) {
    return "2026-01-01T00:00:00Z";
  }
  if (/(^id$|_id$|id$|num$|no$|seq$|page$|limit$|size$|count$|offset$|index$|idx$|year$|month$|port$|amount$|price$)/.test(lower)) {
    return asJson ? 1 : "1";
  }
  if (
    /^(is|has|can|enable|active|use)(?:_[A-Za-z0-9]|(?=[A-Z]))/.test(clean) ||
    /^(enabled|active)$/.test(lower) ||
    /(enabled|flag)$/.test(lower)
  ) {
    return asJson ? true : "true";
  }
  return "test";
}

function utf8ByteLength(text) {
  const s = String(text || "");
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(s).length;
  }
  return s.length;
}

function resolveEstimatedMethod(route) {
  const raw = String(route?.method || "GET").toUpperCase();
  if (raw && raw !== "ANY" && raw !== "UNKNOWN") return raw;
  const bodyKeys = route?.params?.body || [];
  const formKeys = route?.params?.form || [];
  return (Array.isArray(bodyKeys) && bodyKeys.length > 0) || (Array.isArray(formKeys) && formKeys.length > 0)
    ? "POST"
    : "GET";
}

function substitutePathTemplate(rawPath) {
  const used = new Set();
  const filled = String(rawPath || "/")
    .split("#", 1)[0]
    .replace(/\$\{([A-Za-z0-9_.-]+)\}|\{([A-Za-z0-9_.-]+)\}|:([A-Za-z0-9_]+)/g, (_, a, b, c) => {
      const name = a || b || c || "id";
      used.add(name);
      return encodeURIComponent(String(inferParamSampleValue(name, { asJson: false })));
    });
  return {
    path: filled.startsWith("/") ? filled : `/${filled}`,
    pathParamNames: used,
  };
}

function prepareEstimatedRequestParts(
  route,
  {
    origin = "",
    locations = [],
    authHeaders = {},
    includeAuthHeaders = true,
    bodyMode = "auto",
  } = {}
) {
  const method = resolveEstimatedMethod(route);
  const preferredLocUrl =
    (Array.isArray(locations) ? locations : []).find((loc) => isSafeHttpUrl(loc?.resolved_url))
      ?.resolved_url || "";

  let rawPath = String(route?.path_template || "/").trim() || "/";
  let hostHeader = "";
  let baseOrigin = String(origin || "").trim().replace(/\/+$/, "");

  if (isSafeHttpUrl(rawPath)) {
    try {
      const parsed = new URL(rawPath);
      hostHeader = parsed.host;
      baseOrigin = parsed.origin;
      rawPath = `${parsed.pathname || "/"}${parsed.search || ""}`;
    } catch {
      // keep rawPath
    }
  } else if (baseOrigin && isSafeHttpUrl(baseOrigin)) {
    try {
      hostHeader = new URL(baseOrigin).host;
    } catch {
      // ignore
    }
  } else if (preferredLocUrl) {
    try {
      const parsed = new URL(preferredLocUrl);
      hostHeader = parsed.host;
      baseOrigin = parsed.origin;
    } catch {
      // ignore
    }
  }

  const [pathOnlyRaw, existingQs = ""] = rawPath.split("?");
  const { path: cleanPath, pathParamNames } = substitutePathTemplate(pathOnlyRaw);

  const queryKeySet = new Set();
  const queryParams = new URLSearchParams(existingQs);
  const addQueryKey = (k) => {
    const key = String(k || "").trim();
    if (!key || pathParamNames.has(key) || queryKeySet.has(key) || queryParams.has(key)) return;
    queryKeySet.add(key);
    queryParams.set(key, String(inferParamSampleValue(key, { asJson: false })));
  };

  for (const k of route?.params?.query || []) addQueryKey(k);
  for (const loc of Array.isArray(locations) ? locations : []) {
    for (const k of loc?.query_fields || []) addQueryKey(k);
  }

  const acceptsBody = method === "POST" || method === "PUT" || method === "PATCH";
  const jsonBodyKeys = Array.isArray(route?.params?.body) ? route.params.body : [];
  const formBodyKeys = Array.isArray(route?.params?.form) ? route.params.form : [];
  const jsParamKeys = Array.isArray(route?.params?.js) ? route.params.js : [];
  const locFields = [];
  for (const loc of Array.isArray(locations) ? locations : []) {
    for (const k of loc?.fields || []) locFields.push(k);
  }

  if (!acceptsBody && queryKeySet.size === 0 && !existingQs) {
    for (const k of jsParamKeys) addQueryKey(k);
    for (const k of locFields) addQueryKey(k);
  }

  const qsStr = queryParams.toString();
  const requestTarget = qsStr ? `${cleanPath}?${qsStr}` : cleanPath;

  let body = "";
  let contentType = "";
  if (acceptsBody || bodyMode === "json" || bodyMode === "form") {
    const useForm =
      bodyMode === "form" ||
      (bodyMode === "auto" && (Boolean(route?.has_form) || (formBodyKeys.length > 0 && jsonBodyKeys.length === 0)));

    const bodyKeys = [];
    const seenBody = new Set();
    const addBodyKey = (k) => {
      const key = String(k || "").trim();
      if (!key || pathParamNames.has(key) || queryKeySet.has(key) || seenBody.has(key)) return;
      seenBody.add(key);
      bodyKeys.push(key);
    };

    if (useForm) {
      for (const k of formBodyKeys) addBodyKey(k);
      for (const k of jsonBodyKeys) addBodyKey(k);
    } else {
      for (const k of jsonBodyKeys) addBodyKey(k);
      for (const k of formBodyKeys) addBodyKey(k);
    }
    for (const k of jsParamKeys) addBodyKey(k);
    for (const k of locFields) addBodyKey(k);

    if (useForm) {
      contentType = "application/x-www-form-urlencoded";
      const sp = new URLSearchParams();
      for (const k of bodyKeys) {
        sp.set(k, String(inferParamSampleValue(k, { asJson: false })));
      }
      body = sp.toString();
    } else if (bodyKeys.length > 0 || acceptsBody) {
      contentType = "application/json";
      const obj = {};
      for (const k of bodyKeys) {
        obj[k] = inferParamSampleValue(k, { asJson: true });
      }
      body = JSON.stringify(obj, null, 2);
    }
  }

  const headers = [];
  if (hostHeader) headers.push(["Host", hostHeader]);
  let hasAccept = false;
  let hasContentType = false;
  if (includeAuthHeaders && authHeaders && typeof authHeaders === "object") {
    for (const [k, v] of Object.entries(authHeaders)) {
      const ck = String(k || "").trim();
      if (!ck || v == null || String(v).trim() === "") continue;
      const lower = ck.toLowerCase();
      if (lower === "host" || lower === "content-length") continue;
      if (lower === "accept") hasAccept = true;
      if (lower === "content-type") hasContentType = true;
      headers.push([ck, String(v)]);
    }
  }
  if (!hasAccept) {
    headers.push(["Accept", "application/json, text/plain, */*"]);
  }
  if (contentType && !hasContentType) {
    headers.push(["Content-Type", contentType]);
  }
  if (body) {
    headers.push(["Content-Length", String(utf8ByteLength(body))]);
  }

  const fullUrl =
    baseOrigin && isSafeHttpUrl(baseOrigin) ? `${baseOrigin}${requestTarget}` : requestTarget;

  return { method, requestTarget, fullUrl, headers, body };
}

export function buildEstimatedBurpRawRequest(route, opts = {}) {
  if (!route) return "";
  const { method, requestTarget, headers, body } = prepareEstimatedRequestParts(route, opts);
  const headerLines = headers.map(([k, v]) => `${k}: ${v}`);
  const lines = [`${method} ${requestTarget} HTTP/1.1`, ...headerLines, ""];
  return `${lines.join("\r\n")}\r\n${body}`;
}

export function buildEstimatedCurlCommand(route, opts = {}) {
  if (!route) return "";
  const { method, fullUrl, headers, body } = prepareEstimatedRequestParts(route, opts);
  const shellQuote = (s) => `'${String(s || "").replace(/'/g, "'\\''")}'`;
  const parts = ["curl", "-i", "-X", shellQuote(method), shellQuote(fullUrl)];
  for (const [k, v] of headers) {
    if (k.toLowerCase() === "host" || k.toLowerCase() === "content-length") continue;
    parts.push("-H", shellQuote(`${k}: ${v}`));
  }
  if (body) {
    parts.push("--data-raw", shellQuote(body));
  }
  return parts.join(" \\\n  ");
}

function analysisSortRank(rec) {
  const st = String(rec?.analysis_status || "");
  if (st === "running") return { rank: 5, tie: Number(rec?.analysis_progress || 0) };
  if (st === "pending") return { rank: 4, tie: Number(rec?.analysis_progress || 0) };
  if (st === "error") return { rank: 3, tie: 0 };
  if (st === "done") return { rank: 2, tie: Number(rec?.script_location_count || 0) };
  return { rank: 0, tie: 0 };
}

function recordAuditScore(rec, auditMap) {
  const ids = Array.isArray(rec?._dupIds) && rec._dupIds.length > 0 ? rec._dupIds : rec?.id ? [rec.id] : [];
  let maxCnt = 0;
  let bestSevWeight = 0;
  for (const rid of ids) {
    const info = auditMap?.get(rid);
    if (!info || !info.count) continue;
    maxCnt = Math.max(maxCnt, Number(info.count || 0));
    bestSevWeight = Math.max(bestSevWeight, 5 - severityRank(info.maxSeverity));
  }
  if (maxCnt > 0) {
    return 2000 + maxCnt * 10 + bestSevWeight;
  }
  return rec?.audited_at ? 1 : 0;
}

function isJsAssetRecord(rec) {
  const sk = String(rec?.script_source_kind || "").toLowerCase();
  if (sk === "js") return true;
  const mime = String(rec?.mime_type || "").toLowerCase();
  if (/javascript|ecmascript/i.test(mime)) return true;
  const rType = String(rec?.resource_type || "").toLowerCase();
  return rType === "script";
}

function recordTimeKey(rec) {
  return String(rec?.started_at || rec?.created_at || "");
}

export function filterCaptureRecords(records, opts = {}) {
  const {
    type = "all",
    search = "",
    sortKey = "seq",
    order = "desc",
    collapseDuplicateAssets = false,
    auditMap = null,
  } = opts;
  const normType = String(type || "all").toLowerCase();
  const q = String(search || "").trim().toLowerCase();
  const dir = order === "asc" ? 1 : -1;

  const matched = (records || []).filter((rec) => {
    const isScript = Boolean(rec?.analysis_status);
    const rType = String(rec?.resource_type || "").toLowerCase();
    const mime = String(rec?.mime_type || "").toLowerCase();
    const method = String(rec?.method || "GET").toUpperCase();
    const isApi =
      !isScript &&
      (rType === "xhr" ||
        rType === "fetch" ||
        rType === "eventsource" ||
        /json|xml|graphql|event-stream|x-www-form-urlencoded/i.test(mime) ||
        !["GET", "HEAD", "OPTIONS"].includes(method));

    if (normType === "api" && !isApi) return false;
    if (normType === "script" && !isScript) return false;
    if (
      normType === "errors" &&
      !(Number(rec?.status || 0) >= 400 || rec?.analysis_status === "error")
    ) {
      return false;
    }
    if (
      normType === "analyzing" &&
      !["running", "pending", "error"].includes(String(rec?.analysis_status || ""))
    ) {
      return false;
    }

    if (q) {
      const hay = [
        rec?.method || "",
        rec?.path || "",
        rec?.query_string || "",
        rec?.mime_type || "",
        rec?.status != null ? String(rec.status) : "",
        rec?.role_label || "",
        rec?.analysis_status || "",
      ]
        .join(" ")
        .toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const cmpText = (aVal, bVal) =>
    String(aVal || "").localeCompare(String(bVal || ""));

  let rowsToSort = matched;
  if (collapseDuplicateAssets) {
    const folded = [];
    const jsGroups = new Map();
    for (const rec of matched) {
      if (!isJsAssetRecord(rec)) {
        folded.push(rec);
        continue;
      }
      const key = `${String(rec?.method || "GET").toUpperCase()}|${String(rec?.url || rec?.path || "").split("#")[0]}|${rec?.status ?? ""}`;
      let grp = jsGroups.get(key);
      if (!grp) {
        grp = [];
        jsGroups.set(key, grp);
      }
      grp.push(rec);
    }
    for (const grp of jsGroups.values()) {
      if (grp.length === 1) {
        folded.push(grp[0]);
      } else {
        const sortedGrp = grp.slice().sort((a, b) => {
          const tc = cmpText(recordTimeKey(b), recordTimeKey(a));
          if (tc !== 0) return tc;
          return Number(b?.seq || 0) - Number(a?.seq || 0);
        });
        const newest = sortedGrp[0];
        folded.push({
          ...newest,
          _dupCount: sortedGrp.length,
          _dupIds: sortedGrp.map((r) => r?.id).filter(Boolean),
        });
      }
    }
    rowsToSort = folded;
  }

  return rowsToSort.slice().sort((a, b) => {
    let cmp = 0;
    if (sortKey === "method") {
      cmp = cmpText(String(a?.method || "").toUpperCase(), String(b?.method || "").toUpperCase());
    } else if (sortKey === "status") {
      cmp = Number(a?.status ?? -1) - Number(b?.status ?? -1);
    } else if (sortKey === "path") {
      const ap = `${a?.path || ""}${a?.query_string ? `?${a.query_string}` : ""}`.toLowerCase();
      const bp = `${b?.path || ""}${b?.query_string ? `?${b.query_string}` : ""}`.toLowerCase();
      cmp = cmpText(ap, bp);
    } else if (sortKey === "mime") {
      cmp = cmpText(String(a?.mime_type || "").toLowerCase(), String(b?.mime_type || "").toLowerCase());
    } else if (sortKey === "analysis") {
      const ar = analysisSortRank(a);
      const br = analysisSortRank(b);
      cmp = ar.rank - br.rank || ar.tie - br.tie;
    } else if (sortKey === "audit") {
      cmp = recordAuditScore(a, auditMap) - recordAuditScore(b, auditMap);
    } else if (sortKey === "duration") {
      cmp = Number(a?.duration_ms ?? -1) - Number(b?.duration_ms ?? -1);
    } else if (sortKey === "time") {
      cmp = cmpText(recordTimeKey(a), recordTimeKey(b));
    } else {
      cmp = Number(a?.seq || 0) - Number(b?.seq || 0);
    }
    if (cmp !== 0) return cmp * dir;
    return (Number(a?.seq || 0) - Number(b?.seq || 0)) * dir;
  });
}

export function buildCaptureTree(records) {
  const groups = new Map();
  for (const rec of records || []) {
    const method = String(rec?.method || "GET").toUpperCase();
    const rawPath = String(rec?.path || "/").split("#", 1)[0].trim() || "/";
    const normPath = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;
    const key = `${method} ${normPath}`;
    let g = groups.get(key);
    if (!g) {
      g = {
        key,
        method,
        path: normPath,
        count: 0,
        latest: rec,
        recordIds: rec?.id ? [rec.id] : [],
        roles: rec?.role_label ? [String(rec.role_label)] : [],
        statuses: [],
        route_id: rec?.route_id || "",
        script_id: rec?.script_id || "",
        analysis_status: rec?.analysis_status || "",
        analysis_progress: rec?.analysis_progress ?? null,
        analysis_stage: rec?.analysis_stage || "",
        analysis_elapsed_sec: rec?.analysis_elapsed_sec ?? null,
        analysis_limited: Boolean(rec?.analysis_limited),
        analysis_error: rec?.analysis_error || "",
        audited_at: rec?.audited_at || "",
        script_location_count: Number(rec?.script_location_count || 0),
      };
      groups.set(key, g);
    }
    g.count += 1;
    if (rec?.id && !g.recordIds.includes(rec.id)) {
      g.recordIds.push(rec.id);
    }
    if (rec?.role_label && !g.roles.includes(String(rec.role_label))) {
      g.roles.push(String(rec.role_label));
    }
    if (rec?.audited_at && (!g.audited_at || String(rec.audited_at) > String(g.audited_at))) {
      g.audited_at = rec.audited_at;
    }
    if (rec?.status != null && !g.statuses.includes(rec.status)) {
      g.statuses.push(rec.status);
    }
    if (Number(rec?.seq || 0) >= Number(g.latest?.seq || 0)) {
      g.latest = rec;
      if (rec?.route_id) g.route_id = rec.route_id;
      if (rec?.script_id) g.script_id = rec.script_id;
      if (rec?.analysis_status) {
        g.analysis_status = rec.analysis_status;
        g.analysis_progress = rec.analysis_progress ?? null;
        g.analysis_stage = rec.analysis_stage || "";
        g.analysis_elapsed_sec = rec.analysis_elapsed_sec ?? null;
        g.analysis_limited = Boolean(rec.analysis_limited);
        g.analysis_error = rec.analysis_error || "";
        g.script_location_count = Number(rec.script_location_count || 0);
      }
    }
  }

  const makeTrieNode = (name, fullPath) => ({
    name,
    fullPath,
    children: new Map(),
    leafItems: [],
  });
  const trieRoot = makeTrieNode("", "/");

  for (const item of groups.values()) {
    const cleanPath = item.path === "/" ? "/" : item.path.replace(/\/+$/, "") || "/";
    const segs = cleanPath.split("/").filter(Boolean);
    if (segs.length === 0) {
      trieRoot.leafItems.push({ leafLabel: "/", item });
      continue;
    }
    let node = trieRoot;
    for (let i = 0; i < segs.length - 1; i += 1) {
      const seg = segs[i];
      if (!node.children.has(seg)) {
        const nextFull = node.fullPath === "/" ? `/${seg}` : `${node.fullPath}/${seg}`;
        node.children.set(seg, makeTrieNode(seg, nextFull));
      }
      node = node.children.get(seg);
    }
    const leafLabel = cleanPath.endsWith("/") && segs.length > 0 ? "/" : segs[segs.length - 1];
    node.leafItems.push({ leafLabel, item });
  }

  function toDirNode(trieNode, isRoot = false) {
    const dir = {
      key: trieNode.fullPath,
      name: trieNode.name,
      fullPath: trieNode.fullPath,
      children: [],
      leafItems: trieNode.leafItems.slice(),
      uniqueCount: 0,
      totalHits: 0,
      analyzingCount: 0,
      errorCount: 0,
    };
    for (const childTrie of trieNode.children.values()) {
      dir.children.push(toDirNode(childTrie, false));
    }
    if (!isRoot) {
      while (dir.leafItems.length === 0 && dir.children.length === 1) {
        const only = dir.children[0];
        dir.key = only.key;
        dir.name = `${dir.name}/${only.name}`;
        dir.fullPath = only.fullPath;
        dir.children = only.children;
        dir.leafItems = only.leafItems;
      }
    }
    return dir;
  }

  function finalize(dir) {
    let uniq = 0;
    let hits = 0;
    let analyzing = 0;
    let errs = 0;
    for (const leaf of dir.leafItems) {
      const it = leaf.item;
      uniq += 1;
      hits += it.count;
      if (it.analysis_status === "running" || it.analysis_status === "pending") analyzing += 1;
      if (it.analysis_status === "error" || Number(it.latest?.status || 0) >= 400) errs += 1;
    }
    for (const sub of dir.children) {
      finalize(sub);
      uniq += sub.uniqueCount;
      hits += sub.totalHits;
      analyzing += sub.analyzingCount;
      errs += sub.errorCount;
    }
    dir.uniqueCount = uniq;
    dir.totalHits = hits;
    dir.analyzingCount = analyzing;
    dir.errorCount = errs;
    dir.leafItems.sort(
      (a, b) =>
        (a.leafLabel === "/" ? -1 : b.leafLabel === "/" ? 1 : 0) ||
        a.leafLabel.localeCompare(b.leafLabel) ||
        a.item.method.localeCompare(b.item.method)
    );
    dir.children.sort((a, b) => a.name.localeCompare(b.name));
  }

  const rootDir = toDirNode(trieRoot, true);
  finalize(rootDir);
  return rootDir;
}

export function buildRecordAuditMap(
  records,
  findings,
  { includeVendor = false, includeIgnored = false } = {}
) {
  const byRecordId = new Map();
  const list = Array.isArray(records) ? records : [];
  const rawFindings = (Array.isArray(findings) ? findings : []).filter(
    (f) =>
      f &&
      (includeVendor || !f.is_vendor) &&
      (includeIgnored || String(f.triage_status || "open").toLowerCase() !== "ignored")
  );
  if (list.length === 0 || rawFindings.length === 0) return byRecordId;

  const byRecordTarget = new Map();
  const byScriptTarget = new Map();
  const byUrlTarget = new Map();

  for (const f of rawFindings) {
    const tKind = String(f.target_kind || "").toLowerCase();
    const tId = String(f.target_id || "").trim();
    if (tKind === "record" && tId) {
      if (!byRecordTarget.has(tId)) byRecordTarget.set(tId, []);
      byRecordTarget.get(tId).push(f);
    } else if (tKind === "script" && tId) {
      if (!byScriptTarget.has(tId)) byScriptTarget.set(tId, []);
      byScriptTarget.get(tId).push(f);
    } else if (f.target_url) {
      const cleanUrl = String(f.target_url).split("#", 1)[0];
      if (!byUrlTarget.has(cleanUrl)) byUrlTarget.set(cleanUrl, []);
      byUrlTarget.get(cleanUrl).push(f);
    }
  }

  for (const rec of list) {
    if (!rec || !rec.id) continue;
    const matched = [];
    const seenIds = new Set();
    const collect = (items) => {
      if (!items) return;
      for (const f of items) {
        const fid = f.id || `${f.rule_id || ""}:${f.line || 0}:${f.target_url || ""}`;
        if (seenIds.has(fid)) continue;
        seenIds.add(fid);
        matched.push(f);
      }
    };
    collect(byRecordTarget.get(String(rec.id)));
    if (rec.script_id) {
      collect(byScriptTarget.get(String(rec.script_id)));
    }
    if (rec.url) {
      collect(byUrlTarget.get(String(rec.url).split("#", 1)[0]));
    }
    if (matched.length === 0) continue;

    matched.sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
    byRecordId.set(rec.id, {
      count: matched.length,
      maxSeverity: String(matched[0].severity || "info").toLowerCase(),
      topFindingId: matched[0].id || "",
      findings: matched,
    });
  }

  return byRecordId;
}

export function filterSessionDiffItems(items, { kind = "all", search = "" } = {}) {
  const list = Array.isArray(items) ? items : [];
  const normKind = String(kind || "all").toLowerCase();
  const q = String(search || "").trim().toLowerCase();

  return list.filter((it) => {
    if (!it || typeof it !== "object") return false;
    if (normKind === "suspect") {
      if (!it.suspect) return false;
    } else if (normKind !== "all") {
      if (String(it.diff_kind || "").toLowerCase() !== normKind) return false;
    }
    if (q) {
      const hay = [
        it.method || "",
        it.path_template || "",
        it.diff_kind || "",
        it.suspect_reason || "",
        ...(Array.isArray(it.auto_tags) ? it.auto_tags : []),
      ]
        .join(" ")
        .toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

export function findAllTextMatches(text, query, maxMatches = 500) {
  const src = typeof text === "string" ? text : "";
  const q = typeof query === "string" ? query.trim() : "";
  if (!src || !q) return [];
  const lowerSrc = src.toLowerCase();
  const lowerQ = q.toLowerCase();
  const qLen = lowerQ.length;
  const hits = [];

  let pos = 0;
  let line = 1;
  let lastLineScanPos = 0;

  while (hits.length < maxMatches) {
    const idx = lowerSrc.indexOf(lowerQ, pos);
    if (idx === -1) break;
    for (let i = lastLineScanPos; i < idx; i += 1) {
      if (src.charCodeAt(i) === 10) line += 1;
    }
    lastLineScanPos = idx;
    hits.push({ start: idx, end: idx + qLen, line });
    pos = idx + Math.max(1, qLen);
  }
  return hits;
}

export function computeEffectivePageStats(page, { hideCommonApis = false } = {}) {
  const allRoutes = Array.isArray(page?.routes) ? page.routes : [];
  const isCommonApi = (r) =>
    Number(r?.shared_page_count || 1) > 1 || Number(r?.shared_trigger_count || 1) >= 3;
  const shownRoutes = hideCommonApis
    ? allRoutes.filter((r) => !isCommonApi(r))
    : allRoutes;
  const hiddenCommonCount = allRoutes.length - shownRoutes.length;
  const routeCount = hideCommonApis
    ? shownRoutes.length
    : Number(page?.route_count ?? allRoutes.length);
  const highRiskCount = hideCommonApis
    ? shownRoutes.filter(
        (r) =>
          Number(r?.triage_score || 0) >= 25 ||
          ["high", "critical"].includes(String(r?.review_priority || "").toLowerCase())
      ).length
    : Number(page?.high_risk_count || 0);
  return {
    shownRoutes,
    hiddenCommonCount,
    routeCount,
    highRiskCount,
  };
}

export function groupPageRoutesByTrigger(routes) {
  const groupsMap = new Map();
  for (const r of Array.isArray(routes) ? routes : []) {
    if (!r || typeof r !== "object") continue;
    const label = String(r.trigger_label || "페이지 로드").trim() || "페이지 로드";
    const kind = String(r.trigger_kind || "load").trim() || "load";
    let grp = groupsMap.get(label);
    if (!grp) {
      grp = {
        triggerLabel: label,
        triggerKind: kind,
        routes: [],
        highRiskCount: 0,
      };
      groupsMap.set(label, grp);
    } else if (grp.triggerKind === "load" && kind !== "load") {
      grp.triggerKind = kind;
    }
    grp.routes.push(r);
    if (
      Number(r.triage_score || 0) >= 25 ||
      ["high", "critical"].includes(String(r.review_priority || "").toLowerCase())
    ) {
      grp.highRiskCount += 1;
    }
  }

  const groups = Array.from(groupsMap.values());
  for (const grp of groups) {
    grp.routes.sort(
      (a, b) =>
        String(a?.path_template || "").localeCompare(String(b?.path_template || "")) ||
        String(a?.method || "").localeCompare(String(b?.method || ""))
    );
  }
  groups.sort((a, b) => {
    const aLoad = a.triggerLabel === "페이지 로드" ? 0 : 1;
    const bLoad = b.triggerLabel === "페이지 로드" ? 0 : 1;
    if (aLoad !== bLoad) return aLoad - bLoad;
    return (
      b.routes.length - a.routes.length ||
      a.triggerLabel.localeCompare(b.triggerLabel)
    );
  });
  return groups;
}

export function buildPageActionTree(routes) {
  const isHighRiskRoute = (r) =>
    Number(r?.triage_score || 0) >= 25 ||
    ["high", "critical"].includes(String(r?.review_priority || "").toLowerCase());

  const sortRoutes = (list) =>
    list.sort(
      (a, b) =>
        String(a?.path_template || "").localeCompare(String(b?.path_template || "")) ||
        String(a?.method || "").localeCompare(String(b?.method || ""))
    );

  const parentMap = new Map();
  for (const r of Array.isArray(routes) ? routes : []) {
    if (!r || typeof r !== "object") continue;
    const rawLabel = String(r.trigger_label || "페이지 로드").trim() || "페이지 로드";
    const parts = rawLabel.split(/\s*>\s*/).map((s) => s.trim()).filter(Boolean);
    const parentLabel = parts[0] || "페이지 로드";
    const childLabel = parts.length >= 2 ? parts.slice(1).join(" > ") : "";

    let node = parentMap.get(parentLabel);
    if (!node) {
      node = {
        key: parentLabel,
        label: parentLabel,
        directRoutes: [],
        childMap: new Map(),
        allRoutes: [],
        highRiskCount: 0,
      };
      parentMap.set(parentLabel, node);
    }
    node.allRoutes.push(r);
    if (isHighRiskRoute(r)) node.highRiskCount += 1;

    if (!childLabel) {
      node.directRoutes.push(r);
    } else {
      const fullLabel = `${parentLabel} > ${childLabel}`;
      let child = node.childMap.get(fullLabel);
      if (!child) {
        child = {
          key: fullLabel,
          label: childLabel,
          fullLabel,
          parentLabel,
          routes: [],
          highRiskCount: 0,
        };
        node.childMap.set(fullLabel, child);
      }
      child.routes.push(r);
      if (isHighRiskRoute(r)) child.highRiskCount += 1;
    }
  }

  const parents = [];
  for (const node of parentMap.values()) {
    sortRoutes(node.directRoutes);
    sortRoutes(node.allRoutes);
    const children = Array.from(node.childMap.values());
    for (const ch of children) sortRoutes(ch.routes);
    children.sort(
      (a, b) =>
        b.routes.length - a.routes.length ||
        a.label.localeCompare(b.label)
    );
    parents.push({
      key: node.key,
      label: node.label,
      directRoutes: node.directRoutes,
      children,
      allRoutes: node.allRoutes,
      routeCount: node.allRoutes.length,
      highRiskCount: node.highRiskCount,
    });
  }

  parents.sort((a, b) => {
    const aLoad = a.label === "페이지 로드" ? 0 : 1;
    const bLoad = b.label === "페이지 로드" ? 0 : 1;
    if (aLoad !== bLoad) return aLoad - bLoad;
    const aHasChild = a.children.length > 0 ? 0 : 1;
    const bHasChild = b.children.length > 0 ? 0 : 1;
    if (aHasChild !== bHasChild) return aHasChild - bHasChild;
    return (
      b.routeCount - a.routeCount ||
      a.label.localeCompare(b.label)
    );
  });
  return parents;
}

export function buildPageMenuGroups(pages, { hideCommonApis = false } = {}) {
  const standalone = [];
  const groupMap = new Map();

  for (const p of pages || []) {
    if (!p || typeof p !== "object") continue;
    const stats = computeEffectivePageStats(p, { hideCommonApis });
    const rawName = String(p.display_name || p.page_path || "/").trim();
    const parts = rawName.split(/\s*>\s*/).map((s) => s.trim()).filter(Boolean);
    if (parts.length >= 2) {
      const groupName = parts[0];
      const leafName = parts.slice(1).join(" > ");
      let g = groupMap.get(groupName);
      if (!g) {
        g = {
          name: groupName,
          pageCount: 0,
          totalApis: 0,
          highRiskCount: 0,
          items: [],
        };
        groupMap.set(groupName, g);
      }
      g.pageCount += 1;
      g.totalApis += stats.routeCount;
      g.highRiskCount += stats.highRiskCount;
      g.items.push({
        page: p,
        leafName,
        effectiveRouteCount: stats.routeCount,
        effectiveHighRiskCount: stats.highRiskCount,
      });
    } else {
      standalone.push({
        page: p,
        leafName: parts[0] || rawName || "/",
        effectiveRouteCount: stats.routeCount,
        effectiveHighRiskCount: stats.highRiskCount,
      });
    }
  }

  const sortEntry = (a, b) =>
    b.effectiveRouteCount - a.effectiveRouteCount ||
    a.leafName.localeCompare(b.leafName);

  standalone.sort(sortEntry);
  const groups = Array.from(groupMap.values());
  for (const g of groups) {
    g.items.sort(sortEntry);
  }
  groups.sort((a, b) => b.totalApis - a.totalApis || a.name.localeCompare(b.name));

  return { standalone, groups };
}

export const VALID_TABS = [
  "inspector",
  "pages",
  "scripts",
  "captures",
  "ws",
  "audit",
  "graph",
  "report",
];

export function parseHashRoute(hashStr, validTabs = VALID_TABS) {
  const allowed = Array.isArray(validTabs) && validTabs.length > 0 ? validTabs : VALID_TABS;
  const raw = String(hashStr || "").replace(/^#/, "").trim();
  if (!raw) return { tab: "", params: {} };
  const qIdx = raw.indexOf("?");
  const rawPath = (qIdx >= 0 ? raw.slice(0, qIdx) : raw).replace(/^\/+|\/+$/g, "");
  const rawQuery = qIdx >= 0 ? raw.slice(qIdx + 1) : "";
  const seg = (rawPath.split("/")[0] || "").trim().toLowerCase();
  const params = {};
  if (rawQuery) {
    const usp = new URLSearchParams(rawQuery);
    for (const [k, v] of usp.entries()) {
      params[k] = v;
    }
  }
  return {
    tab: allowed.includes(seg) ? seg : "",
    params,
  };
}

export function buildHashRoute(tabName, params = {}, validTabs = VALID_TABS) {
  const allowed = Array.isArray(validTabs) && validTabs.length > 0 ? validTabs : VALID_TABS;
  const cleanTab = String(tabName || "").trim().toLowerCase();
  const safeTab = allowed.includes(cleanTab) ? cleanTab : allowed[0];
  const usp = new URLSearchParams();
  if (params && typeof params === "object") {
    for (const [k, v] of Object.entries(params)) {
      if (v != null && String(v).trim() !== "") {
        usp.set(k, String(v));
      }
    }
  }
  const qs = usp.toString();
  return qs ? `#/${safeTab}?${qs}` : `#/${safeTab}`;
}
