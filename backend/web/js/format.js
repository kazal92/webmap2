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
  UNINVOKED: "미호출 API",
  ADMIN: "관리자",
  AUTH: "인증",
  FILE: "파일",
  IDOR: "IDOR 후보",
  AUTHZ_DENIED: "401/403",
};

export function reviewPriorityRank(priority) {
  const order = { critical: 0, high: 1, normal: 2, low: 3 };
  return order[String(priority || "normal").toLowerCase()] ?? 2;
}

export function filterRoutes(routes, opts = {}) {
  const {
    source = "all",
    method = "ALL",
    search = "",
    includeHidden = false,
    hideVendor = true,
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
    if (hideVendor && r.vendor_only && !r.has_http) return false;
    if (normMethod !== "ALL" && (r.method || "").toUpperCase() !== normMethod) return false;

    const hasJsAny = Boolean(r.has_call || r.has_template || r.has_form || r.has_string);
    const hasJsCall = Boolean(r.has_call || r.has_template);
    const isGql = Boolean((r.tags && r.tags.includes("GQL")) || (r.path_template || "").includes("#"));

    if (source === "http_only" && !r.has_http) return false;
    if (source === "js_refs" && !hasJsAny) return false;
    if (source === "js_call_only" && !hasJsCall) return false;
    if (source === "js_only" && (r.has_http || !hasJsAny)) return false;
    if (source === "gql_only" && !isGql) return false;

    if (normTag !== "all") {
      const routeTags = Array.isArray(r.tags) ? r.tags : [];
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
      const menuStr = (r.menu_name || "").toLowerCase();
      const tagStr = (Array.isArray(r.tags) ? r.tags.join(" ") : "").toLowerCase();
      if (
        !pathStr.includes(q) &&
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

  if (sortBy === "triage") {
    return matched.slice().sort((a, b) => {
      const pr = reviewPriorityRank(a.review_priority) - reviewPriorityRank(b.review_priority);
      if (pr !== 0) return pr;
      const sc = Number(b.triage_score || 0) - Number(a.triage_score || 0);
      if (sc !== 0) return sc;
      return String(a.path_template || "").localeCompare(String(b.path_template || ""));
    });
  }
  return matched;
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
    search = "",
    includeVendor = false,
  } = opts;
  const cat = String(category || "all").toLowerCase();
  const sev = String(severity || "all").toLowerCase();
  const q = String(search || "").trim().toLowerCase();

  return (findings || [])
    .filter((f) => {
      if (!includeVendor && f.is_vendor) return false;
      if (cat !== "all" && String(f.category || "").toLowerCase() !== cat) return false;
      if (sev !== "all" && String(f.severity || "").toLowerCase() !== sev) return false;
      if (q) {
        const hay = `${f.title || ""} ${f.detail || ""} ${f.rule_id || ""} ${f.target_url || ""} ${f.snippet || ""} ${f.masked_value || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    })
    .slice()
    .sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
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
  return buildCollectionSignature(sites, (s) => `${s?.id || ""}:${s?.origin || ""}:${s?.route_count ?? 0}`);
}

export function buildRoutesSignature(routes) {
  return buildCollectionSignature(routes, (r) => {
    const flags = `${r?.has_http ? 1 : 0}${r?.has_call ? 1 : 0}${r?.has_template ? 1 : 0}${r?.has_form ? 1 : 0}${r?.has_string ? 1 : 0}`;
    const autoTags = Array.isArray(r?.auto_tags) ? r.auto_tags.join(",") : "";
    const manualTags = Array.isArray(r?.manual_tags) ? r.manual_tags.join(",") : "";
    return [
      r?.id || "",
      r?.method || "",
      r?.path_template || "",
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
      `${r?.id || ""}:${r?.seq ?? 0}:${r?.status ?? ""}:${r?.analysis_status || ""}:${r?.analysis_progress ?? ""}:${r?.script_location_count ?? 0}`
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

export function buildAuditSignature(findings, summary) {
  const bySev = summary?.by_severity || {};
  const sevPart = ["critical", "high", "medium", "low", "info"]
    .map((k) => `${k}=${Number(bySev[k] || 0)}`)
    .join(",");
  const listSig = buildCollectionSignature(
    findings,
    (f) => `${f?.id || ""}:${f?.severity || ""}:${f?.category || ""}:${f?.line ?? 0}`
  );
  return `${Number(summary?.total || 0)}|${sevPart}||${listSig}`;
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
      segs.push(`#${fragPart}`);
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

    for (const leaf of dir.leafRoutes) {
      const r = leaf.route;
      total += 1;
      const sc = Number(r?.triage_score || 0);
      if (sc > maxScore) maxScore = sc;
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
    }

    dir.totalRoutes = total;
    dir.highRiskCount = high;
    dir.uninvokedCount = uninv;
    dir.maxScore = maxScore;

    if (sortBy === "triage") {
      dir.leafRoutes.sort(
        (a, b) =>
          Number(b.route?.triage_score || 0) - Number(a.route?.triage_score || 0) ||
          a.leafLabel.localeCompare(b.leafLabel) ||
          String(a.route?.method || "").localeCompare(String(b.route?.method || ""))
      );
      dir.children.sort(
        (a, b) => b.maxScore - a.maxScore || a.name.localeCompare(b.name)
      );
    } else {
      dir.leafRoutes.sort(
        (a, b) =>
          (a.leafLabel === "/" ? -1 : b.leafLabel === "/" ? 1 : 0) ||
          a.leafLabel.localeCompare(b.leafLabel) ||
          String(a.route?.method || "").localeCompare(String(b.route?.method || ""))
      );
      dir.children.sort((a, b) => a.name.localeCompare(b.name));
    }
  }

  const rootDir = toDirNode(trieRoot, true);
  finalizeAndSort(rootDir);
  return rootDir;
}
