/**
 * Centralized UI state store with simple listener subscriptions.
 */

export const state = {
  projects: [],
  projectId: "default",
  sites: [],
  includeHiddenSites: false,
  hiddenSiteCount: 0,
  siteId: "",
  sessions: [],
  routes: [],
  selectedRouteId: "",
  routeDetail: null,
  pages: [],
  selectedPageId: "",
  pageSearch: "",
  pagesAllSites: false,
  pageHideCommonApis: false,
  pageOnlyWithApis: false,
  pageViewMode: "split", // "split" | "tree"
  scripts: [],
  scriptFilters: {
    search: "",
    hideVendor: true,
  },
  selectedScriptId: "",
  selectedScript: null,
  jumpTarget: null, // { scriptId, line, col, startOffset, endOffset }
  scriptsSubTab: "docs", // "docs" | "sourcemaps"
  sourcemaps: [],
  selectedSourcemapId: "",
  sourcemapSources: [],
  selectedSourceId: "",
  selectedSource: null,
  sourceJumpTarget: null,
  sourcemapSearchQuery: "",
  sourcemapSearchResults: null,
  includeNodeModules: false,
  records: [],
  recordsAnalysisSummary: null,
  captureViewMode: "list", // "list" | "tree" | "diff"
  captureFilters: {
    type: "all", // "all" | "api" | "script" | "errors" | "analyzing"
    search: "",
    sortKey: "time", // "seq" | "method" | "status" | "path" | "mime" | "analysis" | "duration" | "time"
    order: "desc", // "desc" | "asc"
    collapseDuplicateAssets: true,
  },
  captureDiffRoles: [],
  captureDiffRoleA: "",
  captureDiffRoleB: "",
  captureDiffData: null,
  captureDiffLoading: false,
  captureDiffFilter: "all", // "all" | "suspect" | "only_a" | "status_diff" | "only_b" | "same_access"
  wsConnections: [],
  wsFrames: [],
  selectedWsFrameId: "",
  wsFilters: {
    connectionId: "",
    protocol: "all",
    direction: "all",
    search: "",
  },
  auditFindings: [],
  auditTargets: [],
  auditCoverage: null,
  auditSummary: { total: 0, by_severity: {}, by_category: {} },
  auditEngines: { pii: "builtin", secret: "builtin", sast: "babel-ast", http: "builtin" },
  auditRunning: false,
  auditTargetRunningKey: "",
  auditViewMode: "findings", // "findings" | "targets"
  selectedAuditId: "",
  auditFilters: {
    category: "all",
    severity: "all",
    triageStatus: "active", // "active" | "confirmed" | "open" | "ignored" | "all"
    targetKind: "all", // "all" | "record" | "script" | "sourcemap_source"
    targetId: "",
    targetIds: [],
    targetLabel: "",
    search: "",
    includeVendor: false,
  },
  auditTargetFilters: {
    kind: "all", // "all" | "record" | "script" | "sourcemap_source"
    status: "all", // "all" | "findings" | "unaudited" | "clean"
    search: "",
  },
  activeTab: "inspector",
  routeViewMode: "list", // "list" | "tree"
  filters: {
    source: "all",
    method: "ALL",
    search: "",
    hideVendor: true,
    hideRoutes: false,
    includeHidden: false,
    triageTag: "all",
    reviewStatus: "all",
    sortBy: "path",
    showRouteBadges: true,
  },
  reportOptions: {
    allSites: true,
    scope: "priority",
    includeAudit: true,
    includeHttp: true,
    maskSensitive: true,
    includeVendor: false,
  },
  reportPreview: null,
  reportLoading: false,
  reportViewMode: "rendered", // "rendered" | "raw"
  graphData: null,
  graphLoading: false,
  graphSelectedNode: null,
  graphOptions: {
    mode: "screen_flow", // "screen_flow" | "js_surface"
    allSites: false,
    includeString: false,
    includeVendor: false,
    highRiskOnly: false,
    includeParamLinks: true,
    includeFindings: true,
    layout: "breadthfirst",
    search: "",
  },
  showFullScript: false,
};

const listeners = new Set();

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function emit(reason = "update") {
  for (const fn of listeners) {
    fn(state, reason);
  }
}
