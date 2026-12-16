/**
 * Centralized UI state store with simple listener subscriptions.
 */

export const state = {
  projects: [],
  projectId: "default",
  sites: [],
  siteId: "",
  sessions: [],
  routes: [],
  selectedRouteId: "",
  routeDetail: null,
  pages: [],
  selectedPageId: "",
  pageSearch: "",
  pagesAllSites: false,
  scripts: [],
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
  auditSummary: { total: 0, by_severity: {}, by_category: {} },
  auditEngines: { pii: "builtin", secret: "builtin", sast: "babel-ast", http: "builtin" },
  auditRunning: false,
  selectedAuditId: "",
  auditFilters: {
    category: "all",
    severity: "all",
    search: "",
    includeVendor: false,
  },
  activeTab: "inspector",
  routeViewMode: "tree", // "tree" | "list"
  filters: {
    source: "all",
    method: "ALL",
    search: "",
    hideVendor: true,
    includeHidden: false,
    triageTag: "all",
    reviewStatus: "all",
    sortBy: "triage",
    showRouteBadges: false,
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
