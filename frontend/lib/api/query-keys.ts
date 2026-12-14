/**
 * Centralized TanStack Query key builders. Ad hoc inline arrays drift -- e.g. two files
 * independently building ["projects", projectId, "repos"] -- which silently breaks cache
 * invalidation when only one of the copies gets updated. Use these instead of typing key
 * arrays by hand (see docs/ARCHITECTURE_REVIEW_AND_AI_ROADMAP.md, G12).
 */
export const queryKeys = {
  // Shared by every queued tag/notice on screen — one poll, however many tags.
  queue: () => ["queue"] as const,
  oauth: {
    consentRequest: (id: string) => ["oauth", "request", id] as const,
    connectedApps: () => ["oauth", "connected-apps"] as const,
  },
  admin: {
    auditLogs: (since: string, until: string, category?: string) =>
      ["admin", "audit-logs", since, until, category ?? ""] as const,
    systemLogs: (since: string, until: string, level: string) =>
      ["admin", "system-logs", since, until, level] as const,
    dataStats: (projectId?: string) => ["admin", "data-stats", projectId ?? ""] as const,
    scannerStatus: () => ["admin", "scanner-status"] as const,
    scanEngine: () => ["admin", "scan-engine"] as const,
    operations: () => ["admin", "operations"] as const,
    projectInsights: (since: string, until: string) => ["admin", "project-insights", since, until] as const,
    scanRequests: (filters: Record<string, unknown>) => ["admin", "project-insights", "requests", filters] as const,
    projectAudit: (projectId: string, filters: Record<string, unknown>) =>
      ["admin", "project-audit", projectId, filters] as const,
    projectActivity: (projectId: string, since: string, until: string) =>
      ["admin", "project-insights", "activity", projectId, since, until] as const,
    webhookChannels: () => ["admin", "webhook-channels"] as const,
    webhookEvents: () => ["admin", "webhook-channels", "events"] as const,
    digestSettings: () => ["admin", "digest-settings"] as const,
    digestPreview: () => ["admin", "digest-settings", "preview"] as const,
    liveAlerts: () => ["admin", "live-alerts"] as const,
    mcpTokens: () => ["admin", "mcp-tokens"] as const,
    autoFixQuotaRequests: (status?: string) =>
      status === undefined
        ? (["admin", "auto-fix-quota-requests"] as const)
        : (["admin", "auto-fix-quota-requests", status] as const),
    users: (page?: number) =>
      page === undefined ? (["admin", "users"] as const) : (["admin", "users", page] as const),
    findingReviews: (status: string) => ["admin", "finding-reviews", status] as const,
    // Broadcast center. `broadcasts` is the prefix to invalidate every list at once.
    broadcasts: (status?: string) =>
      status === undefined ? (["admin", "broadcasts"] as const) : (["admin", "broadcasts", "list", status] as const),
    broadcast: (id: string) => ["admin", "broadcasts", "item", id] as const,
    broadcastPreview: (id: string) => ["admin", "broadcasts", "preview", id] as const,
    broadcastDeliveries: (id: string, filters: Record<string, unknown>) =>
      ["admin", "broadcasts", "deliveries", id, filters] as const,
    // WP4's key, declared here so the query-keys file has a single owner this round.
    findingReviewsEnding: (days: number) => ["admin", "finding-reviews", "ending", days] as const,
  },
  dashboard: {
    stats: () => ["dashboard", "stats"] as const,
  },
  projects: {
    all: () => ["projects"] as const,
    stats: () => ["projects", "stats"] as const,
    detail: (projectId: string) => ["projects", projectId] as const,
    members: (projectId: string) => ["projects", projectId, "members"] as const,
    scans: (projectId: string) => ["projects", projectId, "scans"] as const,
    repos: (projectId: string) => ["projects", projectId, "repos"] as const,
    apiKeys: (projectId: string) => ["projects", projectId, "apiKeys"] as const,
    owaspSummary: (projectId: string, projectRepoId: string) =>
      ["projects", projectId, "owasp-summary", projectRepoId] as const,
    repoScanHistory: (projectId: string, repoId: string) =>
      ["projects", projectId, "repos", repoId, "scan-history"] as const,
    scanHistoryPage: (projectId: string, params: object) =>
      ["projects", projectId, "scan-history-page", params] as const,
    scanActivity: (projectId: string) => ["projects", projectId, "scan-activity"] as const,
    liveAlerts: (projectId: string) => ["projects", projectId, "live-alerts"] as const,
    aiUsage: (projectId: string) => ["projects", projectId, "ai-usage"] as const,
    aiProviders: (projectId: string) => ["projects", projectId, "ai-provider"] as const,
    aiBudget: (projectId: string) => ["projects", projectId, "ai-budget"] as const,
    aiAnalytics: (projectId: string, days: number) =>
      ["projects", projectId, "ai-analytics", days] as const,
    aiEvents: (projectId: string, filters: Record<string, unknown>) =>
      ["projects", projectId, "ai-events", filters] as const,
    policy: (projectId: string) => ["projects", projectId, "policy"] as const,
    vulnerabilities: (projectId: string, filters: Record<string, unknown>) =>
      ["projects", projectId, "vulnerabilities", filters] as const,
    reviewThread: (projectId: string, vulnerabilityId: string) =>
      ["projects", projectId, "vulnerabilities", vulnerabilityId, "review-thread"] as const,
    vulnerabilitySummary: (projectId: string, repo?: string) =>
      ["projects", projectId, "vulnerabilities", "summary", repo ?? ""] as const,
    vulnerabilityFacets: (projectId: string, filters: string) =>
      ["projects", projectId, "vulnerabilities", "facets", filters] as const,
    riskAcceptances: (projectId: string, status: string, page: number) =>
      ["projects", projectId, "risk-acceptances", status, page] as const,
    ackBatches: (projectId: string) => ["projects", projectId, "risk-acknowledgements"] as const,
    ackBatch: (projectId: string, batchId: string) =>
      ["projects", projectId, "risk-acknowledgements", batchId] as const,
    vulnerability: (projectId: string, vulnerabilityId: string) =>
      ["projects", projectId, "vulnerabilities", vulnerabilityId] as const,
  },
  scans: {
    detail: (scanId: string) => ["scans", scanId] as const,
    report: (scanId: string) => ["scans", scanId, "report"] as const,
    regression: (scanId: string) => ["scans", scanId, "regression"] as const,
    findings: (
      scanId: string,
      filters: {
        severity?: string;
        kind?: string;
        owasp?: string;
        priority?: string;
        suppressed?: boolean;
        page?: number;
        pageSize?: number;
      }
    ) =>
      [
        "scans",
        scanId,
        "findings",
        filters.suppressed ? "suppressed" : "active",
        filters.severity ?? "",
        filters.kind ?? "",
        filters.owasp ?? "",
        filters.priority ?? "",
        filters.page ?? 1,
        filters.pageSize ?? 15,
      ] as const,
  },
  ai: {
    providers: {
      all: () => ["ai", "providers"] as const,
    },
    // Scoped: BYOK makes the answer per-project, so a project's status must not share a cache
    // entry with the portal-level one.
    status: (projectId?: string) => ["ai", "status", projectId ?? ""] as const,
    settings: () => ["ai", "settings"] as const,
    models: () => ["ai", "models"] as const,
    pricing: () => ["ai", "pricing"] as const,
    portalAnalytics: (days: number, projectId?: string) =>
      ["ai", "portal-analytics", days, projectId ?? ""] as const,
    portalEvents: (filters: Record<string, unknown>) => ["ai", "portal-events", filters] as const,
    findingInsight: (findingId: string) => ["ai", "finding", findingId] as const,
    scanInsight: (scanId: string) => ["ai", "scan", scanId] as const,
    autofix: {
      scan: (scanId: string) => ["ai", "autofix", "scan", scanId] as const,
      finding: (findingId: string) => ["ai", "autofix", "finding", findingId] as const,
      proposal: (proposalId: string) => ["ai", "autofix", "proposal", proposalId] as const,
      projectList: (projectId: string) => ["ai", "autofix", "project", projectId] as const,
      conversation: (proposalId: string) => ["ai", "autofix", "conversation", proposalId] as const,
      // Per-scan auto-fix allowance, and the request queue behind it.
      quota: (scanId: string) => ["ai", "autofix", "quota", scanId] as const,
      quotaRequests: (scanId: string) => ["ai", "autofix", "quota-requests", scanId] as const,
      comments: (findingId: string) => ["ai", "autofix", "comments", findingId] as const,
      commentSummary: (scanId: string) => ["ai", "autofix", "commentSummary", scanId] as const,
      activity: (scanId: string) => ["ai", "autofix", "activity", scanId] as const,
      settings: () => ["ai", "autofix", "settings"] as const,
    },
  },
  compliance: {
    frameworks: () => ["compliance", "frameworks"] as const,
    projectAudits: (projectId: string) => ["compliance", "project", projectId] as const,
    audit: (auditId: string) => ["compliance", "audit", auditId] as const,
  },
  repoCredentials: {
    all: () => ["repo-credentials"] as const,
    projects: (credentialId: string) => ["repo-credentials", credentialId, "projects"] as const,
    repos: (credentialId: string, query: string, adoProject = "") =>
      ["repo-credentials", credentialId, "repos", query, adoProject] as const,
    branches: (credentialId: string, repoId: string, adoProject = "") =>
      ["repo-credentials", credentialId, "branches", repoId, adoProject] as const,
  },
  settings: {
    reportTemplate: () => ["settings", "report-template"] as const,
    workspace: () => ["settings", "workspace"] as const,
    emailTemplates: () => ["settings", "email-templates"] as const,
  },
  alerts: {
    project: (projectId: string) => ["alerts", "project", projectId] as const,
    global: () => ["alerts", "global"] as const,
  },
  notifications: {
    list: () => ["notifications"] as const,
    page: (category: string, unreadOnly: boolean) =>
      ["notifications", "page", category, unreadOnly] as const,
    counts: () => ["notifications", "counts"] as const,
    preferences: () => ["notifications", "preferences"] as const,
  },
};
