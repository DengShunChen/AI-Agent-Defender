import type {
  AgentsStatus,
  SwarmStatus,
  ResponseAction,
  ResponseStatus,
  ApprovalItem,
  BlueTeamContainmentRecord,
  BlueTeamPatrolReport,
  BlueTeamStatus,
  CombinedComplianceReport,
  ComplianceEventMapResponse,
  CustomRule,
  DeceptionStatus,
  HookSnippetResponse,
  HostEdrStatus,
  IsoAuditReport,
  KillChainReplayReport,
  MCPBaselineItem,
  MetricsResponse,
  PolicyConfig,
  RedTeamReport,
  SecurityEvent,
  SessionState,
} from './types';

// ---------------------------------------------------------------------------
// Admin token: printed by `aegis serve` as http://127.0.0.1:8765/#token=...
// Kept in sessionStorage only (per tab, gone when the tab closes); the URL
// fragment is never sent to the server and is stripped right after reading.
// ---------------------------------------------------------------------------
const TOKEN_KEY = 'aegis_admin_token';
export const AUTH_REQUIRED_EVENT = 'aegis-auth-required';

function safeGet(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

let memoryToken: string | null = safeGet();

/** Reads and strips `#token=...`. Also called on hashchange, for a URL pasted into an open tab. */
export function captureTokenFromHash(): boolean {
  const m = window.location.hash.match(/(?:^#|&)token=([^&]+)/);
  if (!m) return false;
  setToken(decodeURIComponent(m[1]));
  history.replaceState(null, '', window.location.pathname + window.location.search);
  return true;
}
captureTokenFromHash();

export function getToken(): string | null {
  return memoryToken;
}

export function setToken(token: string | null): void {
  memoryToken = token;
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // storage unavailable: keep the in-memory copy only
  }
}

/** fetch() itself failed: the server was not reached. */
export class NetworkError extends Error {}

async function send(url: string, options?: RequestInit): Promise<Response> {
  try {
    return await fetch(url, options);
  } catch (err) {
    throw new NetworkError(err instanceof Error ? err.message : String(err));
  }
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly detail: string,
  ) {
    super(`API ${status}: ${detail}`);
  }
}

async function toApiError(res: Response): Promise<ApiError> {
  const text = await res.text();
  try {
    const detail = (JSON.parse(text) as { detail?: unknown }).detail;
    if (detail !== undefined) return new ApiError(res.status, typeof detail === 'string' ? detail : JSON.stringify(detail));
  } catch {
    // not JSON: show the raw body
  }
  return new ApiError(res.status, text || res.statusText);
}

/** A late 401 for a token that was replaced meanwhile must not sign the operator out again. */
function reportUnauthorized(usedToken: string | null): void {
  if (usedToken === getToken()) window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT));
}

async function request<T>(url: string, options?: RequestInit): Promise<T> {
  const token = getToken();
  const res = await send(url, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { 'X-Aegis-Token': token } : {}),
      ...(options?.headers || {}),
    },
  });
  if (res.status === 401) {
    reportUnauthorized(token);
  }
  if (!res.ok) {
    throw await toApiError(res);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getSwarm: () => request<SwarmStatus>('/api/swarm'),
  getSwarmReport: (id: string) =>
    request<Record<string, unknown>>(`/api/swarm/campaigns/${encodeURIComponent(id)}/report`),
  releaseSwarmCampaign: (id: string, note: string) =>
    request<{ released: boolean }>(`/api/swarm/campaigns/${encodeURIComponent(id)}/release`, {
      method: 'POST',
      body: JSON.stringify({ note }),
    }),
  getMetrics: () => request<MetricsResponse>('/api/metrics'),
  getEvents: (params?: { verdict?: string; event_type?: string; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.verdict) qs.set('verdict', params.verdict);
    if (params?.event_type) qs.set('event_type', params.event_type);
    if (params?.limit) qs.set('limit', String(params.limit));
    return request<SecurityEvent[]>(`/api/events?${qs.toString()}`);
  },
  clearEvents: () => request<{ status: string; removed: number }>('/api/events', { method: 'DELETE' }),
  getSessions: () => request<SessionState[]>('/api/sessions'),
  resetSession: (sessionId: string) =>
    request<{ session_id: string; reset: boolean }>(`/api/sessions/${encodeURIComponent(sessionId)}/reset`, {
      method: 'POST',
    }),
  /** Recent approvals plus every pending one: the plain list is capped, so an old request could drop off it. */
  getApprovals: async (): Promise<ApprovalItem[]> => {
    const [recent, pending] = await Promise.all([
      request<ApprovalItem[]>('/api/approvals'),
      request<ApprovalItem[]>('/api/approvals?status=PENDING&limit=200'),
    ]);
    const known = new Set(recent.map((a) => a.approval_id));
    return [...recent, ...pending.filter((a) => !known.has(a.approval_id))];
  },
  decideApproval: (approvalId: string, decision: 'APPROVED' | 'DENIED', reviewer_note: string) =>
    request<ApprovalItem>(`/api/approvals/${encodeURIComponent(approvalId)}/decision`, {
      method: 'POST',
      body: JSON.stringify({ decision, reviewer_note }),
    }),
  getPolicy: () => request<PolicyConfig>('/api/policy'),
  setProfile: (profile: string) =>
    request<PolicyConfig>('/api/policy/profile', {
      method: 'POST',
      body: JSON.stringify({ profile }),
    }),
  patchPolicy: (updates: Record<string, unknown>, persist = false) =>
    request<PolicyConfig>('/api/policy', {
      method: 'PATCH',
      body: JSON.stringify({ updates, persist }),
    }),
  addCustomRule: (rule: CustomRule) =>
    request<PolicyConfig>('/api/policy/rules', {
      method: 'POST',
      body: JSON.stringify(rule),
    }),
  deleteCustomRule: (ruleId: string) =>
    request<PolicyConfig>(`/api/policy/rules/${encodeURIComponent(ruleId)}`, {
      method: 'DELETE',
    }),
  getMcpBaselines: () => request<MCPBaselineItem[]>('/api/mcp/baselines'),
  deleteMcpBaseline: (serverName: string, toolName?: string) =>
    request<{ removed: number }>(
      `/api/mcp/baselines/${encodeURIComponent(serverName)}${toolName ? `?tool_name=${encodeURIComponent(toolName)}` : ''}`,
      { method: 'DELETE' }
    ),
  inspectPrompt: (payload: {
    session_id?: string;
    content: string;
    source: string;
    source_name?: string;
    system_prompt?: string;
  }) => request<Record<string, unknown>>('/api/inspect/prompt', { method: 'POST', body: JSON.stringify(payload) }),
  inspectTool: (payload: { session_id?: string; tool_name: string; arguments: Record<string, unknown> }) =>
    request<Record<string, unknown>>('/api/inspect/tool', { method: 'POST', body: JSON.stringify(payload) }),
  inspectOutput: (payload: { session_id?: string; content: string; channel?: string; redact?: boolean }) =>
    request<Record<string, unknown>>('/api/inspect/output', { method: 'POST', body: JSON.stringify(payload) }),
  inspectMcp: (payload: {
    server_name: string;
    register_baseline?: boolean;
    tools: Array<{ name: string; description: string; inputSchema: Record<string, unknown> }>;
  }) => request<Record<string, unknown>>('/api/inspect/mcp', { method: 'POST', body: JSON.stringify(payload) }),
  runRedteam: () => request<RedTeamReport>('/api/redteam/run', { method: 'POST' }),
  replayKillchain: () => request<KillChainReplayReport>('/api/killchain/replay', { method: 'POST' }),
  getIso27001: () => request<IsoAuditReport>('/api/compliance/iso27001'),
  runIso27001: () => request<IsoAuditReport>('/api/compliance/iso27001/run', { method: 'POST' }),
  hardenIso27001: () => request<IsoAuditReport>('/api/compliance/iso27001/harden', { method: 'POST' }),
  getComplianceReport: () => request<CombinedComplianceReport>('/api/compliance/report'),
  runComplianceReport: () => request<CombinedComplianceReport>('/api/compliance/report/run', { method: 'POST' }),
  uploadComplianceEvidence: (filename: string, payload: unknown) =>
    request<CombinedComplianceReport>('/api/compliance/evidence', {
      method: 'POST',
      body: JSON.stringify({ filename, payload }),
    }),
  clearComplianceEvidence: () =>
    request<CombinedComplianceReport>('/api/compliance/evidence', { method: 'DELETE' }),
  exportComplianceMarkdown: async (): Promise<string> => {
    const token = getToken();
    const res = await send('/api/compliance/export', {
      headers: {
        ...(token ? { 'X-Aegis-Token': token } : {}),
      },
    });
    if (res.status === 401) {
      reportUnauthorized(token);
    }
    if (!res.ok) {
      throw await toApiError(res);
    }
    return res.text();
  },
  getComplianceEvents: (limit = 500) =>
    request<ComplianceEventMapResponse>(`/api/compliance/events?limit=${limit}`),
  getEdrStatus: () => request<HostEdrStatus>('/api/edr/status'),
  scanEdrNow: () => request<HostEdrStatus>('/api/edr/scan', { method: 'POST' }),
  configEdr: (patch: { enabled?: boolean; mode?: 'monitor' | 'enforce' }) =>
    request<HostEdrStatus>('/api/edr/config', { method: 'POST', body: JSON.stringify(patch) }),
  rebaselineEdrFim: () => request<HostEdrStatus>('/api/edr/fim/rebaseline', { method: 'POST' }),
  getHookSnippet: () => request<HookSnippetResponse>('/api/edr/hook-snippet'),
  getBlueTeamStatus: () => request<BlueTeamStatus>('/api/blueteam/status'),
  updateBlueTeamConfig: (patch: { enabled?: boolean; auto_contain?: boolean; interval_seconds?: number }) =>
    request<BlueTeamStatus>('/api/blueteam/config', { method: 'POST', body: JSON.stringify(patch) }),
  runBlueTeamPatrol: (autoContain = true) =>
    request<BlueTeamPatrolReport>(`/api/blueteam/patrol?auto_contain=${autoContain}`, { method: 'POST' }),
  deployHoneytokens: () =>
    request<{ deployed_count: number }>('/api/blueteam/honeypot/deploy', { method: 'POST' }),
  getDeceptionStatus: () => request<DeceptionStatus>('/api/deception/status'),
  deployDeception: (targetDir?: string) =>
    request<{ deployed_count: number; status: DeceptionStatus }>('/api/deception/deploy', {
      method: 'POST',
      body: JSON.stringify({ target_dir: targetDir || null }),
    }),
  getResponse: () => request<ResponseStatus>('/api/response'),
  setResponseMode: (mode: string) =>
    request<{ mode: string }>('/api/response/mode', { method: 'POST', body: JSON.stringify({ mode }) }),
  suspendAgent: (pid: number, expected_start: string, reason: string, force = false) =>
    request<ResponseAction>('/api/response/suspend', {
      method: 'POST',
      body: JSON.stringify({ pid, expected_start, reason, force }),
    }),
  killAgent: (pid: number, expected_start: string, reason: string, force = false) =>
    request<ResponseAction>('/api/response/kill', {
      method: 'POST',
      body: JSON.stringify({ pid, expected_start, reason, force }),
    }),
  resumeAction: (action_id: string) =>
    request<ResponseAction>('/api/response/resume', { method: 'POST', body: JSON.stringify({ action_id }) }),
  getAgents: () => request<AgentsStatus>('/api/agents'),
  allowAgent: (pid: number, note: string) =>
    request<{ pid: number }>('/api/agents/allow', { method: 'POST', body: JSON.stringify({ pid, note }) }),
  revokeAgent: (pid: number) =>
    request<{ revoked: boolean }>('/api/agents/revoke', { method: 'POST', body: JSON.stringify({ pid }) }),
  removeDeception: (targetDir?: string) =>
    request<{
      removed_lures: number;
      deleted_files: string[];
      kept_modified_files: string[];
      honeytoken_rules_removed: number;
    }>('/api/deception/remove', { method: 'POST', body: JSON.stringify({ target_dir: targetDir || null }) }),
  startDeception: () => request<DeceptionStatus>('/api/deception/start', { method: 'POST' }),
  stopDeception: () => request<DeceptionStatus>('/api/deception/stop', { method: 'POST' }),
  containIndicator: (payload: { indicator: string; kind: string; reason: string }) =>
    request<BlueTeamContainmentRecord>('/api/blueteam/contain', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  simulateRedAgent: () =>
    request<Record<string, unknown>>('/api/blueteam/simulate-red-agent', { method: 'POST' }),
};
