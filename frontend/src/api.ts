import type {
  ApprovalItem,
  BlueTeamContainmentRecord,
  BlueTeamPatrolReport,
  BlueTeamStatus,
  CustomRule,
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

async function request<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options?.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`API ${res.status}: ${text}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getMetrics: () => request<MetricsResponse>('/api/metrics'),
  getEvents: (params?: { verdict?: string; event_type?: string; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.verdict) qs.set('verdict', params.verdict);
    if (params?.event_type) qs.set('event_type', params.event_type);
    if (params?.limit) qs.set('limit', String(params.limit));
    return request<SecurityEvent[]>(`/api/events?${qs.toString()}`);
  },
  clearEvents: () => request<{ status: string }>('/api/events', { method: 'DELETE' }),
  getSessions: () => request<SessionState[]>('/api/sessions'),
  resetSession: (sessionId: string) =>
    request<{ session_id: string; reset: boolean }>(`/api/sessions/${encodeURIComponent(sessionId)}/reset`, {
      method: 'POST',
    }),
  getApprovals: (status?: string) =>
    request<ApprovalItem[]>(`/api/approvals${status ? `?status=${status}` : ''}`),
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
  getEdrStatus: () => request<HostEdrStatus>('/api/edr/status'),
  scanEdrNow: () => request<HostEdrStatus>('/api/edr/scan', { method: 'POST' }),
  configEdr: (patch: { enabled?: boolean; mode?: 'monitor' | 'enforce' }) =>
    request<HostEdrStatus>('/api/edr/config', { method: 'POST', body: JSON.stringify(patch) }),
  getHookSnippet: () => request<HookSnippetResponse>('/api/edr/hook-snippet'),
  getBlueTeamStatus: () => request<BlueTeamStatus>('/api/blueteam/status'),
  runBlueTeamPatrol: (autoContain = true) =>
    request<BlueTeamPatrolReport>(`/api/blueteam/patrol?auto_contain=${autoContain}`, { method: 'POST' }),
  deployHoneytokens: () =>
    request<{ deployed_count: number }>('/api/blueteam/honeypot/deploy', { method: 'POST' }),
  containIndicator: (payload: { indicator: string; kind: string; reason: string }) =>
    request<BlueTeamContainmentRecord>('/api/blueteam/contain', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  simulateRedAgent: () =>
    request<Record<string, unknown>>('/api/blueteam/simulate-red-agent', { method: 'POST' }),
};
