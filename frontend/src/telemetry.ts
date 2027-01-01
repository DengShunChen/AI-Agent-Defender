import { useCallback, useEffect, useRef, useState } from 'react';
import { api, getToken } from './api';
import { describeError } from './feedback';
import type { Lang } from './i18n';
import type {
  AgentsStatus,
  ApprovalItem,
  BlueTeamStatus,
  CombinedComplianceReport,
  ComplianceEventMapResponse,
  HookSnippetResponse,
  HostEdrStatus,
  IsoAuditReport,
  MCPBaselineItem,
  MetricsResponse,
  PolicyConfig,
  ResponseStatus,
  SecurityEvent,
  SessionState,
} from './types';

export interface TelemetryData {
  metrics: MetricsResponse;
  events: SecurityEvent[];
  sessions: SessionState[];
  approvals: ApprovalItem[];
  policy: PolicyConfig;
  mcpBaselines: MCPBaselineItem[];
  iso: IsoAuditReport;
  edr: HostEdrStatus;
  hookSnippet: HookSnippetResponse;
  blueTeam: BlueTeamStatus;
  agents: AgentsStatus;
  response: ResponseStatus;
  standards: CombinedComplianceReport;
  standardsEvents: ComplianceEventMapResponse;
}

export type SourceKey = keyof TelemetryData;

export const EVENT_LIMIT = 150;

const LOADERS: { [K in SourceKey]: () => Promise<TelemetryData[K]> } = {
  metrics: api.getMetrics,
  events: () => api.getEvents({ limit: EVENT_LIMIT }),
  sessions: api.getSessions,
  approvals: () => api.getApprovals(),
  policy: api.getPolicy,
  mcpBaselines: api.getMcpBaselines,
  iso: api.getIso27001,
  edr: api.getEdrStatus,
  hookSnippet: api.getHookSnippet,
  blueTeam: api.getBlueTeamStatus,
  agents: api.getAgents,
  response: api.getResponse,
  standards: api.getComplianceReport,
  standardsEvents: () => api.getComplianceEvents(),
};

const ALL_SOURCES = Object.keys(LOADERS) as SourceKey[];

export const SOURCE_LABELS: Record<SourceKey, Record<Lang, string>> = {
  metrics: { zh: '統計指標', en: 'Metrics' },
  events: { zh: '安全事件', en: 'Events' },
  sessions: { zh: 'Agent 會話', en: 'Sessions' },
  approvals: { zh: '人工審核', en: 'Approvals' },
  policy: { zh: '安全策略', en: 'Policy' },
  mcpBaselines: { zh: 'MCP 基線', en: 'MCP baselines' },
  iso: { zh: 'ISO 27001 稽核', en: 'ISO 27001 audit' },
  edr: { zh: 'Host EDR', en: 'Host EDR' },
  hookSnippet: { zh: 'Hook 設定', en: 'Hook snippet' },
  blueTeam: { zh: '藍隊巡查', en: 'Blue-team patrol' },
  agents: { zh: 'Agent 行為偵測', en: 'Agent behavior' },
  response: { zh: '分級處置', en: 'Response' },
  standards: { zh: '資安標準報告', en: 'Standards report' },
  standardsEvents: { zh: '標準事件對照', en: 'Standards event map' },
};

/** Which panels a live event makes stale, on top of metrics and sessions. */
const SOURCES_BY_EVENT_TYPE: Record<string, SourceKey[]> = {
  behavior_alert: ['agents', 'response', 'blueTeam'],
  deception_hit: ['agents', 'response', 'blueTeam'],
  response_action: ['agents', 'response', 'blueTeam'],
  deception_deploy: ['blueTeam'],
  deception_remove: ['blueTeam'],
  blueteam_patrol: ['blueTeam'],
  blueteam_soar: ['blueTeam'],
  host_edr: ['edr'],
  mcp_scan: ['mcpBaselines'],
};

const COALESCE_MS = 500;
/** The server sends a heartbeat every 25 s, so this much silence means the socket is dead. */
const SILENCE_LIMIT_MS = 60_000;
const RECONNECT_MS = 2500;
const DISCONNECT_GRACE_MS = 5000;

function mergeEvents(fetched: SecurityEvent[], current: SecurityEvent[] | undefined): SecurityEvent[] {
  // Keep live events that arrived while the request was in flight
  const newest = fetched[0]?.timestamp;
  if (!newest || !current) return fetched;
  const known = new Set(fetched.map((e) => e.event_id));
  const newer = current.filter((e) => e.timestamp > newest && !known.has(e.event_id));
  return [...newer, ...fetched].slice(0, EVENT_LIMIT);
}

export function useTelemetry({
  lang,
  enabled,
  onUnauthorized,
}: {
  lang: Lang;
  enabled: boolean;
  onUnauthorized: () => void;
}) {
  const [data, setData] = useState<Partial<TelemetryData>>({});
  const [errors, setErrors] = useState<Partial<Record<SourceKey, string>>>({});
  const [loadedAt, setLoadedAt] = useState<Partial<Record<SourceKey, number>>>({});
  const [refreshing, setRefreshing] = useState(false);
  const [connected, setConnected] = useState(false);

  const langRef = useRef(lang);
  langRef.current = lang;
  const onUnauthorizedRef = useRef(onUnauthorized);
  onUnauthorizedRef.current = onUnauthorized;
  // Responses can arrive out of order: only the latest request per source may write
  const latestRequest = useRef<Partial<Record<SourceKey, number>>>({});
  const requestSeq = useRef(0);

  const put = useCallback(<K extends SourceKey>(key: K, value: TelemetryData[K]) => {
    latestRequest.current[key] = ++requestSeq.current;
    setData((prev) => ({ ...prev, [key]: value }));
    setErrors((prev) => ({ ...prev, [key]: undefined }));
    setLoadedAt((prev) => ({ ...prev, [key]: Date.now() }));
  }, []);

  /** Loads each source independently: one failing endpoint never hides the others. */
  const refresh = useCallback(async (keys: readonly SourceKey[] = ALL_SOURCES) => {
    const loadOne = async <K extends SourceKey>(key: K) => {
      const seq = ++requestSeq.current;
      latestRequest.current[key] = seq;
      try {
        const value = await LOADERS[key]();
        if (latestRequest.current[key] !== seq) return;
        setData((prev) => ({
          ...prev,
          [key]: key === 'events' ? mergeEvents(value as SecurityEvent[], prev.events) : value,
        }));
        setErrors((prev) => ({ ...prev, [key]: undefined }));
        setLoadedAt((prev) => ({ ...prev, [key]: Date.now() }));
      } catch (err) {
        if (latestRequest.current[key] !== seq) return;
        setErrors((prev) => ({ ...prev, [key]: describeError(err, langRef.current) }));
      }
    };
    await Promise.all(keys.map((k) => loadOne(k)));
  }, []);

  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    try {
      await refresh();
    } finally {
      setRefreshing(false);
    }
  }, [refresh]);

  const clearEvents = useCallback(() => setData((prev) => ({ ...prev, events: [] })), []);

  useEffect(() => {
    if (enabled) void refreshAll();
  }, [enabled, refreshAll]);

  // Live WebSocket subscription
  useEffect(() => {
    if (!enabled) return;
    let disposed = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | undefined;
    let silenceTimer: number | undefined;
    let flushTimer: number | undefined;
    const stale = new Set<SourceKey>();

    // A burst of events causes one refetch per source per window, not several per event
    const markStale = (keys: readonly SourceKey[]) => {
      keys.forEach((k) => stale.add(k));
      flushTimer ??= window.setTimeout(() => {
        flushTimer = undefined;
        const batch = [...stale];
        stale.clear();
        void refresh(batch);
      }, COALESCE_MS);
    };

    const onMessage = (raw: string) => {
      let msg: { type?: string; data?: unknown };
      try {
        msg = JSON.parse(raw);
      } catch {
        return;
      }
      if (msg.type === 'connected') {
        // Sent only after the server accepted the token
        setConnected(true);
        // Nothing published before this moment is replayed, so load it (first connect included)
        void refreshAll();
      } else if (msg.type === 'security_event' && msg.data) {
        const ev = msg.data as SecurityEvent;
        setData((prev) => ({
          ...prev,
          events: [ev, ...(prev.events ?? []).filter((e) => e.event_id !== ev.event_id)].slice(0, EVENT_LIMIT),
        }));
        markStale(['metrics', 'sessions', ...(SOURCES_BY_EVENT_TYPE[ev.event_type] ?? [])]);
      } else if (msg.type === 'approval_created' || msg.type === 'approval_resolved') {
        markStale(['approvals', 'metrics']);
      } else if (msg.type === 'events_cleared') {
        clearEvents();
        void refreshAll();
      } else if (msg.type === 'policy_updated') {
        void refreshAll();
      }
    };

    const connect = () => {
      const token = getToken() || '';
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const socket = new WebSocket(`${proto}//${window.location.host}/ws/events`);
      ws = socket;

      const lost = () => {
        if (disposed || ws !== socket) return;
        ws = null;
        window.clearTimeout(silenceTimer);
        setConnected(false);
        reconnectTimer = window.setTimeout(connect, RECONNECT_MS);
      };
      const armSilenceTimer = () => {
        window.clearTimeout(silenceTimer);
        silenceTimer = window.setTimeout(() => {
          lost();
          socket.close();
        }, SILENCE_LIMIT_MS);
      };

      // In-band auth: the token is sent as the first frame, never in the URL
      socket.onopen = () => socket.send(JSON.stringify({ type: 'auth', token }));
      socket.onmessage = (ev) => {
        if (disposed || ws !== socket) return;
        armSilenceTimer();
        onMessage(ev.data);
      };
      socket.onclose = (ev) => {
        if (disposed || ws !== socket) return;
        if (ev.code === 4401 && token === (getToken() || '')) {
          setConnected(false);
          onUnauthorizedRef.current();
          return;
        }
        lost();
      };
      armSilenceTimer();
    };

    connect();
    return () => {
      disposed = true;
      window.clearTimeout(reconnectTimer);
      window.clearTimeout(silenceTimer);
      window.clearTimeout(flushTimer);
      ws?.close();
      setConnected(false);
    };
  }, [enabled, refresh, refreshAll, clearEvents]);

  // Brief reconnects are normal; a longer gap means the page no longer reflects the server
  const [disconnected, setDisconnected] = useState(false);
  useEffect(() => {
    if (connected || !enabled) {
      setDisconnected(false);
      return;
    }
    const timer = window.setTimeout(() => setDisconnected(true), DISCONNECT_GRACE_MS);
    return () => window.clearTimeout(timer);
  }, [connected, enabled]);

  const failed = ALL_SOURCES.filter((k) => errors[k]);
  return { data, errors, failed, loadedAt, refreshing, connected, disconnected, refresh, refreshAll, put, clearEvents };
}
