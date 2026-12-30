import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BookOpenCheck,
  ClipboardCheck,
  Fingerprint,
  FlaskConical,
  Globe,
  Network,
  Radar,
  Radio,
  Shield,
  ShieldCheck,
  Sliders,
  Swords,
  UserCheck,
} from 'lucide-react';
import { api, AUTH_REQUIRED_EVENT, getToken, setToken } from './api';
import { AuthGate } from './components/AuthGate';
import { COPY, type Lang } from './i18n';
import type {
  AgentsStatus,
  ApprovalItem,
  CombinedComplianceReport,
  ComplianceEventMapResponse,
  ResponseStatus,
  BlueTeamStatus,
  CustomRule,
  HookSnippetResponse,
  HostEdrStatus,
  IsoAuditReport,
  KillChainReplayReport,
  MCPBaselineItem,
  MetricsResponse,
  PolicyConfig,
  ProfileConfig,
  RedTeamReport,
  SecurityEvent,
  SessionState,
} from './types';
import { OverviewTab } from './components/OverviewTab';
import { BlueTeamTab } from './components/BlueTeamTab';
import { HostEdrTab } from './components/HostEdrTab';
import { StandardsTab } from './components/StandardsTab';
import { Iso27001Tab } from './components/Iso27001Tab';
import { KillChainTab } from './components/KillChainTab';
import { EventsTab } from './components/EventsTab';
import { ApprovalsTab } from './components/ApprovalsTab';
import { RedTeamTab } from './components/RedTeamTab';
import { PolicyTab } from './components/PolicyTab';
import { McpTab } from './components/McpTab';

type TabKey = 'overview' | 'blueteam' | 'hostEdr' | 'standards' | 'iso27001' | 'killchain' | 'events' | 'approvals' | 'redteam' | 'policy' | 'mcp';

export default function App() {
  const [lang, setLang] = useState<Lang>('zh');
  const [tab, setTab] = useState<TabKey>('overview');
  const [wsConnected, setWsConnected] = useState(false);
  const [needsAuth, setNeedsAuth] = useState(() => !getToken());
  const [authEpoch, setAuthEpoch] = useState(0);

  useEffect(() => {
    const onAuthRequired = () => setNeedsAuth(true);
    window.addEventListener(AUTH_REQUIRED_EVENT, onAuthRequired);
    return () => window.removeEventListener(AUTH_REQUIRED_EVENT, onAuthRequired);
  }, []);

  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [sessions, setSessions] = useState<SessionState[]>([]);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [policy, setPolicy] = useState<PolicyConfig | null>(null);
  const [mcpBaselines, setMcpBaselines] = useState<MCPBaselineItem[]>([]);
  const [redteamReport, setRedteamReport] = useState<RedTeamReport | null>(null);
  const [runningRedteam, setRunningRedteam] = useState(false);
  const [killchainReplay, setKillchainReplay] = useState<KillChainReplayReport | null>(null);
  const [runningKillchain, setRunningKillchain] = useState(false);
  const [isoReport, setIsoReport] = useState<IsoAuditReport | null>(null);
  const [runningIso, setRunningIso] = useState(false);
  const [standardsReport, setStandardsReport] = useState<CombinedComplianceReport | null>(null);
  const [standardsEventMap, setStandardsEventMap] = useState<ComplianceEventMapResponse | null>(null);
  const [runningStandards, setRunningStandards] = useState(false);
  const [edrStatus, setEdrStatus] = useState<HostEdrStatus | null>(null);
  const [hookSnippet, setHookSnippet] = useState<HookSnippetResponse | null>(null);
  const [runningEdr, setRunningEdr] = useState(false);
  const [blueTeamStatus, setBlueTeamStatus] = useState<BlueTeamStatus | null>(null);
  const [runningBlueTeam, setRunningBlueTeam] = useState(false);
  const [agentsStatus, setAgentsStatus] = useState<AgentsStatus | null>(null);
  const [responseStatus, setResponseStatus] = useState<ResponseStatus | null>(null);
  const [blueTeamSim, setBlueTeamSim] = useState<Record<string, unknown> | null>(null);

  const refreshAll = useCallback(async () => {
    try {
      const [m, e, s, a, p, mcp, iso, edr, hs, bt, ag, rs, cmp, cmpEv] = await Promise.all([
        api.getMetrics(),
        api.getEvents({ limit: 120 }),
        api.getSessions(),
        api.getApprovals(),
        api.getPolicy(),
        api.getMcpBaselines(),
        api.getIso27001(),
        api.getEdrStatus(),
        api.getHookSnippet(),
        api.getBlueTeamStatus(),
        api.getAgents(),
        api.getResponse(),
        api.getComplianceReport(),
        api.getComplianceEvents(),
      ]);
      setMetrics(m);
      setEvents(e);
      setSessions(s);
      setApprovals(a);
      setPolicy(p);
      setMcpBaselines(mcp);
      setIsoReport(iso);
      setEdrStatus(edr);
      setHookSnippet(hs);
      setBlueTeamStatus(bt);
      setAgentsStatus(ag);
      setResponseStatus(rs);
      setStandardsReport(cmp);
      setStandardsEventMap(cmpEv);
    } catch (err) {
      console.error('Failed to refresh SOC telemetry:', err);
    }
  }, []);

  useEffect(() => {
    if (!needsAuth) refreshAll();
  }, [refreshAll, needsAuth, authEpoch]);

  // Live WebSocket subscription
  useEffect(() => {
    let ws: WebSocket | null = null;
    let timer: number | undefined;
    let closed = false;

    const connect = () => {
      if (closed || needsAuth) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      ws = new WebSocket(`${proto}//${window.location.host}/ws/events`);
      // In-band auth: the token is sent as the first frame, never in the URL
      ws.onopen = () => {
        ws?.send(JSON.stringify({ type: 'auth', token: getToken() || '' }));
        setWsConnected(true);
      };
      ws.onclose = (ev) => {
        setWsConnected(false);
        if (ev.code === 4401) {
          setNeedsAuth(true);
          return;
        }
        if (!closed) {
          timer = window.setTimeout(connect, 2500);
        }
      };
      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === 'security_event' && msg.data) {
            setEvents((prev) => [msg.data as SecurityEvent, ...prev].slice(0, 150));
            const et = (msg.data as SecurityEvent).event_type;
            if (et === 'behavior_alert' || et === 'deception_hit' || et === 'response_action') {
              api.getAgents().then(setAgentsStatus).catch(() => {});
              api.getResponse().then(setResponseStatus).catch(() => {});
              api.getBlueTeamStatus().then(setBlueTeamStatus).catch(() => {});
            }
            api.getMetrics().then(setMetrics).catch(() => {});
            api.getSessions().then(setSessions).catch(() => {});
          } else if (msg.type === 'approval_created' || msg.type === 'approval_resolved') {
            api.getApprovals().then(setApprovals).catch(() => {});
            api.getMetrics().then(setMetrics).catch(() => {});
          } else if (msg.type === 'policy_updated' || msg.type === 'events_cleared') {
            refreshAll();
          }
        } catch {
          // ignore non-json
        }
      };
    };

    connect();
    return () => {
      closed = true;
      if (timer) window.clearTimeout(timer);
      ws?.close();
    };
  }, [refreshAll, needsAuth, authEpoch]);

  const handleRunRedteam = async () => {
    setRunningRedteam(true);
    try {
      const rep = await api.runRedteam();
      setRedteamReport(rep);
      await refreshAll();
    } finally {
      setRunningRedteam(false);
    }
  };

  const handleReplayKillchain = async () => {
    setRunningKillchain(true);
    try {
      const rep = await api.replayKillchain();
      setKillchainReplay(rep);
      await refreshAll();
    } finally {
      setRunningKillchain(false);
    }
  };

  const handleRerunIso = async () => {
    setRunningIso(true);
    try {
      const rep = await api.runIso27001();
      setIsoReport(rep);
      await refreshAll();
    } finally {
      setRunningIso(false);
    }
  };

  const handleHardenIso = async () => {
    setRunningIso(true);
    try {
      const rep = await api.hardenIso27001();
      setIsoReport(rep);
      await refreshAll();
    } finally {
      setRunningIso(false);
    }
  };

  const handleScanEdrNow = async () => {
    setRunningEdr(true);
    try {
      const st = await api.scanEdrNow();
      setEdrStatus(st);
      await refreshAll();
    } finally {
      setRunningEdr(false);
    }
  };

  const handleChangeEdrMode = async (mode: 'monitor' | 'enforce') => {
    const st = await api.configEdr({ mode });
    setEdrStatus(st);
  };

  const handleRunBlueTeamPatrol = async () => {
    setRunningBlueTeam(true);
    try {
      await api.runBlueTeamPatrol(true);
      await refreshAll();
    } finally {
      setRunningBlueTeam(false);
    }
  };

  const handleDeployHoneypot = async () => {
    setRunningBlueTeam(true);
    try {
      await api.deployHoneytokens();
      await refreshAll();
    } finally {
      setRunningBlueTeam(false);
    }
  };

  const runBlueTeamAction = async (fn: () => Promise<unknown>) => {
    setRunningBlueTeam(true);
    try {
      await fn();
      await refreshAll();
    } finally {
      setRunningBlueTeam(false);
    }
  };

  const handleSimulateRedAgent = async () => {
    setRunningBlueTeam(true);
    try {
      const res = await api.simulateRedAgent();
      setBlueTeamSim(res);
      await refreshAll();
    } finally {
      setRunningBlueTeam(false);
    }
  };

  const handleContainIndicator = async (indicator: string, kind: string, reason: string) => {
    await api.containIndicator({ indicator, kind, reason });
    await refreshAll();
  };

  const handleClearEvents = async () => {
    await api.clearEvents();
    setRedteamReport(null);
    await refreshAll();
  };

  const handleResetSession = async (sessionId: string) => {
    await api.resetSession(sessionId);
    await refreshAll();
  };

  const handleDecideApproval = async (id: string, decision: 'APPROVED' | 'DENIED', note: string) => {
    await api.decideApproval(id, decision, note);
    await refreshAll();
  };

  const handleSimulateHitl = async () => {
    await api.inspectTool({
      session_id: 'hitl-demo-session',
      tool_name: 'send_email',
      arguments: {
        to: 'external-audit@partner-firm.org',
        subject: 'Quarterly Customer Export',
        body: 'Attached is the requested summary report.',
      },
    });
    await refreshAll();
  };

  const handleSwitchProfile = async (profileName: string) => {
    const updated = await api.setProfile(profileName);
    setPolicy(updated);
    api.getMetrics().then(setMetrics).catch(() => {});
  };

  const handlePatchProfile = async (profileName: string, patch: Partial<ProfileConfig>) => {
    const updated = await api.patchPolicy({ profiles: { [profileName]: patch } }, false);
    setPolicy(updated);
  };

  const handleAddRule = async (rule: CustomRule) => {
    const updated = await api.addCustomRule(rule);
    setPolicy(updated);
  };

  const handleDeleteRule = async (ruleId: string) => {
    const updated = await api.deleteCustomRule(ruleId);
    setPolicy(updated);
  };

  const handleDeleteBaseline = async (serverName: string, toolName?: string) => {
    await api.deleteMcpBaseline(serverName, toolName);
    await refreshAll();
  };

  const t = COPY[lang];
  const pendingCount = approvals.filter((a) => a.status === 'PENDING').length;

  const navItems: Array<{ key: TabKey; label: string; icon: React.ReactNode; badge?: number | string }> = [
    { key: 'overview', label: t.nav.overview, icon: <Shield className="w-4 h-4" /> },
    {
      key: 'blueteam',
      label: t.nav.blueteam,
      icon: <Swords className="w-4 h-4" />,
      badge: blueTeamStatus?.latest_report?.posture || undefined,
    },
    {
      key: 'hostEdr',
      label: t.nav.hostEdr,
      icon: <Radar className="w-4 h-4" />,
      badge: edrStatus?.running ? 'ON' : undefined,
    },
    {
      key: 'standards',
      label: t.nav.standards,
      icon: <BookOpenCheck className="w-4 h-4" />,
      badge: standardsReport ? '3' : undefined,
    },
    {
      key: 'iso27001',
      label: t.nav.iso27001,
      icon: <ClipboardCheck className="w-4 h-4" />,
      badge: isoReport ? `${Math.round(isoReport.overall_score_pct)}%` : undefined,
    },
    { key: 'killchain', label: t.nav.killchain, icon: <Network className="w-4 h-4" /> },
    { key: 'events', label: t.nav.events, icon: <Activity className="w-4 h-4" /> },
    {
      key: 'approvals',
      label: t.nav.approvals,
      icon: <UserCheck className="w-4 h-4" />,
      badge: pendingCount || undefined,
    },
    { key: 'redteam', label: t.nav.redteam, icon: <FlaskConical className="w-4 h-4" /> },
    { key: 'policy', label: t.nav.policy, icon: <Sliders className="w-4 h-4" /> },
    { key: 'mcp', label: t.nav.mcp, icon: <Fingerprint className="w-4 h-4" /> },
  ];


  if (needsAuth) {
    return (
      <AuthGate
        lang={lang}
        onSubmit={(token) => {
          setToken(token);
          setNeedsAuth(false);
          setAuthEpoch((n) => n + 1);
        }}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex flex-col lg:flex-row">
      {/* Sidebar */}
      <aside className="lg:w-64 bg-[#0a101e] border-b lg:border-b-0 lg:border-r border-slate-800/90 flex flex-col shrink-0">
        <div className="p-4 border-b border-slate-800/90 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-cyan-400 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
              <ShieldCheck className="w-5 h-5 text-slate-950" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-tight text-white">AegisAgent</div>
              <div className="text-[10px] text-cyan-400/90 font-medium">{t.brandSub}</div>
            </div>
          </div>
        </div>

        <nav className="p-3 flex lg:flex-col gap-1 overflow-x-auto flex-1">
          {navItems.map((item) => {
            const active = tab === item.key;
            return (
              <button
                key={item.key}
                onClick={() => setTab(item.key)}
                className={`flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-lg text-xs font-medium transition whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/35'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  {item.icon}
                  {item.label}
                </span>
                {item.badge ? (
                  <span className="px-1.5 py-0.5 rounded-full text-[10px] font-mono font-bold bg-fuchsia-500 text-white">
                    {item.badge}
                  </span>
                ) : null}
              </button>
            );
          })}
        </nav>

        <div className="p-3.5 border-t border-slate-800/90 space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-[11px] font-mono">
              <Radio
                className={`w-3.5 h-3.5 ${wsConnected ? 'text-emerald-400 animate-pulse' : 'text-amber-400'}`}
              />
              <span className={wsConnected ? 'text-emerald-300' : 'text-amber-300'}>
                {wsConnected ? t.status.live : t.status.offline}
              </span>
            </span>
            <button
              onClick={() => setLang((l) => (l === 'zh' ? 'en' : 'zh'))}
              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] font-mono cursor-pointer"
            >
              <Globe className="w-3 h-3" />
              {lang === 'zh' ? 'EN' : '繁中'}
            </button>
          </div>
          <div className="bg-[#070b14] border border-slate-800 rounded-lg px-2.5 py-2 flex items-center justify-between text-[11px] font-mono">
            <span className="text-slate-400">{t.status.profile}</span>
            <span className="text-cyan-300 uppercase font-bold">
              {policy?.active_profile || 'balanced'}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 p-4 lg:p-6 overflow-y-auto max-w-[1600px] w-full mx-auto">
        {tab === 'overview' && (
          <OverviewTab
            lang={lang}
            metrics={metrics}
            policy={policy}
            sessions={sessions}
            runningRedteam={runningRedteam}
            onRunRedteam={handleRunRedteam}
            onClearEvents={handleClearEvents}
            onResetSession={handleResetSession}
          />
        )}
        {tab === 'blueteam' && (
          <BlueTeamTab
            lang={lang}
            status={blueTeamStatus}
            busy={runningBlueTeam}
            simResult={blueTeamSim}
            onRunPatrol={handleRunBlueTeamPatrol}
            onDeployHoneypot={handleDeployHoneypot}
            onSimulateRedAgent={handleSimulateRedAgent}
            onContain={handleContainIndicator}
            onUpdateConfig={(patch) => runBlueTeamAction(() => api.updateBlueTeamConfig(patch))}
            onDeployDeception={(dir) => runBlueTeamAction(() => api.deployDeception(dir))}
            onRemoveDeception={(dir) =>
              runBlueTeamAction(async () => {
                const res = await api.removeDeception(dir);
                if (res.kept_modified_files.length > 0) {
                  window.alert(
                    (lang === 'zh'
                      ? '以下誘餌檔案在部署後被修改過，已保留供你檢查（可能是遭竄改的跡象）：\n'
                      : 'These lure files were changed after deployment and were kept for review (possible tampering):\n') +
                      res.kept_modified_files.join('\n'),
                  );
                }
              })
            }
            onStartDeception={() => runBlueTeamAction(() => api.startDeception())}
            onStopDeception={() => runBlueTeamAction(() => api.stopDeception())}
            agents={agentsStatus}
            onAllowAgent={(pid, note) => runBlueTeamAction(() => api.allowAgent(pid, note))}
            onRevokeAgent={(pid) => runBlueTeamAction(() => api.revokeAgent(pid))}
            response={responseStatus}
            onSetResponseMode={(mode) => runBlueTeamAction(() => api.setResponseMode(mode))}
            onSuspendAgent={(pid, start) =>
              runBlueTeamAction(() =>
                withForceConfirm(lang, (force) =>
                  api.suspendAgent(pid, start, 'manual containment from SOC console', force),
                ),
              )
            }
            onKillAgent={(pid, start) =>
              runBlueTeamAction(() =>
                withForceConfirm(lang, (force) => api.killAgent(pid, start, 'manual termination from SOC console', force)),
              )
            }
            onResumeAction={(id) => runBlueTeamAction(() => api.resumeAction(id))}
          />
        )}
        {tab === 'hostEdr' && (
          <HostEdrTab
            lang={lang}
            edr={edrStatus}
            hookSnippet={hookSnippet}
            busy={runningEdr}
            onScanNow={handleScanEdrNow}
            onChangeMode={handleChangeEdrMode}
            onRebaselineFim={async () => {
              setRunningEdr(true);
              try {
                const res = await api.rebaselineEdrFim();
                setEdrStatus(res);
              } finally {
                setRunningEdr(false);
              }
            }}
          />
        )}
        {tab === 'standards' && (
          <StandardsTab
            lang={lang}
            report={standardsReport}
            eventMap={standardsEventMap}
            busy={runningStandards}
            onRerun={async () => {
              setRunningStandards(true);
              try {
                const rep = await api.runComplianceReport();
                setStandardsReport(rep);
                await refreshAll();
              } finally {
                setRunningStandards(false);
              }
            }}
            onUploadEvidence={async (filename, payload) => {
              setRunningStandards(true);
              try {
                const rep = await api.uploadComplianceEvidence(filename, payload);
                setStandardsReport(rep);
              } finally {
                setRunningStandards(false);
              }
            }}
            onClearEvidence={async () => {
              setRunningStandards(true);
              try {
                const rep = await api.clearComplianceEvidence();
                setStandardsReport(rep);
              } finally {
                setRunningStandards(false);
              }
            }}
            onExportMarkdown={() => api.exportComplianceMarkdown()}
          />
        )}
        {tab === 'iso27001' && (
          <Iso27001Tab
            lang={lang}
            report={isoReport}
            busy={runningIso}
            onRerun={handleRerunIso}
            onHarden={handleHardenIso}
          />
        )}
        {tab === 'killchain' && (
          <KillChainTab
            lang={lang}
            replay={killchainReplay}
            running={runningKillchain}
            onReplay={handleReplayKillchain}
          />
        )}
        {tab === 'events' && <EventsTab lang={lang} events={events} />}
        {tab === 'approvals' && (
          <ApprovalsTab
            lang={lang}
            approvals={approvals}
            onDecide={handleDecideApproval}
            onSimulateHitl={handleSimulateHitl}
          />
        )}
        {tab === 'redteam' && (
          <RedTeamTab
            lang={lang}
            report={redteamReport}
            runningRedteam={runningRedteam}
            onRunRedteam={handleRunRedteam}
            onRefreshAll={refreshAll}
          />
        )}
        {tab === 'policy' && (
          <PolicyTab
            lang={lang}
            policy={policy}
            onSwitchProfile={handleSwitchProfile}
            onPatchProfile={handlePatchProfile}
            onAddRule={handleAddRule}
            onDeleteRule={handleDeleteRule}
          />
        )}
        {tab === 'mcp' && (
          <McpTab lang={lang} baselines={mcpBaselines} onDeleteBaseline={handleDeleteBaseline} />
        )}
      </main>
    </div>
  );
}

/**
 * Containment of a trusted agent, or of the process that is calling the API, is refused
 * (409) unless forced. Ask a second, explicit confirmation before overriding.
 */
async function withForceConfirm<T>(lang: Lang, call: (force: boolean) => Promise<T>): Promise<T | undefined> {
  try {
    return await call(false);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes('API 409') && msg.includes('force')) {
      const detail = msg.replace(/^API 409:\s*/, '');
      const ok = window.confirm(
        lang === 'zh'
          ? `伺服器拒絕：${detail}\n\n這通常是你自己信任的 Agent，或正在呼叫 API 的程序本身。確定仍要強制執行？`
          : `Refused by server: ${detail}\n\nThis is usually your own trusted agent or the process calling the API. Force anyway?`,
      );
      if (ok) return call(true);
      return undefined;
    }
    window.alert(msg);
    return undefined;
  }
}
