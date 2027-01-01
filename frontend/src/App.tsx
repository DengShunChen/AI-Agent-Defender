import React, { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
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
import { api, ApiError, AUTH_REQUIRED_EVENT, captureTokenFromHash, getToken, setToken } from './api';
import { askConfirm, pushNotice, runAction } from './feedback';
import { COPY, initialLang, saveLang, type Lang } from './i18n';
import { useTelemetry, type SourceKey } from './telemetry';
import type { CustomRule, KillChainReplayReport, ProfileConfig, RedTeamReport } from './types';
import { AuthGate } from './components/AuthGate';
import { DialogHost } from './components/DialogHost';
import { NoticeList } from './components/NoticeList';
import { SourceNotLoaded, StaleDataBanner } from './components/SourceStatus';
import { TabBoundary } from './components/TabBoundary';

const OverviewTab = lazy(() => import('./components/OverviewTab').then((m) => ({ default: m.OverviewTab })));
const BlueTeamTab = lazy(() => import('./components/BlueTeamTab').then((m) => ({ default: m.BlueTeamTab })));
const HostEdrTab = lazy(() => import('./components/HostEdrTab').then((m) => ({ default: m.HostEdrTab })));
const StandardsTab = lazy(() => import('./components/StandardsTab').then((m) => ({ default: m.StandardsTab })));
const Iso27001Tab = lazy(() => import('./components/Iso27001Tab').then((m) => ({ default: m.Iso27001Tab })));
const KillChainTab = lazy(() => import('./components/KillChainTab').then((m) => ({ default: m.KillChainTab })));
const EventsTab = lazy(() => import('./components/EventsTab').then((m) => ({ default: m.EventsTab })));
const ApprovalsTab = lazy(() => import('./components/ApprovalsTab').then((m) => ({ default: m.ApprovalsTab })));
const RedTeamTab = lazy(() => import('./components/RedTeamTab').then((m) => ({ default: m.RedTeamTab })));
const PolicyTab = lazy(() => import('./components/PolicyTab').then((m) => ({ default: m.PolicyTab })));
const McpTab = lazy(() => import('./components/McpTab').then((m) => ({ default: m.McpTab })));

const TAB_KEYS = [
  'overview', 'blueteam', 'hostEdr', 'standards', 'iso27001', 'killchain', 'events', 'approvals', 'redteam', 'policy', 'mcp',
] as const;
type TabKey = (typeof TAB_KEYS)[number];

/** A tab whose main source never loaded shows that, instead of an empty list that reads as "all clear". */
const PRIMARY_SOURCE: Partial<Record<TabKey, SourceKey>> = {
  blueteam: 'blueTeam',
  hostEdr: 'edr',
  standards: 'standards',
  iso27001: 'iso',
  events: 'events',
  approvals: 'approvals',
  policy: 'policy',
  mcp: 'mcpBaselines',
};

const tabFromHash = (): TabKey =>
  TAB_KEYS.find((k) => k === window.location.hash.slice(1)) ?? 'overview';

export default function App() {
  const [lang, setLang] = useState<Lang>(initialLang);
  const [tab, setTab] = useState<TabKey>(tabFromHash);
  const [needsAuth, setNeedsAuth] = useState(() => !getToken());
  const [authRejected, setAuthRejected] = useState(false);
  const mainRef = useRef<HTMLElement>(null);
  const navRef = useRef<HTMLElement>(null);
  const zh = lang === 'zh';

  const requireAuth = useCallback(() => {
    setAuthRejected(Boolean(getToken()));
    setNeedsAuth(true);
  }, []);

  const signIn = useCallback(() => {
    setAuthRejected(false);
    setNeedsAuth(false);
  }, []);

  useEffect(() => {
    window.addEventListener(AUTH_REQUIRED_EVENT, requireAuth);
    return () => window.removeEventListener(AUTH_REQUIRED_EVENT, requireAuth);
  }, [requireAuth]);

  useEffect(() => {
    const onHashChange = () => {
      if (captureTokenFromHash()) signIn();
      setTab(tabFromHash());
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, [signIn]);

  useEffect(() => {
    saveLang(lang);
    document.documentElement.lang = zh ? 'zh-Hant' : 'en';
  }, [lang, zh]);

  const telemetry = useTelemetry({ lang, enabled: !needsAuth, onUnauthorized: requireAuth });
  const { data, refresh, refreshAll, put, connected } = telemetry;
  const { metrics, policy, approvals, iso, edr, blueTeam, standards } = data;

  const [redteamReport, setRedteamReport] = useState<RedTeamReport | null>(null);
  const [runningRedteam, setRunningRedteam] = useState(false);
  const [killchainReplay, setKillchainReplay] = useState<KillChainReplayReport | null>(null);
  const [runningKillchain, setRunningKillchain] = useState(false);
  const [runningIso, setRunningIso] = useState(false);
  const [runningStandards, setRunningStandards] = useState(false);
  const [runningEdr, setRunningEdr] = useState(false);
  const [runningBlueTeam, setRunningBlueTeam] = useState(false);
  const [blueTeamSim, setBlueTeamSim] = useState<Record<string, unknown> | null>(null);

  const withBusy = async <T,>(setBusy: (b: boolean) => void, fn: () => Promise<T>): Promise<T> => {
    setBusy(true);
    try {
      return await fn();
    } finally {
      setBusy(false);
    }
  };
  const act = (label: string, fn: () => Promise<unknown>) => runAction(lang, label, fn);

  const handleRunRedteam = () =>
    withBusy(setRunningRedteam, () =>
      act(zh ? '執行紅隊演練' : 'Run red-team suite', async () => {
        setRedteamReport(await api.runRedteam());
        await refreshAll();
      }),
    );

  const handleReplayKillchain = () =>
    withBusy(setRunningKillchain, () =>
      act(zh ? '重播攻擊鏈' : 'Replay kill chain', async () => {
        setKillchainReplay(await api.replayKillchain());
        await refreshAll();
      }),
    );

  const handleRerunIso = () =>
    withBusy(setRunningIso, () =>
      act(zh ? '重新稽核' : 'Re-run audit', async () => {
        put('iso', await api.runIso27001());
        await refreshAll();
      }),
    );

  const handleHardenIso = async () => {
    const ok = await askConfirm({
      title: zh ? '執行一鍵安全強化？' : 'Run auto-harden?',
      body: zh
        ? '會自動修正可修復的稽核項目，可能變更這台主機上的檔案權限與防禦設定。'
        : 'Fixes the auto-fixable audit items. This can change file permissions and defense settings on this host.',
      confirmLabel: zh ? '執行強化' : 'Harden',
    });
    if (!ok) return;
    await withBusy(setRunningIso, () =>
      act(zh ? '一鍵安全強化' : 'Auto-harden', async () => {
        put('iso', await api.hardenIso27001());
        await refreshAll();
      }),
    );
  };

  const handleScanEdrNow = () =>
    withBusy(setRunningEdr, () =>
      act(zh ? '掃描主機' : 'Scan host', async () => {
        put('edr', await api.scanEdrNow());
        await refreshAll();
      }),
    );

  const handleChangeEdrMode = async (mode: 'monitor' | 'enforce') => {
    if (mode === edr?.mode) return;
    if (mode === 'enforce') {
      const ok = await askConfirm({
        title: zh ? '切換為 ENFORCE 模式？' : 'Switch to ENFORCE mode?',
        body: zh
          ? 'Host EDR 會對判定為惡意的程序直接送出 SIGTERM。誤判時，正常程序也會被終止。'
          : 'Host EDR will send SIGTERM to processes it judges malicious. A false positive terminates a legitimate process.',
        confirmLabel: zh ? '啟用 ENFORCE' : 'Enable ENFORCE',
        danger: true,
      });
      if (!ok) return;
    }
    await withBusy(setRunningEdr, () =>
      act(zh ? '切換 EDR 模式' : 'Change EDR mode', async () => put('edr', await api.configEdr({ mode }))),
    );
  };

  const handleRebaselineFim = async () => {
    const ok = await askConfirm({
      title: zh ? '重置 FIM 基線？' : 'Re-baseline FIM?',
      body: zh
        ? '目前的檔案內容會被當成新的可信狀態。如果檔案已遭竄改，竄改後的內容也會被視為正常，請先確認沒有未處理的異動。'
        : 'The current file contents become the trusted state. If a file was tampered with, the tampered version will be treated as normal, so review open changes first.',
      confirmLabel: zh ? '重置基線' : 'Re-baseline',
      danger: true,
    });
    if (!ok) return;
    await withBusy(setRunningEdr, () =>
      act(zh ? '重置 FIM 基線' : 'Re-baseline FIM', async () => put('edr', await api.rebaselineEdrFim())),
    );
  };

  const runBlueTeamAction = (label: string, fn: () => Promise<unknown>) =>
    withBusy(setRunningBlueTeam, () =>
      act(label, async () => {
        await fn();
        await refreshAll();
      }),
    );

  const handleUpdateBlueTeam = async (patch: { enabled?: boolean; auto_contain?: boolean; interval_seconds?: number }) => {
    if (patch.enabled === false || patch.auto_contain === false) {
      const ok = await askConfirm({
        title:
          patch.enabled === false
            ? zh ? '停用定時巡查？' : 'Turn off scheduled patrol?'
            : zh ? '停用自動圍堵？' : 'Turn off auto-containment?',
        body: zh ? '停用後，這部分的防護會一直關閉，直到你重新開啟。' : 'This protection stays off until you turn it back on.',
        confirmLabel: zh ? '停用' : 'Turn off',
        danger: true,
      });
      if (!ok) return;
    }
    await runBlueTeamAction(zh ? '更新巡查設定' : 'Update patrol settings', () => api.updateBlueTeamConfig(patch));
  };

  const handleContainIndicator = (indicator: string, kind: string, reason: string) =>
    runBlueTeamAction(zh ? `圍堵 ${kind} ${indicator}` : `Contain ${kind} ${indicator}`, async () => {
      const rec = await api.containIndicator({ indicator, kind, reason });
      // The server may skip an indicator (such as a loopback address), so show what it actually did
      pushNotice({
        kind: 'info',
        title: zh ? `圍堵結果：${rec.indicator}` : `Containment result: ${rec.indicator}`,
        detail: rec.actions.join('\n'),
      });
    });

  const handleRemoveDeception = (dir?: string) =>
    runBlueTeamAction(zh ? '移除誘餌' : 'Remove lures', async () => {
      const res = await api.removeDeception(dir);
      if (res.kept_modified_files.length > 0) {
        pushNotice({
          kind: 'warn',
          title: zh
            ? '以下誘餌檔案在部署後被修改過，已保留供你檢查（可能是遭竄改的跡象）'
            : 'These lure files were changed after deployment and were kept for review (possible tampering)',
          detail: res.kept_modified_files.join('\n'),
        });
      }
    });

  const handleClearEvents = async () => {
    const ok = await askConfirm({
      title: zh ? '清除所有事件、會話與審核紀錄？' : 'Clear all events, sessions and approvals?',
      body: zh
        ? [
            '除了安全事件，也會刪除：',
            '• 所有會話：污點標籤與累積風險會消失，這些 Agent 之後會被當成乾淨的會話處理。',
            '• 所有審核紀錄：待審核的請求無法再核准，已核准但尚未使用的也會失效。',
            '',
            '伺服器只會封存安全事件；會話與審核紀錄不會封存，刪除後無法復原。',
            '清除前會先檢查紀錄完整性，未通過時會拒絕，且不會刪除任何資料。',
          ].join('\n')
        : [
            'Besides security events, this also deletes:',
            '• All sessions: taint labels and cumulative risk are lost, so these agents are treated as clean from now on.',
            '• All approval records: pending requests can no longer be approved, and unused approvals stop working.',
            '',
            'The server archives security events only. Sessions and approvals are not archived and cannot be recovered.',
            'Log integrity is checked first. If the check fails, the server refuses and deletes nothing.',
          ].join('\n'),
      confirmLabel: zh ? '全部清除' : 'Clear everything',
      danger: true,
    });
    if (!ok) return;
    await act(zh ? '清除紀錄' : 'Clear logs', async () => {
      await api.clearEvents();
      setRedteamReport(null);
      telemetry.clearEvents();
      await refreshAll();
    });
  };

  const handleResetSession = async (sessionId: string) => {
    const ok = await askConfirm({
      title: zh ? '重置這個會話？' : 'Reset this session?',
      body: zh
        ? '污點標籤與累積風險會被清除，之後這個 Agent 會被當成乾淨的會話處理。'
        : 'Taint labels and cumulative risk are removed, so this agent is treated as clean from now on.',
      detail: sessionId,
      confirmLabel: zh ? '重置' : 'Reset',
      danger: true,
    });
    if (!ok) return;
    await act(zh ? '重置會話' : 'Reset session', async () => {
      await api.resetSession(sessionId);
      await refreshAll();
    });
  };

  const handleDecideApproval = (id: string, decision: 'APPROVED' | 'DENIED', note: string) =>
    act(decision === 'APPROVED' ? (zh ? '核准請求' : 'Approve request') : zh ? '拒絕請求' : 'Deny request', async () => {
      try {
        await api.decideApproval(id, decision, note);
      } finally {
        // On failure too: someone else may have decided it already
        await refresh(['approvals', 'metrics', 'events']);
      }
    });

  const handleSimulateHitl = () =>
    act(zh ? '模擬審核請求' : 'Simulate approval request', async () => {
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
    });

  const handleSwitchProfile = async (profileName: string) => {
    if (profileName === policy?.active_profile) return;
    const ok = await askConfirm({
      title: zh ? `切換防禦等級為 ${profileName.toUpperCase()}？` : `Switch profile to ${profileName.toUpperCase()}?`,
      body: zh
        ? '攔截門檻與啟用的防禦層會立即改變，影響所有受保護的 Agent。'
        : 'Blocking thresholds and enabled layers change immediately for every protected agent.',
      confirmLabel: zh ? '切換' : 'Switch',
    });
    if (!ok) return;
    await act(zh ? '切換防禦等級' : 'Switch profile', async () => {
      put('policy', await api.setProfile(profileName));
      await refresh(['metrics']);
    });
  };

  const handlePatchProfile = async (profileName: string, patch: Partial<ProfileConfig>, label: string) => {
    if (Object.values(patch).includes(false)) {
      const ok = await askConfirm({
        title: zh ? '停用這個防禦層？' : 'Turn off this defense layer?',
        body: zh
          ? `「${label}」會立即停止作用，直到你重新開啟。`
          : `"${label}" stops working immediately, until you turn it back on.`,
        confirmLabel: zh ? '停用' : 'Turn off',
        danger: true,
      });
      if (!ok) return;
    }
    await act(zh ? '更新防禦層' : 'Update defense layer', async () =>
      put('policy', await api.patchPolicy({ profiles: { [profileName]: patch } }, false)),
    );
  };

  const handleAddRule = (rule: CustomRule) =>
    act(zh ? '新增規則' : 'Add rule', async () => put('policy', await api.addCustomRule(rule)));

  const handleDeleteRule = async (rule: CustomRule) => {
    const ok = await askConfirm({
      title: zh ? `刪除規則 ${rule.id}？` : `Delete rule ${rule.id}?`,
      body: rule.name,
      detail: rule.pattern,
      confirmLabel: zh ? '刪除' : 'Delete',
      danger: true,
    });
    if (!ok) return;
    await act(zh ? '刪除規則' : 'Delete rule', async () => put('policy', await api.deleteCustomRule(rule.id)));
  };

  const handleDeleteBaseline = async (serverName: string, toolName?: string) => {
    const ok = await askConfirm({
      title: zh ? '撤銷這個 MCP 基線？' : 'Revoke this MCP baseline?',
      body: zh
        ? '撤銷後，下次看到的工具定義會被當成新工具，無法再比對是否遭到竄改。'
        : 'The next definition seen is treated as a new tool, so a change made in between can no longer be detected.',
      detail: `${serverName}${toolName ? ` / ${toolName}` : ''}`,
      confirmLabel: zh ? '撤銷' : 'Revoke',
      danger: true,
    });
    if (!ok) return;
    await act(zh ? '撤銷 MCP 基線' : 'Revoke MCP baseline', async () => {
      await api.deleteMcpBaseline(serverName, toolName);
      await refreshAll();
    });
  };

  const t = COPY[lang];
  const pendingCount = approvals?.filter((a) => a.status === 'PENDING').length ?? 0;
  const primary = PRIMARY_SOURCE[tab];
  const tabReady = !primary || data[primary] !== undefined;

  const navItems: Array<{ key: TabKey; label: string; icon: React.ReactNode; badge?: number | string }> = [
    { key: 'overview', label: t.nav.overview, icon: <Shield className="w-4 h-4" /> },
    {
      key: 'blueteam',
      label: t.nav.blueteam,
      icon: <Swords className="w-4 h-4" />,
      badge: blueTeam?.latest_report?.posture || undefined,
    },
    {
      key: 'hostEdr',
      label: t.nav.hostEdr,
      icon: <Radar className="w-4 h-4" />,
      badge: edr?.running ? 'ON' : undefined,
    },
    {
      key: 'standards',
      label: t.nav.standards,
      icon: <BookOpenCheck className="w-4 h-4" />,
      badge: standards?.standards.length || undefined,
    },
    {
      key: 'iso27001',
      label: t.nav.iso27001,
      icon: <ClipboardCheck className="w-4 h-4" />,
      badge: iso ? `${Math.round(iso.overall_score_pct)}%` : undefined,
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

  const tabLabel = t.nav[tab];
  useEffect(() => {
    document.title = `${pendingCount ? `(${pendingCount}) ` : ''}${tabLabel} | AegisAgent SOC`;
  }, [pendingCount, tabLabel]);

  // Start each page at the top, with its item visible in the horizontally scrolling mobile nav
  useEffect(() => {
    navRef.current?.querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    window.scrollTo(0, 0);
  }, [tab, needsAuth]);

  const renderTab = () => {
    switch (tab) {
      case 'overview':
        return (
          <OverviewTab
            lang={lang}
            metrics={metrics ?? null}
            policy={policy ?? null}
            sessions={data.sessions ?? null}
            runningRedteam={runningRedteam}
            onRunRedteam={handleRunRedteam}
            onClearEvents={handleClearEvents}
            onResetSession={handleResetSession}
          />
        );
      case 'blueteam':
        return (
          <BlueTeamTab
            lang={lang}
            status={blueTeam ?? null}
            busy={runningBlueTeam}
            simResult={blueTeamSim}
            onRunPatrol={() => runBlueTeamAction(zh ? '主動巡查' : 'Run patrol', () => api.runBlueTeamPatrol(true))}
            onDeployHoneypot={() => runBlueTeamAction(zh ? '部署 AI 誘餌' : 'Deploy AI lures', () => api.deployHoneytokens())}
            onSimulateRedAgent={() =>
              runBlueTeamAction(zh ? '模擬紅隊入侵' : 'Simulate red agent', async () =>
                setBlueTeamSim(await api.simulateRedAgent()),
              )
            }
            onContain={handleContainIndicator}
            onUpdateConfig={handleUpdateBlueTeam}
            onDeployDeception={(dir) => runBlueTeamAction(zh ? '部署誘餌' : 'Deploy lures', () => api.deployDeception(dir))}
            onRemoveDeception={handleRemoveDeception}
            onStartDeception={() => runBlueTeamAction(zh ? '啟動誘餌服務' : 'Start decoys', () => api.startDeception())}
            onStopDeception={() => runBlueTeamAction(zh ? '停止誘餌服務' : 'Stop decoys', () => api.stopDeception())}
            agents={data.agents ?? null}
            onAllowAgent={(pid, note) => runBlueTeamAction(zh ? '信任 Agent' : 'Allowlist agent', () => api.allowAgent(pid, note))}
            onRevokeAgent={(pid) => runBlueTeamAction(zh ? '取消信任' : 'Revoke trust', () => api.revokeAgent(pid))}
            response={data.response ?? null}
            onSetResponseMode={(mode) =>
              runBlueTeamAction(zh ? '切換處置模式' : 'Change response mode', () => api.setResponseMode(mode))
            }
            onSuspendAgent={(pid, start) =>
              runBlueTeamAction(zh ? `暫停 pid ${pid}` : `Suspend pid ${pid}`, () =>
                withForceConfirm(lang, (force) =>
                  api.suspendAgent(pid, start, 'manual containment from SOC console', force),
                ),
              )
            }
            onKillAgent={(pid, start) =>
              runBlueTeamAction(zh ? `終止 pid ${pid}` : `Kill pid ${pid}`, () =>
                withForceConfirm(lang, (force) => api.killAgent(pid, start, 'manual termination from SOC console', force)),
              )
            }
            onResumeAction={(id) => runBlueTeamAction(zh ? '恢復行程' : 'Resume process', () => api.resumeAction(id))}
          />
        );
      case 'hostEdr':
        return (
          <HostEdrTab
            lang={lang}
            edr={edr ?? null}
            hookSnippet={data.hookSnippet ?? null}
            busy={runningEdr}
            onScanNow={handleScanEdrNow}
            onChangeMode={handleChangeEdrMode}
            onRebaselineFim={handleRebaselineFim}
          />
        );
      case 'standards':
        return (
          <StandardsTab
            lang={lang}
            report={standards ?? null}
            eventMap={data.standardsEvents ?? null}
            busy={runningStandards}
            onRerun={() =>
              withBusy(setRunningStandards, () =>
                act(zh ? '重新檢查組態' : 'Re-check posture', async () => {
                  put('standards', await api.runComplianceReport());
                  await refreshAll();
                }),
              )
            }
            // These two reject on failure: the tab shows the error next to its upload controls
            onUploadEvidence={(filename, payload) =>
              withBusy(setRunningStandards, async () =>
                put('standards', await api.uploadComplianceEvidence(filename, payload)),
              )
            }
            onClearEvidence={async () => {
              const ok = await askConfirm({
                title: zh ? '清除已匯入的證據？' : 'Clear imported evidence?',
                body: zh ? '依證據判定的項目會回到未驗證狀態。' : 'Items judged from this evidence go back to untested.',
                confirmLabel: zh ? '清除證據' : 'Clear evidence',
                danger: true,
              });
              if (!ok) return;
              await withBusy(setRunningStandards, async () => put('standards', await api.clearComplianceEvidence()));
            }}
            onExportMarkdown={() => api.exportComplianceMarkdown()}
          />
        );
      case 'iso27001':
        return (
          <Iso27001Tab lang={lang} report={iso ?? null} busy={runningIso} onRerun={handleRerunIso} onHarden={handleHardenIso} />
        );
      case 'killchain':
        return (
          <KillChainTab lang={lang} replay={killchainReplay} running={runningKillchain} onReplay={handleReplayKillchain} />
        );
      case 'events':
        return <EventsTab lang={lang} events={data.events ?? []} />;
      case 'approvals':
        return (
          <ApprovalsTab
            lang={lang}
            approvals={approvals ?? []}
            onDecide={handleDecideApproval}
            onSimulateHitl={handleSimulateHitl}
          />
        );
      case 'redteam':
        return (
          <RedTeamTab
            lang={lang}
            report={redteamReport}
            runningRedteam={runningRedteam}
            onRunRedteam={handleRunRedteam}
            onRefreshAll={refreshAll}
          />
        );
      case 'policy':
        return (
          <PolicyTab
            lang={lang}
            policy={policy ?? null}
            onSwitchProfile={handleSwitchProfile}
            onPatchProfile={handlePatchProfile}
            onAddRule={handleAddRule}
            onDeleteRule={handleDeleteRule}
          />
        );
      case 'mcp':
        return <McpTab lang={lang} baselines={data.mcpBaselines ?? []} onDeleteBaseline={handleDeleteBaseline} />;
    }
  };

  const toggleLang = () => setLang((l) => (l === 'zh' ? 'en' : 'zh'));

  if (needsAuth) {
    return (
      <AuthGate
        lang={lang}
        rejected={authRejected}
        onToggleLang={toggleLang}
        onSubmit={(token) => {
          setToken(token);
          signIn();
        }}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex flex-col lg:flex-row">
      <button
        onClick={() => mainRef.current?.focus()}
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-2 focus:rounded-lg focus:bg-cyan-500 focus:text-slate-950 text-xs font-semibold"
      >
        {zh ? '跳到主要內容' : 'Skip to main content'}
      </button>
      <DialogHost lang={lang} />
      {/* Sidebar */}
      <aside className="lg:w-64 lg:sticky lg:top-0 lg:h-dvh bg-[#0a101e] border-b lg:border-b-0 lg:border-r border-slate-800/90 flex flex-col shrink-0">
        <div className="p-4 border-b border-slate-800/90 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-cyan-400 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
              <ShieldCheck className="w-5 h-5 text-slate-950" />
            </div>
            <div>
              <h1 className="text-sm font-bold tracking-tight text-white">AegisAgent</h1>
              <div className="text-[10px] text-cyan-400/90 font-medium">{t.brandSub}</div>
            </div>
          </div>
        </div>

        <nav
          ref={navRef}
          aria-label={zh ? '主控台' : 'Console'}
          className="p-3 flex lg:flex-col gap-1 overflow-x-auto lg:overflow-y-auto flex-1"
        >
          {navItems.map((item) => {
            const active = tab === item.key;
            return (
              <a
                key={item.key}
                href={`#${item.key}`}
                aria-current={active ? 'page' : undefined}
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
              </a>
            );
          })}
        </nav>

        <div className="p-3.5 border-t border-slate-800/90 space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-[11px] font-mono">
              <Radio
                className={`w-3.5 h-3.5 ${connected ? 'text-emerald-400 animate-pulse' : 'text-amber-400'}`}
              />
              <span className={connected ? 'text-emerald-300' : 'text-amber-300'}>
                {connected ? t.status.live : t.status.offline}
              </span>
            </span>
            <button
              onClick={toggleLang}
              lang={zh ? 'en' : 'zh-Hant'}
              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] font-mono cursor-pointer"
            >
              <Globe className="w-3 h-3" />
              {lang === 'zh' ? 'EN' : '繁中'}
            </button>
          </div>
          <div className="bg-[#070b14] border border-slate-800 rounded-lg px-2.5 py-2 flex items-center justify-between text-[11px] font-mono">
            <span className="text-slate-400">{t.status.profile}</span>
            <span className="text-cyan-300 uppercase font-bold">
              {policy?.active_profile ?? '—'}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main
        ref={mainRef}
        tabIndex={-1}
        className="flex-1 min-w-0 p-4 lg:p-6 max-w-[1600px] w-full mx-auto outline-none"
      >
        <NoticeList lang={lang} />
        <StaleDataBanner lang={lang} telemetry={telemetry} />
        <TabBoundary key={tab} lang={lang}>
          <Suspense
            fallback={<p className="p-10 text-center text-xs text-slate-400">{zh ? '載入中…' : 'Loading…'}</p>}
          >
            {!tabReady && primary ? (
              <SourceNotLoaded lang={lang} source={primary} error={telemetry.errors[primary]} />
            ) : (
              renderTab()
            )}
          </Suspense>
        </TabBoundary>
      </main>
    </div>
  );
}

/**
 * Containment of a trusted agent, or of the process that is calling the API, is refused
 * (409) unless forced. Ask a second, explicit confirmation before overriding.
 */
async function withForceConfirm(lang: Lang, call: (force: boolean) => Promise<unknown>): Promise<void> {
  try {
    await call(false);
  } catch (err) {
    if (!(err instanceof ApiError && err.status === 409 && err.detail.includes('force'))) throw err;
    const zh = lang === 'zh';
    const ok = await askConfirm({
      title: zh ? '伺服器拒絕了這個動作，仍要強制執行？' : 'The server refused this action. Force it anyway?',
      body: zh
        ? '這通常是你自己信任的 Agent，或正在呼叫 API 的程序本身。'
        : 'This is usually your own trusted agent or the process calling the API.',
      detail: err.detail,
      confirmLabel: zh ? '強制執行' : 'Force',
      danger: true,
    });
    if (ok) await call(true);
  }
}
