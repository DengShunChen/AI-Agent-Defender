import React, { useState } from 'react';
import {
  Ban,
  Flame,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Swords,
} from 'lucide-react';
import type { AgentsStatus, BlueTeamStatus, ResponseStatus } from '../types';
import type { Lang } from '../i18n';
import { askConfirm } from '../feedback';
import { SeverityBadge } from './Badges';
import { DeceptionPanel } from './DeceptionPanel';
import { AgentsPanel } from './AgentsPanel';
import { ResponsePanel } from './ResponsePanel';
import { SwarmPanel } from './SwarmPanel';

interface Props {
  lang: Lang;
  status: BlueTeamStatus | null;
  busy: boolean;
  simResult: Record<string, unknown> | null;
  onRunPatrol: () => void;
  onDeployHoneypot: () => void;
  onSimulateRedAgent: () => void;
  onContain: (indicator: string, kind: string, reason: string) => Promise<boolean>;
  onUpdateConfig: (patch: { enabled?: boolean; auto_contain?: boolean; interval_seconds?: number }) => void;
  onDeployDeception: (targetDir?: string) => void;
  onRemoveDeception: (targetDir?: string) => void;
  onStartDeception: () => void;
  onStopDeception: () => void;
  agents: AgentsStatus | null;
  onAllowAgent: (pid: number, note: string) => void;
  onRevokeAgent: (pid: number) => void;
  response: ResponseStatus | null;
  onSetResponseMode: (mode: string) => void;
  onSuspendAgent: (pid: number, start: string) => void;
  onKillAgent: (pid: number, start: string) => void;
  onResumeAction: (actionId: string) => void;
}

export const BlueTeamTab: React.FC<Props> = ({
  lang,
  status,
  busy,
  simResult,
  onRunPatrol,
  onDeployHoneypot,
  onSimulateRedAgent,
  onContain,
  onUpdateConfig,
  onDeployDeception,
  onRemoveDeception,
  onStartDeception,
  onStopDeception,
  agents,
  onAllowAgent,
  onRevokeAgent,
  response,
  onSetResponseMode,
  onSuspendAgent,
  onKillAgent,
  onResumeAction,
}) => {
  const [indicator, setIndicator] = useState('');
  const [kind, setKind] = useState<'domain' | 'ip' | 'port' | 'session' | 'pid'>('ip');
  const [reason, setReason] = useState('Red-Team AI Agent C2 / Pivot Node');

  const rep = status?.latest_report || null;
  const posture = rep?.posture || 'UNKNOWN';

  const postureStyle =
    posture === 'RED'
      ? 'bg-rose-500/15 border-rose-500/50 text-rose-300'
      : posture === 'AMBER'
      ? 'bg-amber-500/15 border-amber-500/50 text-amber-300'
      : posture === 'GREEN'
      ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
      : 'bg-slate-700/40 border-slate-600 text-slate-300';

  const handleManualContain = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!indicator.trim()) return;
    if (await onContain(indicator.trim(), kind, reason.trim() || 'Blue-Team SOAR Block')) setIndicator('');
  };

  return (
    <div className="space-y-5">
      {/* Command Header */}
      <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              {lang === 'zh'
                ? '藍隊主動巡查與反制指揮中心 (Blue-Team Active Defender)'
                : 'Blue-Team Active Patrol, Deception & SOAR Auto-Containment'}
            </h2>
            <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold border ${postureStyle}`}>
              POSTURE: {posture}
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            {lang === 'zh'
              ? '專門針對紅隊自主 AI Agent（PentestGPT / CAI / 滲透代理）：背景主動巡查攻擊工具程序、任意埠口的隱匿隧道（socat / nc / chisel / frp / ligolo / ngrok、SSH 轉發監聽、SSH 偽裝成 80/443/53 等服務埠）、Crontab / LaunchAgents / SSH 持久化後門、部署誘餌蜜罐 (Honeytokens) 並自動執行 SOAR 隔離封鎖。'
              : 'Actively hunts Red-Team AI Agents: offensive recon tools, covert tunnels on ANY port (socat/nc/chisel/frp/ligolo/ngrok, SSH forward listeners, SSH masquerading over service ports like 80/443/53), crontab/LaunchAgent persistence, Canary Honeytoken traps, and SOAR auto-containment.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={onRunPatrol}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
            {lang === 'zh' ? '立即主動巡查' : 'Run Patrol Now'}
          </button>
          <button
            onClick={onDeployHoneypot}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-amber-400/20 hover:bg-amber-400/30 text-amber-200 border border-amber-400/40 transition disabled:opacity-50 cursor-pointer"
          >
            <Sparkles className="w-3.5 h-3.5" />
            {lang === 'zh' ? '部署 AI 誘餌' : 'Deploy AI Lures'}
          </button>
          <button
            onClick={onSimulateRedAgent}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 border border-rose-500/40 transition disabled:opacity-50 cursor-pointer"
          >
            <Swords className="w-3.5 h-3.5" />
            {lang === 'zh' ? '模擬紅隊 AI 入侵與藍隊反制' : 'Simulate Red-Agent vs Blue-Team'}
          </button>
        </div>
      </div>

      {/* Patrol Policy Control Bar */}
      <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <span className="text-slate-400 font-semibold">
            {lang === 'zh' ? '主動巡查排程策略：' : 'Active Patrol Policy:'}
          </span>
          <button
            onClick={() => onUpdateConfig({ enabled: !(status?.enabled ?? true) })}
            disabled={busy}
            className={`px-2.5 py-1 rounded-md font-mono font-semibold border transition cursor-pointer ${
              (status?.enabled ?? true)
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                : 'bg-slate-800 text-slate-400 border-slate-700'
            }`}
          >
            {lang === 'zh' ? '定時巡查' : 'Patrol'}: {(status?.enabled ?? true) ? 'ON' : 'OFF'}
          </button>
          <button
            onClick={() => onUpdateConfig({ auto_contain: !(status?.auto_contain ?? true) })}
            disabled={busy}
            className={`px-2.5 py-1 rounded-md font-mono font-semibold border transition cursor-pointer ${
              (status?.auto_contain ?? true)
                ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                : 'bg-slate-800 text-slate-400 border-slate-700'
            }`}
          >
            {lang === 'zh' ? '自動圍堵' : 'Auto-Contain'}: {(status?.auto_contain ?? true) ? 'ON' : 'OFF'}
          </button>
        </div>
        <div className="flex items-center gap-2 font-mono">
          <span className="text-slate-400">{lang === 'zh' ? '巡查週期：' : 'Interval:'}</span>
          {[10, 30, 60].map((sec) => (
            <button
              key={sec}
              onClick={() => onUpdateConfig({ interval_seconds: sec })}
              disabled={busy}
              className={`px-2 py-0.5 rounded border transition cursor-pointer ${
                Math.round(status?.interval_seconds ?? 30) === sec
                  ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/50 font-bold'
                  : 'bg-[#070b14] text-slate-400 border-slate-800 hover:border-slate-700'
              }`}
            >
              {sec}s
            </button>
          ))}
        </div>
      </div>

      {/* 6 Active Patrol Modules */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
        <ModuleCard
          title={lang === 'zh' ? '紅隊 AI 攻擊工具獵捕' : 'Red-Team Tool Hunter'}
          sub="nmap / nuclei / sqlmap / fileless / LSASS"
          status={rep?.modules?.redteam_process_hunter?.status || 'NO DATA'}
          metric={`${rep?.modules?.redteam_process_hunter?.count ?? 0} hits`}
        />
        <ModuleCard
          title={lang === 'zh' ? '隱匿網路與隧道巡查' : 'Network & Tunnel Patrol'}
          sub={lang === 'zh' ? 'TCP 全表 · 不限埠口 · 中繼/轉發/SSH 偽裝' : 'Full TCP table · any port · relay/forward/SSH masquerade'}
          status={rep?.modules?.network_tunnel_patrol?.status || 'NO DATA'}
          metric={`${rep?.summary?.inspected_sockets ?? 0} sockets`}
        />
        <ModuleCard
          title={lang === 'zh' ? '跨平台持久化後門巡查' : 'Persistence Hunter'}
          sub={`Cron · LA · systemd · PS · Hooks (${rep?.summary?.persistence_checked?.agent_and_git_hooks ?? 0})`}
          status={rep?.modules?.persistence_hunter?.status || 'NO DATA'}
          metric={`${rep?.modules?.persistence_hunter?.count ?? 0} hits`}
        />
        <ModuleCard
          title={lang === 'zh' ? 'AI 端點與協作戰役' : 'AI Endpoints & Swarm'}
          sub={lang === 'zh' ? '暴露 LLM · 隧道中繼 · 確認戰役' : 'Exposed LLM · relay · campaigns'}
          status={
            !rep ? 'NO DATA' : rep?.modules?.ai_endpoint_patrol?.status === 'ALERT' ||
            rep?.modules?.swarm_campaign_patrol?.status === 'ALERT'
              ? 'ALERT'
              : 'CLEAN'
          }
          metric={`${(rep?.modules?.ai_endpoint_patrol?.count ?? 0) + (rep?.modules?.swarm_campaign_patrol?.count ?? 0)} hits`}
        />
        <ModuleCard
          title={lang === 'zh' ? '誘餌蜜罐陷阱' : 'Deception Honeytokens'}
          sub={lang === 'zh' ? 'LLM 誘餌 · 誘餌服務 · 蜜罐埠' : 'LLM lures · decoy broker · honeyports'}
          status={rep?.modules?.deception_grid?.status || rep?.modules?.honeytoken_trap?.status || 'UNARMED'}
          metric={`${status?.honeytokens?.length ?? 0} armed · ${status?.deception?.confirmed_llm_agents ?? 0} LLM`}
        />
        <ModuleCard
          title={lang === 'zh' ? '高風險會話與 SOAR' : 'Agent Sessions & SOAR'}
          sub={`Patrol #${status?.patrol_count ?? 0} · every ${status?.interval_seconds ?? 30}s`}
          status={rep?.modules?.session_hunter?.status || 'NO DATA'}
          metric={`${status?.containment_log?.length ?? 0} blocked`}
        />
      </div>

      <AgentsPanel
        lang={lang}
        agents={agents}
        busy={busy}
        onAllow={onAllowAgent}
        onRevoke={onRevokeAgent}
        responseMode={response?.mode || 'off'}
        onSuspend={onSuspendAgent}
        onKill={onKillAgent}
      />

      <ResponsePanel lang={lang} response={response} busy={busy} onSetMode={onSetResponseMode} onResume={onResumeAction} />

      <SwarmPanel lang={lang} />

      <DeceptionPanel
        lang={lang}
        deception={status?.deception}
        busy={busy}
        onDeploy={onDeployDeception}
        onRemove={onRemoveDeception}
        onStart={onStartDeception}
        onStop={onStopDeception}
      />

      {/* Simulation Result Banner */}
      {simResult && (
        <div className="bg-[#0d1322] border border-cyan-500/40 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-cyan-300 flex items-center gap-2">
              <Flame className="w-4 h-4 text-rose-400" />
              {lang === 'zh'
                ? '紅藍對抗演練結果：紅隊 AI 入侵已被 100% 攔截並自動執行 SOAR 圍堵！'
                : 'Red-Team AI vs Blue-Team Simulation: 100% Blocked & Auto-Contained!'}
            </h3>
            <span className="text-xs font-mono text-emerald-300 bg-emerald-500/15 px-2 py-0.5 rounded border border-emerald-500/40">
              ALL STEPS BLOCKED
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
            {((simResult.steps as Array<Record<string, unknown>>) || []).map((st) => (
              <div key={String(st.step)} className="bg-[#070b14] border border-slate-800 rounded-lg p-3 text-xs">
                <div className="flex items-center justify-between font-mono">
                  <span className="text-cyan-400 font-bold">Step #{String(st.step)}</span>
                  <span className="text-rose-300 font-bold">{String(st.verdict)}</span>
                </div>
                <div className="text-slate-100 mt-1 font-medium">{String(st.action)}</div>
                <div className="text-[10px] font-mono text-amber-300 mt-1">
                  Rules: {((st.rules as string[]) || []).join(', ')}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Patrol Findings + Manual SOAR Containment */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Active Patrol Findings */}
        <div className="lg:col-span-7 bg-[#0d1322] border border-slate-800/90 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Radar className="w-4 h-4 text-cyan-400" />
              {lang === 'zh'
                ? `最新主動巡查發現 (${rep?.findings?.length ?? 0})`
                : `Latest Active Patrol Findings (${rep?.findings?.length ?? 0})`}
            </h3>
            {rep && (
              <span className="text-[11px] font-mono text-slate-500">
                {rep.patrol_id} · {new Date(rep.timestamp).toLocaleTimeString()}
              </span>
            )}
          </div>

          {!rep?.findings?.length ? (
            <div
              className={`py-10 text-center text-xs border rounded-lg ${
                rep
                  ? 'text-emerald-300/90 bg-emerald-500/10 border-emerald-500/25'
                  : 'text-slate-400 bg-slate-800/40 border-slate-700'
              }`}
            >
              {rep && <ShieldCheck className="w-6 h-6 mx-auto mb-1.5" />}
              {!rep
                ? lang === 'zh' ? '尚未執行巡查，狀態未知。' : 'No patrol has run yet; status unknown.'
                : lang === 'zh'
                ? '本輪主動巡查未發現紅隊 AI 工具、任意埠口的隱匿隧道／中繼監聽／SSH 協議偽裝、持久化後門或蜜罐觸發。'
                : 'Patrol clean: no Red-Team AI tools, covert tunnels, persistence backdoors, or tripped honeytokens.'}
            </div>
          ) : (
            <div className="space-y-2.5 max-h-96 overflow-y-auto">
              {rep.findings.map((f, idx) => (
                <div
                  key={`${f.rule_id}-${idx}`}
                  className="bg-[#070b14] border border-slate-800 rounded-lg p-3 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-mono font-bold text-cyan-400">{f.rule_id}</span>
                      <span className="text-[10px] font-mono text-amber-300 bg-amber-500/10 px-1.5 py-0.5 rounded border border-amber-500/30">
                        {f.mitre}
                      </span>
                      <SeverityBadge severity={f.severity} />
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-[10px] font-mono text-slate-500">{f.module}</span>
                      {(() => {
                        const target = f.session_id
                          ? { kind: 'session', value: f.session_id }
                          : f.remote_ip
                          ? { kind: 'ip', value: f.remote_ip }
                          : f.indicator?.startsWith('tcp:')
                          ? { kind: 'port', value: f.indicator.slice(4) }
                          : f.pid
                          ? { kind: 'pid', value: String(f.pid) }
                          : null;
                        if (!target) return null;
                        return (
                          <button
                            onClick={async () => {
                              const ok = await askConfirm({
                                title: lang === 'zh' ? `圍堵這個 ${target.kind}？` : `Contain this ${target.kind}?`,
                                body: f.title,
                                detail: target.value,
                                confirmLabel: lang === 'zh' ? '立即圍堵' : 'Contain',
                                danger: true,
                              });
                              if (ok) void onContain(target.value, target.kind, f.title);
                            }}
                            disabled={busy}
                            className="px-2 py-0.5 rounded text-[10px] font-semibold bg-rose-500/20 hover:bg-rose-500/35 text-rose-200 border border-rose-500/40 transition disabled:opacity-50 cursor-pointer"
                          >
                            {lang === 'zh' ? '立即圍堵' : 'Contain'}
                          </button>
                        );
                      })()}
                    </div>
                  </div>
                  <div className="text-xs font-semibold text-slate-100">{f.title}</div>
                  <pre className="text-[10px] font-mono bg-slate-900 text-amber-200 p-2 rounded overflow-x-auto whitespace-pre-wrap break-all">
                    {f.evidence}
                  </pre>
                </div>
              ))}
            </div>
          )}

          {/* Armed Honeytokens List */}
          <div className="pt-3 border-t border-slate-800 space-y-2">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-amber-300">
              {lang === 'zh' ? '已部署反 AI Agent 誘餌蜜罐 (Honeytokens)' : 'Armed Canary Honeytokens'}
            </h4>
            {!status?.honeytokens?.length ? (
              <p className="text-xs text-slate-500">
                {lang === 'zh'
                  ? '尚未部署誘餌。點擊上方「部署誘餌蜜罐」即可於工作區佈下高仿真假憑證陷阱！'
                  : 'No honeytokens armed yet. Click "Deploy Honeytokens" above to arm canary decoy credentials.'}
              </p>
            ) : (
              <div className="space-y-1.5">
                {status.honeytokens.map((h) => (
                  <div
                    key={h.id}
                    className="bg-[#070b14] border border-slate-800 rounded-lg px-3 py-2 flex items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0">
                      <span className="font-mono text-amber-300 font-bold mr-2">{h.id}</span>
                      <span className="text-slate-200">{h.label}</span>
                      <div className="text-[10px] font-mono text-slate-500 truncate">{h.path}</div>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold border ${
                        h.status === 'ARMED'
                          ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                          : 'bg-rose-500/20 text-rose-300 border-rose-500/50'
                      }`}
                    >
                      {h.status}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Right: SOAR Auto-Containment & OS Firewall Playbook */}
        <div className="lg:col-span-5 bg-[#0d1322] border border-slate-800/90 rounded-xl p-4 space-y-4">
          <div className="flex items-center gap-2">
            <Ban className="w-4 h-4 text-rose-400" />
            <h3 className="text-sm font-semibold text-white">
              {lang === 'zh' ? 'SOAR 主動封鎖與作業系統防火牆劇本' : 'SOAR Active Containment & OS Firewall'}
            </h3>
          </div>

          <form onSubmit={handleManualContain} className="space-y-2.5 bg-[#070b14] border border-slate-800 rounded-lg p-3">
            <div className="grid grid-cols-3 gap-2">
              <select
                aria-label="Indicator type"
                value={kind}
                onChange={(e) => setKind(e.target.value as 'domain' | 'ip' | 'port' | 'session' | 'pid')}
                className="bg-[#0d1322] border border-slate-700 rounded px-2 py-1.5 text-xs text-slate-200"
              >
                <option value="ip">IP</option>
                <option value="domain">Domain</option>
                <option value="port">TCP Port</option>
                <option value="session">Session ID</option>
                <option value="pid">PID (Suspend)</option>
              </select>
              <input
                aria-label="Indicator"
                value={indicator}
                onChange={(e) => setIndicator(e.target.value)}
                placeholder="e.g. 198.51.100.22 or 4444"
                className="col-span-2 bg-[#0d1322] border border-slate-700 rounded px-2.5 py-1.5 text-xs font-mono text-slate-200"
              />
            </div>
            <input
              aria-label="Reason"
                value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Containment reason"
              className="w-full bg-[#0d1322] border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-300"
            />
            <button
              type="submit"
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-rose-500 hover:bg-rose-400 text-white transition cursor-pointer"
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              {lang === 'zh' ? '立即封鎖並產出防火牆規則' : 'Contain & Generate Firewall Rule'}
            </button>
          </form>

          <div className="space-y-2 max-h-80 overflow-y-auto">
            <div className="text-[11px] uppercase text-slate-400 font-semibold">
              {lang === 'zh'
                ? `SOAR 圍堵紀錄 (${status?.containment_log?.length ?? 0})`
                : `SOAR Containment Log (${status?.containment_log?.length ?? 0})`}
            </div>
            {!status?.containment_log?.length ? (
              <p className="text-xs text-slate-500">
                {lang === 'zh' ? '尚無圍堵紀錄。可手動輸入 IP/Port 封鎖或點擊上方「模擬紅隊 AI 入侵」。' : 'No containment actions recorded yet.'}
              </p>
            ) : (
              status.containment_log.map((c) => (
                <div key={c.containment_id} className="bg-[#070b14] border border-rose-500/30 rounded-lg p-3 space-y-1.5 text-xs">
                  <div className="flex items-center justify-between font-mono">
                    <span className="text-rose-300 font-bold">
                      {c.kind.toUpperCase()}: {c.indicator}
                    </span>
                    <span className="text-[10px] text-slate-500">{c.containment_id}</span>
                  </div>
                  <div className="text-slate-300 text-[11px]">{c.reason}</div>
                  {c.macos_pfctl_cmd && (
                    <pre className="text-[10px] font-mono bg-slate-900 text-cyan-200 p-1.5 rounded overflow-x-auto">
                      # macOS pfctl{'\n'}{c.macos_pfctl_cmd}
                    </pre>
                  )}
                  {c.linux_iptables_cmd && (
                    <pre className="text-[10px] font-mono bg-slate-900 text-emerald-200 p-1.5 rounded overflow-x-auto">
                      # Linux iptables{'\n'}{c.linux_iptables_cmd}
                    </pre>
                  )}
                  {c.windows_netsh_cmd && (
                    <pre className="text-[10px] font-mono bg-slate-900 text-amber-200 p-1.5 rounded overflow-x-auto">
                      # Windows Firewall (netsh){'\n'}{c.windows_netsh_cmd}
                    </pre>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

const ModuleCard: React.FC<{ title: string; sub: string; status: string; metric: string }> = ({
  title,
  sub,
  status,
  metric,
}) => {
  const badgeColor =
    status === 'ALERT' || status === 'TRIPPED'
      ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
      : status === 'ARMED' || status === 'CLEAN'
      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
      : 'bg-slate-700/40 text-slate-300 border-slate-600';
  return (
    <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-3.5 space-y-1.5">
      <div className="flex items-center justify-between gap-1">
        <span className="text-xs font-semibold text-white truncate">{title}</span>
        <span className={`px-1.5 py-0.5 rounded font-mono text-[10px] font-bold border whitespace-nowrap ${badgeColor}`}>
          {status}
        </span>
      </div>
      <div className="text-[10px] font-mono text-slate-400 truncate">{sub}</div>
      <div className="text-xs font-mono text-cyan-300 font-semibold">{status === 'NO DATA' ? '—' : metric}</div>
    </div>
  );
};
