import React from 'react';
import { Activity, BadgeCheck, Bot, Pause, ShieldOff, Skull } from 'lucide-react';
import type { AgentProfile, AgentsStatus } from '../types';
import type { Lang } from '../i18n';
import { askConfirm } from '../feedback';

interface Props {
  lang: Lang;
  agents: AgentsStatus | null;
  busy: boolean;
  onAllow: (pid: number, note: string) => void;
  onRevoke: (pid: number) => void;
  responseMode: string;
  onSuspend: (pid: number, start: string) => void;
  onKill: (pid: number, start: string) => void;
}

const levelStyle: Record<AgentProfile['level'], string> = {
  critical: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  high: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  info: 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30',
  none: 'bg-slate-700/30 text-slate-400 border-slate-600/40',
};

const trustLabel = (t: AgentProfile['trust'], zh: boolean) =>
  t === 'allowlisted' ? (zh ? '已信任' : 'allowlisted') : t === 'managed' ? (zh ? '受 hook 監管' : 'managed') : zh ? '未知' : 'unknown';

export const AgentsPanel: React.FC<Props> = ({
  lang,
  agents,
  busy,
  onAllow,
  onRevoke,
  responseMode,
  onSuspend,
  onKill,
}) => {
  const zh = lang === 'zh';
  const list = agents?.agents || [];

  return (
    <section className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-300" />
            {zh ? 'AI Agent 行為偵測' : 'AI-Agent Behavior Engine'}
          </h3>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            {zh
              ? '找出本機上正在執行指令的 AI Agent：連線到 LLM API 的長駐行程、Agent 框架特徵、子行程頻率，以及偵察 / 憑證搜尋 / 掃描等指令類別。已信任的 Agent 仍會顯示但不告警；「受 hook 監管」僅供參考，不會降低嚴重度。'
              : 'Finds AI agents executing commands on this host: long-lived runtimes holding LLM API connections, framework signatures, child-process churn and discovery / credential-hunting / scanning activity. Allowlisted agents stay visible without alerting; "managed" is informational and never lowers severity.'}
          </p>
        </div>
        <div className="text-[11px] font-mono text-slate-400 text-right space-y-0.5">
          <div>
            {zh ? '資料來源' : 'sources'}: <span className="text-slate-200">{agents?.sources.join(' + ') || '—'}</span>
          </div>
          <div>
            {zh ? '密集監看' : 'focused'}: <span className="text-slate-200">{agents?.focused_hot_roots.length ?? '—'}</span>
            {' / '}
            {agents?.focused_roots.length ?? '—'} · {zh ? '閒置 AI 行程' : 'idle runtimes'}{' '}
            <span className="text-slate-200">{agents?.idle_ai_runtimes ?? '—'}</span>
          </div>
        </div>
      </div>

      {agents?.coverage_note && (
        <p className="text-[11px] text-amber-200/80 bg-amber-500/5 border border-amber-500/20 rounded px-2.5 py-1.5">
          {agents.coverage_note}
        </p>
      )}

      {list.length === 0 ? (
        <p className="text-[11px] text-slate-500">{!agents
            ? zh ? '尚未取得行為偵測資料，狀態未知。' : 'No behavior data received yet; status unknown.'
            : zh ? '目前沒有正在活動的 AI Agent。' : 'No active AI agents right now.'}</p>
      ) : (
        <div className="space-y-2">
          {list.map((a) => (
            <div key={`${a.pid}-${a.start}`} className="bg-[#070b14] border border-slate-800 rounded-lg p-3 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                <span className={`px-2 py-0.5 rounded border font-bold uppercase ${levelStyle[a.level]}`}>{a.level}</span>
                <span className="text-slate-200 flex items-center gap-1">
                  <Bot className="w-3.5 h-3.5 text-slate-400" /> pid {a.pid}
                </span>
                {a.framework && <span className="text-cyan-300">{a.framework}</span>}
                {a.llm_links.length > 0 && (
                  <span className="text-violet-300">
                    LLM: {[...new Set(a.llm_links.map((l) => l.endpoint))].join(', ')}
                  </span>
                )}
                <span className={a.trust === 'allowlisted' ? 'text-emerald-300' : 'text-slate-400'}>
                  {trustLabel(a.trust, zh)}
                </span>
                {a.deception_confirmed && <span className="text-rose-300 font-bold">{zh ? '已踩誘餌' : 'lure hit'}</span>}
                <span className="ml-auto flex items-center gap-1.5">
                  {responseMode !== 'off' && (
                    <>
                      <button
                        onClick={async () => {
                          const ok = await askConfirm({
                            title: zh ? `暫停 pid ${a.pid} 的整棵行程樹？` : `Suspend the process tree of pid ${a.pid}?`,
                            body: zh ? '之後可在「分級處置」恢復。' : 'You can resume it under Response.',
                            detail: a.command,
                            confirmLabel: zh ? '暫停' : 'Suspend',
                          });
                          if (ok) onSuspend(a.pid, a.start);
                        }}
                        disabled={busy}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 hover:bg-amber-500/25 text-amber-200 border border-amber-500/30 cursor-pointer disabled:opacity-50"
                      >
                        <Pause className="w-3 h-3" /> {zh ? '暫停' : 'Suspend'}
                      </button>
                      <button
                        onClick={async () => {
                          const ok = await askConfirm({
                            title: zh ? `終止 pid ${a.pid} 的整棵行程樹？` : `Terminate the process tree of pid ${a.pid}?`,
                            body: zh ? '此動作無法復原。' : 'This cannot be undone.',
                            detail: a.command,
                            confirmLabel: zh ? '終止' : 'Kill',
                            danger: true,
                          });
                          if (ok) onKill(a.pid, a.start);
                        }}
                        disabled={busy}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-500/15 hover:bg-rose-500/25 text-rose-200 border border-rose-500/30 cursor-pointer disabled:opacity-50"
                      >
                        <Skull className="w-3 h-3" /> {zh ? '終止' : 'Kill'}
                      </button>
                    </>
                  )}
                  {a.trust === 'allowlisted' ? (
                    <button
                      onClick={() => onRevoke(a.pid)}
                      disabled={busy}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 cursor-pointer disabled:opacity-50"
                    >
                      <ShieldOff className="w-3 h-3" /> {zh ? '取消信任' : 'Revoke'}
                    </button>
                  ) : (
                    <button
                      onClick={async () => {
                        const ok = await askConfirm({
                          title: zh ? `信任 pid ${a.pid}？` : `Trust pid ${a.pid}?`,
                          body: zh ? '只信任你自己啟動、確定用途的 Agent。' : 'Only trust agents you started yourself.',
                          detail: a.command,
                          confirmLabel: zh ? '信任' : 'Trust',
                        });
                        if (ok) onAllow(a.pid, 'allowlisted from SOC console');
                      }}
                      disabled={busy}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-200 border border-emerald-500/30 cursor-pointer disabled:opacity-50"
                    >
                      <BadgeCheck className="w-3 h-3" /> {zh ? '信任此 Agent' : 'Allowlist'}
                    </button>
                  )}
                </span>
              </div>
              <div className="text-[11px] font-mono text-slate-500 truncate" title={a.command}>
                {a.command}
              </div>
              <div className="text-[11px] text-slate-300">{a.reasons.join(' · ')}</div>
              {a.recent_commands.length > 0 && (
                <div className="text-[10px] font-mono text-slate-500 truncate" title={a.recent_commands.join('\n')}>
                  {zh ? '最近指令' : 'recent'}: {a.recent_commands.slice(-4).join('  |  ')}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
};
