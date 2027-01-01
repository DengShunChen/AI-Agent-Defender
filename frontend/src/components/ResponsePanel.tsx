import React from 'react';
import { Gavel, Network, Play, ShieldAlert } from 'lucide-react';
import type { ResponseAction, ResponseStatus } from '../types';
import type { Lang } from '../i18n';
import { askConfirm } from '../feedback';

interface Props {
  lang: Lang;
  response: ResponseStatus | null;
  busy: boolean;
  onSetMode: (mode: string) => void;
  onResume: (actionId: string) => void;
}

const modeLabel = (m: string, zh: boolean) =>
  ({
    off: zh ? '關閉' : 'Off',
    manual: zh ? '手動' : 'Manual',
    auto: zh ? '自動' : 'Auto',
  })[m] || m;

const statusStyle = (s: string) =>
  s === 'active'
    ? 'text-rose-300'
    : s === 'released'
    ? 'text-emerald-300'
    : s === 'done'
    ? 'text-slate-300'
    : 'text-slate-500';

const describe = (a: ResponseAction, zh: boolean) => {
  if (a.kind === 'block_ip') return `${zh ? '封鎖 IP' : 'block IP'} ${a.ip}`;
  const verb = a.kind === 'suspend' ? (zh ? '暫停' : 'suspend') : zh ? '終止' : 'kill';
  return `${verb} pid ${a.pid}${a.tree?.length ? ` (+${a.tree.length})` : ''}`;
};

export const ResponsePanel: React.FC<Props> = ({ lang, response, busy, onSetMode, onResume }) => {
  const zh = lang === 'zh';
  const mode = response?.mode;

  const chooseMode = async (m: string) => {
    if (m === mode) return;
    if (m === 'auto') {
      const limit = response?.auto_limit_per_hour ?? 5;
      const ok = await askConfirm({
        title: zh ? '啟用自動處置？' : 'Enable auto response?',
        body: zh
          ? `只會自動「暫停」踩到誘餌、且未被信任的本機 Agent（不含 GUI 應用程式），每小時上限 ${limit} 次。請先把你自己的 AI Agent 加入信任清單。`
          : `Only suspends local agents that followed a lure and are NOT allowlisted (never GUI apps), max ${limit}/hour. Allowlist your own AI agents first.`,
        confirmLabel: zh ? '啟用自動處置' : 'Enable auto',
        danger: true,
      });
      if (!ok) return;
    }
    onSetMode(m);
  };

  return (
    <section className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Gavel className="w-4 h-4 text-rose-300" />
            {zh ? '分級處置 (Response)' : 'Graduated Response'}
          </h3>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            {zh
              ? '暫停（SIGSTOP 整棵行程樹，可恢復、保留鑑識現場、同時停止其網路活動）→ 終止 → 網路封鎖（需安裝 netguard 特權輔助程式）。永遠不會動到 AegisAgent 本身、系統程序或其他使用者的程序；被暫停的行程若被他人恢復，監看程式會重新暫停並告警。'
              : 'Suspend (SIGSTOP the whole tree: reversible, keeps forensic state, stops its traffic) → terminate → network block (needs the netguard helper). Never touches AegisAgent itself, system or other users’ processes; a watchdog re-suspends trees that get resumed and alerts.'}
          </p>
        </div>
        <div className="flex items-center gap-1 bg-[#070b14] border border-slate-800 rounded-lg p-1" role="radiogroup"
             aria-label={zh ? '處置模式' : 'Response mode'}>
          {(['off', 'manual', 'auto'] as const).map((m) => (
            <button
              key={m}
              role="radio"
              aria-checked={mode === m}
              disabled={busy || !response}
              onClick={() => chooseMode(m)}
              className={`px-2.5 py-1 rounded text-[11px] font-semibold cursor-pointer disabled:opacity-50 ${
                mode === m
                  ? m === 'auto'
                    ? 'bg-rose-500/25 text-rose-200'
                    : 'bg-cyan-500/20 text-cyan-200'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {modeLabel(m, zh)}
            </button>
          ))}
        </div>
      </div>

      <div className="flex flex-wrap gap-4 text-[11px] font-mono text-slate-400">
        <span className="flex items-center gap-1">
          <Network className="w-3.5 h-3.5" /> netguard:{' '}
          {!response ? (
            '—'
          ) : response.netguard.available ? (
            <span className="text-emerald-300">{response.netguard.backend} ({response.netguard.blocked ?? 0} blocked)</span>
          ) : (
            <span className="text-slate-500" title={response.netguard.reason}>
              {zh ? '未安裝（只做 AegisAgent 層級封鎖）' : 'not installed (AegisAgent-level blocking only)'}
            </span>
          )}
        </span>
        <span>
          {zh ? '自動處置' : 'auto actions'}: {response?.auto_actions_last_hour ?? '—'}/{response?.auto_limit_per_hour ?? '—'}{' '}
          {zh ? '每小時' : 'per hour'}
        </span>
        <span>watchdog: {!response ? '—' : response.watchdog_running ? 'on' : 'off'}</span>
        {response?.platform && <span>host: {response.platform.platform}</span>}
      </div>

      {response?.platform && !response.platform.containment && (
        <div className="text-[11px] bg-amber-500/5 border border-amber-500/30 rounded p-2.5 text-amber-200 flex items-center gap-1">
          <ShieldAlert className="w-3.5 h-3.5" />
          {zh
            ? `此平台（${response.platform.platform}）尚不支援行程處置：偵測、誘餌與 Hook 阻擋仍有效，暫停／終止會被拒絕。`
            : `Process containment is not supported on this platform (${response.platform.platform}): detection, deception and hook blocking still work; suspend/kill are refused.`}
        </div>
      )}

      {(response?.recovered?.length ?? 0) > 0 && (
        <div className="text-[11px] bg-amber-500/5 border border-amber-500/30 rounded p-2.5 space-y-1">
          <div className="text-amber-200 flex items-center gap-1">
            <ShieldAlert className="w-3.5 h-3.5" />
            {zh ? '上次執行留下、仍為「暫停中」的處置（需人工決定）' : 'Containments left active by a previous run (need a decision)'}
          </div>
          {response!.recovered.map((a) => (
            <div key={a.action_id} className="flex justify-between gap-2 font-mono text-slate-300">
              <span className="truncate" title={a.command}>{describe(a, zh)} · {a.command}</span>
              <button onClick={() => onResume(a.action_id)} disabled={busy}
                className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 cursor-pointer disabled:opacity-50">
                {zh ? '恢復' : 'Resume'}
              </button>
            </div>
          ))}
        </div>
      )}

      {(response?.actions?.length ?? 0) === 0 ? (
        <p className="text-[11px] text-slate-500">{!response ? (zh ? '尚未取得處置資料。' : 'No response data received yet.') : zh ? '尚無處置紀錄。' : 'No response actions yet.'}</p>
      ) : (
        <div className="relative overflow-x-auto">
          <table className="w-full text-[11px]">
            <thead className="text-slate-500 text-left">
              <tr>
                <th className="py-1 pr-3 font-medium">{zh ? '時間' : 'Time'}</th>
                <th className="py-1 pr-3 font-medium">{zh ? '動作' : 'Action'}</th>
                <th className="py-1 pr-3 font-medium">{zh ? '狀態' : 'Status'}</th>
                <th className="py-1 pr-3 font-medium">{zh ? '原因' : 'Reason'}</th>
                <th className="py-1 font-medium"><span className="sr-only">{zh ? '操作' : 'Actions'}</span></th>
              </tr>
            </thead>
            <tbody className="font-mono">
              {response!.actions.map((a) => (
                <tr key={a.action_id} className="border-t border-slate-800/70 align-top">
                  <td className="py-1.5 pr-3 text-slate-500 whitespace-nowrap">{a.created_at.slice(11, 19)}</td>
                  <td className="py-1.5 pr-3 text-slate-200" title={a.command}>
                    {a.auto && <span className="text-rose-300 mr-1">AUTO</span>}
                    {describe(a, zh)}
                  </td>
                  <td className={`py-1.5 pr-3 ${statusStyle(a.status)}`}>
                    {a.status}
                    {a.evasions ? <span className="text-rose-300"> · {zh ? '被恢復' : 'evasion'} ×{a.evasions}</span> : null}
                  </td>
                  <td className="py-1.5 pr-3 text-slate-400 break-all">{a.reason}</td>
                  <td className="py-1.5 text-right">
                    {a.kind === 'suspend' && a.status === 'active' && (
                      <button onClick={() => onResume(a.action_id)} disabled={busy}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-200 border border-emerald-500/30 cursor-pointer disabled:opacity-50">
                        <Play className="w-3 h-3" /> {zh ? '恢復' : 'Resume'}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};
