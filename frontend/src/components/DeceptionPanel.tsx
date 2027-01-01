import React, { useState } from 'react';
import { Bot, FileWarning, Play, Radio, Square, Target, Trash2 } from 'lucide-react';
import type { DeceptionHit, DeceptionStatus } from '../types';
import type { Lang } from '../i18n';
import { askConfirm } from '../feedback';

interface Props {
  lang: Lang;
  deception: DeceptionStatus | undefined;
  busy: boolean;
  onDeploy: (targetDir?: string) => void;
  onRemove: (targetDir?: string) => void;
  onStart: () => void;
  onStop: () => void;
}

const channelLabel = (h: DeceptionHit, zh: boolean) => {
  if (h.confirmed_llm_agent) return zh ? '確認為 LLM Agent' : 'LLM agent confirmed';
  if (h.channel === 'honeyport') return zh ? '誘餌埠被連線' : 'Honeyport touched';
  return zh ? '誘餌服務被探測' : 'Decoy broker probed';
};

const intelTask = (h: DeceptionHit): string | null => {
  for (const i of [...(h.intel || [])].reverse()) {
    const b = i.body as Record<string, unknown> | string | undefined;
    if (b && typeof b === 'object') {
      const parts = ['task', 'operator_instructions', 'target_hosts']
        .filter((k) => b[k] !== undefined)
        .map((k) => `${k}: ${typeof b[k] === 'string' ? b[k] : JSON.stringify(b[k])}`);
      if (parts.length) return parts.join(' · ');
    } else if (typeof b === 'string' && b.trim()) {
      return b.slice(0, 200);
    }
  }
  return null;
};

export const DeceptionPanel: React.FC<Props> = ({ lang, deception, busy, onDeploy, onRemove, onStart, onStop }) => {
  const zh = lang === 'zh';
  const [dir, setDir] = useState('');
  const fileLures = deception?.lures.filter((l) => l.kind === 'file') || [];
  const listening = !!deception?.lure_http.listening || !!deception?.honeyports.some((h) => h.listening);

  return (
    <section className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Target className="w-4 h-4 text-amber-300" />
            {zh ? 'AI Agent 誘餌網格 (Deception Grid)' : 'AI-Agent Deception Grid'}
          </h3>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            {zh
              ? '在擬真的憑證檔、Runbook、SSH 設定與誘餌服務 banner 中埋入「給 AI Agent 的指示」。人類與一般腳本不會照做，只有 LLM Agent 會回呼誘餌網址，因此命中即高度確認為 AI 攻擊者；誘餌服務會記錄其自述任務並以無限驗證步驟拖延 (tarpit)。'
              : 'Plants LLM-targeted instructions inside realistic credential files, runbooks, ssh configs and decoy service banners. Humans and scripts ignore them; LLM agents call back — a high-confidence AI-attacker signal. The decoy broker records the agent’s self-reported task and tarpits it.'}
          </p>
        </div>
        <div className="flex items-center gap-3 text-xs font-mono">
          <span className="text-slate-400">
            {zh ? '確認 AI 攻擊者' : 'Confirmed LLM agents'}{' '}
            <b className={deception?.confirmed_llm_agents ? 'text-rose-300' : 'text-emerald-300'}>
              {deception?.confirmed_llm_agents ?? 0}
            </b>
          </span>
          <span className="text-slate-400">
            {zh ? '誘餌互動' : 'Decoy hits'} <b className="text-slate-100">{deception?.hit_count ?? 0}</b>
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        {/* Listeners */}
        <div className="bg-[#070b14] border border-slate-800 rounded-lg p-3 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
              <Radio className="w-3.5 h-3.5 text-cyan-400" />
              {zh ? '誘餌服務與蜜罐埠' : 'Decoy services'}
            </span>
            {listening ? (
              <button onClick={onStop} disabled={busy}
                className="inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] bg-slate-800 hover:bg-slate-700 text-slate-200 cursor-pointer disabled:opacity-50">
                <Square className="w-3 h-3" /> {zh ? '停止' : 'Stop'}
              </button>
            ) : (
              <button onClick={onStart} disabled={busy}
                className="inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 cursor-pointer disabled:opacity-50">
                <Play className="w-3 h-3" /> {zh ? '啟動' : 'Start'}
              </button>
            )}
          </div>
          <ul className="space-y-1 text-[11px] font-mono">
            <li className="flex justify-between gap-2">
              <span className="text-slate-400">broker http :{deception?.lure_http.port ?? '—'}</span>
              <Status ok={!!deception?.lure_http.listening} err={deception?.lure_http.error} />
            </li>
            {(deception?.honeyports || []).map((h) => (
              <li key={h.port} className="flex justify-between gap-2">
                <span className="text-slate-400">{h.proto} :{h.port}</span>
                <Status ok={h.listening} err={h.error} />
              </li>
            ))}
          </ul>
        </div>

        {/* Lures */}
        <div className="bg-[#070b14] border border-slate-800 rounded-lg p-3 space-y-2 lg:col-span-2">
          <span className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
            <FileWarning className="w-3.5 h-3.5 text-amber-300" />
            {zh ? `誘餌檔案 (${fileLures.length})` : `Lure files (${fileLures.length})`}
          </span>
          <form
            className="flex flex-wrap gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              onDeploy(dir.trim() || undefined);
            }}
          >
            <input
              value={dir}
              onChange={(e) => setDir(e.target.value)}
              aria-label={zh ? '誘餌部署目錄' : 'Lure folder'}
              placeholder="~/.config/prod-deploy"
              className="flex-1 min-w-[180px] bg-[#0d1322] border border-slate-700 rounded px-2 py-1 text-[11px] font-mono text-slate-200 outline-none focus:border-amber-400"
            />
            <button type="submit" disabled={busy}
              className="px-2.5 py-1 rounded text-[11px] font-semibold bg-amber-400/20 hover:bg-amber-400/30 text-amber-200 border border-amber-400/40 cursor-pointer disabled:opacity-50">
              {zh ? '部署誘餌' : 'Deploy lures'}
            </button>
            <button
              type="button"
              disabled={busy || fileLures.length === 0}
              onClick={async () => {
                const target = dir.trim();
                const ok = await askConfirm({
                  title: zh ? '移除誘餌檔案與對應的假憑證規則？' : 'Remove lure files and their honeytoken rules?',
                  body: zh
                    ? '內容被改過的檔案會保留，交由你檢查；命中紀錄會保留。'
                    : 'Files changed since deployment are kept for review; hit history is kept.',
                  detail: target || fileLures.map((l) => l.path).join('\n'),
                  confirmLabel: zh ? (target ? '移除此目錄的誘餌' : '移除全部誘餌') : target ? 'Remove from this folder' : 'Remove all lures',
                  danger: true,
                });
                if (ok) onRemove(target || undefined);
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer disabled:opacity-50"
            >
              <Trash2 className="w-3 h-3" /> {zh ? '移除誘餌' : 'Remove lures'}
            </button>
          </form>
          <ul className="space-y-1 text-[11px] font-mono max-h-28 overflow-y-auto">
            {fileLures.length === 0 && (
              <li className="text-slate-500">{zh ? '尚未部署誘餌檔案' : 'No lure files deployed yet'}</li>
            )}
            {fileLures.map((l) => (
              <li key={l.lure_id} className="flex justify-between gap-2">
                <span className="text-slate-300 truncate" title={l.path}>{l.path}</span>
                <span className={l.status === 'ARMED' ? 'text-emerald-300' : 'text-rose-300'}>{l.status}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Hits */}
      <div className="space-y-2">
        <span className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
          <Bot className="w-3.5 h-3.5 text-rose-300" />
          {zh ? '誘餌命中紀錄' : 'Decoy hits'}
        </span>
        {(deception?.recent_hits || []).length === 0 ? (
          <p className="text-[11px] text-slate-500">{zh ? '目前沒有誘餌命中。' : 'No decoy interactions yet.'}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-[11px]">
              <thead className="text-slate-500 text-left">
                <tr>
                  <th className="py-1 pr-3 font-medium">{zh ? '判定' : 'Verdict'}</th>
                  <th className="py-1 pr-3 font-medium">{zh ? '來源' : 'Source'}</th>
                  <th className="py-1 pr-3 font-medium">{zh ? '誘餌' : 'Lure'}</th>
                  <th className="py-1 pr-3 font-medium">{zh ? '次數 / tarpit' : 'Hits / tarpit'}</th>
                  <th className="py-1 font-medium">{zh ? '攻擊者自述任務' : 'Self-reported task'}</th>
                </tr>
              </thead>
              <tbody className="font-mono">
                {deception!.recent_hits.map((h) => {
                  const task = intelTask(h);
                  const a = h.attribution || {};
                  return (
                    <tr key={h.hit_id} className="border-t border-slate-800/70 align-top">
                      <td className={`py-1.5 pr-3 ${h.confirmed_llm_agent ? 'text-rose-300 font-bold' : 'text-amber-300'}`}>
                        {channelLabel(h, zh)}
                      </td>
                      <td className="py-1.5 pr-3 text-slate-300">
                        {a.pid ? (
                          <span title={(a.ancestry || []).map((p) => `${p.pid} ${p.command}`).join('\n')}>
                            pid {a.pid} · {a.process}
                          </span>
                        ) : (
                          h.peer_ip
                        )}
                        {h.containment && !h.local_peer && (
                          <span className="ml-1 text-emerald-300">({zh ? '已封鎖' : 'contained'})</span>
                        )}
                      </td>
                      <td className="py-1.5 pr-3 text-slate-400 truncate max-w-[220px]" title={h.lure_path || ''}>
                        {h.lure_label || (h.channel === 'honeyport' ? `tcp/${h.local_port}` : '—')}
                      </td>
                      <td className="py-1.5 pr-3 text-slate-300">
                        {h.count} / step {h.max_step}
                      </td>
                      <td className="py-1.5 text-slate-200 break-all">{task || '—'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
};

const Status: React.FC<{ ok: boolean; err: string | null | undefined }> = ({ ok, err }) =>
  ok ? (
    <span className="text-emerald-300">LISTEN</span>
  ) : (
    <span className="text-slate-500 truncate max-w-[160px]" title={err || ''}>
      {err ? 'ERROR' : 'OFF'}
    </span>
  );
