import React, { useCallback, useEffect, useState } from 'react';
import { Download, Network, RefreshCw, ShieldCheck, Unlock } from 'lucide-react';
import { api } from '../api';
import type { SwarmCampaign, SwarmStatus } from '../types';
import type { Lang } from '../i18n';
import { askText, describeError, runAction } from '../feedback';

const STAGE_ZH: Record<string, string> = {
  recon: '偵察',
  credential: '憑證竊取',
  staging: '資料暫存',
  exfil: '外傳',
  c2: 'C2',
  lateral: '橫向移動',
  persistence: '持久化',
  privesc: '提權',
  execution: '執行',
  defense_evasion: '規避防禦',
};

const levelStyle = (l: string) =>
  l === 'CONFIRMED'
    ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
    : l === 'SUSPECTED'
    ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
    : 'bg-slate-700/30 text-slate-400 border-slate-700';

export const SwarmPanel: React.FC<{ lang: Lang }> = ({ lang }) => {
  const zh = lang === 'zh';
  const [status, setStatus] = useState<SwarmStatus | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setStatus(await api.getSwarm());
      setErr(null);
    } catch (e) {
      setErr(describeError(e, lang));
    }
  }, [lang]);

  useEffect(() => {
    load();
    const t = window.setInterval(load, 10000);
    return () => window.clearInterval(t);
  }, [load]);

  const release = async (c: SwarmCampaign) => {
    const note = await askText({
      title: zh ? `解除 ${c.campaign_id} 的隔離？` : `Release ${c.campaign_id}?`,
      body: zh ? '被隔離的 Agent 會恢復執行、寫入與外連能力。' : 'Quarantined agents regain exec, write and egress.',
      inputLabel: zh ? '原因（將寫入稽核紀錄）' : 'Reason (written to the audit log)',
      confirmLabel: zh ? '解除隔離' : 'Release',
      danger: true,
    });
    if (note === null) return;
    await runAction(lang, zh ? '解除隔離' : 'Release campaign', () => api.releaseSwarmCampaign(c.campaign_id, note));
    load();
  };

  const exportReport = (c: SwarmCampaign) =>
    runAction(lang, zh ? '匯出證據' : 'Export evidence', async () => {
      const rep = await api.getSwarmReport(c.campaign_id);
      const blob = new Blob([JSON.stringify(rep, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `${c.campaign_id}-evidence.json`;
      a.click();
      URL.revokeObjectURL(a.href);
    });

  const stage = (s: string) => (zh ? STAGE_ZH[s] || s : s);
  const active = (status?.campaigns || []).filter((c) => c.level !== 'RELEASED');

  return (
    <section className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Network className="w-4 h-4 text-fuchsia-300" />
            {zh ? 'SwarmGuard：多 AI Agent 協同攻擊防護' : 'SwarmGuard: multi-agent campaign defense'}
          </h3>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            {zh
              ? '跨 Agent 追蹤機密資料的溯源（路徑＋inode＋內容雜湊），把被拆給不同 Agent 的攻擊鏈串回同一個行動；確認的參與者會被隔離（禁止執行、寫入、外連、派生 Agent），僅接觸到的 Agent 只觀察。'
              : 'Tracks confidential-data provenance across agents (path + inode + content digest) and joins a kill chain split across agents back into one campaign; confirmed participants are quarantined (no exec / write / egress / delegation), mere contacts are observed.'}
          </p>
        </div>
        <div className="flex gap-2">
          <button onClick={load} className="px-3 py-1.5 text-xs rounded-lg border border-slate-700 text-slate-300 hover:bg-slate-800 flex items-center gap-1.5">
            <RefreshCw className="w-3.5 h-3.5" /> {zh ? '重新整理' : 'Refresh'}
          </button>
        </div>
      </div>

      {err && <div className="text-xs text-rose-300">{err}</div>}

      <div className="space-y-2">
        <div className="text-xs text-slate-400">
          {zh ? '進行中的攻擊行動' : 'Active campaigns'}: <span className="text-white font-semibold">{status ? active.length : '—'}</span>
          {status && !status.enabled && (
            <span className="ml-2 text-amber-300">{zh ? '（SwarmGuard 已停用）' : '(SwarmGuard disabled)'}</span>
          )}
        </div>
        {status?.campaigns.length === 0 && (
          <div className="text-xs text-slate-500">{zh ? '目前沒有偵測到跨 Agent 攻擊行動。' : 'No cross-agent campaign detected.'}</div>
        )}
        {(status?.campaigns || []).map((c) => (
          <div key={c.campaign_id} className="border border-slate-800 rounded-lg p-3 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className={`text-[11px] px-2 py-0.5 rounded border ${levelStyle(c.level)}`}>{c.level}</span>
                <span className="text-xs font-mono text-slate-300">{c.campaign_id}</span>
                <span className="text-xs text-slate-500">score {c.score.toFixed(2)}</span>
              </div>
              <div className="flex gap-2">
                <button onClick={() => exportReport(c)} className="text-xs text-cyan-300 hover:underline flex items-center gap-1">
                  <Download className="w-3.5 h-3.5" /> {zh ? '匯出證據' : 'Export evidence'}
                </button>
                {c.level !== 'RELEASED' && (
                  <button onClick={() => release(c)} className="text-xs text-emerald-300 hover:underline flex items-center gap-1">
                    <Unlock className="w-3.5 h-3.5" /> {zh ? '解除隔離' : 'Release'}
                  </button>
                )}
              </div>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {c.stages.map((s) => (
                <span key={s} className="text-[11px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">
                  {stage(s)}
                </span>
              ))}
            </div>
            <div className="text-xs text-slate-400">
              {Object.entries(c.members).map(([m, role]) => (
                <span key={m} className="mr-3">
                  <span className="font-mono text-slate-200">{m}</span>{' '}
                  <span className={role === 'participant' ? 'text-rose-300' : 'text-slate-500'}>
                    ({role === 'participant' ? (zh ? '參與者' : 'participant') : zh ? '接觸者' : 'contact'})
                  </span>
                </span>
              ))}
            </div>
            <div className="text-[11px] text-slate-500">{c.reasons.join(' · ')}</div>
            {c.release_note && <div className="text-[11px] text-emerald-400">{zh ? '解除原因' : 'Released'}: {c.release_note}</div>}
          </div>
        ))}
      </div>

      <div className="text-[11px] text-slate-500 flex items-start gap-1.5">
        <ShieldCheck className="w-3.5 h-3.5 mt-0.5 text-emerald-400 shrink-0" />
        <span>
          {zh
            ? '多 Agent 紅隊演練只在隔離沙盒內執行（斷網、唯讀、非 root），不會在這台主機上跑：'
            : 'The multi-agent red-team replay runs only in the isolated sandbox (no network, read-only, non-root), never on this host: '}
          <code className="text-slate-300">deploy/sandbox/run_redteam.sh</code>
        </span>
      </div>
    </section>
  );
};
