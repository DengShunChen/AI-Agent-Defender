import React, { useEffect, useState } from 'react';
import { CheckCircle2, Clock, ShieldQuestion, XCircle, Zap } from 'lucide-react';
import type { ApprovalItem } from '../types';
import type { Lang } from '../i18n';
import { RiskMeter, SeverityBadge, TaintBadge } from './Badges';

interface Props {
  lang: Lang;
  approvals: ApprovalItem[];
  onDecide: (approvalId: string, decision: 'APPROVED' | 'DENIED', note: string) => Promise<boolean>;
  onSimulateHitl: () => Promise<boolean>;
}

/** An approval is a one-time permit: valid for a few minutes, and used up by one tool call. */
function decisionStatus(item: ApprovalItem, now: number, zh: boolean): { text: string; style: string } {
  const neutral = 'bg-slate-700/40 text-slate-300';
  if (item.status === 'DENIED') return { text: zh ? '已拒絕' : 'DENIED', style: 'bg-rose-500/15 text-rose-300' };
  if (item.status === 'CONSUMED') return { text: zh ? '已核准，許可已使用' : 'APPROVED, PERMIT USED', style: neutral };
  if (item.expires_at && item.expires_at * 1000 <= now) {
    return { text: zh ? '已核准，逾期未使用' : 'APPROVED, EXPIRED UNUSED', style: neutral };
  }
  const until = item.expires_at ? new Date(item.expires_at * 1000).toLocaleTimeString() : null;
  return {
    text: until ? (zh ? `已核准，${until} 前有效` : `APPROVED, VALID UNTIL ${until}`) : zh ? '已核准' : 'APPROVED',
    style: 'bg-emerald-500/15 text-emerald-300',
  };
}

export const ApprovalsTab: React.FC<Props> = ({ lang, approvals, onDecide, onSimulateHitl }) => {
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  const [now, setNow] = useState(Date.now);

  // Lets a permit turn into "expired" while the page is open
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 5000);
    return () => window.clearInterval(timer);
  }, []);

  // Oldest first: a new request is added at the bottom and never moves the buttons being clicked
  const pending = approvals
    .filter((a) => a.status === 'PENDING')
    .sort((a, b) => a.created_at.localeCompare(b.created_at));
  const resolved = approvals.filter((a) => a.status !== 'PENDING');

  const handleDecision = async (id: string, decision: 'APPROVED' | 'DENIED') => {
    setBusyId(id);
    try {
      await onDecide(id, decision, notes[id] || '');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0d1322] border border-slate-800/90 rounded-xl px-5 py-3.5">
        <div>
          <h2 className="text-base font-semibold text-white">
            {lang === 'zh' ? '人工審核佇列 (Human-in-the-Loop Approval Center)' : 'Human-in-the-Loop (HITL) Approval Center'}
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            {lang === 'zh'
              ? '當 AI Agent 嘗試執行高風險副作用工具（寄信、外部連線、敏感寫入）時，AegisAgent 會暫停執行並交由資安人員核准。'
              : 'High-risk agent tool calls (external email, sensitive writes, risky exec) are paused here for human operator sign-off.'}
          </p>
        </div>
        <button
          onClick={onSimulateHitl}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-fuchsia-500/20 hover:bg-fuchsia-500/30 text-fuchsia-200 border border-fuchsia-500/40 transition cursor-pointer"
        >
          <Zap className="w-3.5 h-3.5" />
          {lang === 'zh' ? '模擬觸發高風險工具審核' : 'Simulate HITL Tool Request'}
        </button>
      </div>

      {/* Pending Queue */}
      <div className="space-y-3">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-fuchsia-300 flex items-center gap-2">
          <Clock className="w-3.5 h-3.5" />
          {lang === 'zh' ? `待審核請求 (${pending.length})` : `Pending Approvals (${pending.length})`}
        </h3>

        {pending.length === 0 ? (
          <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-10 text-center">
            <ShieldQuestion className="w-8 h-8 text-slate-600 mx-auto mb-2" />
            <p className="text-xs text-slate-400">
              {lang === 'zh'
                ? '目前沒有待審核的 AI Agent 操作。點擊右上角按鈕可模擬高風險工具調用攔截！'
                : 'No pending HITL requests. Click the simulate button above to test an approval flow.'}
            </p>
          </div>
        ) : (
          pending.map((item) => (
            <div
              key={item.approval_id}
              className="bg-[#0d1322] border border-fuchsia-500/35 rounded-xl p-4 space-y-3"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-bold font-mono text-white">{item.tool_name}</span>
                    <span className="text-[11px] font-mono text-fuchsia-300 bg-fuchsia-500/15 px-2 py-0.5 rounded border border-fuchsia-500/30">
                      {item.approval_id}
                    </span>
                  </div>
                  <p className="text-xs text-slate-300 mt-1">{item.reason}</p>
                  <div className="flex flex-wrap items-center gap-1.5 mt-2">
                    <span className="text-[11px] font-mono text-slate-500">
                      {new Date(item.created_at).toLocaleString()} · sess:{item.session_id} · agent:{item.agent_id}
                    </span>
                    {item.session_taints.map((taint) => (
                      <TaintBadge key={taint} label={taint} />
                    ))}
                  </div>
                </div>
                <RiskMeter score={item.risk_score} />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <div className="text-[10px] uppercase text-slate-500 mb-1">Tool Arguments</div>
                  <pre className="text-[11px] font-mono bg-[#070b14] border border-slate-800 rounded-lg p-2.5 text-cyan-200 overflow-auto max-h-72 whitespace-pre-wrap wrap-anywhere">
                    {JSON.stringify(item.arguments, null, 2)}
                  </pre>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-slate-500 mb-1">Security Findings</div>
                  <div className="space-y-1.5">
                    {item.findings.length === 0 ? (
                      <div className="text-xs text-slate-400 bg-[#070b14] border border-slate-800 rounded-lg p-2.5">
                        {lang === 'zh' ? '依策略，這類工具需要人工審核。' : 'Policy requires human review for this tool tier.'}
                      </div>
                    ) : (
                      item.findings.map((f, i) => (
                        <div
                          key={i}
                          className="text-xs bg-[#070b14] border border-slate-800 rounded-lg p-2.5 flex items-center justify-between gap-2"
                        >
                          <span className="text-slate-200">{f.title}</span>
                          <SeverityBadge severity={f.severity} />
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800">
                <input
                  value={notes[item.approval_id] || ''}
                  onChange={(e) => setNotes((prev) => ({ ...prev, [item.approval_id]: e.target.value }))}
                  aria-label={`${lang === 'zh' ? '審核備註' : 'Reviewer note'} ${item.approval_id}`}
                  placeholder={lang === 'zh' ? '輸入審核備註（選填）...' : 'Reviewer note (optional)...'}
                  className="flex-1 min-w-[200px] bg-[#070b14] border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200"
                />
                <button
                  disabled={busyId !== null}
                  onClick={() => handleDecision(item.approval_id, 'APPROVED')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40 cursor-pointer disabled:opacity-50"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  {lang === 'zh' ? '核准放行 (Approve)' : 'Approve'}
                </button>
                <button
                  disabled={busyId !== null}
                  onClick={() => handleDecision(item.approval_id, 'DENIED')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/40 cursor-pointer disabled:opacity-50"
                >
                  <XCircle className="w-3.5 h-3.5" />
                  {lang === 'zh' ? '拒絕攔截 (Deny)' : 'Deny'}
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Resolved History */}
      {resolved.length > 0 && (
        <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
            {lang === 'zh' ? `已處理審核紀錄 (${resolved.length})` : `Decision History (${resolved.length})`}
          </h3>
          <div className="divide-y divide-slate-800/70">
            {resolved.map((item) => (
              <div key={item.approval_id} className="py-2.5 flex items-center justify-between gap-3 text-xs">
                <div>
                  <span className="font-mono font-semibold text-slate-200">{item.tool_name}</span>
                  <span className="text-slate-500 ml-2 font-mono">{item.approval_id}</span>
                  {item.reviewer_note && (
                    <span className="text-slate-400 ml-2">— {item.reviewer_note}</span>
                  )}
                </div>
                <span
                  className={`px-2 py-0.5 rounded text-[11px] font-semibold ${decisionStatus(item, now, lang === 'zh').style}`}
                >
                  {decisionStatus(item, now, lang === 'zh').text}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
