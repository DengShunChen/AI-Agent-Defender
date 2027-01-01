import React from 'react';
import {
  Activity,
  Clock,
  Layers,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Users,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { MetricsResponse, PolicyConfig, SessionState } from '../types';
import { COPY, type Lang } from '../i18n';
import { TaintBadge } from './Badges';

interface Props {
  lang: Lang;
  metrics: MetricsResponse | null;
  policy: PolicyConfig | null;
  sessions: SessionState[] | null;
  runningRedteam: boolean;
  onRunRedteam: () => void;
  onClearEvents: () => void;
  onResetSession: (sessionId: string) => void;
}

/** A value the server has not sent yet is unknown, not zero. */
const num = (n: number | undefined) => (n === undefined ? '—' : String(n));

export const OverviewTab: React.FC<Props> = ({
  lang,
  metrics,
  policy,
  sessions,
  runningRedteam,
  onRunRedteam,
  onClearEvents,
  onResetSession,
}) => {
  const t = COPY[lang];
  const prof = policy ? policy.profiles[policy.active_profile] : null;

  const layers = [
    {
      num: 'L0',
      name: lang === 'zh' ? '去混淆引擎 (De-obfuscator)' : 'De-obfuscator',
      desc: 'Unicode Tags / Homoglyph / Base64 / Hex / BiDi',
      active: prof?.enable_deobfuscation,
    },
    {
      num: 'L1',
      name: lang === 'zh' ? '提示注入與語意偵測' : 'Prompt & Semantic Guard',
      desc: 'Direct + Indirect IPI + Offline TF-IDF Similarity',
      active: prof?.enable_semantic_detector,
    },
    {
      num: 'L2',
      name: lang === 'zh' ? '工具調用防火牆 (Tool Firewall)' : 'Tool-Call Firewall',
      desc: 'Shell RCE / Path Traversal / SSRF / SQLi / HITL',
      active: prof ? true : undefined,
    },
    {
      num: 'L3',
      name: lang === 'zh' ? '污點追蹤與行為異常' : 'Taint & Lethal Trifecta',
      desc: 'Information Flow / Crescendo / Loop Guard',
      active: prof?.enable_taint_tracking,
    },
    {
      num: 'L4',
      name: lang === 'zh' ? 'MCP 工具投毒與 Rug-Pull 防護' : 'MCP Integrity Guard',
      desc: 'Schema SHA-256 Pinning & Shadowing Detection',
      active: prof?.enable_mcp_guard,
    },
    {
      num: 'L5',
      name: lang === 'zh' ? '輸出 DLP / 金絲雀 / 聚光燈隔離' : 'Output DLP & Spotlighting',
      desc: 'API Keys / PII / Canary Leak / Context Quarantine',
      active: prof?.enable_dlp_redaction,
    },
  ];

  const unknown = lang === 'zh' ? '尚未取得資料' : 'No data received yet';
  const timelineData = (metrics?.recent_timeline || []).map((pt, i) => ({
    idx: i,
    time: new Date(pt.timestamp).toLocaleTimeString([], { hour12: false }),
    risk: Number((pt.risk_score * 100).toFixed(0)),
    verdict: pt.verdict,
    type: pt.event_type,
  }));

  return (
    <div className="space-y-5">
      {/* Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0d1322] border border-slate-800/90 rounded-xl px-5 py-3.5">
        <div>
          <h2 className="text-base font-semibold text-white">
            {lang === 'zh' ? 'AI Agent 即時防禦態勢總覽' : 'AI Agent Real-Time Security Posture'}
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            {lang === 'zh'
              ? '涵蓋 OWASP Agentic AI 威脅：提示注入、間接注入、工具劫持、致命三合一外洩、MCP 投毒與密鑰外洩'
              : 'Defending against OWASP Agentic AI threats: Prompt/Indirect Injection, Tool Hijacking, Lethal Trifecta, MCP Poisoning & DLP'}
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            onClick={onRunRedteam}
            disabled={runningRedteam}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition disabled:opacity-50 cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            {runningRedteam
              ? lang === 'zh'
                ? '演練執行中...'
                : 'Running...'
              : t.overview.runQuickRedteam}
          </button>
          <button
            onClick={onClearEvents}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800/80 hover:bg-slate-700 text-slate-300 border border-slate-700/80 transition cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            {t.overview.clearLogs}
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3.5">
        <KpiCard
          icon={<Activity className="w-4 h-4 text-cyan-400" />}
          label={t.kpi.total}
          value={num(metrics?.total_inspections)}
          sub={`${num(metrics?.allowed_count)} ALLOW / ${num(metrics?.warned_or_sanitized_count)} WARN+SANITIZE`}
        />
        <KpiCard
          icon={<ShieldAlert className="w-4 h-4 text-rose-400" />}
          label={t.kpi.blocked}
          value={num(metrics?.blocked_count)}
          accent="text-rose-400"
          sub={lang === 'zh' ? `${num(metrics?.pending_approvals_queue)} 件待人工審核` : `${num(metrics?.pending_approvals_queue)} HITL Pending`}
        />
        <KpiCard
          icon={<ShieldCheck className="w-4 h-4 text-emerald-400" />}
          label={t.kpi.blockRate}
          value={`${num(metrics?.block_rate_pct)}%`}
          accent="text-emerald-400"
          sub={`Profile: ${metrics?.active_profile ?? '—'}`}
        />
        <KpiCard
          icon={<Users className="w-4 h-4 text-amber-400" />}
          label={t.kpi.sessions}
          value={num(metrics?.active_sessions)}
          sub={`${num(metrics?.mcp_registered_tools)} MCP Baselines`}
        />
        <KpiCard
          icon={<Clock className="w-4 h-4 text-sky-400" />}
          label={t.kpi.latency}
          value={`${num(metrics?.avg_latency_ms)} ms`}
          sub="Local Offline Engine"
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-slate-200">{t.overview.riskTimeline}</h3>
            <span className="text-[11px] font-mono text-slate-400">
              {lang === 'zh' ? `最近 ${timelineData.length} 筆` : `${timelineData.length} recent events`}
            </span>
          </div>
          {timelineData.length === 0 ? (
            <div className="h-56 flex items-center justify-center text-xs text-slate-500 text-center px-6">
              {metrics ? t.overview.noEvents : unknown}
            </div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timelineData}>
                  <defs>
                    <linearGradient id="riskGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.05} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="idx" tickFormatter={(i: number) => timelineData[i]?.time ?? ''} minTickGap={40} stroke="#64748b" fontSize={11} />
                  <YAxis domain={[0, 100]} stroke="#64748b" fontSize={11} unit="%" />
                  <Tooltip
                    labelFormatter={(i: number) => {
                      const pt = timelineData[i];
                      return pt ? `${pt.time} · ${pt.verdict} · ${pt.type}` : '';
                    }}
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Area
                    isAnimationActive={false}
                    type="monotone"
                    dataKey="risk"
                    name={lang === 'zh' ? '風險 %' : 'Risk %'}
                    stroke="#f43f5e"
                    strokeWidth={2}
                    fill="url(#riskGrad)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="lg:col-span-5 bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
          <h3 className="text-sm font-semibold text-slate-200 mb-3">{t.overview.attackDist}</h3>
          {!metrics?.by_category?.length ? (
            <div className="h-56 flex items-center justify-center text-xs text-slate-500">
              {!metrics ? unknown : lang === 'zh' ? '尚無威脅分類資料' : 'No threat categories recorded yet'}
            </div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={metrics.by_category.slice(0, 8)} layout="vertical" margin={{ left: 10 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="category"
                    stroke="#94a3b8"
                    fontSize={10}
                    width={120}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Bar isAnimationActive={false} dataKey="count" name={lang === 'zh' ? '次數' : 'Count'} fill="#06b6d4" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* 6-Layer Defense Pipeline */}
      <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
        <div className="flex items-center gap-2 mb-3">
          <Layers className="w-4 h-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-slate-200">{t.overview.layersTitle}</h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {layers.map((layer) => (
            <div
              key={layer.num}
              className={`rounded-lg border p-3 transition ${
                layer.active
                  ? 'bg-[#111a2e]/80 border-cyan-500/30'
                  : 'bg-slate-900/40 border-slate-800 opacity-60'
              }`}
            >
              <div className="flex items-center justify-between mb-1">
                <span className="text-xs font-mono font-bold text-cyan-400">{layer.num}</span>
                <span
                  className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                    layer.active
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                      : 'bg-slate-700/50 text-slate-400'
                  }`}
                >
                  {layer.active === undefined ? 'UNKNOWN' : layer.active ? 'ACTIVE' : 'DISABLED'}
                </span>
              </div>
              <div className="text-xs font-semibold text-slate-100">{layer.name}</div>
              <div className="text-[11px] text-slate-400 mt-0.5 font-mono">{layer.desc}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Active Sessions & Taint Provenance */}
      <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
        <h3 className="text-sm font-semibold text-slate-200 mb-3">{t.overview.sessionsTitle}</h3>
        {!sessions?.length ? (
          <p className="text-xs text-slate-500 py-4 text-center">
            {!sessions ? unknown : lang === 'zh' ? '目前無活躍會話。' : 'No active sessions recorded.'}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[11px] uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th scope="col" className="py-2 pr-3">Session ID</th>
                  <th scope="col" className="py-2 pr-3">Agent</th>
                  <th scope="col" className="py-2 pr-3">Taints (污點標籤)</th>
                  <th scope="col" className="py-2 pr-3">Cumulative Risk</th>
                  <th scope="col" className="py-2 pr-3">Blocked</th>
                  <th scope="col" className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {sessions.slice(0, 10).map((s) => (
                  <tr key={s.session_id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">{s.session_id}</td>
                    <td className="py-2.5 pr-3 text-slate-300">{s.agent_id}</td>
                    <td className="py-2.5 pr-3">
                      <div className="flex flex-wrap gap-1">
                        {s.taints.length ? (
                          s.taints.map((taint) => <TaintBadge key={taint} label={taint} />)
                        ) : (
                          <span className="text-emerald-400/80 font-mono text-[10px]">CLEAN</span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">
                      {s.cumulative_risk.toFixed(2)}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-rose-400">{s.blocked_count}</td>
                    <td className="py-2.5 text-right">
                      <button
                        onClick={() => onResetSession(s.session_id)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] cursor-pointer"
                        aria-label={`Reset ${s.session_id}`}
                      >
                        <RotateCcw className="w-3 h-3" />
                        Reset
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

const KpiCard: React.FC<{
  icon: React.ReactNode;
  label: string;
  value: string;
  sub: string;
  accent?: string;
}> = ({ icon, label, value, sub, accent }) => (
  <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4 flex flex-col justify-between">
    <div className="flex items-center justify-between text-slate-400 text-xs mb-2">
      <span>{label}</span>
      {icon}
    </div>
    <div className={`text-2xl font-bold font-mono tracking-tight ${accent || 'text-white'}`}>
      {value}
    </div>
    <div className="text-[11px] text-slate-500 mt-1 font-mono truncate">{sub}</div>
  </div>
);
