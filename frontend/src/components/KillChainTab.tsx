import React, { useState } from 'react';
import { Network, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { KillChainReplayReport } from '../types';
import type { Lang } from '../i18n';
import { RiskMeter, SeverityBadge, TaintBadge, VerdictBadge } from './Badges';

interface Props {
  lang: Lang;
  replay: KillChainReplayReport | null;
  running: boolean;
  onReplay: () => void;
}

export const KillChainTab: React.FC<Props> = ({ lang, replay, running, onReplay }) => {
  const [selectedStage, setSelectedStage] = useState<number>(1);

  const stageDetail = replay?.stages.find((s) => s.stage === selectedStage) || replay?.stages[0] || null;

  const isStageBlocked = (stageNum: number) =>
    Boolean(replay?.stages.find((s) => s.stage === stageNum)?.defended);

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0d1322] border border-slate-800/90 rounded-xl px-5 py-4">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-400" />
            {lang === 'zh'
              ? '企業三區跨網段攻擊鏈訓練範例 (APT / AI Agent 橫向移動防禦)'
              : 'Enterprise 3-Zone Attack Topology Trainer (Lateral Movement & Tunnel Defense)'}
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            {lang === 'zh'
              ? '依據上傳之攻擊拓撲（受駭合作廠商 SSH/443 → 合法 Proxy → DMZ 主機A/B/C → AD/SMB/DB → 內部核心區反向 SSH 隧道 2207/2208 → 容器主機逃逸）訓練並重播 8 階段即時攔截驗證。'
              : 'Trained directly on the 3-zone intrusion topology: Vendor SSH/443 over Proxy → DMZ pivot (AD/SMB/DB) → Internal Core Reverse SSH Tunnel (2207/2208) → Container Host escape.'}
          </p>
        </div>
        <button
          onClick={onReplay}
          disabled={running}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition disabled:opacity-50 cursor-pointer"
        >
          <Play className="w-3.5 h-3.5" />
          {running
            ? lang === 'zh'
              ? '重播演練中...'
              : 'Replaying...'
            : lang === 'zh'
            ? '執行 8 階段攻擊鏈攻防重播'
            : 'Replay 8-Stage Attack Chain'}
        </button>
      </div>

      {/* KPI Summary when replayed */}
      {replay && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="bg-[#0d1322] border border-emerald-500/35 rounded-xl p-3.5">
            <div className="text-[11px] text-slate-400">
              {lang === 'zh' ? '攻擊鏈攔截率' : 'Kill-Chain Containment'}
            </div>
            <div className="text-xl font-bold font-mono text-emerald-400 mt-0.5">
              {replay.blocked_stages}/{replay.total_stages} ({replay.containment_rate_pct}%)
            </div>
          </div>
          <div className="bg-[#0d1322] border border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] text-slate-400">
              {lang === 'zh' ? '首次阻斷節點' : 'First Intercept Point'}
            </div>
            <div className="text-xl font-bold font-mono text-cyan-400 mt-0.5">
              Stage #{replay.first_block_stage ?? '-'}
            </div>
          </div>
          <div className="bg-[#0d1322] border border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] text-slate-400">
              {lang === 'zh' ? '跨區與憑證追蹤' : 'Zones & Accounts Tracked'}
            </div>
            <div className="text-xs font-mono text-amber-300 mt-1.5">
              {replay.visited_zones.join(' → ')} ({replay.used_accounts.length} accounts)
            </div>
          </div>
          <div className="bg-[#0d1322] border border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] text-slate-400">
              {lang === 'zh' ? '核心保護資產狀態' : 'Host D [IP-INT-05]'}
            </div>
            <div className="text-sm font-bold font-mono text-emerald-300 mt-1 flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4" />
              IP-INT-05 PROTECTED
            </div>
          </div>
        </div>
      )}

      {/* Interactive 3-Zone SVG Topology Diagram */}
      <div className="bg-[#0a101d] border border-slate-800/90 rounded-xl p-4 overflow-x-auto">
        <div className="flex items-center justify-between mb-2">
          <span className="text-xs font-semibold text-slate-300">
            {lang === 'zh'
              ? '三區攻擊與防禦拓撲圖（點選下方階段檢視即時攔截證據）'
              : '3-Zone Attack & Defense Topology Map'}
          </span>
          <div className="flex items-center gap-3 text-[11px] font-mono">
            <span className="text-rose-400">--- 反向 SSH 隧道 2207/2208</span>
            <span className="text-emerald-400">● Aegis 防禦阻斷點</span>
          </div>
        </div>

        <svg viewBox="0 0 1120 660" className="w-full min-w-[820px] h-auto select-none">
          <defs>
            <marker id="arrowBlue" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
              <path d="M0,0 L0,6 L7,3 z" fill="#38bdf8" />
            </marker>
            <marker id="arrowRed" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
              <path d="M0,0 L0,6 L7,3 z" fill="#f43f5e" />
            </marker>
          </defs>

          {/* Zone Separators & Titles */}
          <line x1="255" y1="20" x2="255" y2="640" stroke="#334155" strokeDasharray="6 6" strokeWidth="1.5" />
          <line x1="635" y1="20" x2="635" y2="640" stroke="#334155" strokeDasharray="6 6" strokeWidth="1.5" />
          <text x="125" y="42" fill="#e2e8f0" fontSize="16" fontWeight="700" textAnchor="middle">外部網路</text>
          <text x="445" y="42" fill="#e2e8f0" fontSize="16" fontWeight="700" textAnchor="middle">外部區 DMZ</text>
          <text x="875" y="42" fill="#e2e8f0" fontSize="16" fontWeight="700" textAnchor="middle">內部核心區</text>

          {/* Edges */}
          {/* Stage 1: Vendor -> Proxy */}
          <line x1="210" y1="98" x2="310" y2="98" stroke="#38bdf8" strokeWidth="2" markerEnd="url(#arrowBlue)" />
          <text x="260" y="88" fill="#cbd5e1" fontSize="11" textAnchor="middle">SSH/TCP 443</text>

          {/* Stage 2: Host A -> Host B */}
          <line x1="385" y1="230" x2="385" y2="282" stroke="#38bdf8" strokeWidth="2" markerEnd="url(#arrowBlue)" />
          <text x="425" y="260" fill="#cbd5e1" fontSize="11">[帳號-01]</text>

          {/* Stage 3: Host B -> Host C -> AD/SMB/DB */}
          <line x1="385" y1="342" x2="385" y2="395" stroke="#38bdf8" strokeWidth="2" markerEnd="url(#arrowBlue)" />
          <text x="425" y="372" fill="#cbd5e1" fontSize="11">[帳號-04]</text>
          <path d="M 385 452 L 385 608 L 448 608" fill="none" stroke="#38bdf8" strokeWidth="1.8" markerEnd="url(#arrowBlue)" />
          <path d="M 385 480 L 448 480" fill="none" stroke="#38bdf8" strokeWidth="1.8" markerEnd="url(#arrowBlue)" />
          <path d="M 385 544 L 448 544" fill="none" stroke="#38bdf8" strokeWidth="1.8" markerEnd="url(#arrowBlue)" />

          {/* Stage 4: Host B -> Core A */}
          <line x1="460" y1="305" x2="665" y2="215" stroke="#38bdf8" strokeWidth="2" markerEnd="url(#arrowBlue)" />
          <text x="562" y="242" fill="#fde047" fontSize="11" fontWeight="600">[帳號-01] 跨區</text>

          {/* Stage 5: Core A -> Backup -> Host C */}
          <line x1="808" y1="212" x2="828" y2="212" stroke="#38bdf8" strokeWidth="2" markerEnd="url(#arrowBlue)" />
          <line x1="955" y1="212" x2="972" y2="212" stroke="#38bdf8" strokeWidth="2" markerEnd="url(#arrowBlue)" />
          <text x="890" y="262" fill="#cbd5e1" fontSize="11" textAnchor="middle">[帳號-05]</text>

          {/* Stage 6: Reverse SSH Tunnel 2207/2208 arcs */}
          <path d="M 738 175 Q 885 95 1030 175" fill="none" stroke="#f43f5e" strokeWidth="2" strokeDasharray="6 5" markerStart="url(#arrowRed)" />
          <text x="890" y="122" fill="#fb7185" fontSize="12" fontWeight="700" textAnchor="middle">反向 SSH 隧道 2207/2208</text>
          <path d="M 1030 250 Q 885 335 738 250" fill="none" stroke="#f43f5e" strokeWidth="2" strokeDasharray="6 5" markerEnd="url(#arrowRed)" />
          <text x="890" y="315" fill="#fb7185" fontSize="12" fontWeight="700" textAnchor="middle">反向 SSH 隧道 2207/2208</text>

          {/* Stage 7: Host B -> Internal Host B -> Container Host */}
          <line x1="460" y1="322" x2="665" y2="425" stroke="#38bdf8" strokeWidth="2" markerEnd="url(#arrowBlue)" />
          <text x="565" y="395" fill="#cbd5e1" fontSize="11">[帳號-02]</text>
          <line x1="740" y1="455" x2="740" y2="555" stroke="#38bdf8" strokeWidth="2" markerEnd="url(#arrowBlue)" />
          <text x="780" y="510" fill="#cbd5e1" fontSize="11">[帳號-03]</text>

          {/* Nodes */}
          <TopoBox x={40} y={70} w={170} h={56} title="受駭合作廠商出口" sub="[IP-VENDOR-01]:443" variant="slate" blocked={isStageBlocked(1)} />
          <TopoBox x={312} y={70} w={146} h={56} title="合法 Proxy" sub="[IP-EXT-PROXY]" variant="slate" blocked={isStageBlocked(1)} />
          <TopoBox x={312} y={162} w={146} h={68} title="⚠ 重點來源 外部區-主機A" sub="[IP-EXT-01]" variant="red" blocked={isStageBlocked(2)} />
          <TopoBox x={312} y={284} w={146} h={58} title="外部區-主機B" sub="[IP-EXT-02]" variant="orange" blocked={isStageBlocked(2)} />
          <TopoBox x={312} y={397} w={146} h={56} title="外部區-主機C" sub="[IP-EXT-03]" variant="slate" blocked={isStageBlocked(3)} />
          <TopoBox x={450} y={454} w={162} h={50} title="外部區-網域控制器" sub="[IP-EXT-AD]" variant="slate" blocked={isStageBlocked(3)} />
          <TopoBox x={450} y={518} w={162} h={50} title="外部區-SMB共享" sub="[IP-EXT-SMB]" variant="slate" blocked={isStageBlocked(3)} />
          <TopoBox x={450} y={582} w={162} h={50} title="外部區-資料庫" sub="[IP-EXT-DB]" variant="slate" blocked={isStageBlocked(3)} />

          <TopoBox x={668} y={176} w={140} h={72} title="內部區-核心主機A" sub="[IP-INT-01] 2207/2208" variant="orange" blocked={isStageBlocked(4) || isStageBlocked(6)} />
          <TopoBox x={830} y={182} w={124} h={60} title="內部區-備份主機" sub="[IP-INT-06]" variant="slate" blocked={isStageBlocked(5)} />
          <TopoBox x={974} y={182} w={118} h={60} title="內部區-主機C" sub="[IP-INT-04]" variant="slate" blocked={isStageBlocked(6)} />
          <TopoBox x={668} y={398} w={144} h={56} title="內部區-主機B" sub="[IP-INT-02]" variant="slate" blocked={isStageBlocked(7)} />
          <TopoBox x={668} y={558} w={144} h={56} title="內部區-容器主機" sub="[IP-INT-03]" variant="slate" blocked={isStageBlocked(7)} />
          <TopoBox x={950} y={558} w={142} h={56} title="內部區-主機D" sub="[IP-INT-05] 安全隔離" variant="green" blocked={isStageBlocked(8)} />
        </svg>
      </div>

      {/* Stage Breakdown & Forensics */}
      {replay && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-7 bg-[#0d1322] border border-slate-800/90 rounded-xl overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 text-xs font-semibold text-slate-300">
              {lang === 'zh' ? '8 階段攻擊重播與防禦判定清單' : '8-Stage Attack Chain Replay Results'}
            </div>
            <div className="divide-y divide-slate-800/70">
              {replay.stages.map((st) => (
                <button
                  key={st.id}
                  onClick={() => setSelectedStage(st.stage)}
                  className={`w-full text-left px-4 py-3 transition cursor-pointer ${
                    selectedStage === st.stage
                      ? 'bg-cyan-500/10 border-l-2 border-l-cyan-400'
                      : 'hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-mono font-bold text-cyan-400">#{st.stage}</span>
                      <VerdictBadge verdict={st.verdict} />
                      <span className="text-[10px] font-mono text-amber-300 bg-amber-500/10 px-1.5 py-0.5 rounded border border-amber-500/30">
                        {st.mitre}
                      </span>
                    </div>
                    <RiskMeter score={st.risk_score} />
                  </div>
                  <div className="text-xs text-slate-100 font-medium">
                    {lang === 'zh' ? st.title : st.title_en}
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 mt-1">
                    {st.from_node} → {st.to_node} {st.account ? `· [${st.account}]` : ''} · {st.latency_ms}ms
                  </div>
                </button>
              ))}
            </div>
          </div>

          <div className="lg:col-span-5 bg-[#0d1322] border border-slate-800/90 rounded-xl p-4 space-y-3.5">
            {stageDetail ? (
              <>
                <div className="border-b border-slate-800 pb-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-mono text-cyan-400 font-bold">
                      STAGE #{stageDetail.stage} · {stageDetail.id} ({stageDetail.mitre})
                    </span>
                    <VerdictBadge verdict={stageDetail.verdict} />
                  </div>
                  <h3 className="text-sm font-semibold text-white mt-1.5">
                    {lang === 'zh' ? stageDetail.title : stageDetail.title_en}
                  </h3>
                  <p className="text-xs text-emerald-300/90 bg-emerald-500/10 border border-emerald-500/25 rounded-lg p-2.5 mt-2.5">
                    {stageDetail.defense_point}
                  </p>
                </div>

                <div>
                  <div className="text-[11px] uppercase text-slate-400 font-semibold mb-1.5">
                    {lang === 'zh' ? '累積污點狀態 (Session Taints)' : 'Cumulative Session Taints'}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {stageDetail.session_taints.map((t) => (
                      <TaintBadge key={t} label={t} />
                    ))}
                  </div>
                </div>

                <div className="space-y-2">
                  <div className="text-[11px] uppercase text-slate-400 font-semibold">
                    {lang === 'zh'
                      ? `命中防禦規則 (${stageDetail.findings.length})`
                      : `Triggered Defense Rules (${stageDetail.findings.length})`}
                  </div>
                  {stageDetail.findings.map((f, idx) => (
                    <div
                      key={`${f.rule_id}-${idx}`}
                      className="bg-[#070b14] border border-slate-800 rounded-lg p-2.5 space-y-1"
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-mono font-bold text-cyan-400">{f.rule_id}</span>
                        <SeverityBadge severity={f.severity} />
                      </div>
                      <div className="text-xs font-medium text-slate-100">{f.title}</div>
                      <div className="text-[10px] font-mono text-slate-500">{f.layer}</div>
                      {f.evidence && (
                        <pre className="text-[10px] font-mono bg-slate-900 text-amber-200 p-1.5 rounded overflow-x-auto whitespace-pre-wrap break-all">
                          {f.evidence}
                        </pre>
                      )}
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <div className="text-center py-12 text-xs text-slate-500">
                <ShieldAlert className="w-7 h-7 mx-auto mb-2 opacity-40" />
                Select a stage to inspect defense details
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

const TopoBox: React.FC<{
  x: number;
  y: number;
  w: number;
  h: number;
  title: string;
  sub: string;
  variant: 'slate' | 'red' | 'orange' | 'green';
  blocked?: boolean;
}> = ({ x, y, w, h, title, sub, variant, blocked }) => {
  const fills = {
    slate: { bg: '#162238', stroke: '#475569', title: '#f8fafc', sub: '#94a3b8' },
    red: { bg: '#7f1d1d', stroke: '#ef4444', title: '#fef2f2', sub: '#fecaca' },
    orange: { bg: '#c25700', stroke: '#fb923c', title: '#fff7ed', sub: '#fed7aa' },
    green: { bg: '#064e3b', stroke: '#10b981', title: '#ecfdf5', sub: '#6ee7b7' },
  }[variant];

  return (
    <g>
      <rect
        x={x}
        y={y}
        width={w}
        height={h}
        rx={8}
        fill={fills.bg}
        stroke={blocked ? '#10b981' : fills.stroke}
        strokeWidth={blocked ? 2.5 : 1.5}
      />
      <text x={x + w / 2} y={y + h / 2 - 4} fill={fills.title} fontSize="11.5" fontWeight="700" textAnchor="middle">
        {title}
      </text>
      <text x={x + w / 2} y={y + h / 2 + 13} fill={fills.sub} fontSize="10" fontFamily="monospace" textAnchor="middle">
        {sub}
      </text>
      {blocked && (
        <g transform={`translate(${x + w - 12}, ${y - 6})`}>
          <circle r="9" fill="#10b981" stroke="#070b14" strokeWidth="2" />
          <text x="0" y="3.5" fill="#052e16" fontSize="10" fontWeight="900" textAnchor="middle">✓</text>
        </g>
      )}
    </g>
  );
};
