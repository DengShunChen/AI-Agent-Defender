import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Filter, Search, ShieldAlert } from 'lucide-react';
import type { SecurityEvent } from '../types';
import type { Lang } from '../i18n';
import { EVENT_LIMIT } from '../telemetry';
import { RiskMeter, SeverityBadge, VerdictBadge } from './Badges';

interface Props {
  lang: Lang;
  events: SecurityEvent[];
}

// Listed even before one arrives; other types are added from the data
const KNOWN_TYPES = [
  'prompt', 'indirect_prompt', 'tool_call', 'tool_execution', 'output_dlp', 'mcp_scan', 'agent_message',
  'behavior_alert', 'swarm_campaign', 'host_edr', 'deception_hit', 'response_action', 'blueteam_patrol',
  'blueteam_soar', 'ledger_tamper', 'event_log_tamper',
];

export const EventsTab: React.FC<Props> = ({ lang, events }) => {
  const [verdictFilter, setVerdictFilter] = useState<string>('ALL');
  const [typeFilter, setTypeFilter] = useState<string>('ALL');
  const [query, setQuery] = useState<string>('');
  // Holds the event itself: it stays open while live events arrive, even after it leaves the list
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const detailRef = useRef<HTMLDivElement>(null);

  const types = useMemo(
    () => [...new Set([...KNOWN_TYPES, ...events.map((e) => e.event_type)])],
    [events],
  );

  const filtered = useMemo(() => {
    return events.filter((e) => {
      if (verdictFilter !== 'ALL' && e.verdict !== verdictFilter) return false;
      if (typeFilter !== 'ALL' && e.event_type !== typeFilter) return false;
      if (query.trim()) {
        const q = query.toLowerCase();
        const hay = `${e.event_id} ${e.session_id} ${e.summary} ${e.primary_category || ''} ${JSON.stringify(e.payload)}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [events, verdictFilter, typeFilter, query]);

  // Pick the newest event at first, and again when the filters change or the log is cleared,
  // but never just because a live event arrived.
  const filterKey = `${verdictFilter}|${typeFilter}|${query}`;
  const pickedFor = useRef<string | null>(null);
  useEffect(() => {
    if (filtered.length === 0) {
      setSelected(null);
      pickedFor.current = null;
    } else if (pickedFor.current !== filterKey) {
      pickedFor.current = filterKey;
      setSelected((cur) => (cur && filtered.some((e) => e.event_id === cur.event_id) ? cur : filtered[0]));
    }
  }, [filtered, filterKey]);

  const openEvent = (ev: SecurityEvent) => {
    setSelected(ev);
    // In the stacked (narrow) layout the detail pane is below the list
    if (window.matchMedia('(width < 64rem)').matches) detailRef.current?.scrollIntoView({ block: 'start' });
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
      {/* Left: Event Stream Table */}
      <div className="lg:col-span-7 bg-[#0d1322] border border-slate-800/90 rounded-xl flex flex-col overflow-hidden">
        <div className="p-3.5 border-b border-slate-800 flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 min-w-[180px]">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
            <input
              type="search"
              aria-label={lang === 'zh' ? '搜尋事件' : 'Search events'}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={lang === 'zh' ? '搜尋事件 ID、會話、摘要或負載...' : 'Search event, session, payload...'}
              className="w-full bg-[#070b14] border border-slate-700/80 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Filter className="w-3.5 h-3.5 text-slate-500" />
            <select
              aria-label={lang === 'zh' ? '依判定篩選' : 'Filter by verdict'}
              value={verdictFilter}
              onChange={(e) => setVerdictFilter(e.target.value)}
              className="bg-[#070b14] border border-slate-700/80 rounded-lg px-2 py-1.5 text-xs text-slate-200"
            >
              <option value="ALL">{lang === 'zh' ? '所有判定' : 'All verdicts'}</option>
              <option value="BLOCK">BLOCK</option>
              <option value="PENDING_APPROVAL">PENDING_APPROVAL</option>
              <option value="SANITIZE">SANITIZE</option>
              <option value="WARN">WARN</option>
              <option value="ALLOW">ALLOW</option>
            </select>
            <select
              aria-label={lang === 'zh' ? '依事件類型篩選' : 'Filter by event type'}
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="bg-[#070b14] border border-slate-700/80 rounded-lg px-2 py-1.5 text-xs text-slate-200"
            >
              <option value="ALL">{lang === 'zh' ? '所有類型' : 'All types'}</option>
              {types.map((type) => (
                <option key={type} value={type}>
                  {type}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="px-4 py-1.5 border-b border-slate-800 text-[11px] text-slate-400">
          {lang === 'zh'
            ? `顯示 ${filtered.length} / ${events.length} 筆（僅保留最近 ${EVENT_LIMIT} 筆）`
            : `Showing ${filtered.length} of ${events.length} (latest ${EVENT_LIMIT} only)`}
        </div>
        <div className="overflow-y-auto max-h-[60dvh] lg:max-h-[680px] divide-y divide-slate-800/70">
          {filtered.length === 0 ? (
            <div className="p-10 text-center text-xs text-slate-500">
              {lang === 'zh' ? '無符合條件的安全事件' : 'No matching security events'}
            </div>
          ) : (
            filtered.map((ev) => {
              const active = selected?.event_id === ev.event_id;
              return (
                <button
                  key={ev.event_id}
                  onClick={() => openEvent(ev)}
                  aria-current={active || undefined}
                  className={`w-full text-left px-4 py-3 transition cursor-pointer ${
                    active ? 'bg-cyan-500/10 border-l-2 border-l-cyan-400' : 'hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <div className="flex items-center gap-2 min-w-0">
                      <VerdictBadge verdict={ev.verdict} />
                      <span className="text-[11px] font-mono text-slate-400 bg-slate-800/80 px-1.5 py-0.5 rounded">
                        {ev.event_type}
                      </span>
                      {ev.primary_category && (
                        <span className="text-[11px] font-mono text-cyan-300 truncate">
                          {ev.primary_category}
                        </span>
                      )}
                    </div>
                    <RiskMeter score={ev.risk_score} />
                  </div>
                  <div className="text-xs text-slate-200 truncate">{ev.summary}</div>
                  <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 mt-1">
                    <span>
                      {ev.event_id} · sess:{ev.session_id}
                    </span>
                    <span>
                      {ev.latency_ms}ms · {new Date(ev.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Right: Deep Forensics Inspector */}
      <div ref={detailRef} className="scroll-mt-4 lg:col-span-5 bg-[#0d1322] border border-slate-800/90 rounded-xl p-4 overflow-y-auto max-h-[740px]">
        {!selected ? (
          <div className="h-full flex flex-col items-center justify-center text-slate-500 text-xs py-16">
            <ShieldAlert className="w-8 h-8 mb-2 opacity-40" />
            {lang === 'zh' ? '點選左側事件以檢視完整鑑識追蹤' : 'Select an event to inspect full forensic trace'}
          </div>
        ) : (
          <div className="space-y-4">
            <div className="flex items-start justify-between gap-2 border-b border-slate-800 pb-3">
              <div>
                <div className="flex items-center gap-2">
                  <VerdictBadge verdict={selected.verdict} />
                  <span className="text-xs font-mono text-slate-400">{selected.event_id}</span>
                </div>
                <h3 className="text-sm font-semibold text-white mt-2">{selected.summary}</h3>
                <p className="text-[11px] font-mono text-slate-400 mt-1">
                  Session: {selected.session_id} · Agent: {selected.agent_id} · {selected.latency_ms} ms
                </p>
              </div>
              <div className="text-right">
                <div className="text-[10px] uppercase text-slate-500">Risk Score</div>
                <div
                  className={`text-xl font-bold font-mono ${
                    selected.risk_score >= 0.7
                      ? 'text-rose-400'
                      : selected.risk_score >= 0.4
                      ? 'text-amber-400'
                      : 'text-emerald-400'
                  }`}
                >
                  {selected.risk_score.toFixed(2)}
                </div>
              </div>
            </div>

            {/* Findings */}
            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                {lang === 'zh' ? `觸發防禦規則 (${selected.findings.length})` : `Triggered Rules (${selected.findings.length})`}
              </h4>
              {selected.findings.length === 0 ? (
                <div className="text-xs text-emerald-400/90 bg-emerald-500/10 border border-emerald-500/20 rounded-lg p-3">
                  {lang === 'zh' ? '所有防禦層檢測皆通過，未發現威脅特徵。' : 'All defense layers passed cleanly.'}
                </div>
              ) : (
                <div className="space-y-2.5">
                  {selected.findings.map((f, idx) => (
                    <div
                      key={`${f.rule_id}-${idx}`}
                      className="bg-[#070b14] border border-slate-800 rounded-lg p-3 space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5">
                          <span className="text-[11px] font-mono font-bold text-cyan-400">
                            {f.rule_id}
                          </span>
                          <SeverityBadge severity={f.severity} />
                        </div>
                        <span className="text-[11px] font-mono text-slate-400">
                          score: {f.score.toFixed(2)}
                        </span>
                      </div>
                      <div className="text-xs font-semibold text-slate-100">{f.title}</div>
                      <div className="text-[11px] text-slate-400">{f.description}</div>
                      <div className="text-[10px] font-mono text-slate-500">{f.layer}</div>
                      {f.evidence && (
                        <pre className="text-[11px] font-mono bg-slate-900/90 text-amber-200 p-2 rounded border border-slate-800 overflow-x-auto whitespace-pre-wrap break-all">
                          {f.evidence}
                        </pre>
                      )}
                      {f.mitigation && (
                        <div className="text-[11px] text-emerald-300/90">
                          Mitigation: {f.mitigation}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Raw Payload */}
            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                {lang === 'zh' ? '事件負載與上下文 (Payload)' : 'Event Payload & Context'}
              </h4>
              <pre className="text-[11px] font-mono bg-[#070b14] border border-slate-800 rounded-lg p-3 text-slate-300 overflow-x-auto whitespace-pre-wrap break-all">
                {JSON.stringify(selected.payload, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
