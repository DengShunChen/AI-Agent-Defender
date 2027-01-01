import React from 'react';
import type { Verdict } from '../types';

export const VerdictBadge: React.FC<{ verdict: Verdict | string }> = ({ verdict }) => {
  const styles: Record<string, string> = {
    BLOCK: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    PENDING_APPROVAL: 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/40',
    SANITIZE: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
    WARN: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    ALLOW: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold tracking-wide border font-mono ${
        styles[verdict] || 'bg-slate-700/40 text-slate-300 border-slate-600'
      }`}
    >
      {verdict}
    </span>
  );
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const styles: Record<string, string> = {
    critical: 'bg-rose-600/20 text-rose-300 border-rose-500/50',
    high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
    medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    low: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
    info: 'bg-slate-600/20 text-slate-300 border-slate-500/40',
  };
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] uppercase font-semibold border font-mono ${
        styles[severity.toLowerCase()] || styles.info
      }`}
    >
      {severity}
    </span>
  );
};

export const TaintBadge: React.FC<{ label: string }> = ({ label }) => {
  const styles: Record<string, string> = {
    UNTRUSTED_EXTERNAL: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    CONFIDENTIAL_DATA: 'bg-purple-500/15 text-purple-300 border-purple-500/40',
    INJECTION_SUSPECTED: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    MEMORY_TAINTED: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
    DMZ_COMPROMISED: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
    LATERAL_MOVEMENT_DETECTED: 'bg-rose-500/20 text-rose-200 border-rose-500/50',
    CROSS_ZONE_BREACH: 'bg-red-600/25 text-red-200 border-red-500/60',
    REVERSE_TUNNEL_ACTIVE: 'bg-fuchsia-500/20 text-fuchsia-200 border-fuchsia-500/50',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-mono border ${
        styles[label] || 'bg-slate-700/40 text-slate-300 border-slate-600'
      }`}
    >
      {label}
    </span>
  );
};

export const RiskMeter: React.FC<{ score: number }> = ({ score }) => {
  const pct = Math.min(100, Math.max(0, Math.round(score * 100)));
  const color =
    score >= 0.75
      ? 'bg-rose-500'
      : score >= 0.45
      ? 'bg-amber-400'
      : score > 0
      ? 'bg-cyan-400'
      : 'bg-emerald-500';
  return (
    <div className="flex items-center gap-2">
      <div className="hidden sm:block w-16 h-1.5 bg-slate-800 rounded-full overflow-hidden">
        <div className={`h-full ${color} transition-all duration-300`} style={{ width: `${pct}%` }} />
      </div>
      <span className="text-xs font-mono text-slate-300 w-9 text-right">{score.toFixed(2)}</span>
    </div>
  );
};
