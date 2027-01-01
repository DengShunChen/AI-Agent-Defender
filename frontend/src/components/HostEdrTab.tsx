import React, { useState } from 'react';
import {
  Check,
  Copy,
  Cpu,
  FileLock2,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { HookSnippetResponse, HostEdrStatus } from '../types';
import type { Lang } from '../i18n';
import { runAction } from '../feedback';

interface Props {
  lang: Lang;
  edr: HostEdrStatus | null;
  hookSnippet: HookSnippetResponse | null;
  busy: boolean;
  onScanNow: () => void;
  onChangeMode: (mode: 'monitor' | 'enforce') => void;
  onRebaselineFim: () => void;
}

export const HostEdrTab: React.FC<Props> = ({
  lang,
  edr,
  hookSnippet,
  busy,
  onScanNow,
  onChangeMode,
  onRebaselineFim,
}) => {
  const [copied, setCopied] = useState(false);

  const snippetText = hookSnippet
    ? JSON.stringify(hookSnippet.claude_code_settings_json, null, 2)
    : '';

  const copySnippet = () => {
    if (!snippetText) return;
    void runAction(lang, lang === 'zh' ? '複製設定' : 'Copy snippet', async () => {
      await navigator.clipboard.writeText(snippetText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    });
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0d1322] border border-slate-800/90 rounded-xl px-5 py-4">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <Radar className="w-4 h-4 text-cyan-400" />
            {lang === 'zh'
              ? '本機主機層即時防護 (Host OS EDR、FIM 與 PreToolUse 強制掛鉤)'
              : 'Real-Time Host OS EDR, File Integrity Monitoring & PreToolUse Hooks'}
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            {lang === 'zh'
              ? '即使 AI Agent 繞過 HTTP 代理直接在本機下 Shell/SSH 指令，Host EDR 哨兵仍持續巡檢真實程序樹、任意埠口的隱匿隧道與中繼監聽（另可設定 IOC 觀察埠清單）與 SSH/策略檔 SHA-256 完整性，並可透過 PreToolUse Hook 物理阻斷危險工具。'
              : 'Protects the actual host OS even if an AI Agent bypasses HTTP proxies: live process scanning, port-agnostic covert tunnel / relay socket detection (plus an optional IOC port watchlist), SSH/policy FIM, and native PreToolUse hard-blocking hooks.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg border border-slate-700 bg-[#070b14] p-0.5 text-xs">
            <button
              onClick={() => onChangeMode('monitor')}
              disabled={busy}
              aria-pressed={edr?.mode === 'monitor'}
              className={`px-3 py-1.5 rounded-md font-mono transition cursor-pointer ${
                edr?.mode === 'monitor'
                  ? 'bg-cyan-500/20 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              MONITOR
            </button>
            <button
              onClick={() => onChangeMode('enforce')}
              disabled={busy}
              aria-pressed={edr?.mode === 'enforce'}
              className={`px-3 py-1.5 rounded-md font-mono transition cursor-pointer ${
                edr?.mode === 'enforce'
                  ? 'bg-rose-500/25 text-rose-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              ENFORCE (SIGTERM)
            </button>
          </div>

          <button
            onClick={onRebaselineFim}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition disabled:opacity-50 cursor-pointer"
          >
            <FileLock2 className="w-3.5 h-3.5" />
            {lang === 'zh' ? '重置 FIM 基線' : 'Re-baseline FIM'}
          </button>

          <button
            onClick={onScanNow}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
            {lang === 'zh' ? '立即掃描主機程序與埠口' : 'Scan Host Now'}
          </button>
        </div>
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
          <div className="text-[11px] text-slate-400 flex items-center justify-between">
            <span>{lang === 'zh' ? '哨兵運作狀態' : 'Sentinel Status'}</span>
            <Cpu className="w-4 h-4 text-emerald-400" />
          </div>
          <div className={`text-xl font-bold font-mono mt-1 ${edr?.running ? 'text-emerald-400' : 'text-amber-400'}`}>
            {edr?.running ? 'RUNNING' : 'STOPPED'}
          </div>
          <div className="text-[11px] font-mono text-slate-500 mt-1">
            Scans: {edr?.scan_count ?? 0} · every {edr?.interval_seconds ?? 5}s
          </div>
        </div>

        <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
          <div className="text-[11px] text-slate-400">
            {lang === 'zh' ? '即時監控程序數 (ps)' : 'Live Host Processes'}
          </div>
          <div className="text-xl font-bold font-mono text-white mt-1">
            {edr?.scanned_processes ?? 0}
          </div>
          <div className="text-[11px] font-mono text-slate-500 mt-1">
            Mode: {edr?.mode?.toUpperCase() || 'MONITOR'}
          </div>
        </div>

        <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
          <div className="text-[11px] text-slate-400">
            {lang === 'zh' ? '偵測異常惡意程序' : 'Malicious Processes'}
          </div>
          <div
            className={`text-xl font-bold font-mono mt-1 ${
              (edr?.suspicious_processes.length ?? 0) > 0 ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {edr?.suspicious_processes.length ?? 0}
          </div>
          <div className="text-[11px] font-mono text-slate-500 mt-1">Shell / Tunnel / Escape</div>
        </div>

        <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
          <div className="text-[11px] text-slate-400">
            {lang === 'zh' ? '隱匿隧道 Socket（不限埠口）' : 'Tunnel Sockets (any port)'}
          </div>
          <div
            className={`text-xl font-bold font-mono mt-1 ${
              (edr?.tunnel_sockets?.length ?? 0) + (edr?.open_restricted_ports.length ?? 0) > 0
                ? 'text-rose-400'
                : 'text-emerald-400'
            }`}
          >
            {(edr?.tunnel_sockets?.length ?? 0) > 0
              ? (edr?.tunnel_sockets || []).map((s) => `${s.process || '?'}:${s.port}`).slice(0, 3).join(', ')
              : edr?.open_restricted_ports.length
              ? edr.open_restricted_ports.join(', ')
              : 'NONE'}
          </div>
          <div className="text-[11px] font-mono text-slate-500 mt-1">
            {lang === 'zh' ? 'IOC 觀察埠：' : 'IOC watchlist: '}
            {(edr?.monitored_ports || []).join(', ') || '-'}
          </div>
        </div>
      </div>

      {/* FIM + Suspicious Processes */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 bg-[#0d1322] border border-slate-800/90 rounded-xl p-4 space-y-3">
          <div className="flex items-center gap-2">
            <FileLock2 className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">
              {lang === 'zh'
                ? '關鍵檔案完整性監控 (FIM — SHA-256 基線)'
                : 'File Integrity Monitoring (FIM — SHA-256 Baselines)'}
            </h3>
          </div>
          <div className="divide-y divide-slate-800/70">
            {(edr?.fim_files || []).map((f) => (
              <div key={f.path} className="py-2.5 flex items-center justify-between gap-3 text-xs">
                <div className="min-w-0">
                  <div className="font-mono text-slate-200 truncate">{f.path}</div>
                  <div className="font-mono text-[10px] text-slate-500 mt-0.5">
                    SHA-256: {f.current_hash ? `${f.current_hash.slice(0, 28)}...` : 'File not present'}
                  </div>
                </div>
                <span
                  className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold border shrink-0 ${
                    f.status === 'OK'
                      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                      : f.status === 'ABSENT'
                      ? 'bg-slate-700/40 text-slate-400 border-slate-600'
                      : 'bg-rose-500/20 text-rose-300 border-rose-500/50'
                  }`}
                >
                  {f.status}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-5 bg-[#0d1322] border border-slate-800/90 rounded-xl p-4 space-y-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-amber-400" />
            <h3 className="text-sm font-semibold text-white">
              {lang === 'zh' ? '即時惡意程序偵測結果' : 'Active Suspicious Processes'}
            </h3>
          </div>
          {!edr?.suspicious_processes.length ? (
            <div
              className={`py-8 text-center text-xs border rounded-lg ${
                edr?.scan_count
                  ? 'text-emerald-300/90 bg-emerald-500/10 border-emerald-500/25'
                  : 'text-slate-400 bg-slate-800/40 border-slate-700'
              }`}
            >
              {!!edr?.scan_count && <ShieldCheck className="w-6 h-6 mx-auto mb-1.5" />}
              {!edr?.scan_count
                ? lang === 'zh' ? '尚未掃描，狀態未知。' : 'No scan has run yet; status unknown.'
                : lang === 'zh'
                ? '目前本機未發現反向 SSH 隧道、反向 Shell、橫向移動或容器逃逸程序。'
                : 'No malicious shell, reverse tunnel, or container escape processes detected on host.'}
            </div>
          ) : (
            <div className="space-y-2">
              {edr.suspicious_processes.map((p) => (
                <div key={p.pid} className="bg-rose-500/10 border border-rose-500/40 rounded-lg p-3 text-xs space-y-1">
                  <div className="flex items-center justify-between font-mono">
                    <span className="font-bold text-rose-300">PID {p.pid} ({p.user})</span>
                    <span className="text-[10px] text-amber-300">{p.rules.join(', ')}</span>
                  </div>
                  <div className="text-slate-100 font-medium">{p.top_title}</div>
                  <code className="block text-[10px] text-rose-200 break-all">{p.command}</code>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Native PreToolUse Hook Setup */}
      <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Terminal className="w-4 h-4 text-emerald-400" />
              {lang === 'zh'
                ? 'Claude Code / Cursor / Codex 原生 PreToolUse 強制攔截設定'
                : 'Native PreToolUse Enforcement Hook (Claude Code / Cursor / Codex)'}
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              {lang === 'zh'
                ? '將以下設定加入 ~/.claude/settings.json，即可在 AI Coding Agent 執行任何 Bash / Read / Write / WebFetch 工具前強制送交 AegisAgent 審查，違規直接以 exit code 2 物理阻斷！'
                : 'Add this snippet to ~/.claude/settings.json to hard-block dangerous Bash/Read/Write/WebFetch tool calls with exit code 2 before execution.'}
            </p>
          </div>
          <button
            onClick={copySnippet}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? 'Copied' : 'Copy JSON'}
          </button>
        </div>

        <pre className="text-[11px] font-mono bg-[#070b14] border border-slate-800 rounded-lg p-3.5 text-cyan-200 overflow-x-auto">
          {snippetText || 'Loading hook snippet...'}
        </pre>
      </div>
    </div>
  );
};
