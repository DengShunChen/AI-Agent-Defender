import React, { useRef, useState } from 'react';
import {
  AlertTriangle,
  BookOpenCheck,
  CheckCircle2,
  Download,
  ExternalLink,
  FileText,
  HelpCircle,
  Info,
  RefreshCw,
  Trash2,
  Upload,
  XCircle,
} from 'lucide-react';
import type { CombinedComplianceReport, ComplianceEventMapResponse } from '../types';
import type { Lang } from '../i18n';
import { SeverityBadge } from './Badges';

interface Props {
  lang: Lang;
  report: CombinedComplianceReport | null;
  eventMap: ComplianceEventMapResponse | null;
  busy: boolean;
  onRerun: () => void;
  onUploadEvidence: (filename: string, payload: unknown) => Promise<void>;
  onClearEvidence: () => Promise<void>;
  onExportMarkdown: () => Promise<string>;
}

export const StandardsTab: React.FC<Props> = ({
  lang,
  report,
  eventMap,
  busy,
  onRerun,
  onUploadEvidence,
  onClearEvidence,
  onExportMarkdown,
}) => {
  const [activeStd, setActiveStd] = useState<string>('owasp_asi_2026');
  const [showPosture, setShowPosture] = useState<boolean>(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleDownload = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegis-standards-${report.report_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadMarkdown = async () => {
    if (!report) return;
    setUploadError(null);
    try {
      const md = await onExportMarkdown();
      const blob = new Blob([md], { type: 'text/markdown; charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegis-standards-${report.report_id}.md`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setUploadError(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      await onUploadEvidence(file.name, parsed);
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : String(err));
    }
  };

  const postureIssues = report?.posture.filter((p) => p.status !== 'PASS') ?? [];

  const selectedStd =
    report?.standards.find((s) => s.standard === activeStd) || report?.standards[0] || null;

  const statusPill = (st: string) => {
    switch (st) {
      case 'PASS':
        return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
      case 'WARN':
        return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
      case 'FAIL':
        return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
      case 'UNTESTED':
        return 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/40';
      case 'NOT_APPLICABLE':
        return 'bg-slate-700/40 text-slate-400 border-slate-600';
      default:
        return 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40';
    }
  };

  const statusIcon = (st: string) => {
    switch (st) {
      case 'PASS':
        return <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />;
      case 'WARN':
        return <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />;
      case 'FAIL':
        return <XCircle className="w-4 h-4 text-rose-400 shrink-0" />;
      default:
        return <HelpCircle className="w-4 h-4 text-slate-400 shrink-0" />;
    }
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0d1322] border border-slate-800/90 rounded-xl px-5 py-4">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <BookOpenCheck className="w-4 h-4 text-cyan-400" />
            {lang === 'zh'
              ? '資安標準與治理稽核對照 (OWASP LLM 2025 · Agentic 2026 · MITRE ATLAS · 臺灣資安法／分級辦法 · NIST CSF 2.0 · NIST AI RMF · ISO 42001 · EU AI Act)'
              : 'AI & Cyber Governance Standards (OWASP LLM 2025 · Agentic 2026 · MITRE ATLAS · TW Cyber Act/Rules · NIST CSF 2.0 · NIST AI RMF · ISO 42001 · EU AI Act)'}
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            {lang === 'zh'
              ? `檢查目前啟用政策組態（${report?.posture.length ?? 24} 項部署姿勢檢查）並對照技術威脅框架與治理覆核基準（治理項維持 MANUAL，不因組態檢查自動判定通過）；完整沙盒證據請執行 deploy/sandbox/run_redteam.sh compliance。`
              : `Audits ${report?.posture.length ?? 24} live deployment posture checks against technical threat frameworks and governance baselines (governance controls stay MANUAL unless failed).`}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            onChange={handleFileChange}
            className="hidden"
          />
          <button
            onClick={() => fileInputRef.current?.click()}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-indigo-500/20 hover:bg-indigo-500/30 text-indigo-200 border border-indigo-500/40 transition disabled:opacity-50 cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5" />
            {lang === 'zh' ? '匯入沙盒證據' : 'Upload Evidence'}
          </button>
          {(report?.evidence_sources.length ?? 0) > 0 && (
            <button
              onClick={() => {
                setUploadError(null);
                onClearEvidence().catch((err) =>
                  setUploadError(err instanceof Error ? err.message : String(err)),
                );
              }}
              disabled={busy}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-rose-950/50 text-rose-300 border border-rose-500/30 transition disabled:opacity-50 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              {lang === 'zh' ? '清除證據' : 'Clear Evidence'}
            </button>
          )}
          <button
            onClick={() => setShowPosture((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition cursor-pointer"
          >
            {showPosture
              ? lang === 'zh'
                ? '返回標準控制表'
                : 'View Framework Controls'
              : lang === 'zh'
              ? `檢視組態檢查 (${report?.posture.filter((p) => p.status === 'PASS').length ?? 0}/${report?.posture.length ?? 24})`
              : `Posture Checks (${report?.posture.filter((p) => p.status === 'PASS').length ?? 0}/${report?.posture.length ?? 24})`}
          </button>
          <button
            onClick={onRerun}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
            {lang === 'zh' ? '重新檢查組態' : 'Re-Check Posture'}
          </button>
          <button
            onClick={handleDownloadMarkdown}
            disabled={!report || busy}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition disabled:opacity-50 cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5" />
            {lang === 'zh' ? '匯出 Markdown' : 'Export MD'}
          </button>
          <button
            onClick={handleDownload}
            disabled={!report}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            {lang === 'zh' ? '匯出 JSON' : 'Export JSON'}
          </button>
        </div>
      </div>

      {uploadError && (
        <div className="bg-rose-950/50 border border-rose-500/40 rounded-xl px-4 py-3 text-xs text-rose-200 font-mono">
          {uploadError}
        </div>
      )}

      {/* Non-Certification Engineering Disclaimer */}
      {report && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl px-4 py-3 flex items-start gap-2.5 text-xs text-slate-400">
          <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
          <div>{lang === 'zh' ? report.disclaimer_zh : report.disclaimer}</div>
        </div>
      )}

      {/* Posture Issues Banner (highlights exact root causes for FAIL/WARN checks) */}
      {report && postureIssues.length > 0 && (
        <div className="bg-amber-950/25 border border-amber-500/40 rounded-xl px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span className="text-amber-200 font-semibold">
              {lang === 'zh'
                ? `部署姿勢待處理項目 (${postureIssues.length})：`
                : `Deployment Posture Issues (${postureIssues.length}):`}
            </span>
            {postureIssues.map((p) => (
              <span
                key={p.check_id}
                className={`px-2 py-0.5 rounded font-mono text-[11px] border ${statusPill(p.status)}`}
              >
                {p.check_id} ({p.status})
              </span>
            ))}
          </div>
          <button
            onClick={() => setShowPosture(true)}
            className="text-amber-300 hover:text-amber-200 underline font-medium cursor-pointer"
          >
            {lang === 'zh' ? '查看詳情與改善建議' : 'Inspect Details'}
          </button>
        </div>
      )}

      {/* Loaded Sandbox Evidence Provenance Banner */}
      {report && report.evidence_sources.length > 0 && (
        <div className="bg-indigo-950/25 border border-indigo-500/40 rounded-xl px-4 py-3 space-y-1.5 text-xs">
          <div className="flex flex-wrap items-center gap-2 text-indigo-200 font-semibold">
            <CheckCircle2 className="w-4 h-4 text-indigo-400 shrink-0" />
            <span>
              {lang === 'zh'
                ? `已載入沙盒測試證據 (${report.evidence_sources.length})：`
                : `Loaded Sandbox Evidence (${report.evidence_sources.length}):`}
            </span>
            {report.evidence_sources.map((src, i) => (
              <span
                key={`${src.sha256}-${i}`}
                className="px-2 py-0.5 rounded bg-indigo-500/15 border border-indigo-500/30 font-mono text-[11px] text-indigo-200"
              >
                {src.path} · {src.sha256.slice(0, 12)}
                {src.tested_profiles?.length ? ` · [${src.tested_profiles.join(', ')}]` : ''}
              </span>
            ))}
          </div>
          {report.evidence_notes.length > 0 && (
            <div className="pl-6 space-y-0.5 text-[11px] font-mono text-slate-400">
              {report.evidence_notes.map((n, idx) => (
                <div key={idx}>• {n}</div>
              ))}
            </div>
          )}
        </div>
      )}

      {!report ? (
        <div className="bg-[#0d1322] border border-slate-800 rounded-xl p-10 text-center text-xs text-slate-400">
          Loading AI security standards report...
        </div>
      ) : (
        <>
          {/* 3 Standard Selector Cards */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
            {report.standards.map((std) => {
              const selected = !showPosture && selectedStd?.standard === std.standard;
              const counts = std.summary.counts || {};
              const hitBucket = eventMap?.controls?.[std.standard] || {};
              const touchedControls = Object.keys(hitBucket).length;

              return (
                <button
                  key={std.standard}
                  onClick={() => {
                    setActiveStd(std.standard);
                    setShowPosture(false);
                  }}
                  className={`text-left rounded-xl p-4 border transition cursor-pointer ${
                    selected
                      ? 'bg-cyan-500/10 border-cyan-400/70 shadow-lg shadow-cyan-950/30'
                      : 'bg-[#0d1322] border-slate-800/90 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="text-xs font-bold text-white">{std.name}</div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                        v{std.version} · retrieved {std.retrieved}
                      </div>
                    </div>
                    {(() => {
                      if (std.kind === 'governance') {
                        const failCnt = counts.FAIL || 0;
                        return failCnt > 0 ? (
                          <span className="text-xs font-bold font-mono px-2 py-1 rounded bg-rose-500/15 text-rose-300 border border-rose-500/40 shrink-0">
                            FAIL {failCnt}
                          </span>
                        ) : (
                          <span className="text-xs font-bold font-mono px-2 py-1 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/40 shrink-0">
                            MANUAL
                          </span>
                        );
                      }
                      if (!std.summary.evidence_supplied) {
                        return (
                          <span className="text-[11px] font-bold font-mono px-2 py-1 rounded bg-fuchsia-500/15 text-fuchsia-300 border border-fuchsia-500/40 shrink-0">
                            {lang === 'zh' ? '待沙盒驗證' : 'NO EVID'}
                          </span>
                        );
                      }
                      const pct = std.summary.pass_pct_of_technical ?? 0;
                      const pctColor =
                        pct >= 80 ? 'text-emerald-400' : pct >= 50 ? 'text-amber-400' : 'text-rose-400';
                      return <span className={`text-xl font-bold font-mono ${pctColor}`}>{pct}%</span>;
                    })()}
                  </div>

                  <div className="flex flex-wrap gap-1.5 mt-3 text-[10px] font-mono">
                    <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300">
                      PASS {counts.PASS || 0}
                    </span>
                    <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300">
                      WARN {counts.WARN || 0}
                    </span>
                    {(counts.FAIL || 0) > 0 && (
                      <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300">
                        FAIL {counts.FAIL}
                      </span>
                    )}
                    {(counts.UNTESTED || 0) > 0 && (
                      <span className="px-1.5 py-0.5 rounded bg-fuchsia-500/15 text-fuchsia-300">
                        UNTESTED {counts.UNTESTED}
                      </span>
                    )}
                    {(counts.MANUAL || 0) > 0 && (
                      <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300">
                        MANUAL {counts.MANUAL}
                      </span>
                    )}
                    {(counts.NOT_APPLICABLE || 0) > 0 && (
                      <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                        N/A {counts.NOT_APPLICABLE}
                      </span>
                    )}
                  </div>

                  <div className="mt-2.5 text-[11px] font-mono text-slate-500 flex items-center justify-between">
                    <span>
                      {lang === 'zh'
                        ? `SOC 即時事件命中：${touchedControls} 個控制項`
                        : `Live SOC hits: ${touchedControls} controls`}
                    </span>
                    <span>Profile: {report.active_profile}</span>
                  </div>
                </button>
              );
            })}
          </div>

          {showPosture ? (
            /* 22 Deployment Posture Checks */
            <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-200">
                  {lang === 'zh'
                    ? `即時部署姿勢檢查 (${report.posture.length} 項 · Profile: ${report.active_profile})`
                    : `Live Deployment Posture Checks (${report.posture.length} · Profile: ${report.active_profile})`}
                </span>
              </div>
              <div className="divide-y divide-slate-800/70">
                {report.posture.map((p) => (
                  <div key={p.check_id} className="p-4 hover:bg-slate-800/25 transition space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {statusIcon(p.status)}
                        <span className="text-xs font-mono font-bold text-cyan-400 bg-cyan-500/10 px-2 py-0.5 rounded border border-cyan-500/30">
                          {p.check_id}
                        </span>
                        <span className="text-xs font-semibold text-white">
                          {lang === 'zh' ? p.title_zh : p.title}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={p.severity} />
                        <span className={`px-2 py-0.5 rounded text-[11px] font-mono font-bold border ${statusPill(p.status)}`}>
                          {p.status}
                        </span>
                      </div>
                    </div>

                    <div className="pl-6 space-y-1">
                      <div className="text-[11px] font-mono text-slate-300 bg-[#070b14] border border-slate-800/80 rounded px-2.5 py-1.5">
                        {p.evidence}
                      </div>
                      {p.remediation && (
                        <div className="text-xs text-amber-300/90">
                          <span className="font-semibold">
                            {lang === 'zh' ? '改善建議：' : 'Remediation: '}
                          </span>
                          {p.remediation}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            selectedStd && (
              /* Selected Framework Control Table */
              <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="text-xs font-semibold text-white">
                      {selectedStd.name} ({selectedStd.version})
                    </span>
                    <span className="text-[11px] font-mono text-slate-500 ml-2">
                      {selectedStd.controls.length} controls
                    </span>
                    {selectedStd.catalog_note && (
                      <div className="text-[11px] text-slate-400 mt-1">{selectedStd.catalog_note}</div>
                    )}
                  </div>
                  <a
                    href={selectedStd.source_url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-[11px] font-mono text-cyan-400 hover:text-cyan-300"
                  >
                    Primary Source ({selectedStd.retrieved})
                    <ExternalLink className="w-3 h-3" />
                  </a>
                </div>

                <div className="divide-y divide-slate-800/70">
                  {selectedStd.controls.map((c) => {
                    const liveHits = eventMap?.controls?.[selectedStd.standard]?.[c.id] || 0;
                    return (
                      <div key={c.id} className="p-4 hover:bg-slate-800/25 transition space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2.5">
                            {statusIcon(c.status)}
                            <a
                              href={c.source_url}
                              target="_blank"
                              rel="noreferrer"
                              className="text-xs font-mono font-bold text-cyan-400 hover:underline bg-cyan-500/10 px-2 py-0.5 rounded border border-cyan-500/30 inline-flex items-center gap-1"
                            >
                              {c.id}
                              <ExternalLink className="w-2.5 h-2.5 opacity-70" />
                            </a>
                            {c.parent && (
                              <span className="text-[10px] font-mono text-slate-500">
                                ↳ {c.parent}
                              </span>
                            )}
                            <span className="text-xs font-semibold text-white">
                              {lang === 'zh' && c.title_zh ? `${c.title_zh} (${c.title})` : c.title}
                            </span>
                          </div>

                          <div className="flex items-center gap-2">
                            {liveHits > 0 && (
                              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-rose-500/15 text-rose-300 border border-rose-500/30">
                                {liveHits} SOC events
                              </span>
                            )}
                            <span className={`px-2 py-0.5 rounded text-[11px] font-mono font-bold border ${statusPill(c.status)}`}>
                              {c.status}
                            </span>
                          </div>
                        </div>

                        {(c.posture_checks.length > 0 || c.notes.length > 0) && (
                          <div className="pl-6 space-y-1">
                            {c.posture_checks.length > 0 && (
                              <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
                                <span className="text-slate-500">Posture ({c.posture_status || '-'}):</span>
                                {c.posture_checks.map((chk) => (
                                  <span
                                    key={chk}
                                    className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700"
                                  >
                                    {chk}
                                  </span>
                                ))}
                              </div>
                            )}
                            {c.notes.map((n, idx) => (
                              <div key={idx} className="text-[11px] text-slate-400 font-mono">
                                • {n}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )
          )}
        </>
      )}
    </div>
  );
};
