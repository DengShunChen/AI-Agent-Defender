import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardCheck,
  Download,
  RefreshCw,
  ShieldCheck,
  Wrench,
  XCircle,
} from 'lucide-react';
import type { IsoAuditReport } from '../types';
import type { Lang } from '../i18n';
import { SeverityBadge } from './Badges';

interface Props {
  lang: Lang;
  report: IsoAuditReport | null;
  busy: boolean;
  onRerun: () => void;
  onHarden: () => void;
}

export const Iso27001Tab: React.FC<Props> = ({ lang, report, busy, onRerun, onHarden }) => {
  const handleDownload = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegis-iso27001-audit-${report.audit_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const levelBadge = (level: string) => {
    if (level === 'COMPLIANT') {
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
    }
    if (level === 'PARTIALLY_COMPLIANT') {
      return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
    }
    return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
  };

  const hasAutoFixable = Boolean(report?.checks.some((c) => c.auto_fixable && c.status !== 'PASS'));

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0d1322] border border-slate-800/90 rounded-xl px-5 py-4">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <ClipboardCheck className="w-4 h-4 text-emerald-400" />
            {lang === 'zh'
              ? 'ISO/IEC 27001:2022 安裝與執行環境資安自動稽核'
              : 'ISO/IEC 27001:2022 Automated Environment Security Compliance Audit'}
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            {lang === 'zh'
              ? '每次安裝完成（install.sh）與伺服器啟動時皆會自動執行 Annex A 控制項檢查，涵蓋最小權限、憑證檔案權限、三區網路分段與不限埠口的隱匿隧道監聽檢查、TLS 1.3 密碼學、DLP 與即時防禦探針自測。'
              : 'Automatically runs upon installation (install.sh) and server startup across 12 ISO/IEC 27001:2022 Annex A controls: least privilege, file permissions, network segmentation & covert tunnels on any port, TLS 1.3, DLP, and active defense probes.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={onRerun}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
            {lang === 'zh' ? '立即重新稽核' : 'Re-Run Audit'}
          </button>
          <button
            onClick={onHarden}
            disabled={busy}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold border transition disabled:opacity-50 cursor-pointer ${
              hasAutoFixable
                ? 'bg-amber-400 hover:bg-amber-300 text-slate-950 border-amber-300'
                : 'bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border-emerald-500/40'
            }`}
          >
            <Wrench className="w-3.5 h-3.5" />
            {lang === 'zh' ? '一鍵安全強化 (Auto-Harden)' : 'Auto-Harden'}
          </button>
          <button
            onClick={handleDownload}
            disabled={!report}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            {lang === 'zh' ? '匯出 JSON 報告' : 'Export JSON'}
          </button>
        </div>
      </div>

      {!report ? (
        <div className="bg-[#0d1322] border border-slate-800 rounded-xl p-10 text-center text-xs text-slate-400">
          Loading ISO/IEC 27001:2022 compliance report...
        </div>
      ) : (
        <>
          {/* Scorecard KPIs */}
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-3.5">
            <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
              <div className="text-[11px] text-slate-400">
                {lang === 'zh' ? 'ISO 27001 合規分數' : 'Compliance Score'}
              </div>
              <div className="text-2xl font-bold font-mono text-emerald-400 mt-1">
                {report.overall_score_pct}%
              </div>
              <span
                className={`inline-block mt-1.5 px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${levelBadge(
                  report.compliance_level
                )}`}
              >
                {report.compliance_level}
              </span>
            </div>

            <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
              <div className="text-[11px] text-slate-400">{lang === 'zh' ? '通過項目 (PASS)' : 'Passed'}</div>
              <div className="text-2xl font-bold font-mono text-emerald-400 mt-1">
                {report.passed_count} / {report.total_controls}
              </div>
              <div className="text-[11px] text-slate-500 font-mono mt-1">Trigger: {report.trigger}</div>
            </div>

            <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
              <div className="text-[11px] text-slate-400">{lang === 'zh' ? '建議強化 (WARN)' : 'Warnings'}</div>
              <div className="text-2xl font-bold font-mono text-amber-400 mt-1">{report.warn_count}</div>
              <div className="text-[11px] text-slate-500 font-mono mt-1">Advisory Controls</div>
            </div>

            <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
              <div className="text-[11px] text-slate-400">{lang === 'zh' ? '不合規項目 (FAIL)' : 'Failed'}</div>
              <div
                className={`text-2xl font-bold font-mono mt-1 ${
                  report.fail_count > 0 ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {report.fail_count}
              </div>
              <div className="text-[11px] text-slate-500 font-mono mt-1">Critical Blockers</div>
            </div>

            <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-4">
              <div className="text-[11px] text-slate-400">{lang === 'zh' ? '受檢主機環境' : 'Host Runtime'}</div>
              <div className="text-xs font-mono text-cyan-300 mt-1.5 truncate" title={report.host_os}>
                {report.host_os}
              </div>
              <div className="text-[11px] text-slate-400 font-mono mt-1">
                Python {report.python_version}
              </div>
            </div>
          </div>

          {/* Actions Taken Banner */}
          {report.actions_taken.length > 0 && (
            <div className="bg-emerald-500/10 border border-emerald-500/35 rounded-xl p-4">
              <div className="text-xs font-semibold text-emerald-300 flex items-center gap-1.5 mb-1.5">
                <ShieldCheck className="w-4 h-4" />
                {lang === 'zh' ? '已自動執行的安全強化項目' : 'Auto-Hardening Actions Applied'}
              </div>
              <ul className="text-xs text-emerald-200/90 space-y-1 font-mono list-disc list-inside">
                {report.actions_taken.map((a, i) => (
                  <li key={i}>{a}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Controls Checklist Table */}
          <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-200">
                {lang === 'zh'
                  ? `ISO/IEC 27001:2022 Annex A 控制項明細 (${report.total_controls} 項)`
                  : `ISO/IEC 27001:2022 Annex A Control Checklist (${report.total_controls})`}
              </span>
              <span className="text-[11px] font-mono text-slate-500">
                Audit ID: {report.audit_id} · {new Date(report.timestamp).toLocaleString()}
              </span>
            </div>

            <div className="divide-y divide-slate-800/70">
              {report.checks.map((chk) => {
                const icon =
                  chk.status === 'PASS' ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  ) : chk.status === 'WARN' ? (
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                  ) : (
                    <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                  );

                const pill =
                  chk.status === 'PASS'
                    ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                    : chk.status === 'WARN'
                    ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                    : 'bg-rose-500/15 text-rose-300 border-rose-500/40';

                return (
                  <div key={chk.control_id} className="p-4 hover:bg-slate-800/25 transition space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        {icon}
                        <span className="text-xs font-mono font-bold text-cyan-400 bg-cyan-500/10 px-2 py-0.5 rounded border border-cyan-500/30">
                          {chk.control_id}
                        </span>
                        <span className="text-[11px] font-mono text-slate-400">{chk.domain}</span>
                        <span className="text-xs font-semibold text-white">
                          {lang === 'zh' ? chk.title_zh : chk.title}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={chk.severity} />
                        <span className={`px-2 py-0.5 rounded text-[11px] font-mono font-bold border ${pill}`}>
                          {chk.status}
                        </span>
                      </div>
                    </div>

                    <div className="pl-6 space-y-1">
                      <div className="text-[11px] font-mono text-slate-300 bg-[#070b14] border border-slate-800/80 rounded px-2.5 py-1.5">
                        <span className="text-slate-500">Evidence: </span>
                        {chk.evidence}
                      </div>
                      {chk.status !== 'PASS' && (
                        <div className="text-xs text-amber-300/90">
                          <span className="font-semibold">
                            {lang === 'zh' ? '改善建議：' : 'Remediation: '}
                          </span>
                          {chk.remediation}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </>
      )}
    </div>
  );
};
