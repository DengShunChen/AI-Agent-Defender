import React from 'react';
import { AlertTriangle, RefreshCw, Unplug } from 'lucide-react';
import { SOURCE_LABELS, type SourceKey, type useTelemetry } from '../telemetry';
import type { Lang } from '../i18n';

interface BannerProps {
  lang: Lang;
  telemetry: ReturnType<typeof useTelemetry>;
}

/** Says which panels are out of date, and since when, for as long as that is the case. */
export const StaleDataBanner: React.FC<BannerProps> = ({ lang, telemetry }) => {
  const { failed, errors, loadedAt, refreshing, refreshAll, disconnected } = telemetry;
  const zh = lang === 'zh';
  const lastUpdate = Math.max(0, ...Object.values(loadedAt));
  const reasons = [...new Set(failed.map((k) => errors[k]))];
  return (
    <div role="status">
      {disconnected && (
        <div className="mb-4 flex items-start gap-3 bg-rose-950/50 border border-rose-500/50 rounded-xl px-4 py-3 text-xs text-rose-100">
          <Unplug className="w-4 h-4 text-rose-400 shrink-0" />
          <div className="space-y-1">
            <div className="font-semibold">
              {zh ? '與伺服器的即時連線已中斷，畫面可能不是最新狀態' : 'Live connection lost: this page may not show the current state'}
            </div>
            <div>
              {zh ? '正在自動重新連線。' : 'Reconnecting automatically. '}
              {lastUpdate > 0 &&
                (zh
                  ? `最後更新：${new Date(lastUpdate).toLocaleTimeString()}`
                  : `Last update: ${new Date(lastUpdate).toLocaleTimeString()}`)}
            </div>
          </div>
        </div>
      )}
      {failed.length > 0 && (
        <div className="mb-4 flex flex-wrap items-start gap-3 bg-amber-950/40 border border-amber-500/50 rounded-xl px-4 py-3 text-xs text-amber-100">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
          <div className="flex-1 min-w-[12rem] space-y-1">
            <div className="font-semibold">
              {zh
                ? `${failed.length} 個資料來源更新失敗，以下內容可能不是最新狀態`
                : `${failed.length} data source${failed.length > 1 ? 's' : ''} failed to update; what you see may be out of date`}
            </div>
            <ul className="flex flex-wrap gap-x-4 gap-y-0.5">
              {failed.map((k) => {
                const at = loadedAt[k];
                return (
                  <li key={k}>
                    {SOURCE_LABELS[k][lang]}
                    <span className="text-amber-200/80">
                      {at
                        ? zh
                          ? `（最後更新 ${new Date(at).toLocaleTimeString()}）`
                          : ` (last updated ${new Date(at).toLocaleTimeString()})`
                        : zh
                        ? '（從未載入）'
                        : ' (never loaded)'}
                    </span>
                  </li>
                );
              })}
            </ul>
            <div className="font-mono text-[11px] text-amber-200/80 wrap-anywhere">{reasons.join(' · ')}</div>
          </div>
          <button
            onClick={refreshAll}
            disabled={refreshing}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/50 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            {zh ? '重試' : 'Retry'}
          </button>
        </div>
      )}
    </div>
  );
};

export const SourceNotLoaded: React.FC<{ lang: Lang; source: SourceKey; error?: string }> = ({ lang, source, error }) => {
  const name = SOURCE_LABELS[source][lang];
  return (
    <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-12 text-center text-xs text-slate-400">
      {error
        ? lang === 'zh'
          ? `無法載入「${name}」，目前狀態未知。`
          : `${name} could not be loaded. Its current state is unknown.`
        : lang === 'zh'
        ? `正在載入「${name}」…`
        : `Loading ${name}…`}
    </div>
  );
};
