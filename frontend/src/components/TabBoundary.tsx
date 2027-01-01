import React from 'react';
import type { Lang } from '../i18n';

interface Props {
  lang: Lang;
  children: React.ReactNode;
}

/** Contains a crash (or a lazy chunk removed by a newer build) to one tab. */
export class TabBoundary extends React.Component<Props, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (!this.state.error) return this.props.children;
    const zh = this.props.lang === 'zh';
    return (
      <div role="alert" className="bg-[#0d1322] border border-rose-500/40 rounded-xl p-8 text-center space-y-3">
        <h2 className="text-sm font-semibold text-white">{zh ? '這個頁面無法顯示' : 'This page could not be displayed'}</h2>
        <p className="text-xs text-slate-400">
          {zh
            ? '可能是主控台剛更新過。重新載入通常可以解決，其他頁面不受影響。'
            : 'The console may have just been updated. Reloading usually fixes it; other pages still work.'}
        </p>
        <pre className="text-[11px] font-mono text-rose-200 whitespace-pre-wrap wrap-anywhere">{this.state.error.message}</pre>
        <button
          onClick={() => window.location.reload()}
          className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 cursor-pointer"
        >
          {zh ? '重新載入' : 'Reload'}
        </button>
      </div>
    );
  }
}
