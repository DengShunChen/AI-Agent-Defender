import React, { useSyncExternalStore } from 'react';
import { AlertTriangle, Info, X, XCircle } from 'lucide-react';
import { dismissNotice, notices, type Notice } from '../feedback';
import type { Lang } from '../i18n';

const STYLE: Record<Notice['kind'], string> = {
  error: 'bg-rose-950/50 border-rose-500/50 text-rose-100',
  warn: 'bg-amber-950/40 border-amber-500/50 text-amber-100',
  info: 'bg-cyan-950/40 border-cyan-500/40 text-cyan-100',
};

const ICON: Record<Notice['kind'], React.ReactNode> = {
  error: <XCircle className="w-4 h-4 text-rose-400 shrink-0" />,
  warn: <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />,
  info: <Info className="w-4 h-4 text-cyan-400 shrink-0" />,
};

/** The live region stays mounted while empty, so screen readers announce the first notice too. */
export const NoticeList: React.FC<{ lang: Lang }> = ({ lang }) => {
  const list = useSyncExternalStore(notices.subscribe, notices.get);
  return (
    <div role="status" className={list.length ? 'sticky top-2 z-20 space-y-2 mb-4 max-h-[40dvh] overflow-y-auto' : ''}>
      {list.map((n) => (
        <div key={n.id} className={`flex items-start gap-2.5 border rounded-xl px-4 py-3 text-xs backdrop-blur ${STYLE[n.kind]}`}>
          {ICON[n.kind]}
          <div className="flex-1 min-w-0">
            <div className="font-semibold">{n.title}</div>
            {n.detail && <div className="mt-0.5 font-mono text-[11px] whitespace-pre-wrap wrap-anywhere">{n.detail}</div>}
          </div>
          <button
            onClick={() => dismissNotice(n.id)}
            aria-label={`${lang === 'zh' ? '關閉通知' : 'Dismiss'}: ${n.title}`}
            className="p-1 -m-1 rounded hover:bg-white/10 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      ))}
    </div>
  );
};
