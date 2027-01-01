import React, { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { dialogQueue, type PendingDialog } from '../feedback';
import type { Lang } from '../i18n';

export const DialogHost: React.FC<{ lang: Lang }> = ({ lang }) => {
  const queue = useSyncExternalStore(dialogQueue.subscribe, dialogQueue.get);
  const current = queue[0];
  return current ? <ModalDialog key={current.id} lang={lang} request={current} /> : null;
};

const ModalDialog: React.FC<{ lang: Lang; request: PendingDialog }> = ({ lang, request }) => {
  const ref = useRef<HTMLDialogElement>(null);
  const [text, setText] = useState('');
  const hasInput = request.inputLabel !== undefined;

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog || dialog.open) return;
    dialog.returnValue = '';
    dialog.showModal();
    // React does not render the autofocus attribute, so pick the initial focus here: the text
    // field when there is one, otherwise the safe choice.
    dialog.querySelector<HTMLElement>('[data-initial-focus]')?.focus();
  }, []);

  return (
    <dialog
      ref={ref}
      aria-labelledby="dialog-title"
      aria-describedby={request.body ? 'dialog-body' : undefined}
      onClose={(e) => request.settle(e.currentTarget.returnValue === 'confirm' ? text : null)}
      className="m-auto w-[min(32rem,calc(100vw-2rem))] max-h-[85dvh] bg-[#0d1322] text-slate-200 border border-slate-700 rounded-xl p-0 shadow-2xl"
    >
      <form method="dialog" className="p-5 space-y-4">
        <h1 id="dialog-title" className="text-sm font-semibold text-white wrap-anywhere">
          {request.title}
        </h1>
        {request.body && (
          <p id="dialog-body" className="text-xs text-slate-300 leading-relaxed whitespace-pre-line">
            {request.body}
          </p>
        )}
        {request.detail && (
          <pre
            tabIndex={0}
            className="text-[11px] font-mono bg-[#070b14] border border-slate-800 rounded-lg p-3 text-amber-200 max-h-40 overflow-auto whitespace-pre-wrap break-all"
          >
            {request.detail}
          </pre>
        )}
        {hasInput && (
          <label className="block text-xs text-slate-300 space-y-1.5">
            <span>{request.inputLabel}</span>
            <input
              data-initial-focus
              value={text}
              onChange={(e) => setText(e.target.value)}
              // The first submit button is Cancel, so implicit submission would cancel. Confirm instead.
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  ref.current?.close('confirm');
                }
              }}
              className="w-full bg-[#070b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
            />
          </label>
        )}
        <div className="flex justify-end gap-2">
          <button
            value="cancel"
            data-initial-focus={hasInput ? undefined : true}
            className="px-3.5 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
          >
            {lang === 'zh' ? '取消' : 'Cancel'}
          </button>
          <button
            value="confirm"
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold cursor-pointer ${
              request.danger
                ? 'bg-rose-500/25 hover:bg-rose-500/40 text-rose-100 border border-rose-500/50'
                : 'bg-cyan-500 hover:bg-cyan-400 text-slate-950 border border-cyan-500'
            }`}
          >
            {request.confirmLabel}
          </button>
        </div>
      </form>
    </dialog>
  );
};
