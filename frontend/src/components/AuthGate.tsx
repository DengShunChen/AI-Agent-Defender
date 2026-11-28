import React, { useState } from 'react';
import { KeyRound, Shield } from 'lucide-react';
import type { Lang } from '../i18n';

interface Props {
  lang: Lang;
  onSubmit: (token: string) => void;
}

export const AuthGate: React.FC<Props> = ({ lang, onSubmit }) => {
  const [value, setValue] = useState('');
  const zh = lang === 'zh';

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const raw = value.trim();
    if (!raw) return;
    // Accept either the bare token or the full console URL printed by `aegis serve`
    const m = raw.match(/[#&]token=([^&\s]+)/);
    onSubmit(m ? decodeURIComponent(m[1]) : raw);
  };

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-200 flex items-center justify-center px-4">
      <form
        onSubmit={submit}
        className="w-full max-w-md bg-[#0d1322] border border-slate-800 rounded-xl p-6 space-y-4"
      >
        <div className="flex items-center gap-2 text-white font-semibold">
          <Shield className="w-5 h-5 text-cyan-400" />
          {zh ? 'AegisAgent 管理驗證' : 'AegisAgent Admin Sign-in'}
        </div>
        <p className="text-xs text-slate-400 leading-relaxed">
          {zh
            ? '請貼上 `aegis serve` 啟動時在終端機顯示的管理 Token（或整個主控台網址）。Token 只存在伺服器記憶體中，伺服器重啟後會更換。請勿把 Token 交給任何 AI Agent。'
            : 'Paste the admin token (or the full console URL) printed in the terminal by `aegis serve`. It lives only in server memory and changes on every restart. Never give it to an AI agent.'}
        </p>
        <label className="block">
          <span className="sr-only">{zh ? '管理 Token' : 'Admin token'}</span>
          <div className="flex items-center gap-2 bg-[#070b14] border border-slate-700 rounded-lg px-3 py-2 focus-within:border-cyan-500">
            <KeyRound className="w-4 h-4 text-slate-500" />
            <input
              type="password"
              autoComplete="off"
              autoFocus
              value={value}
              onChange={(e) => setValue(e.target.value)}
              className="flex-1 bg-transparent outline-none text-sm font-mono text-slate-100"
              placeholder="token"
            />
          </div>
        </label>
        <button
          type="submit"
          className="w-full px-3.5 py-2 rounded-lg text-sm font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 cursor-pointer"
        >
          {zh ? '進入 SOC 主控台' : 'Open SOC Console'}
        </button>
      </form>
    </div>
  );
};
