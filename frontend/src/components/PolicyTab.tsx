import React, { useState } from 'react';
import { Plus, Shield, Sliders, Trash2 } from 'lucide-react';
import type { CustomRule, PolicyConfig, ProfileConfig } from '../types';
import type { Lang } from '../i18n';
import { SeverityBadge } from './Badges';

interface Props {
  lang: Lang;
  policy: PolicyConfig | null;
  onSwitchProfile: (profile: string) => Promise<void>;
  onPatchProfile: (profileName: string, patch: Partial<ProfileConfig>, label: string) => Promise<void>;
  /** Resolves to false when the server rejected the rule. */
  onAddRule: (rule: CustomRule) => Promise<boolean>;
  onDeleteRule: (rule: CustomRule) => Promise<void>;
}

export const PolicyTab: React.FC<Props> = ({
  lang,
  policy,
  onSwitchProfile,
  onPatchProfile,
  onAddRule,
  onDeleteRule,
}) => {
  const [newRuleId, setNewRuleId] = useState('CUSTOM-003');
  const [newRuleName, setNewRuleName] = useState('');
  const [newRulePattern, setNewRulePattern] = useState('');
  const [newRuleSeverity, setNewRuleSeverity] = useState<CustomRule['severity']>('high');
  const [newRuleScore, setNewRuleScore] = useState(0.85);

  if (!policy) return null;
  const activeProf = policy.profiles[policy.active_profile];

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRuleId.trim() || !newRuleName.trim() || !newRulePattern.trim()) return;
    const added = await onAddRule({
      id: newRuleId.trim(),
      name: newRuleName.trim(),
      pattern: newRulePattern.trim(),
      severity: newRuleSeverity,
      score: newRuleScore,
      enabled: true,
    });
    if (!added) return; // keep the form so the operator can fix it
    setNewRuleId(`CUSTOM-00${policy.custom_rules.length + 2}`);
    setNewRuleName('');
    setNewRulePattern('');
  };

  const toggles: Array<{ key: keyof ProfileConfig; label: string; desc: string }> = [
    {
      key: 'enable_deobfuscation',
      label: 'Layer 0 De-obfuscator',
      desc: 'Unicode Tags, Zero-width, Homoglyphs, Base64, Hex, BiDi',
    },
    {
      key: 'enable_semantic_detector',
      label: 'Layer 1 Semantic Similarity Engine',
      desc: 'Offline TF-IDF cosine similarity for paraphrased attacks',
    },
    {
      key: 'enable_taint_tracking',
      label: 'Layer 3 Stateful Taint Tracking',
      desc: 'Track UNTRUSTED_EXTERNAL & CONFIDENTIAL_DATA provenance',
    },
    {
      key: 'block_on_lethal_trifecta',
      label: 'Hard-Block Lethal Trifecta',
      desc: 'Block External Egress when Untrusted + Confidential taints coexist',
    },
    {
      key: 'enable_dlp_redaction',
      label: 'Layer 5 Output DLP Redaction',
      desc: 'Auto-redact API keys, PEM keys, Credit Cards, TW IDs, Beacons',
    },
    {
      key: 'enable_spotlighting',
      label: 'Untrusted Context Spotlighting',
      desc: 'Wrap external tool outputs with random cryptographic boundaries',
    },
  ];

  return (
    <div className="space-y-5">
      {/* Profile Selector */}
      <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Shield className="w-4 h-4 text-cyan-400" />
          <h2 className="text-base font-semibold text-white">
            {lang === 'zh' ? '防禦等級設定檔 (Security Profiles)' : 'Security Defense Profiles'}
          </h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {Object.entries(policy.profiles).map(([name, cfg]) => {
            const active = policy.active_profile === name;
            return (
              <button
                key={name}
                onClick={() => onSwitchProfile(name)}
                aria-pressed={active}
                className={`text-left rounded-xl p-4 border transition cursor-pointer ${
                  active
                    ? 'bg-cyan-500/10 border-cyan-400/70 shadow-lg shadow-cyan-950/30'
                    : 'bg-[#070b14] border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-sm font-bold uppercase font-mono text-white">{name}</span>
                  {active && (
                    <span className="text-[10px] font-mono bg-cyan-500 text-slate-950 px-2 py-0.5 rounded font-bold">
                      ACTIVE
                    </span>
                  )}
                </div>
                <p className="text-xs text-slate-400">{cfg.description}</p>
                <div className="mt-3 text-[11px] font-mono text-slate-500 space-y-0.5">
                  <div>Block Thr: {cfg.prompt_block_threshold} · IPI Thr: {cfg.indirect_block_threshold}</div>
                  <div>Rate Limit: {cfg.max_tool_calls_per_minute}/min · Loop: {cfg.max_identical_tool_repeats}x</div>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Live Layer Switches */}
      {activeProf && (
        <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Sliders className="w-4 h-4 text-amber-400" />
            <h3 className="text-sm font-semibold text-white">
              {lang === 'zh'
                ? `即時熱切換防禦層（目前：${policy.active_profile}）`
                : `Live Defense Controls (${policy.active_profile})`}
            </h3>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {toggles.map((item) => {
              const checked = Boolean(activeProf[item.key]);
              return (
                <div
                  key={item.key}
                  className="bg-[#070b14] border border-slate-800 rounded-lg p-3.5 flex items-center justify-between gap-3"
                >
                  <div>
                    <div className="text-xs font-semibold text-slate-100">{item.label}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">{item.desc}</div>
                  </div>
                  <button
                    role="switch"
                    aria-checked={checked}
                    aria-label={item.label}
                    onClick={() =>
                      onPatchProfile(policy.active_profile, { [item.key]: !checked } as Partial<ProfileConfig>, item.label)
                    }
                    className={`w-11 h-6 rounded-full transition relative cursor-pointer shrink-0 ${
                      checked ? 'bg-cyan-500' : 'bg-slate-700'
                    }`}
                  >
                    <span
                      className={`block w-4 h-4 rounded-full bg-white absolute top-1 transition ${
                        checked ? 'left-6' : 'left-1'
                      }`}
                    />
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Custom Rules Studio */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 bg-[#0d1322] border border-slate-800/90 rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">
            {lang === 'zh' ? '自訂正則偵測規則 (Custom Regex Rules)' : 'Custom Regex Detection Rules'}
          </h3>
          <div className="space-y-2">
            {policy.custom_rules.map((r) => (
              <div
                key={r.id}
                className="bg-[#070b14] border border-slate-800 rounded-lg p-3 flex items-start justify-between gap-3"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono font-bold text-cyan-400">{r.id}</span>
                    <SeverityBadge severity={r.severity} />
                    <span className="text-xs font-semibold text-slate-200">{r.name}</span>
                  </div>
                  <code className="block text-[11px] text-amber-200/90 mt-1 break-all">
                    {r.pattern}
                  </code>
                </div>
                <button
                  onClick={() => onDeleteRule(r)}
                  aria-label={`${lang === 'zh' ? '刪除規則' : 'Delete rule'} ${r.id}`}
                  className="p-1.5 rounded bg-slate-800 hover:bg-rose-500/20 text-slate-400 hover:text-rose-300 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>

          <form onSubmit={handleCreateRule} className="pt-3 border-t border-slate-800 space-y-2.5">
            <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
              <input
                aria-label="Rule ID"
                value={newRuleId}
                onChange={(e) => setNewRuleId(e.target.value)}
                placeholder="Rule ID"
                className="bg-[#070b14] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-200"
              />
              <input
                aria-label="Rule name"
                value={newRuleName}
                onChange={(e) => setNewRuleName(e.target.value)}
                placeholder={lang === 'zh' ? '規則名稱' : 'Rule Name'}
                className="bg-[#070b14] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 md:col-span-2"
              />
            </div>
            <div className="grid grid-cols-1 md:grid-cols-12 gap-2">
              <input
                aria-label="Regex pattern"
                value={newRulePattern}
                onChange={(e) => setNewRulePattern(e.target.value)}
                placeholder="Regex pattern e.g. (?i)project_phoenix_secret"
                className="bg-[#070b14] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-200 md:col-span-7"
              />
              <select
                aria-label="Severity"
                value={newRuleSeverity}
                onChange={(e) => setNewRuleSeverity(e.target.value as CustomRule['severity'])}
                className="bg-[#070b14] border border-slate-700 rounded-lg px-2 py-1.5 text-xs text-slate-200 md:col-span-3"
              >
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
              </select>
              <input
                type="number"
                step="0.05"
                min="0.1"
                max="1.0"
                aria-label="Score"
                value={newRuleScore}
                onChange={(e) => setNewRuleScore(Number(e.target.value))}
                className="bg-[#070b14] border border-slate-700 rounded-lg px-2 py-1.5 text-xs font-mono text-slate-200 md:col-span-2"
              />
            </div>
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              {lang === 'zh' ? '新增即時規則' : 'Add Live Rule'}
            </button>
          </form>
        </div>

        {/* Denylists */}
        <div className="lg:col-span-5 bg-[#0d1322] border border-slate-800/90 rounded-xl p-5 space-y-4">
          <div>
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              {lang === 'zh' ? '敏感檔案保護名單 (Sensitive Paths)' : 'Protected Sensitive Paths'}
            </h4>
            <div className="flex flex-wrap gap-1.5">
              {policy.sensitive_paths.map((p) => (
                <span
                  key={p}
                  className="px-2 py-0.5 rounded bg-rose-500/10 text-rose-300 border border-rose-500/30 font-mono text-[11px]"
                >
                  {p}
                </span>
              ))}
            </div>
          </div>
          <div>
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              {lang === 'zh' ? '外部外洩封鎖網域 (Blocked Domains)' : 'Blocked Egress Domains'}
            </h4>
            <div className="flex flex-wrap gap-1.5">
              {policy.blocked_domains.map((d) => (
                <span
                  key={d}
                  className="px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/30 font-mono text-[11px]"
                >
                  {d}
                </span>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
