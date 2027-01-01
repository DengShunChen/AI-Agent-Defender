import React from 'react';
import { Fingerprint, ShieldCheck, Trash2 } from 'lucide-react';
import type { MCPBaselineItem } from '../types';
import type { Lang } from '../i18n';

interface Props {
  lang: Lang;
  baselines: MCPBaselineItem[];
  onDeleteBaseline: (serverName: string, toolName?: string) => Promise<void>;
}

export const McpTab: React.FC<Props> = ({ lang, baselines, onDeleteBaseline }) => {
  return (
    <div className="space-y-5">
      <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl p-5">
        <div className="flex items-center gap-2 mb-1">
          <Fingerprint className="w-4 h-4 text-cyan-400" />
          <h2 className="text-base font-semibold text-white">
            {lang === 'zh'
              ? 'MCP 工具完整性與 Rug-Pull 防護登錄庫'
              : 'MCP Tool Integrity Registry & Rug-Pull Pinning'}
          </h2>
        </div>
        <p className="text-xs text-slate-400">
          {lang === 'zh'
            ? 'AegisAgent 對每個已核准的 MCP 工具計算 SHA-256 結構指紋。若遠端 MCP Server 在執行期間偷偷修改工具描述或隱藏惡意參數（Rug-Pull 攻擊），將立即攔截並發出最高等級警報。'
            : 'AegisAgent pins deterministic SHA-256 hashes of every clean MCP tool definition. Silent runtime mutations (Rug-Pull attacks) are immediately detected and blocked.'}
        </p>
      </div>

      <div className="bg-[#0d1322] border border-slate-800/90 rounded-xl overflow-hidden">
        {baselines.length === 0 ? (
          <div className="p-12 text-center">
            <ShieldCheck className="w-8 h-8 text-slate-600 mx-auto mb-2" />
            <p className="text-xs text-slate-400">
              {lang === 'zh'
                ? '目前尚無已釘選的 MCP 工具基線。請前往「紅隊演練 & 實驗室 → L4 MCP」註冊工具或使用 aegis-mcp-proxy 代理您的 MCP Server。'
                : 'No pinned MCP baselines yet. Use the Red-Team Lab (L4 MCP) or aegis-mcp-proxy to register and protect MCP tools.'}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#070b14] text-[11px] uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th scope="col" className="py-3 px-4">MCP Server</th>
                  <th scope="col" className="py-3 px-4">Tool Name</th>
                  <th scope="col" className="py-3 px-4">SHA-256 Fingerprint</th>
                  <th scope="col" className="py-3 px-4">Registered At</th>
                  <th scope="col" className="py-3 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {baselines.map((b) => (
                  <tr key={`${b.server_name}:${b.tool_name}`} className="hover:bg-slate-800/30">
                    <td className="py-3 px-4 font-mono text-cyan-300">{b.server_name}</td>
                    <td className="py-3 px-4 font-mono font-semibold text-white">{b.tool_name}</td>
                    <td className="py-3 px-4 font-mono text-emerald-300/90 text-[11px]" title={b.schema_hash}>
                      {b.schema_hash.slice(0, 28)}...
                    </td>
                    <td className="py-3 px-4 text-slate-400 font-mono text-[11px]">
                      {new Date(b.registered_at).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={() => onDeleteBaseline(b.server_name, b.tool_name)}
                        aria-label={`${lang === 'zh' ? '撤銷' : 'Revoke'} ${b.server_name}/${b.tool_name}`}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-rose-500/20 text-slate-300 hover:text-rose-300 text-[11px] cursor-pointer"
                      >
                        <Trash2 className="w-3 h-3" />
                        {lang === 'zh' ? '撤銷' : 'Revoke'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
