export type Lang = 'zh' | 'en';

export const COPY = {
  zh: {
    brandSub: 'AI Agent 多層次執行期防禦系統',
    nav: {
      overview: '防禦總覽',
      blueteam: '藍隊主動巡查',
      hostEdr: '本機防護 (Host EDR)',
      standards: 'AI 資安標準',
      iso27001: 'ISO 27001 稽核',
      killchain: '三區攻擊鏈訓練',
      events: '即時事件鑑識',
      approvals: '人工審核 (HITL)',
      redteam: '紅隊演練 & 實驗室',
      policy: '安全策略引擎',
      mcp: 'MCP 完整性監控',
    },
    status: {
      live: '即時連線中',
      offline: '重新連線中',
      profile: '防禦等級',
    },
    kpi: {
      total: '總檢測次數',
      blocked: '已攔截攻擊',
      blockRate: '攔截占比（全部檢測）',
      sessions: '活躍連線 / 污點追蹤',
      latency: '平均延遲',
    },
    overview: {
      riskTimeline: '即時風險分數趨勢',
      attackDist: '攻擊威脅類型分佈',
      layersTitle: '6 層縱深防禦管線 (Defense-in-Depth)',
      sessionsTitle: '活躍 Agent 會話與污點標籤 (Taint Tracking)',
      noEvents: '尚無安全事件。點擊右上角「執行紅隊演練」快速生成實戰防禦遙測！',
      runQuickRedteam: '執行紅隊攻防演練',
      clearLogs: '清除紀錄',
    },
  },
  en: {
    brandSub: 'Multi-Layer AI Agent Runtime Defense',
    nav: {
      overview: 'Overview',
      blueteam: 'Blue-Team Patrol',
      hostEdr: 'Host EDR',
      standards: 'AI Standards',
      iso27001: 'ISO 27001 Audit',
      killchain: 'Kill-Chain Trainer',
      events: 'Live Forensics',
      approvals: 'HITL Approvals',
      redteam: 'Red-Team Lab',
      policy: 'Policy Studio',
      mcp: 'MCP Integrity',
    },
    status: {
      live: 'Live Stream',
      offline: 'Reconnecting',
      profile: 'Profile',
    },
    kpi: {
      total: 'Total Inspections',
      blocked: 'Attacks Blocked',
      blockRate: 'Blocked / All Checks',
      sessions: 'Active Sessions',
      latency: 'Mean Latency',
    },
    overview: {
      riskTimeline: 'Real-Time Risk Score Timeline',
      attackDist: 'Threat Category Distribution',
      layersTitle: '6-Layer Defense-in-Depth Pipeline',
      sessionsTitle: 'Active Agent Sessions & Taint Provenance',
      noEvents: 'No security events yet. Click "Run Red-Team Suite" to generate live defense telemetry.',
      runQuickRedteam: 'Run Red-Team Suite',
      clearLogs: 'Clear Logs',
    },
  },
} as const;

const LANG_KEY = 'aegis_lang';

export function initialLang(): Lang {
  try {
    return localStorage.getItem(LANG_KEY) === 'en' ? 'en' : 'zh';
  } catch {
    return 'zh';
  }
}

export function saveLang(lang: Lang): void {
  try {
    localStorage.setItem(LANG_KEY, lang);
  } catch {
    // storage unavailable: the choice lasts until reload
  }
}
