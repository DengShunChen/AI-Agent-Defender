export type Lang = 'zh' | 'en';

export const COPY = {
  zh: {
    brandSub: 'AI Agent 多層次執行期防禦系統',
    nav: {
      overview: '防禦總覽',
      hostEdr: '本機防護 (Host EDR)',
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
      blockRate: '威脅攔截率',
      sessions: '活躍連線 / 污點追蹤',
      latency: '平均延遲',
    },
    overview: {
      riskTimeline: '即時風險分數趨勢',
      attackDist: '攻擊威脅類型分佈',
      layersTitle: '6 層縱深防禦管線 (Defense-in-Depth)',
      sessionsTitle: '活躍 Agent 會話與污點標籤 (Taint Tracking)',
      noEvents: '尚無安全事件。點擊右上角「執行紅隊演練」快速生成實戰防禦遙測！',
      runQuickRedteam: '執行 46 項紅隊攻防演練',
      clearLogs: '清除紀錄',
    },
  },
  en: {
    brandSub: 'Multi-Layer AI Agent Runtime Defense',
    nav: {
      overview: 'Overview',
      hostEdr: 'Host EDR',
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
      blockRate: 'Block Rate',
      sessions: 'Active Sessions',
      latency: 'Mean Latency',
    },
    overview: {
      riskTimeline: 'Real-Time Risk Score Timeline',
      attackDist: 'Threat Category Distribution',
      layersTitle: '6-Layer Defense-in-Depth Pipeline',
      sessionsTitle: 'Active Agent Sessions & Taint Provenance',
      noEvents: 'No security events yet. Click "Run 30-Case Red-Team" to generate live defense telemetry.',
      runQuickRedteam: 'Run 46-Case Red-Team',
      clearLogs: 'Clear Logs',
    },
  },
} as const;
