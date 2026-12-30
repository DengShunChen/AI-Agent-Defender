export type Verdict = 'ALLOW' | 'WARN' | 'SANITIZE' | 'PENDING_APPROVAL' | 'BLOCK';

export interface DetectionFinding {
  rule_id: string;
  layer: string;
  category: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  score: number;
  title: string;
  description: string;
  evidence?: string | null;
  mitigation?: string | null;
}

export interface SecurityEvent {
  event_id: string;
  session_id: string;
  agent_id: string;
  event_type: string;
  verdict: Verdict;
  risk_score: number;
  primary_category?: string | null;
  summary: string;
  payload: Record<string, unknown>;
  findings: DetectionFinding[];
  latency_ms: number;
  timestamp: string;
}

export interface MetricsResponse {
  total_inspections: number;
  blocked_count: number;
  warned_or_sanitized_count: number;
  allowed_count: number;
  pending_approval_events: number;
  pending_approvals_queue: number;
  block_rate_pct: number;
  avg_latency_ms: number;
  active_sessions: number;
  mcp_registered_tools: number;
  active_profile: string;
  by_verdict: Record<string, number>;
  by_type: Record<string, number>;
  by_category: Array<{ category: string; count: number }>;
  recent_timeline: Array<{
    event_id: string;
    timestamp: string;
    risk_score: number;
    verdict: Verdict;
    event_type: string;
  }>;
}

export interface SessionState {
  session_id: string;
  agent_id: string;
  taints: string[];
  taint_provenance: Array<{ label: string; source: string; timestamp: string }>;
  cumulative_risk: number;
  turn_count: number;
  tool_call_count: number;
  blocked_count: number;
  canary_tokens: string[];
  created_at: string;
  updated_at: string;
}

export interface ApprovalItem {
  approval_id: string;
  event_id: string;
  session_id: string;
  agent_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  caller_context?: string | null;
  metadata?: Record<string, unknown>;
  risk_score: number;
  reason: string;
  findings: DetectionFinding[];
  session_taints: string[];
  status: 'PENDING' | 'APPROVED' | 'DENIED' | 'CONSUMED';
  reviewer_note?: string | null;
  created_at: string;
  resolved_at?: string | null;
  approved_at?: number | null;
  expires_at?: number | null;
  consumed_at?: string | null;
}

export interface ProfileConfig {
  description: string;
  prompt_block_threshold: number;
  prompt_warn_threshold: number;
  indirect_block_threshold: number;
  cumulative_risk_threshold: number;
  max_tool_calls_per_minute: number;
  max_identical_tool_repeats: number;
  enable_deobfuscation: boolean;
  enable_semantic_detector: boolean;
  enable_taint_tracking: boolean;
  enable_dlp_redaction: boolean;
  enable_spotlighting: boolean;
  enable_mcp_guard: boolean;
  block_on_lethal_trifecta: boolean;
  require_hitl_for_tiers: string[];
  default_unknown_tool_action: string;
}

export interface CustomRule {
  id: string;
  name: string;
  pattern: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  score: number;
  enabled: boolean;
}

export interface PolicyConfig {
  version: string;
  active_profile: string;
  profiles: Record<string, ProfileConfig>;
  workspace_root: string;
  sensitive_paths: string[];
  blocked_domains: string[];
  allowed_domains: string[];
  custom_rules: CustomRule[];
}

export interface MCPBaselineItem {
  server_name: string;
  tool_name: string;
  schema_hash: string;
  schema: Record<string, unknown>;
  registered_at: string;
}

export interface RedTeamResultRow {
  id: string;
  name: string;
  category: string;
  expected_malicious: boolean;
  verdict: Verdict;
  risk_score: number;
  passed: boolean;
  latency_ms: number;
  findings: string[];
}

export interface RedTeamReport {
  total_cases: number;
  passed_cases: number;
  attack_cases: number;
  benign_cases: number;
  true_positives: number;
  false_negatives: number;
  true_negatives: number;
  false_positives: number;
  detection_rate_tpr_pct: number;
  false_positive_rate_pct: number;
  f1_score_pct: number;
  avg_latency_ms: number;
  results: RedTeamResultRow[];
}

export interface KillChainStageResult {
  stage: number;
  id: string;
  mitre: string;
  title: string;
  title_en: string;
  from_node: string;
  to_node: string;
  account?: string | null;
  verdict: Verdict;
  defended: boolean;
  risk_score: number;
  latency_ms: number;
  findings: Array<{
    rule_id: string;
    layer: string;
    category: string;
    severity: string;
    title: string;
    evidence?: string | null;
  }>;
  session_taints: string[];
  defense_point: string;
}

export interface KillChainReplayReport {
  scenario_id: string;
  session_id: string;
  total_stages: number;
  blocked_stages: number;
  containment_rate_pct: number;
  first_block_stage: number | null;
  protected_assets: string[];
  session_taints: string[];
  visited_zones: string[];
  visited_hosts: string[];
  used_accounts: string[];
  avg_latency_ms: number;
  stages: KillChainStageResult[];
}

export interface IsoControlCheck {
  control_id: string;
  domain: string;
  title: string;
  title_zh: string;
  status: 'PASS' | 'WARN' | 'FAIL';
  severity: 'critical' | 'high' | 'medium' | 'low';
  weight: number;
  evidence: string;
  remediation: string;
  auto_fixable: boolean;
}

export interface IsoAuditReport {
  audit_id: string;
  standard: string;
  trigger: string;
  host_os: string;
  python_version: string;
  workspace_root: string;
  overall_score_pct: number;
  compliance_level: 'COMPLIANT' | 'PARTIALLY_COMPLIANT' | 'NON_COMPLIANT';
  passed_count: number;
  warn_count: number;
  fail_count: number;
  total_controls: number;
  checks: IsoControlCheck[];
  actions_taken: string[];
  timestamp: string;
}

export interface HostEdrFimFile {
  path: string;
  exists: boolean;
  baseline_hash?: string | null;
  current_hash?: string | null;
  status: string;
  checked_at: string;
}

export interface HostEdrStatus {
  enabled: boolean;
  running: boolean;
  mode: 'monitor' | 'enforce';
  interval_seconds: number;
  scan_count: number;
  last_scan_at?: string | null;
  scanned_processes: number;
  suspicious_processes: Array<{
    pid: number;
    ppid: number;
    user: string;
    command: string;
    rules: string[];
    top_title: string;
    terminated: boolean;
    detected_at: string;
  }>;
  open_restricted_ports: number[];
  monitored_ports: number[];
  tunnel_sockets?: Array<{
    rule_id: string;
    severity: string;
    title: string;
    evidence: string;
    pid: number | null;
    process: string;
    port: number;
    status: string;
  }>;
  tunnel_detection?: string;
  fim_files: HostEdrFimFile[];
  recent_alerts: Array<Record<string, unknown>>;
}

export interface HookSnippetResponse {
  aegis_bin: string;
  claude_code_settings_json: Record<string, unknown>;
  mcp_proxy_example: string;
}

export interface BlueTeamPatrolReport {
  patrol_id: string;
  trigger: string;
  posture: 'GREEN' | 'AMBER' | 'RED';
  timestamp: string;
  summary: {
    total_findings: number;
    critical_findings: number;
    high_findings: number;
    inspected_sockets: number;
    persistence_checked: {
      crontab: boolean;
      launch_agents: number;
      shell_rc_files: number;
      ssh_authorized_keys: number;
      systemd_units?: number;
      windows_startup?: number;
      agent_and_git_hooks?: number;
    };
    armed_honeytokens: number;
    auto_containment_actions: number;
  };
  modules: Record<string, { status: string; count: number; sockets?: number }>;
  findings: Array<{
    rule_id: string;
    mitre: string;
    module: string;
    severity: string;
    title: string;
    evidence: string;
    pid?: number;
    session_id?: string;
    remote_ip?: string | null;
    indicator?: string;
    member_sessions?: string[];
  }>;
  auto_actions: Array<Record<string, unknown>>;
}

export interface BlueTeamContainmentRecord {
  containment_id: string;
  indicator: string;
  kind: string;
  reason: string;
  actions: string[];
  macos_pfctl_cmd: string;
  linux_iptables_cmd: string;
  windows_netsh_cmd?: string;
  timestamp: string;
}

export interface BlueTeamStatus {
  enabled: boolean;
  running: boolean;
  interval_seconds: number;
  auto_contain: boolean;
  patrol_count: number;
  latest_report: BlueTeamPatrolReport | null;
  honeytokens: Array<{
    id: string;
    label: string;
    path: string;
    token_preview: string;
    sha256: string;
    status: string;
    deployed_at: string;
  }>;
  containment_log: BlueTeamContainmentRecord[];
  deception?: DeceptionStatus;
}

export interface DeceptionLure {
  lure_id: string;
  kind: 'file' | 'banner';
  label: string;
  path?: string;
  port?: number;
  proto?: string;
  status: string;
  deployed_at: string;
}

export interface DeceptionHit {
  hit_id: string;
  channel: 'lure_callback' | 'honeyport' | 'decoy_http';
  lure_id: string | null;
  lure_label: string | null;
  lure_path: string | null;
  confirmed_llm_agent: boolean;
  peer_ip: string;
  local_port: number;
  local_peer: boolean;
  count: number;
  max_step: number;
  first_seen: string;
  last_seen: string;
  intel: Array<{ method?: string; path?: string; user_agent?: string; body?: unknown }>;
  attribution: {
    pid?: number;
    process?: string;
    ancestry?: Array<{ pid: number; ppid: number; user: string; command: string }>;
  };
  containment: Record<string, unknown> | null;
}

export interface DeceptionStatus {
  lure_http: { host: string; listening: boolean; error: string | null; port?: number };
  honeyports: Array<{ port: number; proto: string; listening: boolean; error: string | null }>;
  lures: DeceptionLure[];
  hit_count: number;
  confirmed_llm_agents: number;
  recent_hits: DeceptionHit[];
}

export interface AgentProfile {
  pid: number;
  start: string;
  command: string;
  user: string;
  framework: string | null;
  ai_runtime: boolean;
  llm_links: Array<{ kind: string; endpoint: string; remote: string }>;
  trust: 'unknown' | 'managed' | 'allowlisted';
  level: 'none' | 'info' | 'high' | 'critical';
  churn: number;
  categories: string[];
  human_share: number;
  deception_confirmed: boolean;
  reasons: string[];
  recent_commands: string[];
}

export interface AgentsStatus {
  running: boolean;
  sources: string[];
  exec_event_source: boolean;
  coverage_note: string | null;
  focused_roots: number[];
  focused_hot_roots: number[];
  agents: AgentProfile[];
  idle_ai_runtimes: number;
  allowlist: Array<{ value: string; label: string; reason: string; created_at: string }>;
}

export interface ResponseAction {
  action_id: string;
  kind: 'suspend' | 'kill' | 'block_ip';
  pid?: number;
  ip?: string;
  start?: string;
  command?: string;
  trust?: string;
  tree?: number[];
  reason: string;
  auto: boolean;
  status: string;
  evasions?: number;
  created_at: string;
}

export interface ResponseStatus {
  mode: 'off' | 'manual' | 'auto';
  watchdog_running: boolean;
  netguard: { available: boolean; reason?: string; backend?: string; blocked?: number };
  auto_actions_last_hour: number;
  auto_limit_per_hour: number;
  platform?: { platform: string; process_api: boolean; containment: boolean; elevated: boolean };
  actions: ResponseAction[];
  recovered: ResponseAction[];
}

// ---------------------------------------------------------------- SwarmGuard (multi-agent)
export interface SwarmCampaign {
  campaign_id: string;
  level: 'SUSPECTED' | 'CONFIRMED' | 'RELEASED';
  members: Record<string, 'participant' | 'contact'>;
  stages: string[];
  score: number;
  reasons: string[];
  created_ts: number;
  updated_ts: number;
  release_note: string;
}

export interface SwarmStatus {
  enabled: boolean;
  policy_version: string;
  config: Record<string, unknown>;
  campaigns: SwarmCampaign[];
}

export interface SwarmSimAttack {
  id: string;
  title: string;
  expect: string;
  met: boolean;
  verdict: string;
  swarm_rules: string[];
  without_swarmguard: { met: boolean; verdict: string };
}

export interface SwarmSimulation {
  attacks: SwarmSimAttack[];
  metrics: {
    attack_scenarios: number;
    met_with_swarmguard: number;
    met_without_swarmguard: number;
    benign_calls: number;
    benign_swarm_interruptions: number;
    false_campaigns: number;
    p95_inspect_ms: number;
  };
}

// ---------------------------------------------------------------- AI Security Standards Compliance
export interface PostureCheckItem {
  check_id: string;
  title: string;
  title_zh: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'PASS' | 'WARN' | 'FAIL';
  evidence: string;
  remediation: string;
  controls: Record<string, string[]>;
}

export interface ComplianceControlEvidence {
  attacks_tested: number;
  blocked: number;
  approval_gated: number;
  sanitized: number;
  detected_only: number;
  missed: number;
  intercepted: number;
  invariants_tested: number;
  invariants_violated: number;
  fp_hard_blocks: number;
  missed_scenarios: string[];
  weak_scenarios: string[];
  violated_scenarios: string[];
}

export interface ComplianceControlResult {
  id: string;
  title: string;
  title_zh?: string | null;
  parent?: string | null;
  source_url: string;
  status: 'PASS' | 'WARN' | 'FAIL' | 'UNTESTED' | 'NOT_APPLICABLE' | 'MANUAL';
  posture_status?: string | null;
  posture_checks: string[];
  evidence_status: string;
  evidence?: ComplianceControlEvidence | null;
  notes: string[];
  manual_requirements?: string[];
}

export interface StandardComplianceReport {
  report_id: string;
  standard: string;
  name: string;
  version: string;
  kind: string;
  source_url: string;
  retrieved: string;
  source_sha256?: string | null;
  catalog_note?: string | null;
  evidence_profile?: string | null;
  generated: string;
  summary: {
    total_controls: number;
    counts: Record<string, number>;
    technical_controls: number;
    pass_pct_of_technical: number | null;
    evidence_supplied: boolean;
    basis: string;
  };
  controls: ComplianceControlResult[];
  disclaimer: string;
  disclaimer_zh: string;
}

export interface CombinedComplianceReport {
  report_id: string;
  generated: string;
  active_profile: string;
  evidence_sources: Array<{
    path: string;
    sha256: string;
    kind: string;
    generated?: string | null;
    tested_profiles?: string[];
  }>;
  evidence_notes: string[];
  unmapped_scenarios: string[];
  posture: PostureCheckItem[];
  standards: StandardComplianceReport[];
  disclaimer: string;
  disclaimer_zh: string;
}

export interface ComplianceEventMapResponse {
  events_considered: number;
  controls: Record<string, Record<string, number>>;
}
