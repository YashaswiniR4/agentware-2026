export type SeverityLevel = "low" | "medium" | "high" | "critical";

export type InvestigationStatus =
  | "running"
  | "awaiting_approval"
  | "completed"
  | "failed";

export type InvestigationVerdict =
  | "false_positive"
  | "suspicious_monitor"
  | "confirmed_threat_contained"
  | "escalated_for_approval"
  | "inconclusive";

export type EvidenceClassification =
  | "benign_context"
  | "suspicious_indicator"
  | "malicious_indicator"
  | "corroborating_telemetry"
  | "containment_state";

export type PolicyDecision = "permitted" | "requires_approval" | "denied";

export type ActionStatus =
  | "pending_approval"
  | "approved"
  | "rejected"
  | "executed"
  | "verified"
  | "denied"
  | "failed";

export type StepType =
  | "decision_summary"
  | "tool_call"
  | "tool_observation"
  | "policy_decision"
  | "approval_requested"
  | "approval_decision"
  | "verification"
  | "report_generated"
  | "error";

export interface HealthResponse {
  status: string;
  service: string;
  database: string;
}

export interface SecurityEventCreate {
  event_id?: string;
  event_type: string;
  source_ip: string;
  username: string;
  timestamp: string;
  description: string;
  severity: SeverityLevel;
}

export interface SecurityEventResponse {
  event_id: string;
  event_type: string;
  source_ip: string;
  username: string;
  timestamp: string;
  description: string;
  severity: SeverityLevel;
  created_at: string;
}

export interface SecurityEventListResponse {
  events: SecurityEventResponse[];
  total: number;
  limit: number;
  offset: number;
}

export interface EvidenceItemResponse {
  evidence_id: string;
  investigation_id: string;
  event_id: string;
  source_tool: string;
  timestamp: string;
  structured_finding: Record<string, unknown>;
  classification: EvidenceClassification;
  deduplication_key: string;
}

export interface InvestigationStepResponse {
  step_number: number;
  step_type: StepType;
  decision_summary: string;
  tool_name: string | null;
  tool_input: Record<string, unknown> | null;
  tool_observation: Record<string, unknown> | null;
  evidence_refs: string[];
  policy_decision: string | null;
  approval_decision: string | null;
  verification_result: Record<string, unknown> | null;
  duration_ms: number;
  created_at: string;
}

export interface ActionRequestResponse {
  action_id: string;
  investigation_id: string;
  tool_name: string;
  target_entity: string;
  arguments: Record<string, unknown>;
  policy_decision: PolicyDecision;
  policy_reason: string;
  status: ActionStatus;
  reviewer: string | null;
  decision_reason: string | null;
  verification: Record<string, unknown> | null;
  created_at: string;
  updated_at: string;
}

export interface ScoreFactor {
  rule_id: string;
  description: string;
  points: number;
  evidence_refs: string[];
}

export interface ScoreBreakdown {
  base_severity_points: number;
  factors: ScoreFactor[];
  raw_total: number;
  final_score: number;
}

export interface ObservedFactsSection {
  event: SecurityEventResponse;
  evidence_items: EvidenceItemResponse[];
  score_breakdown: ScoreBreakdown;
  actions_taken: ActionRequestResponse[];
  verification_results: Record<string, unknown>[];
}

export interface AIInterpretationSection {
  reasoner_mode: string;
  executive_summary: string;
  threat_assessment: string;
  recommendations: string[];
}

export interface IncidentReportResponse {
  report_id: string;
  investigation_id: string;
  event_id: string;
  threat_score: number;
  verdict: InvestigationVerdict;
  confidence: number | null;
  confidence_established?: boolean;
  incomplete_reason?: string | null;
  uncertainty_notes: string[];
  observed_facts: ObservedFactsSection;
  ai_interpretation: AIInterpretationSection;
  markdown_report: string;
  generated_at: string;
}

export interface InvestigationResponse {
  investigation_id: string;
  event_id: string;
  status: InvestigationStatus;
  reasoner_mode: string;
  threat_score: number | null;
  verdict: InvestigationVerdict | null;
  confidence: number | null;
  iteration_count: number;
  tool_call_count: number;
  error_message: string | null;
  started_at: string;
  completed_at: string | null;
  evidence_items: EvidenceItemResponse[];
  steps: InvestigationStepResponse[];
  actions: ActionRequestResponse[];
  report: IncidentReportResponse | null;
}

export interface InvestigationListResponse {
  investigations: InvestigationResponse[];
  total: number;
  limit: number;
  offset: number;
}

export interface ActionDecisionRequest {
  reviewer: string;
  decision_reason: string;
}

export interface EmergencyStopRequest {
  enabled: boolean;
  updated_by: string;
  reason: string;
}

export interface EmergencyStopResponse {
  enabled: boolean;
  reason: string;
  updated_by: string;
  updated_at: string;
}

export interface EnvironmentResetRequest {
  confirm_reset: boolean;
  requested_by: string;
  reason: string;
  seed_scenario_events: boolean;
}

export interface SimUserRecord {
  username: string;
  role: string;
  department: string;
  mfa_enabled: number;
  is_suspended: number;
  is_protected: number;
}

export interface SimSessionRecord {
  session_id: string;
  username: string;
  source_ip: string;
  status: "active" | "revoked";
  created_at: string;
}

export interface SimFirewallRuleRecord {
  rule_id: string;
  ip_address: string;
  action: "block" | "allow";
  reason: string;
  active: number;
  created_at: string;
}

export interface SimThreatIntelIpRecord {
  ip_address: string;
  reputation: "allowlisted" | "benign" | "suspicious" | "malicious";
  threat_category: string;
  confidence: number;
  is_test_net: number;
  data_source: string;
  notes: string;
}

export interface EnvironmentStateResponse {
  emergency_stop: EmergencyStopResponse;
  users: SimUserRecord[];
  sessions: SimSessionRecord[];
  firewall_rules: SimFirewallRuleRecord[];
  threat_intel_ips: SimThreatIntelIpRecord[];
  telemetry_log_count: number;
}

export interface ScenarioDefinition {
  scenario_id: string;
  title: string;
  event: SecurityEventCreate & { event_id: string };
}

export interface ScenarioListResponse {
  scenarios: ScenarioDefinition[];
}
