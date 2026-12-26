export type Provider = "ollama" | "gemini" | "groq" | "openrouter";

export type BackendStatus = "checking" | "online" | "offline";

export type HumanDecision = "APPROVED" | "REJECTED";

export interface SampleAlertSummary {
  alert_id?: string;
  event_type?: string;
  severity?: string;
  source_ip?: string;
  destination_host?: string;
  destination_ip?: string;
  timestamp?: string;
  attempts?: number;
}

export interface SampleAlert {
  filename: string;
  source?: "sample" | "live";
  id?: string;
  title?: string;
  severity?: string;
  src_ip?: string;
  dst_host?: string;
  event_type?: string;
  user?: string;
  url?: string;
  raw_log?: string;
  source_tool?: string;
  timestamp?: string;
  alert?: SampleAlertSummary & {
    related_logs?: string[];
  };
  summary?: SampleAlertSummary;
  error?: string;
}

export interface EvidenceItem {
  id: string;
  agent: string;
  category: string;
  finding: string;
  timestamp?: string;
}

export interface EventLogItem {
  id: string;
  agent: string;
  action: string;
  note: string;
  timestamp?: string;
}

export type HypothesisStatus = "active" | "weakened" | "supported" | "refuted";

export interface HypothesisItem {
  id: string;
  statement: string;
  status: HypothesisStatus | string;
  confidence: number;
  supporting_evidence: string[];
  weakening_evidence: string[];
}

export interface DecisionItem {
  step: number;
  agent: string;
  reason: string;
  next_action: string;
}

export interface KbReference {
  id: string;
  source: string;
  title: string;
  snippet: string;
  score?: number;
}

export interface HistoricalIncident {
  id: string;
  title: string;
  outcome: string;
  resolving_check: string;
  summary: string;
}

export type EntityTrustStatus = "trusted" | "malicious" | "watch";

export interface EntityTrustItem {
  entity_type: string;
  entity_value: string;
  trust_status: EntityTrustStatus | string;
  reason: string;
  source_thread_id?: string | null;
  updated_at?: string;
}

export type ResponseConnector = "firewall" | "identity" | "edr";

export type ProposedActionStatus =
  | "pending_approval"
  | "executed_dry_run"
  | "skipped";

export interface ProposedAction {
  id: string;
  connector: ResponseConnector | string;
  target: string;
  mode: string;
  status: ProposedActionStatus | string;
  command_or_payload: string;
  reason: string;
}

export interface InvestigationResult {
  thread_id: string;
  status?: string;
  confidence_score?: number;
  loop_count?: number;
  checked_iocs?: string[];
  new_iocs?: string[];
  logs_evidence?: EvidenceItem[];
  threat_intel_evidence?: EvidenceItem[];
  event_log?: EventLogItem[];
  hypotheses?: HypothesisItem[];
  completed_checks?: string[];
  decision_history?: DecisionItem[];
  open_questions?: string[];
  kb_references?: KbReference[];
  historical_incidents?: HistoricalIncident[];
  entity_trust_matches?: EntityTrustItem[];
  mitre_techniques?: string[];
  proposed_actions?: ProposedAction[];
  recommendations?: string[];
  final_report?: string | null;
  needs_approval?: boolean;
  human_decision?: HumanDecision | null;
}

/** One live node event from POST /api/investigate/stream (SSE `event: node`). */
export interface TraceStep {
  node: string;
  step: number;
  message: string;
  completed_checks: string[];
  hypotheses_count: number;
  confidence_score: number;
  mitre_techniques: string[];
  /** Client-side arrival offset from stream start, in milliseconds. */
  elapsed_ms?: number;
}

export interface SavedCase {
  thread_id: string;
  alert_title?: string;
  event_type?: string;
  status?: string;
  confidence_score?: number;
  loop_count?: number;
  needs_approval?: boolean;
  completed_checks_count?: number;
}

export interface DecisionResult {
  thread_id?: string;
  status?: string;
  confidence_score?: number;
  event_log?: EventLogItem[];
  hypotheses?: HypothesisItem[];
  completed_checks?: string[];
  decision_history?: DecisionItem[];
  open_questions?: string[];
  kb_references?: KbReference[];
  historical_incidents?: HistoricalIncident[];
  entity_trust_matches?: EntityTrustItem[];
  mitre_techniques?: string[];
  proposed_actions?: ProposedAction[];
  recommendations?: string[];
  final_report?: string | null;
  human_decision?: HumanDecision | null;
  analyst_note?: string | null;
  entity_trust_recorded?: EntityTrustItem[];
}

export interface DecisionPayload {
  decision: HumanDecision;
  analyst_note?: string;
  mark_entity_trusted?: boolean;
}
