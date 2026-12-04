export type CaseStatus = "open" | "investigating" | "closed";
export type CaseSeverity = "low" | "medium" | "high" | "critical";
export type FindingConfidence = "high" | "medium" | "low";
export type KnowledgeSourceType =
  | "mitre"
  | "wazuh"
  | "microsoft"
  | "linux"
  | "playbook"
  | "other";
export type ReportValidationStatus = "validated" | "rejected" | "failed";
export type AnalystVerdict = "confirmed" | "disputed" | "inconclusive";

export interface Pagination {
  limit: number;
  offset: number;
  total: number;
  returned: number;
}

export interface HealthResponse {
  status: "ok";
  app: string;
  version: string;
  environment: string;
  wazuh_api_configured: boolean;
  wazuh_indexer_configured: boolean;
  database_configured: boolean;
}

export interface AgentRecord {
  id?: string | null;
  name?: string | null;
  ip?: string | null;
  status?: string | null;
  last_keep_alive?: string | null;
  os_platform?: string | null;
  os_name?: string | null;
  os_version?: string | null;
  agent_version?: string | null;
  group?: string[] | null;
  node_name?: string | null;
}

export interface AgentsResponse {
  items: AgentRecord[];
  pagination: Pagination;
}

export interface AlertRecord {
  index?: string | null;
  document_id?: string | null;
  timestamp?: string | null;
  agent_id?: string | null;
  agent_name?: string | null;
  rule_id?: string | null;
  rule_level?: number | null;
  rule_description?: string | null;
  rule_groups?: string[] | null;
  raw_json: Record<string, unknown>;
}

export interface AlertsResponse {
  items: AlertRecord[];
  pagination: Pagination;
}

export interface EndpointRecord {
  id: string;
  wazuh_agent_id: string;
  hostname?: string | null;
  platform?: string | null;
  last_seen_at?: string | null;
  metadata_json: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface EndpointsResponse {
  items: EndpointRecord[];
  pagination: Pagination;
}

export interface CaseRead {
  id: string;
  title: string;
  status: CaseStatus;
  severity: CaseSeverity;
  analyst_summary?: string | null;
  created_at: string;
  updated_at: string;
}

export interface EvidenceEvent {
  id: string;
  source_system: string;
  source_event_id: string;
  source_index: string;
  event_time: string;
  event_kind: string;
  event_code?: string | null;
  username?: string | null;
  process_name?: string | null;
  process_id?: number | null;
  process_guid?: string | null;
  parent_process?: string | null;
  parent_process_guid?: string | null;
  parent_process_id?: number | null;
  command_line?: string | null;
  source_ip?: string | null;
}

export interface CaseEvidenceRead {
  id: string;
  event_id: string;
  relationship: string;
  rationale: string;
  linked_at: string;
  event: EvidenceEvent;
}

export interface CaseFindingRead {
  id: string;
  rule_id: string;
  rule_version: string;
  summary: string;
  rationale: string;
  confidence: FindingConfidence;
  anchor_event_id: string;
  matched_event_ids: string[];
  created_at: string;
}

export interface CaseDetail extends CaseRead {
  evidence_count: number;
  finding_count: number;
  evidence: CaseEvidenceRead[];
  findings: CaseFindingRead[];
}

export interface CaseListResponse {
  items: CaseRead[];
  pagination: Pagination;
}

export interface TimelineItem {
  event_id: string;
  source_system: string;
  source_event_id: string;
  source_index: string;
  event_time: string;
  event_kind: string;
  event_code?: string | null;
  username?: string | null;
  process_name?: string | null;
  process_id?: number | null;
  process_guid?: string | null;
  parent_process?: string | null;
  parent_process_guid?: string | null;
  parent_process_id?: number | null;
  command_line?: string | null;
  source_ip?: string | null;
  relationship: string;
  rationale: string;
  linked_at: string;
}

export interface CaseTimelineResponse {
  items: TimelineItem[];
  pagination: Pagination;
}

export interface KnowledgeSearchItem {
  document_id: string;
  source_key: string;
  version_id: string;
  version_number: number;
  version_label?: string | null;
  chunk_id: string;
  chunk_index: number;
  title: string;
  source_url?: string | null;
  publisher: string;
  source_type: KnowledgeSourceType;
  content: string;
  similarity: number;
}

export interface KnowledgeSearchResponse {
  items: KnowledgeSearchItem[];
  embedding_model: string;
  embedding_dim: number;
  active_embedding_set_id?: string | null;
  scanned_chunks: number;
  limit: number;
  returned: number;
}

export interface KnowledgeDocumentRead {
  id: string;
  source_key: string;
  title: string;
  publisher: string;
  source_type: KnowledgeSourceType;
  source_url?: string | null;
  version_number: number;
  version_label?: string | null;
  content_hash: string;
  ingested_at: string;
  version_count: number;
  chunk_count: number;
}

export interface KnowledgeDocumentListResponse {
  items: KnowledgeDocumentRead[];
  pagination: Pagination;
}

export interface InvestigationReport {
  summary: string;
  observed_facts: string[];
  interpretations: string[];
  hypotheses: string[];
  evidence_references: string[];
  possible_techniques: string[];
  recommendations: string[];
  unknowns: string[];
  knowledge_references: string[];
}

export interface CaseReportRead {
  id: string;
  case_id: string;
  generated_at: string;
  model_name: string;
  prompt_version: string;
  packet_hash: string;
  validation_status: ReportValidationStatus;
  analyst_verdict: AnalystVerdict | null;
  analyst_note: string | null;
  report: InvestigationReport;
}

export interface CaseReportAttempt {
  id: string;
  case_id: string;
  generated_at: string;
  model_name: string;
  prompt_version: string;
  packet_hash: string;
  validation_status: ReportValidationStatus;
  analyst_verdict: AnalystVerdict | null;
  has_report: boolean;
  failure_reason: string | null;
}

export interface CaseReportHistoryResponse {
  items: CaseReportAttempt[];
  pagination: Pagination;
}

export interface ReportVerdictUpdate {
  analyst_verdict: AnalystVerdict;
  analyst_note?: string | null;
}

export interface CaseCreatePayload {
  title: string;
  severity: CaseSeverity;
  analyst_summary?: string | null;
  anchor_event_id?: string | null;
}

export interface CaseEvidenceCreatePayload {
  event_id: string;
  relationship: string;
  rationale: string;
}

export interface CaseCorrelatePayload {
  anchor_event_id: string;
  window_minutes?: number | null;
}
