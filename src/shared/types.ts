export type SourceConnector =
  | "nvd"
  | "cisa-kev"
  | "osv"
  | "hn"
  | "wikipedia"
  | "tavily"
  | "web";

export interface SourceDocument {
  source_id: number;
  url: string;
  title: string;
  date: string | null;
  connector: SourceConnector;
  content: string;
}

export interface SourceSummaryMeta {
  source_id: number;
  url: string;
  title: string;
  date: string | null;
  connector: SourceConnector;
  chars: number;
}

export interface WebQuery {
  query: string;
  results_count: number;
}

export interface ResearchSource {
  source_id: number;
  summary: string;
  key_excerpts: string[];
}

export interface ResearchResults {
  sources: ResearchSource[];
  sufficient: boolean;
  gaps: string[];
}

export type ReportOutcome = "answered" | "disputed" | "abstained";

export interface ReportCitation {
  citation_id: number;
  source_id: number;
  source_url: string;
  source_title: string;
  connector: SourceConnector;
  date: string | null;
  reference: string;
}

export interface FinalReport {
  answer: string;
  citations: ReportCitation[];
  outcome: ReportOutcome;
}

export type VerificationLabel = "supported" | "contradicted" | "insufficient";

export interface ClaimVerification {
  claim: string;
  citation_ids: number[];
  supporting_excerpt: string;
  source_quality: string;
  verification_label: VerificationLabel;
  verification_reason: string;
  handled_in_draft: boolean;
  fix_suggestion: string;
}

export interface ValidationEvaluation {
  revision_needed: boolean;
  feedback: string;
  claims: ClaimVerification[];
}

export type PipelineStage =
  | "retrieve"
  | "synthesize"
  | "draft"
  | "verify"
  | "complete"
  | "error";

export interface RunMetrics {
  llmCalls: number;
  searchCalls: number;
  sourcesCount: number;
  searchRounds: number;
  revisionRounds: number;
  durationMs: number;
  model: string;
  aiGatewayUsed: boolean;
}

export interface ResearchProgress {
  runId: string;
  threadId: string;
  stage: PipelineStage;
  round: number;
  detail: string;
  activeQueries?: string[];
  sourcesCount?: number;
}

export interface ResearchRunRecord {
  id: string;
  threadId: string;
  question: string;
  status: "running" | "completed" | "error";
  stage: PipelineStage;
  stageDetail: string;
  activeQueries: string[];
  report: FinalReport | null;
  validation: ValidationEvaluation | null;
  metrics: RunMetrics | null;
  error: string | null;
  createdAt: number;
  completedAt: number | null;
}

export interface ThreadSummary {
  id: string;
  title: string;
  runCount: number;
  sourceCount: number;
  updatedAt: number;
}

export interface PriorTurnSummary {
  question: string;
  answerSummary: string;
  outcome: ReportOutcome;
}

export interface ResearchWorkflowParams {
  runId: string;
  threadId: string;
  question: string;
  priorTurns: PriorTurnSummary[];
  existingSources: SourceDocument[];
}

export interface ResearchWorkflowResult {
  runId: string;
  threadId: string;
  report: FinalReport;
  validation: ValidationEvaluation;
  allSources: SourceDocument[];
  metrics: RunMetrics;
}

export interface AgentState {
  activeThreadId: string | null;
  threads: ThreadSummary[];
  runs: ResearchRunRecord[];
  sources: SourceSummaryMeta[];
  model: string;
  aiGatewayEnabled: boolean;
}
