import { Agent, callable } from "agents";
import type {
  AgentState,
  FinalReport,
  PipelineStage,
  PriorTurnSummary,
  ResearchProgress,
  ResearchRunRecord,
  ResearchWorkflowResult,
  RunMetrics,
  SourceConnector,
  SourceDocument,
  SourceSummaryMeta,
  ThreadSummary,
  ValidationEvaluation,
} from "../shared/types";
import type { AppEnv } from "./env";
import { DEFAULT_WORKERS_AI_MODEL } from "./llm";
import { resolveModelName } from "./verifier";

type ThreadRow = {
  id: string;
  title: string;
  created_at: number;
  updated_at: number;
  run_count: number;
  source_count: number;
};

type RunRow = {
  id: string;
  thread_id: string;
  workflow_id: string | null;
  question: string;
  status: string;
  stage: string;
  stage_detail: string;
  active_queries_json: string;
  report_json: string | null;
  validation_json: string | null;
  metrics_json: string | null;
  error: string | null;
  created_at: number;
  completed_at: number | null;
};

type SourceRow = {
  thread_id: string;
  source_id: number;
  url: string;
  title: string;
  date: string | null;
  connector: string;
  content: string;
};

function summarizeQuestionAsTitle(question: string): string {
  const oneLine = question.replace(/\s+/g, " ").trim();
  if (oneLine.length <= 68) return oneLine;
  return `${oneLine.slice(0, 65).trimEnd()}…`;
}

function safeJsonParse<T>(raw: string | null, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export class ResearchAgent extends Agent<AppEnv, AgentState> {
  initialState: AgentState = {
    activeThreadId: null,
    threads: [],
    runs: [],
    sources: [],
    model: DEFAULT_WORKERS_AI_MODEL,
    aiGatewayEnabled: false,
  };

  private schemaReady = false;

  private ensureSchema(): void {
    if (this.schemaReady) return;
    this.sql`
      CREATE TABLE IF NOT EXISTS threads (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      )
    `;
    this.sql`
      CREATE TABLE IF NOT EXISTS runs (
        id TEXT PRIMARY KEY,
        thread_id TEXT NOT NULL,
        workflow_id TEXT,
        question TEXT NOT NULL,
        status TEXT NOT NULL,
        stage TEXT NOT NULL,
        stage_detail TEXT NOT NULL,
        active_queries_json TEXT NOT NULL,
        report_json TEXT,
        validation_json TEXT,
        metrics_json TEXT,
        error TEXT,
        created_at INTEGER NOT NULL,
        completed_at INTEGER
      )
    `;
    this.sql`
      CREATE INDEX IF NOT EXISTS idx_runs_thread_created
      ON runs (thread_id, created_at ASC)
    `;
    this.sql`
      CREATE TABLE IF NOT EXISTS thread_sources (
        thread_id TEXT NOT NULL,
        source_id INTEGER NOT NULL,
        url TEXT NOT NULL,
        title TEXT NOT NULL,
        date TEXT,
        connector TEXT NOT NULL,
        content TEXT NOT NULL,
        PRIMARY KEY (thread_id, source_id)
      )
    `;
    this.schemaReady = true;
  }

  onStart(): void {
    this.ensureSchema();
    const existingActive = this.state?.activeThreadId ?? null;
    this.syncState(existingActive, true);
  }

  private listThreads(): ThreadSummary[] {
    this.ensureSchema();
    const rows = this.sql<ThreadRow>`
      SELECT
        t.id,
        t.title,
        t.created_at,
        t.updated_at,
        (SELECT COUNT(*) FROM runs r WHERE r.thread_id = t.id) AS run_count,
        (SELECT COUNT(*) FROM thread_sources s WHERE s.thread_id = t.id) AS source_count
      FROM threads t
      ORDER BY t.updated_at DESC
      LIMIT 40
    `;
    return rows.map((row) => ({
      id: row.id,
      title: row.title,
      runCount: Number(row.run_count) || 0,
      sourceCount: Number(row.source_count) || 0,
      updatedAt: Number(row.updated_at),
    }));
  }

  private loadThreadRuns(threadId: string): ResearchRunRecord[] {
    const rows = this.sql<RunRow>`
      SELECT *
      FROM runs
      WHERE thread_id = ${threadId}
      ORDER BY created_at ASC
    `;
    return rows.map((r) => ({
      id: r.id,
      threadId: r.thread_id,
      question: r.question,
      status:
        r.status === "completed" || r.status === "error" ? r.status : "running",
      stage: (r.stage as PipelineStage) || "retrieve",
      stageDetail: r.stage_detail,
      activeQueries: safeJsonParse<string[]>(r.active_queries_json, []),
      report: safeJsonParse<FinalReport | null>(r.report_json, null),
      validation: safeJsonParse<ValidationEvaluation | null>(r.validation_json, null),
      metrics: safeJsonParse<RunMetrics | null>(r.metrics_json, null),
      error: r.error,
      createdAt: Number(r.created_at),
      completedAt: r.completed_at !== null ? Number(r.completed_at) : null,
    }));
  }

  private loadThreadSourceDocs(threadId: string): SourceDocument[] {
    const rows = this.sql<SourceRow>`
      SELECT *
      FROM thread_sources
      WHERE thread_id = ${threadId}
      ORDER BY source_id ASC
    `;
    return rows.map((s) => ({
      source_id: Number(s.source_id),
      url: s.url,
      title: s.title,
      date: s.date,
      connector: (s.connector as SourceConnector) || "web",
      content: s.content,
    }));
  }

  private syncState(targetThreadId: string | null, fallbackToLatest = false): AgentState {
    this.ensureSchema();
    const threads = this.listThreads();
    let activeThreadId = targetThreadId;

    if (activeThreadId && !threads.some((t) => t.id === activeThreadId)) {
      activeThreadId = null;
    }
    if (!activeThreadId && fallbackToLatest && threads.length > 0) {
      activeThreadId = threads[0].id;
    }

    const runs = activeThreadId ? this.loadThreadRuns(activeThreadId) : [];
    const sourceDocs = activeThreadId ? this.loadThreadSourceDocs(activeThreadId) : [];
    const sources: SourceSummaryMeta[] = sourceDocs.map((s) => ({
      source_id: s.source_id,
      url: s.url,
      title: s.title,
      date: s.date,
      connector: s.connector,
      chars: s.content.length,
    }));

    const nextState: AgentState = {
      activeThreadId,
      threads,
      runs,
      sources,
      model: resolveModelName(this.env),
      aiGatewayEnabled: Boolean((this.env.AI_GATEWAY_ID || "").trim()),
    };

    this.setState(nextState);
    return nextState;
  }

  @callable({ description: "Start a fresh conversation thread view" })
  async startNewThread(): Promise<{ activeThreadId: null }> {
    this.syncState(null, false);
    return { activeThreadId: null };
  }

  @callable({ description: "Switch active research thread and load its persisted SQLite history" })
  async selectThread(threadId: string): Promise<{ activeThreadId: string | null }> {
    const state = this.syncState(threadId, false);
    return { activeThreadId: state.activeThreadId };
  }

  @callable({ description: "Delete a research thread and all its runs and sources" })
  async deleteThread(threadId: string): Promise<{ activeThreadId: string | null }> {
    this.ensureSchema();
    this.sql`DELETE FROM thread_sources WHERE thread_id = ${threadId}`;
    this.sql`DELETE FROM runs WHERE thread_id = ${threadId}`;
    this.sql`DELETE FROM threads WHERE id = ${threadId}`;

    const nextActive =
      this.state?.activeThreadId === threadId ? null : (this.state?.activeThreadId ?? null);
    const updated = this.syncState(nextActive, true);
    return { activeThreadId: updated.activeThreadId };
  }

  @callable({
    description:
      "Submit a research or follow-up question and launch the durable Cloudflare Workflow verifier",
  })
  async askQuestion(input: {
    question: string;
    threadId?: string | null;
  }): Promise<{ runId: string; threadId: string; workflowId: string }> {
    this.ensureSchema();
    const cleanedQuestion = (input?.question || "").trim();
    if (cleanedQuestion.length < 4) {
      throw new Error("Please enter a research question (at least 4 characters).");
    }
    if (cleanedQuestion.length > 1200) {
      throw new Error("Question exceeds maximum length (1,200 characters).");
    }

    const now = Date.now();
    const recentRuns = this.sql<{ cnt: number }>`
      SELECT COUNT(*) AS cnt FROM runs WHERE created_at > ${now - 3_600_000}
    `;
    if ((Number(recentRuns[0]?.cnt) || 0) >= 25) {
      throw new Error("Session rate limit reached (25 verification runs per hour). Please wait before starting another run.");
    }

    let threadId = (input?.threadId || this.state?.activeThreadId || "").trim();

    const existingThread = threadId
      ? this.sql<{ id: string }>`SELECT id FROM threads WHERE id = ${threadId}`
      : [];

    if (!threadId || existingThread.length === 0) {
      threadId = crypto.randomUUID();
      const title = summarizeQuestionAsTitle(cleanedQuestion);
      this.sql`
        INSERT INTO threads (id, title, created_at, updated_at)
        VALUES (${threadId}, ${title}, ${now}, ${now})
      `;
    } else {
      const activeRuns = this.sql<{ id: string }>`
        SELECT id FROM runs WHERE thread_id = ${threadId} AND status = 'running' LIMIT 1
      `;
      if (activeRuns.length > 0) {
        throw new Error("A verification workflow is already running in this thread.");
      }
      this.sql`
        UPDATE threads SET updated_at = ${now} WHERE id = ${threadId}
      `;
    }

    // Build follow-up memory from prior verified turns and accumulated thread sources in SQLite
    const priorCompletedRuns = this.loadThreadRuns(threadId).filter(
      (r) => r.status === "completed" && r.report,
    );
    const priorTurns: PriorTurnSummary[] = priorCompletedRuns.slice(-4).map((r) => ({
      question: r.question,
      answerSummary: r.report!.answer.slice(0, 900),
      outcome: r.report!.outcome,
    }));
    const existingSources = this.loadThreadSourceDocs(threadId);

    const runId = crypto.randomUUID();
    this.sql`
      INSERT INTO runs (
        id, thread_id, workflow_id, question, status, stage, stage_detail,
        active_queries_json, report_json, validation_json, metrics_json, error, created_at, completed_at
      ) VALUES (
        ${runId},
        ${threadId},
        ${null},
        ${cleanedQuestion},
        ${"running"},
        ${"retrieve"},
        ${"Starting Cloudflare Workflow & planning queries…"},
        ${"[]"},
        ${null},
        ${null},
        ${null},
        ${null},
        ${now},
        ${null}
      )
    `;

    this.syncState(threadId, false);

    try {
      const workflowId = await this.runWorkflow(
        "RESEARCH_WORKFLOW",
        {
          runId,
          threadId,
          question: cleanedQuestion,
          priorTurns,
          existingSources,
        },
        {
          id: runId,
          metadata: { runId, threadId },
        },
      );

      this.sql`
        UPDATE runs SET workflow_id = ${workflowId} WHERE id = ${runId}
      `;
      return { runId, threadId, workflowId };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.sql`
        UPDATE runs
        SET status = ${"error"}, stage = ${"error"}, stage_detail = ${"Failed to launch workflow"}, error = ${msg}, completed_at = ${Date.now()}
        WHERE id = ${runId}
      `;
      this.syncState(threadId, false);
      throw err;
    }
  }

  /**
   * Invoked over Durable Object RPC by ResearchWorkflow once verification completes.
   */
  async completeRun(result: ResearchWorkflowResult): Promise<void> {
    this.ensureSchema();
    const now = Date.now();

    for (const src of result.allSources) {
      this.sql`
        INSERT OR REPLACE INTO thread_sources (
          thread_id, source_id, url, title, date, connector, content
        ) VALUES (
          ${result.threadId},
          ${src.source_id},
          ${src.url},
          ${src.title},
          ${src.date},
          ${src.connector},
          ${src.content}
        )
      `;
    }

    this.sql`
      UPDATE runs
      SET
        status = ${"completed"},
        stage = ${"complete"},
        stage_detail = ${"All claims & citations audited"},
        active_queries_json = ${"[]"},
        report_json = ${JSON.stringify(result.report)},
        validation_json = ${JSON.stringify(result.validation)},
        metrics_json = ${JSON.stringify(result.metrics)},
        error = ${null},
        completed_at = ${now}
      WHERE id = ${result.runId}
    `;

    this.sql`
      UPDATE threads SET updated_at = ${now} WHERE id = ${result.threadId}
    `;

    const activeToSync = this.state?.activeThreadId || result.threadId;
    this.syncState(activeToSync, false);
  }

  async onWorkflowProgress(
    _workflowName: string,
    _workflowId: string,
    rawProgress: unknown,
  ): Promise<void> {
    this.ensureSchema();
    const progress = rawProgress as ResearchProgress | undefined;
    if (!progress?.runId) return;

    const queriesJson = JSON.stringify(progress.activeQueries ?? []);
    this.sql`
      UPDATE runs
      SET
        stage = ${progress.stage},
        stage_detail = ${progress.detail},
        active_queries_json = ${queriesJson}
      WHERE id = ${progress.runId} AND status = 'running'
    `;

    if (this.state?.activeThreadId === progress.threadId) {
      this.syncState(progress.threadId, false);
    }
  }

  async onWorkflowError(
    _workflowName: string,
    workflowId: string,
    errorMessage: string,
  ): Promise<void> {
    this.ensureSchema();
    const now = Date.now();
    const matching = this.sql<{ id: string; thread_id: string }>`
      SELECT id, thread_id
      FROM runs
      WHERE (workflow_id = ${workflowId} OR id = ${workflowId}) AND status = 'running'
    `;

    this.sql`
      UPDATE runs
      SET
        status = ${"error"},
        stage = ${"error"},
        stage_detail = ${"Verification workflow encountered an error"},
        error = ${errorMessage},
        completed_at = ${now}
      WHERE (workflow_id = ${workflowId} OR id = ${workflowId}) AND status = 'running'
    `;

    const affectedThreadId = matching[0]?.thread_id ?? this.state?.activeThreadId ?? null;
    this.syncState(affectedThreadId, false);
  }
}
