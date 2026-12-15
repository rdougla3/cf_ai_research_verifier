import {
  AgentWorkflow,
  type AgentWorkflowEvent,
  type AgentWorkflowStep,
} from "agents/workflows";
import type {
  FinalReport,
  ResearchProgress,
  ResearchResults,
  ResearchWorkflowParams,
  ResearchWorkflowResult,
  SourceDocument,
  ValidationEvaluation,
  WebQuery,
} from "../shared/types";
import type { ResearchAgent } from "./agent";
import type { AppEnv } from "./env";
import { retrieveSourcesForQueries } from "./retrieval";
import {
  draftVerifiedReport,
  planSearchQueries,
  resolveModelName,
  synthesizeEvidence,
  validateReportClaims,
} from "./verifier";

const MAX_SEARCH_ROUNDS = 2;
const MAX_REVISION_ROUNDS = 2;

export class ResearchWorkflow extends AgentWorkflow<
  ResearchAgent,
  ResearchWorkflowParams,
  ResearchProgress,
  AppEnv
> {
  async run(
    event: AgentWorkflowEvent<ResearchWorkflowParams>,
    step: AgentWorkflowStep,
  ): Promise<ResearchWorkflowResult> {
    const startedAt = Date.now();
    const { runId, threadId, question, priorTurns, existingSources } = event.payload;

    const sourcesById = new Map<number, SourceDocument>();
    for (const src of existingSources || []) {
      sourcesById.set(src.source_id, src);
    }

    const executedQueries: WebQuery[] = [];
    const synthesizedIds = new Set<number>();

    let searchRounds = 0;
    let findings: ResearchResults | null = null;
    let llmCalls = 0;
    let searchCalls = 0;

    // === PHASE 1: CYCLIC RETRIEVAL <-> SYNTHESIS WITH EVIDENCE GATE ===
    for (let round = 1; round <= MAX_SEARCH_ROUNDS; round++) {
      searchRounds = round;

      await this.reportProgress({
        runId,
        threadId,
        stage: "retrieve",
        round,
        detail:
          round === 1
            ? "Planning targeted queries across NVD, CISA KEV, OSV.dev, and primary technical sources…"
            : `Addressing ${findings?.gaps.length ?? 1} evidence gap(s) in search round ${round}…`,
        sourcesCount: sourcesById.size,
      });

      const plannedQueries = await step.do(
        `plan-queries-round-${round}`,
        {
          retries: { limit: 2, delay: "2 seconds", backoff: "exponential" },
          timeout: "2 minutes",
        },
        async () => {
          return planSearchQueries({
            env: this.env,
            question,
            priorTurns,
            executedQueries,
            gaps: findings?.gaps ?? [],
          });
        },
      );
      llmCalls += 1;
      executedQueries.push(...plannedQueries);

      await this.reportProgress({
        runId,
        threadId,
        stage: "retrieve",
        round,
        detail: `Querying security & technical connectors (${plannedQueries.map((q) => q.query).join(" · ")})`,
        activeQueries: plannedQueries.map((q) => q.query),
        sourcesCount: sourcesById.size,
      });

      const retrievalBatch = await step.do(
        `retrieve-sources-round-${round}`,
        {
          retries: { limit: 2, delay: "2 seconds", backoff: "exponential" },
          timeout: "2 minutes",
        },
        async () => {
          return retrieveSourcesForQueries({
            userQuestion: question,
            queries: plannedQueries,
            existingSources: Array.from(sourcesById.values()),
            env: this.env,
          });
        },
      );
      searchCalls += retrievalBatch.connectorCalls;

      for (const doc of retrievalBatch.newSources) {
        sourcesById.set(doc.source_id, doc);
      }

      await this.reportProgress({
        runId,
        threadId,
        stage: "synthesize",
        round,
        detail: `Synthesizing evidence across ${sourcesById.size} source(s) (${retrievalBatch.newSources.length} new in round ${round})…`,
        activeQueries: plannedQueries.map((q) => q.query),
        sourcesCount: sourcesById.size,
      });

      // On round 1, analyze both existing thread sources (for follow-ups) and newly retrieved sources
      const docsToAnalyze = Array.from(sourcesById.values()).filter(
        (d) => !synthesizedIds.has(d.source_id),
      );

      findings = await step.do(
        `synthesize-evidence-round-${round}`,
        {
          retries: { limit: 2, delay: "2 seconds", backoff: "exponential" },
          timeout: "3 minutes",
        },
        async () => {
          return synthesizeEvidence({
            env: this.env,
            question,
            priorTurns,
            priorFindings: findings,
            docsToAnalyze,
            allSourcesById: sourcesById,
          });
        },
      );
      llmCalls += 1;

      for (const id of sourcesById.keys()) {
        synthesizedIds.add(id);
      }

      // Evidence Gate: break early if sufficient
      if (findings.sufficient || findings.gaps.length === 0) {
        break;
      }
    }

    const ensuredFindings: ResearchResults = findings ?? {
      sources: [],
      sufficient: false,
      gaps: ["No sources synthesized."],
    };

    // === PHASE 2: CYCLIC DRAFT REPORT <-> CLAIM VALIDATION WITH VALIDATION GATE ===
    let report: FinalReport | null = null;
    let validation: ValidationEvaluation | null = null;
    let revisionRounds = 0;

    for (let rev = 0; rev <= MAX_REVISION_ROUNDS; rev++) {
      revisionRounds = rev;

      await this.reportProgress({
        runId,
        threadId,
        stage: "draft",
        round: rev + 1,
        detail:
          rev === 0
            ? `Drafting cited technical report from ${sourcesById.size} verified source(s)…`
            : "Revising draft report to resolve claim-verification feedback…",
        sourcesCount: sourcesById.size,
      });

      report = await step.do(
        `draft-report-rev-${rev}`,
        {
          retries: { limit: 2, delay: "2 seconds", backoff: "exponential" },
          timeout: "3 minutes",
        },
        async () => {
          return draftVerifiedReport({
            env: this.env,
            question,
            priorTurns,
            findings: ensuredFindings,
            sourcesById,
            previousReport: report,
            validationFeedback: validation?.revision_needed ? validation.feedback : null,
          });
        },
      );
      llmCalls += 1;

      await this.reportProgress({
        runId,
        threadId,
        stage: "verify",
        round: rev + 1,
        detail:
          rev === 0
            ? `Auditing every claim & inline citation against primary source text (${report.citations.length} cited source(s))…`
            : "Re-verifying revised claims and citation integrity…",
        sourcesCount: sourcesById.size,
      });

      const currentReport = report;
      validation = await step.do(
        `validate-claims-rev-${rev}`,
        {
          retries: { limit: 2, delay: "2 seconds", backoff: "exponential" },
          timeout: "3 minutes",
        },
        async () => {
          return validateReportClaims({
            env: this.env,
            question,
            report: currentReport,
            sourcesById,
          });
        },
      );
      llmCalls += 1;

      // Validation Gate: finalize immediately if all claims & citations pass
      if (!validation.revision_needed) {
        break;
      }
    }

    if (!report || !validation) {
      throw new Error("ResearchWorkflow completed loop without producing a verified report.");
    }

    const result: ResearchWorkflowResult = {
      runId,
      threadId,
      report,
      validation,
      allSources: Array.from(sourcesById.values()),
      metrics: {
        llmCalls,
        searchCalls,
        sourcesCount: sourcesById.size,
        searchRounds,
        revisionRounds,
        durationMs: Date.now() - startedAt,
        model: resolveModelName(this.env),
        aiGatewayUsed: Boolean((this.env.AI_GATEWAY_ID || "").trim()),
      },
    };

    await step.do("persist-verified-run", async () => {
      await this.agent.completeRun(result);
    });

    await step.reportComplete({ runId, threadId });
    return result;
  }
}
