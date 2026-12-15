import type {
  ClaimVerification,
  FinalReport,
  PriorTurnSummary,
  ReportOutcome,
  ResearchResults,
  ResearchSource,
  SourceDocument,
  ValidationEvaluation,
  VerificationLabel,
  WebQuery,
} from "../shared/types";
import { callWorkersAiJson, DEFAULT_WORKERS_AI_MODEL, type LlmEnv } from "./llm";

// --- Standard JSON Schemas for Workers AI (Llama 3.3 70B JSON Mode) ---

export const QUERY_SET_JSON_SCHEMA = {
  type: "object",
  required: ["queries"],
  properties: {
    queries: {
      type: "array",
      minItems: 1,
      items: {
        type: "object",
        required: ["query", "results_count"],
        properties: {
          query: { type: "string" },
          results_count: { type: "integer" },
        },
      },
    },
  },
};

export const RESEARCH_RESULTS_JSON_SCHEMA = {
  type: "object",
  required: ["sources", "sufficient", "gaps"],
  properties: {
    sources: {
      type: "array",
      items: {
        type: "object",
        required: ["source_id", "summary", "key_excerpts"],
        properties: {
          source_id: { type: "integer" },
          summary: { type: "string" },
          key_excerpts: {
            type: "array",
            items: { type: "string" },
          },
        },
      },
    },
    sufficient: { type: "boolean" },
    gaps: {
      type: "array",
      items: { type: "string" },
    },
  },
};

export const DRAFT_REPORT_JSON_SCHEMA = {
  type: "object",
  required: ["answer", "outcome", "citations"],
  properties: {
    answer: { type: "string" },
    outcome: {
      type: "string",
      enum: ["answered", "disputed", "abstained"],
    },
    citations: {
      type: "array",
      items: {
        type: "object",
        required: ["citation_id", "source_id", "reference"],
        properties: {
          citation_id: { type: "integer" },
          source_id: { type: "integer" },
          reference: { type: "string" },
        },
      },
    },
  },
};

export const VALIDATION_JSON_SCHEMA = {
  type: "object",
  required: ["claims"],
  properties: {
    claims: {
      type: "array",
      minItems: 1,
      items: {
        type: "object",
        required: [
          "claim",
          "citation_ids",
          "supporting_excerpt",
          "source_quality",
          "verification_label",
          "verification_reason",
          "handled_in_draft",
          "fix_suggestion",
        ],
        properties: {
          claim: { type: "string" },
          citation_ids: {
            type: "array",
            items: { type: "integer" },
          },
          supporting_excerpt: { type: "string" },
          source_quality: { type: "string" },
          verification_label: {
            type: "string",
            enum: ["supported", "contradicted", "insufficient"],
          },
          verification_reason: { type: "string" },
          handled_in_draft: { type: "boolean" },
          fix_suggestion: { type: "string" },
        },
      },
    },
  },
};

// --- System Steering Prompts ---

export const SEARCH_STEERING = `You are a security and systems research query strategist. Transform the user's question into 1 to 3 targeted search queries that surface authoritative primary sources (NIST NVD CVE records, CISA KEV advisories, OSV package advisories, RFCs, vendor security advisories, and primary engineering postmortems).
Rules:
- Preserve exact CVE IDs (e.g., CVE-2023-44487), GHSA IDs, package names, protocol names, and software versions when present.
- When prior conversation context is provided, resolve pronouns ("it", "that vulnerability", "those versions") into explicit identifiers in your queries.
- When evidence gaps are provided, target those missing facts directly.
- Never repeat previously executed queries.
- Set results_count between 1 and 3.
Example JSON output:
{"queries":[{"query":"CVE-2023-44487 HTTP/2 Rapid Reset root cause mitigation","results_count":2}]}`;

export const SYNTHESIS_STEERING = `You are a security and systems research synthesizer. Analyze retrieved source documents for the user's question and extract strictly grounded evidence.
Rules:
- Reference each relevant source strictly by its integer source_id from the input documents (never invent source_ids).
- Provide a concise factual summary and 1 to 4 verbatim key_excerpts (exact short quotes capturing CVSS scores, affected/fixed versions, dates, KEV status, mechanisms, or mitigations).
- Omit irrelevant sources.
- When prior synthesized findings are provided alongside newly retrieved sources, return the combined set of relevant sources across all rounds.
- Set sufficient=true (with gaps=[]) when the sources provide authoritative evidence to answer the question (or document a genuine dispute).
- Otherwise set sufficient=false and list specific missing facts in gaps.
Example JSON output:
{"sources":[{"source_id":1,"summary":"...","key_excerpts":["..."]}],"sufficient":true,"gaps":[]}`;

export const REPORT_STEERING = `You write a citation-verified technical research report answering the user's question.
Formatting & Citation Rules:
- Format answer in clean GitHub-Flavored Markdown (GFM) using concise sections or bullet points where helpful.
- Place bracketed numeric inline citation markers like [1] or [1, 2] immediately after every factual claim they support.
- NEVER use citation ranges like [1-3] or [1–3]; always expand them into explicit comma-separated numbers like [1, 2, 3].
- Do NOT include raw Markdown links ([text](url)) or bare URLs inside answer; clickable source links are rendered separately from citations.
- Number citation_id sequentially starting at 1 (1, 2, 3...) in citations. Every [n] marker in answer MUST have a matching entry in citations with citation_id=n, and every entry in citations MUST be referenced at least once in answer.
- Map each citation entry to its exact integer source_id from the provided Research Evidence.
- Format reference in concise APA style (Author/Organization, Date or n.d., Title) without raw URLs.

Epistemic Standards:
- Ground every factual statement strictly in the provided source evidence. Never extrapolate version numbers, CVSS scores, or exploitation claims beyond what the sources state.
- Set outcome="answered" when retrieved evidence resolves the question.
- Set outcome="disputed" when credible sources conflict, explaining both sides with citations.
- Set outcome="abstained" when retrieved evidence is insufficient, explaining clearly what could not be verified.
- If Fact-Checker Feedback is provided, fix every cited issue in your revised draft.
Example JSON output:
{"answer":"## Summary\\nClaim supported by primary advisory [1].","outcome":"answered","citations":[{"citation_id":1,"source_id":1,"reference":"NIST. (2023). CVE-2023-44487 Detail."}]}`;

export const VALIDATION_STEERING = `You are an adversarial claim-verification auditor. You receive the user's question, a draft answer with numbered inline citations, and the full retrieved text of every cited source.
Instructions:
1. Decompose the draft answer into its core factual claims (4 to 10 distinct claims; skip section headings).
2. For each claim, list the attached citation_ids from the draft ([] if uncited), inspect the cited source text, and set verification_label:
   - "supported": a cited source passage directly states or entails the claim.
   - "contradicted": a retrieved source directly conflicts with the claim.
   - "insufficient": the claim is uncited or the cited source text does not contain evidence for it.
3. Copy supporting_excerpt verbatim from the retrieved source text ("" if none exists).
4. Rate source_quality briefly (e.g., "Primary (NIST NVD)", "Primary (CISA KEV)", "Primary (OSV.dev)", "Engineering writeup", "Secondary reference").
5. Set handled_in_draft=true ONLY when:
   - supported claims carry an accurate inline citation;
   - contradicted claims are explicitly framed as disputed rather than settled fact;
   - insufficient claims explicitly use hedging/abstention language in the draft sentence (e.g., "not specified", "unclear", "unconfirmed", "unknown") rather than stating the claim as settled fact. If an unbacked claim is stated as fact, you MUST set handled_in_draft=false.
   Otherwise set handled_in_draft=false and provide a concrete fix_suggestion.
Example JSON output:
{"claims":[{"claim":"...","citation_ids":[1],"supporting_excerpt":"...","source_quality":"Primary (NIST NVD)","verification_label":"supported","verification_reason":"...","handled_in_draft":true,"fix_suggestion":""}]}`;

// --- Deterministic Citation & Claim Integrity Checks ---

const CITATION_MARKER_RE = /\[(\d+(?:\s*,\s*\d+)*)\](?!\()/g;
const CITATION_RANGE_RE = /\[(\d+)\s*[-\u2013\u2014]\s*(\d+)\](?!\()/g;

export function extractReferencedCitationIds(answer: string): Set<number> {
  const out = new Set<number>();
  for (const m of answer.matchAll(CITATION_MARKER_RE)) {
    for (const tok of m[1].split(",")) {
      const n = Number.parseInt(tok.trim(), 10);
      if (!Number.isNaN(n)) out.add(n);
    }
  }
  return out;
}

export function evaluateDeterministicChecks(
  report: FinalReport,
  claims: ClaimVerification[],
  sourcesById: ReadonlyMap<number, SourceDocument>,
): ValidationEvaluation {
  const feedbackLines: string[] = [];

  // Check A: Duplicate citation_ids
  const counts = new Map<number, number>();
  for (const c of report.citations) {
    counts.set(c.citation_id, (counts.get(c.citation_id) || 0) + 1);
  }
  for (const [cid, cnt] of counts.entries()) {
    if (cnt > 1) {
      feedbackLines.push(
        `Citation [${cid}] appears ${cnt} times in citations. Assign each cited source a unique citation_id.`,
      );
    }
  }

  // Check B: Unretrieved / hallucinated source_ids
  for (const c of report.citations) {
    const doc = sourcesById.get(c.source_id);
    if (!doc || !doc.content.trim()) {
      feedbackLines.push(
        `Citation [${c.citation_id}] references source_id=${c.source_id}, which does not exist in retrieved evidence. Remove or replace it.`,
      );
    }
  }

  // Check C: Unexpanded citation ranges ([1-3]) & bidirectional [n] integrity
  for (const rm of report.answer.matchAll(CITATION_RANGE_RE)) {
    feedbackLines.push(
      `Citation range ${rm[0]} found in answer. Expand ranges into explicit comma-separated markers such as [1, 2, 3].`,
    );
  }

  const definedIds = new Set(report.citations.map((c) => c.citation_id));
  const referencedIds = extractReferencedCitationIds(report.answer);

  for (const unused of definedIds) {
    if (!referencedIds.has(unused)) {
      feedbackLines.push(
        `Citation [${unused}] is listed in citations but never referenced in answer. Cite [${unused}] inline or remove it from citations.`,
      );
    }
  }
  for (const dangling of referencedIds) {
    if (!definedIds.has(dangling)) {
      feedbackLines.push(
        `Inline citation marker [${dangling}] appears in answer, but citation_id=${dangling} is missing from citations.`,
      );
    }
  }

  // Check D: Claim-level grounding enforcement
  for (const cl of claims) {
    if (
      cl.verification_label === "supported" &&
      cl.citation_ids.length === 0 &&
      report.outcome !== "abstained"
    ) {
      feedbackLines.push(
        `Uncited factual claim: "${cl.claim}" (${cl.fix_suggestion || "Attach the supporting inline [n] citation."})`,
      );
    } else if (cl.verification_label !== "supported" && !cl.handled_in_draft) {
      feedbackLines.push(
        `Claim flagged as ${cl.verification_label}: "${cl.claim}" (${cl.fix_suggestion || cl.verification_reason})`,
      );
    } else if (
      cl.verification_label === "supported" &&
      !cl.handled_in_draft &&
      report.outcome !== "abstained"
    ) {
      feedbackLines.push(
        `Unhandled claim: "${cl.claim}" (${cl.fix_suggestion || cl.verification_reason})`,
      );
    }
  }

  return {
    revision_needed: feedbackLines.length > 0,
    feedback: feedbackLines.join("\n"),
    claims,
  };
}

/**
 * Normalizes inline [n] markers when the model writes [source_id] instead of [citation_id],
 * expands small [a-b] ranges, and sequentially numbers cited retrieved sources 1..K in order
 * of first appearance while preserving any invalid/unretrieved markers so deterministic checks
 * still flag hallucinations.
 */
export function normalizeReportCitations(
  rawReport: FinalReport,
  sourcesById: ReadonlyMap<number, SourceDocument>,
): FinalReport {
  // 1. Expand compact ranges like [1-3] -> [1, 2, 3]
  let answer = rawReport.answer.replace(
    CITATION_RANGE_RE,
    (full, startStr: string, endStr: string) => {
      const start = Number.parseInt(startStr, 10);
      const end = Number.parseInt(endStr, 10);
      if (Number.isNaN(start) || Number.isNaN(end) || end <= start || end - start > 6) {
        return full;
      }
      const nums: number[] = [];
      for (let n = start; n <= end; n++) nums.push(n);
      return `[${nums.join(", ")}]`;
    },
  );

  const byCitationId = new Map<number, FinalReport["citations"][number]>();
  const bySourceId = new Map<number, FinalReport["citations"][number]>();
  for (const c of rawReport.citations) {
    if (!byCitationId.has(c.citation_id)) byCitationId.set(c.citation_id, c);
    if (!bySourceId.has(c.source_id)) bySourceId.set(c.source_id, c);
  }

  // Map valid resolved source_id -> new sequential citation_id (1..K)
  const sourceIdToNewCiteId = new Map<number, number>();
  const normalizedCitations: FinalReport["citations"] = [];

  const registerResolvedSource = (
    sourceId: number,
    existingEntry?: FinalReport["citations"][number],
  ): number | null => {
    const existingNew = sourceIdToNewCiteId.get(sourceId);
    if (existingNew !== undefined) return existingNew;

    const doc = sourcesById.get(sourceId);
    if (!doc || !doc.content.trim()) {
      return null;
    }

    const newCiteId = normalizedCitations.length + 1;
    sourceIdToNewCiteId.set(sourceId, newCiteId);
    normalizedCitations.push({
      citation_id: newCiteId,
      source_id: sourceId,
      source_url: doc.url,
      source_title: doc.title,
      connector: doc.connector,
      date: doc.date,
      reference:
        existingEntry?.reference ||
        `${doc.connector.toUpperCase()} (${doc.date || "n.d."}). ${doc.title}.`,
    });
    return newCiteId;
  };

  answer = answer.replace(CITATION_MARKER_RE, (_full, inner: string) => {
    const mappedNums: number[] = [];
    for (const tok of inner.split(",")) {
      const n = Number.parseInt(tok.trim(), 10);
      if (Number.isNaN(n)) continue;

      let newId: number | null = null;
      const viaCite = byCitationId.get(n);
      if (viaCite) {
        newId = registerResolvedSource(viaCite.source_id, viaCite);
      } else {
        const viaSource = bySourceId.get(n);
        if (viaSource) {
          newId = registerResolvedSource(viaSource.source_id, viaSource);
        } else if (sourcesById.has(n)) {
          newId = registerResolvedSource(n);
        }
      }

      // Preserve unresolved numbers verbatim so evaluateDeterministicChecks flags dangling/unretrieved IDs
      const finalNum = newId ?? n;
      if (!mappedNums.includes(finalNum)) {
        mappedNums.push(finalNum);
      }
    }
    return mappedNums.length > 0 ? `[${mappedNums.join(", ")}]` : _full;
  });

  // Keep any unretrieved citation entries so Check B still catches hallucinated source_ids
  for (const c of rawReport.citations) {
    const doc = sourcesById.get(c.source_id);
    if (!doc || !doc.content.trim()) {
      normalizedCitations.push(c);
    }
  }

  return {
    answer,
    outcome: rawReport.outcome,
    citations: normalizedCitations,
  };
}

function formatPriorTurnsContext(priorTurns: PriorTurnSummary[]): string {
  if (!priorTurns.length) return "";
  const formatted = priorTurns
    .slice(-3)
    .map(
      (t, idx) =>
        `Turn ${idx + 1} Question: ${t.question}\nTurn ${idx + 1} Verified Summary (${t.outcome}): ${t.answerSummary}`,
    )
    .join("\n\n");
  return `Conversation Memory (prior verified turns in this thread):\n${formatted}`;
}

export async function planSearchQueries(opts: {
  env: LlmEnv;
  question: string;
  priorTurns: PriorTurnSummary[];
  executedQueries: WebQuery[];
  gaps: string[];
}): Promise<WebQuery[]> {
  const parts = [`Current User Question: ${opts.question}`];
  const priorCtx = formatPriorTurnsContext(opts.priorTurns);
  if (priorCtx) parts.push(priorCtx);
  if (opts.executedQueries.length > 0) {
    parts.push(
      `Previously Executed Queries (do NOT repeat): ${JSON.stringify(opts.executedQueries.map((q) => q.query))}`,
    );
  }
  if (opts.gaps.length > 0) {
    parts.push(`Evidence Gaps to Resolve: ${JSON.stringify(opts.gaps)}`);
  }

  const res = await callWorkersAiJson<{ queries: WebQuery[] }>({
    env: opts.env,
    temperature: 0.15,
    maxTokens: 900,
    schemaName: "query_set",
    schema: QUERY_SET_JSON_SCHEMA,
    systemPrompt: SEARCH_STEERING,
    userPrompt: parts.join("\n\n"),
    validate: (raw) => {
      if (!raw || !Array.isArray(raw.queries) || raw.queries.length === 0) {
        throw new Error("queries must be a non-empty array");
      }
      const cleaned = raw.queries
        .map((q) => ({
          query: String(q?.query || "").trim(),
          results_count: Math.max(1, Math.min(3, Number(q?.results_count) || 2)),
        }))
        .filter((q) => q.query.length > 0)
        .slice(0, 3);
      if (cleaned.length === 0) {
        throw new Error("no non-empty queries produced");
      }
      return { queries: cleaned };
    },
  });

  return res.queries;
}

export async function synthesizeEvidence(opts: {
  env: LlmEnv;
  question: string;
  priorTurns: PriorTurnSummary[];
  priorFindings: ResearchResults | null;
  docsToAnalyze: SourceDocument[];
  allSourcesById: ReadonlyMap<number, SourceDocument>;
}): Promise<ResearchResults> {
  if (opts.allSourcesById.size === 0) {
    return {
      sources: [],
      sufficient: false,
      gaps: [`No readable authoritative sources were retrieved yet for: ${opts.question}`],
    };
  }

  const parts = [`User Question: ${opts.question}`];
  const priorCtx = formatPriorTurnsContext(opts.priorTurns);
  if (priorCtx) parts.push(priorCtx);
  if (opts.priorFindings) {
    parts.push(`Prior Synthesized Findings (JSON):\n${JSON.stringify(opts.priorFindings)}`);
  }
  parts.push(
    `Source Documents to Analyze (JSON):\n${JSON.stringify(
      opts.docsToAnalyze.map((d) => ({
        source_id: d.source_id,
        title: d.title,
        url: d.url,
        date: d.date,
        connector: d.connector,
        content: d.content.slice(0, 4200),
      })),
    )}`,
  );

  const rawSynth = await callWorkersAiJson<ResearchResults>({
    env: opts.env,
    temperature: 0.05,
    maxTokens: 2600,
    schemaName: "research_results",
    schema: RESEARCH_RESULTS_JSON_SCHEMA,
    systemPrompt: SYNTHESIS_STEERING,
    userPrompt: parts.join("\n\n"),
    validate: (raw) => {
      if (!raw || !Array.isArray(raw.sources)) {
        throw new Error("sources array missing in synthesis output");
      }
      return {
        sources: raw.sources.map((s) => ({
          source_id: Number(s.source_id),
          summary: String(s.summary || "").trim(),
          key_excerpts: Array.isArray(s.key_excerpts)
            ? s.key_excerpts.map((e) => String(e).trim()).filter(Boolean).slice(0, 5)
            : [],
        })),
        sufficient: Boolean(raw.sufficient),
        gaps: Array.isArray(raw.gaps)
          ? raw.gaps.map((g) => String(g).trim()).filter(Boolean)
          : [],
      };
    },
  });

  const mergedById = new Map<number, ResearchSource>();
  if (opts.priorFindings) {
    for (const prev of opts.priorFindings.sources) {
      if (opts.allSourcesById.has(prev.source_id)) {
        mergedById.set(prev.source_id, prev);
      }
    }
  }
  for (const s of rawSynth.sources) {
    if (opts.allSourcesById.has(s.source_id) && s.summary) {
      mergedById.set(s.source_id, s);
    }
  }

  const sufficient = rawSynth.sufficient && mergedById.size > 0;
  const gaps = sufficient
    ? []
    : rawSynth.gaps.length > 0
      ? rawSynth.gaps
      : [`Additional primary source details needed for: ${opts.question}`];

  return {
    sources: Array.from(mergedById.values()),
    sufficient,
    gaps,
  };
}

export async function draftVerifiedReport(opts: {
  env: LlmEnv;
  question: string;
  priorTurns: PriorTurnSummary[];
  findings: ResearchResults;
  sourcesById: ReadonlyMap<number, SourceDocument>;
  previousReport: FinalReport | null;
  validationFeedback: string | null;
}): Promise<FinalReport> {
  const isRevision = Boolean(opts.validationFeedback);
  const synthById = new Map(opts.findings.sources.map((s) => [s.source_id, s]));

  const sourceEntries = Array.from(opts.sourcesById.values()).map((doc) => {
    const syn = synthById.get(doc.source_id);
    return {
      source_id: doc.source_id,
      title: doc.title,
      url: doc.url,
      date: doc.date,
      connector: doc.connector,
      summary: syn?.summary ?? "",
      key_excerpts: syn?.key_excerpts ?? [],
      content_excerpt: doc.content.slice(0, isRevision ? 5500 : 2800),
    };
  });

  const parts = [`User Question: ${opts.question}`];
  const priorCtx = formatPriorTurnsContext(opts.priorTurns);
  if (priorCtx) parts.push(priorCtx);
  parts.push(
    `Research Evidence (JSON):\n${JSON.stringify({
      sufficient: opts.findings.sufficient,
      gaps: opts.findings.gaps,
      sources: sourceEntries,
    })}`,
  );

  if (isRevision && opts.validationFeedback) {
    if (opts.previousReport) {
      parts.push(`Previous Draft Report (JSON):\n${JSON.stringify(opts.previousReport)}`);
    }
    parts.push(
      `Fact-Checker Feedback (fix every item below while keeping all valid inline citations accurate):\n${opts.validationFeedback}`,
    );
  }

  const draft = await callWorkersAiJson<{
    answer: string;
    outcome: ReportOutcome;
    citations: Array<{ citation_id: number; source_id: number; reference: string }>;
  }>({
    env: opts.env,
    temperature: 0.15,
    maxTokens: 3400,
    schemaName: "draft_report",
    schema: DRAFT_REPORT_JSON_SCHEMA,
    systemPrompt: REPORT_STEERING,
    userPrompt: parts.join("\n\n"),
    validate: (raw) => {
      if (!raw || typeof raw.answer !== "string" || !raw.answer.trim()) {
        throw new Error("answer must be a non-empty string");
      }
      const outcome: ReportOutcome =
        raw.outcome === "answered" || raw.outcome === "disputed" || raw.outcome === "abstained"
          ? raw.outcome
          : "answered";
      const citations = Array.isArray(raw.citations)
        ? raw.citations.map((c) => ({
            citation_id: Number(c.citation_id),
            source_id: Number(c.source_id),
            reference: String(c.reference || "").trim(),
          }))
        : [];
      return { answer: raw.answer.trim(), outcome, citations };
    },
  });

  const rawReport: FinalReport = {
    answer: draft.answer,
    outcome: draft.outcome,
    citations: draft.citations.map((c) => {
      const doc = opts.sourcesById.get(c.source_id);
      return {
        citation_id: c.citation_id,
        source_id: c.source_id,
        source_url: doc?.url ?? "",
        source_title: doc?.title ?? c.reference,
        connector: doc?.connector ?? "web",
        date: doc?.date ?? null,
        reference: c.reference || doc?.title || `Source ${c.source_id}`,
      };
    }),
  };

  return normalizeReportCitations(rawReport, opts.sourcesById);
}

export async function validateReportClaims(opts: {
  env: LlmEnv;
  question: string;
  report: FinalReport;
  sourcesById: ReadonlyMap<number, SourceDocument>;
}): Promise<ValidationEvaluation> {
  const citedDocs = opts.report.citations
    .map((c) => {
      const doc = opts.sourcesById.get(c.source_id);
      if (!doc || !doc.content.trim()) return null;
      return {
        citation_id: c.citation_id,
        source_id: c.source_id,
        title: doc.title,
        url: doc.url,
        date: doc.date,
        connector: doc.connector,
        text: doc.content.slice(0, 5500),
      };
    })
    .filter(Boolean);

  const userPrompt = [
    `User Question: ${opts.question}`,
    `Draft Report (JSON):\n${JSON.stringify({
      answer: opts.report.answer,
      outcome: opts.report.outcome,
      citations: opts.report.citations.map((c) => ({
        citation_id: c.citation_id,
        source_id: c.source_id,
        reference: c.reference,
      })),
    })}`,
    `Cited Source Texts (JSON):\n${JSON.stringify(citedDocs)}`,
  ].join("\n\n");

  const llmVal = await callWorkersAiJson<{ claims: ClaimVerification[] }>({
    env: opts.env,
    temperature: 0.0,
    maxTokens: 3200,
    schemaName: "claim_validation",
    schema: VALIDATION_JSON_SCHEMA,
    systemPrompt: VALIDATION_STEERING,
    userPrompt,
    validate: (raw) => {
      if (!raw || !Array.isArray(raw.claims)) {
        throw new Error("claims array missing in validation output");
      }
      const claims: ClaimVerification[] = raw.claims
        .map((cl) => {
          const label: VerificationLabel =
            cl.verification_label === "supported" ||
            cl.verification_label === "contradicted" ||
            cl.verification_label === "insufficient"
              ? cl.verification_label
              : "insufficient";
          return {
            claim: String(cl.claim || "").trim(),
            citation_ids: Array.isArray(cl.citation_ids)
              ? cl.citation_ids.map((n) => Number(n)).filter((n) => !Number.isNaN(n))
              : [],
            supporting_excerpt: String(cl.supporting_excerpt || "").trim(),
            source_quality: String(cl.source_quality || "Source").trim(),
            verification_label: label,
            verification_reason: String(cl.verification_reason || "").trim(),
            handled_in_draft: Boolean(cl.handled_in_draft),
            fix_suggestion: String(cl.fix_suggestion || "").trim(),
          };
        })
        .filter((cl) => cl.claim.length > 0);
      if (opts.report.answer.trim().length > 0 && claims.length === 0) {
        throw new Error(
          "claims must contain at least 1 decomposed factual claim from the draft answer",
        );
      }
      return { claims };
    },
  });

  return evaluateDeterministicChecks(opts.report, llmVal.claims, opts.sourcesById);
}

export function resolveModelName(env: LlmEnv): string {
  return (env.WORKERS_AI_MODEL || DEFAULT_WORKERS_AI_MODEL).trim();
}
