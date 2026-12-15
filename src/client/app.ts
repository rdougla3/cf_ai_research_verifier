import { AgentClient } from "agents/client";
import type {
  AgentState,
  ClaimVerification,
  PipelineStage,
  ReportCitation,
  ResearchRunRecord,
  SourceConnector,
} from "../shared/types";
import { escapeHtml, renderVerifiedMarkdown } from "./markdown";

const SESSION_STORAGE_KEY = "cf_ai_verifier_client_id";
const THEME_STORAGE_KEY = "cf_ai_verifier_theme";

function getOrCreateClientSessionId(): string {
  try {
    const existing = localStorage.getItem(SESSION_STORAGE_KEY);
    if (existing && /^[a-z0-9-]{8,64}$/i.test(existing)) {
      return existing;
    }
    const created = `session-${crypto.randomUUID()}`;
    localStorage.setItem(SESSION_STORAGE_KEY, created);
    return created;
  } catch {
    return "default-session";
  }
}

const CONNECTOR_LABELS: Record<SourceConnector, string> = {
  nvd: "NIST NVD",
  "cisa-kev": "CISA KEV",
  osv: "OSV.dev",
  hn: "Tech Web",
  wikipedia: "Wikipedia",
  tavily: "Web Search",
  web: "Advisory",
};

const STAGE_ORDER: PipelineStage[] = ["retrieve", "synthesize", "draft", "verify"];
const STAGE_LABELS: Record<string, string> = {
  retrieve: "1. Retrieve",
  synthesize: "2. Synthesize",
  draft: "3. Draft",
  verify: "4. Verify Claims",
};

function mustEl<T extends Element>(selector: string): T {
  const el = document.querySelector(selector);
  if (!el) throw new Error(`Missing required DOM element: ${selector}`);
  return el as unknown as T;
}

// --- DOM Elements ---
const connBadge = mustEl<HTMLSpanElement>("#conn-badge");
const connText = mustEl<HTMLSpanElement>("#conn-text");
const modelBadge = mustEl<HTMLSpanElement>("#model-badge");
const threadSelect = mustEl<HTMLSelectElement>("#thread-select");
const newThreadBtn = mustEl<HTMLButtonElement>("#new-thread-btn");
const deleteThreadBtn = mustEl<HTMLButtonElement>("#delete-thread-btn");
const themeToggleBtn = mustEl<HTMLButtonElement>("#theme-toggle-btn");
const mainScroll = mustEl<HTMLElement>("#main-scroll");
const emptyState = mustEl<HTMLElement>("#empty-state");
const threadFeed = mustEl<HTMLElement>("#thread-feed");
const errorBanner = mustEl<HTMLDivElement>("#error-banner");
const composerForm = mustEl<HTMLFormElement>("#composer-form");
const questionInput = mustEl<HTMLTextAreaElement>("#question-input");
const memoryHint = mustEl<HTMLSpanElement>("#memory-hint");
const submitBtn = mustEl<HTMLButtonElement>("#submit-btn");

let currentState: AgentState = {
  activeThreadId: null,
  threads: [],
  runs: [],
  sources: [],
  model: "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
  aiGatewayEnabled: false,
};

let isSubmitting = false;

// --- Theme Cycle (Auto / Light / Dark) ---
type ThemePref = "auto" | "light" | "dark";

function applyTheme(pref: ThemePref): void {
  const root = document.documentElement;
  if (pref === "light") {
    root.style.colorScheme = "light";
    themeToggleBtn.textContent = "Light";
    themeToggleBtn.title = "Theme: Light";
  } else if (pref === "dark") {
    root.style.colorScheme = "dark";
    themeToggleBtn.textContent = "Dark";
    themeToggleBtn.title = "Theme: Dark";
  } else {
    root.style.colorScheme = "light dark";
    themeToggleBtn.textContent = "Auto";
    themeToggleBtn.title = "Theme: System";
  }
  try {
    localStorage.setItem(THEME_STORAGE_KEY, pref);
  } catch {
    // ignore storage restrictions
  }
}

const initialTheme = ((): ThemePref => {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark" || saved === "auto") return saved;
  } catch {
    // ignore
  }
  return "auto";
})();
applyTheme(initialTheme);

themeToggleBtn.addEventListener("click", () => {
  const current = (themeToggleBtn.textContent || "Auto").toLowerCase();
  const next: ThemePref =
    current === "auto" ? "light" : current === "light" ? "dark" : "auto";
  applyTheme(next);
});

// --- Helpers ---
function showError(msg: string | null): void {
  if (!msg) {
    errorBanner.hidden = true;
    errorBanner.textContent = "";
    return;
  }
  errorBanner.textContent = msg;
  errorBanner.hidden = false;
}

function formatShortModel(modelId: string, gateway: boolean): string {
  const short = modelId.includes("llama-3.3-70b")
    ? "Llama 3.3 70B · Workers AI"
    : modelId.replace(/^@cf\/[^/]+\//, "");
  return gateway ? `${short} · AI Gateway` : short;
}

function formatTimestamp(ms: number): string {
  try {
    return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch {
    return "";
  }
}

function renderStepperHtml(run: ResearchRunRecord): string {
  const activeIdx = STAGE_ORDER.indexOf(run.stage);
  const pills = STAGE_ORDER.map((st, idx) => {
    let cls = "step-pill";
    let prefix = "";
    if (activeIdx > idx) {
      cls += " is-done";
      prefix = "✓ ";
    } else if (activeIdx === idx) {
      cls += " is-active";
      prefix = "● ";
    }
    return `<div class="${cls}">${prefix}${escapeHtml(STAGE_LABELS[st])}</div>`;
  }).join("");

  const queryPills = (run.activeQueries || [])
    .map((q) => `<span class="query-pill">${escapeHtml(q)}</span>`)
    .join("");

  return `
    <div class="pipeline-box">
      <div class="stepper-row">${pills}</div>
      <p class="pipeline-detail">${escapeHtml(run.stageDetail || "Running verification workflow…")}</p>
      ${queryPills ? `<div class="query-pills">${queryPills}</div>` : ""}
    </div>
  `;
}

function renderClaimItemHtml(claim: ClaimVerification): string {
  const label = claim.verification_label;
  let badgeClass = "badge badge-abstained";
  let badgeText = "Unsupported";

  if (label === "supported") {
    badgeClass = "badge badge-verified";
    badgeText = "Supported";
  } else if (label === "contradicted") {
    badgeClass = claim.handled_in_draft ? "badge badge-disputed" : "badge badge-abstained";
    badgeText = "Contradicted";
  } else if (claim.handled_in_draft) {
    badgeClass = "badge badge-disputed";
    badgeText = "Qualified Gap";
  }

  const handledClass = claim.handled_in_draft
    ? "connector-tag tag-handled"
    : "connector-tag tag-unhandled";
  const handledText = claim.handled_in_draft ? "Handled in draft" : "Unhandled in draft";
  const cites = (claim.citation_ids || []).map((n) => `[${n}]`).join(" ");

  return `
    <div class="claim-item">
      <div class="claim-top">
        <span class="${badgeClass}">${badgeText}</span>
        <span class="${handledClass}">${handledText}</span>
        ${cites ? `<span class="connector-tag">${escapeHtml(cites)}</span>` : ""}
        ${claim.source_quality ? `<span class="connector-tag">${escapeHtml(claim.source_quality)}</span>` : ""}
      </div>
      <p class="claim-text">${escapeHtml(claim.claim)}</p>
      ${
        claim.supporting_excerpt
          ? `<blockquote class="claim-excerpt">“${escapeHtml(claim.supporting_excerpt)}”</blockquote>`
          : ""
      }
      ${
        claim.verification_reason
          ? `<p class="claim-reason">${escapeHtml(claim.verification_reason)}</p>`
          : ""
      }
      ${
        !claim.handled_in_draft && claim.fix_suggestion
          ? `<p class="claim-reason">Fix note: ${escapeHtml(claim.fix_suggestion)}</p>`
          : ""
      }
    </div>
  `;
}

function renderCitationItemHtml(runId: string, cite: ReportCitation): string {
  const connectorLabel = CONNECTOR_LABELS[cite.connector] || "Source";
  const safeHref = /^https:\/\//i.test(cite.source_url) ? escapeHtml(cite.source_url) : "#";

  return `
    <div class="source-item" id="cite-${escapeHtml(runId)}-${cite.citation_id}">
      <div class="source-top">
        <span class="cite-chip">[${cite.citation_id}]</span>
        <span class="connector-tag">${escapeHtml(connectorLabel)}</span>
        ${cite.date ? `<span class="turn-time">${escapeHtml(cite.date)}</span>` : ""}
      </div>
      ${
        safeHref !== "#"
          ? `<a class="source-link" href="${safeHref}" target="_blank" rel="noopener noreferrer">${escapeHtml(cite.source_title || cite.source_url)}</a>`
          : `<span class="claim-text">${escapeHtml(cite.source_title || cite.reference)}</span>`
      }
      <p class="source-ref">${escapeHtml(cite.reference)}</p>
    </div>
  `;
}

function renderCompletedRunHtml(run: ResearchRunRecord, openDetailsIds: ReadonlySet<string>): string {
  const report = run.report!;
  const claims = run.validation?.claims ?? [];
  const supportedCount = claims.filter((c) => c.verification_label === "supported").length;
  const qualifiedCount = claims.filter(
    (c) => c.verification_label !== "supported" && c.handled_in_draft,
  ).length;
  const fullyVerified = !(run.validation?.revision_needed);

  const outcomeBadge =
    report.outcome === "answered"
      ? fullyVerified
        ? `<span class="badge badge-verified">✓ Verified Report</span>`
        : `<span class="badge badge-disputed">⚠ Partially Verified</span>`
      : report.outcome === "disputed"
        ? `<span class="badge badge-disputed">⚠ Disputed Evidence</span>`
        : `<span class="badge badge-abstained">○ Insufficient Evidence</span>`;

  const claimsSummaryLabel =
    qualifiedCount > 0
      ? `${supportedCount} supported · ${qualifiedCount} qualified / ${claims.length}`
      : `${supportedCount}/${claims.length} supported`;

  const durationSec = run.metrics ? `${(run.metrics.durationMs / 1000).toFixed(1)}s` : "";
  const metricsSummary = [
    claims.length > 0 ? claimsSummaryLabel : "",
    `${report.citations.length} cited`,
    run.metrics ? `${run.metrics.sourcesCount} retrieved` : "",
    durationSec,
  ]
    .filter(Boolean)
    .join(" · ");

  const validCiteIds = new Set(report.citations.map((c) => c.citation_id));
  const bodyHtml = renderVerifiedMarkdown(report.answer, run.id, validCiteIds);

  const claimsDetailId = `details-claims-${run.id}`;
  const sourcesDetailId = `details-sources-${run.id}`;

  return `
    <div class="report-header">
      ${outcomeBadge}
      <span class="report-metrics">${escapeHtml(metricsSummary)}</span>
    </div>
    <div class="markdown-body">${bodyHtml}</div>
    <div class="disclosures">
      <details id="${escapeHtml(claimsDetailId)}" class="audit-details" ${openDetailsIds.has(claimsDetailId) ? "open" : ""}>
        <summary class="audit-summary">
          <span>Claim verification audit</span>
          <span class="summary-meta">${escapeHtml(claimsSummaryLabel)}</span>
        </summary>
        <div class="audit-panel">
          ${
            claims.length > 0
              ? claims.map(renderClaimItemHtml).join("")
              : `<p class="source-ref">No individual factual claims decomposed for this response.</p>`
          }
        </div>
      </details>

      <details id="${escapeHtml(sourcesDetailId)}" class="audit-details" ${openDetailsIds.has(sourcesDetailId) ? "open" : ""}>
        <summary class="audit-summary">
          <span>Sources &amp; APA references</span>
          <span class="summary-meta">${report.citations.length} cited</span>
        </summary>
        <div class="audit-panel">
          ${
            report.citations.length > 0
              ? report.citations.map((c) => renderCitationItemHtml(run.id, c)).join("")
              : `<p class="source-ref">No external sources were cited in this response.</p>`
          }
        </div>
      </details>
    </div>
  `;
}

function renderState(state: AgentState): void {
  // Capture currently open <details> IDs so live state refreshes never collapse user-opened panels
  const openDetailsIds = new Set<string>();
  threadFeed.querySelectorAll<HTMLDetailsElement>("details[open]").forEach((el) => {
    if (el.id) openDetailsIds.add(el.id);
  });

  currentState = state;
  modelBadge.textContent = formatShortModel(state.model, state.aiGatewayEnabled);

  // Thread selector options
  const optionsHtml = [
    `<option value="" ${!state.activeThreadId ? "selected" : ""}>New research thread</option>`,
    ...state.threads.map((t) => {
      const selected = t.id === state.activeThreadId ? "selected" : "";
      const label = `${t.title} (${t.runCount})`;
      return `<option value="${escapeHtml(t.id)}" ${selected}>${escapeHtml(label)}</option>`;
    }),
  ];
  threadSelect.innerHTML = optionsHtml.join("");

  deleteThreadBtn.hidden = !state.activeThreadId;

  const hasRuns = state.runs.length > 0;
  emptyState.hidden = hasRuns;
  threadFeed.hidden = !hasRuns;

  const anyRunning = state.runs.some((r) => r.status === "running");
  submitBtn.disabled = anyRunning || isSubmitting;
  submitBtn.textContent = anyRunning ? "Verifying…" : "Verify & Answer";

  if (state.activeThreadId && state.sources.length > 0) {
    memoryHint.textContent = `Thread memory active: ${state.runs.length} turn(s) · ${state.sources.length} verified source(s) in Durable Object SQLite`;
    questionInput.placeholder = "Ask a follow-up question using this thread's verified evidence…";
  } else {
    memoryHint.textContent = "Zero-key connectors: NIST NVD · CISA KEV · OSV.dev · Technical Web";
    questionInput.placeholder =
      "Ask a security or systems research question (e.g., CVE-2024-6387, protocol RFCs, package advisories)…";
  }

  if (!hasRuns) {
    threadFeed.innerHTML = "";
    return;
  }

  const turnsHtml = state.runs
    .map((run) => {
      let cardInner = "";
      if (run.status === "running") {
        cardInner = renderStepperHtml(run);
      } else if (run.status === "completed" && run.report) {
        cardInner = renderCompletedRunHtml(run, openDetailsIds);
      } else {
        cardInner = `
          <div class="report-header">
            <span class="badge badge-error">Workflow Error</span>
          </div>
          <p class="claim-text">${escapeHtml(run.error || "Verification run failed.")}</p>
        `;
      }

      return `
        <article class="turn-block" data-run-id="${escapeHtml(run.id)}">
          <div class="question-row">
            <h2 class="question-bubble">${escapeHtml(run.question)}</h2>
            <span class="turn-time">${escapeHtml(formatTimestamp(run.createdAt))}</span>
          </div>
          <div class="answer-card">${cardInner}</div>
        </article>
      `;
    })
    .join("");

  threadFeed.innerHTML = turnsHtml;
}

// --- Connect AgentClient WebSocket ---
const client = new AgentClient<unknown, AgentState>({
  host: window.location.host,
  agent: "ResearchAgent",
  name: getOrCreateClientSessionId(),
  onStateUpdate: (nextState) => {
    renderState(nextState);
  },
});

client.addEventListener("open", () => {
  connBadge.className = "status-pill status-connected";
  connText.textContent = "Live";
});

client.addEventListener("close", () => {
  connBadge.className = "status-pill status-connecting";
  connText.textContent = "Reconnecting";
});

// --- Interactions ---
async function submitQuestion(rawQuestion: string): Promise<void> {
  const question = rawQuestion.trim();
  if (!question || isSubmitting) return;

  showError(null);
  isSubmitting = true;
  submitBtn.disabled = true;
  submitBtn.textContent = "Starting…";

  try {
    await client.ready;
    await client.call("askQuestion", [
      {
        question,
        threadId: currentState.activeThreadId,
      },
    ]);
    questionInput.value = "";
    questionInput.style.height = "auto";
    requestAnimationFrame(() => {
      mainScroll.scrollTo({ top: mainScroll.scrollHeight, behavior: "smooth" });
    });
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  } finally {
    isSubmitting = false;
    const anyRunning = currentState.runs.some((r) => r.status === "running");
    submitBtn.disabled = anyRunning;
    submitBtn.textContent = anyRunning ? "Verifying…" : "Verify & Answer";
  }
}

composerForm.addEventListener("submit", (ev) => {
  ev.preventDefault();
  void submitQuestion(questionInput.value);
});

questionInput.addEventListener("input", () => {
  questionInput.style.height = "auto";
  questionInput.style.height = `${Math.min(150, questionInput.scrollHeight)}px`;
});

questionInput.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" && !ev.shiftKey) {
    ev.preventDefault();
    void submitQuestion(questionInput.value);
  }
});

document.querySelectorAll<HTMLButtonElement>(".starter-card").forEach((btn) => {
  btn.addEventListener("click", () => {
    const prompt = btn.getAttribute("data-prompt") || "";
    if (prompt) {
      questionInput.value = prompt;
      void submitQuestion(prompt);
    }
  });
});

newThreadBtn.addEventListener("click", async () => {
  showError(null);
  try {
    await client.ready;
    await client.call("startNewThread", []);
    questionInput.focus();
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
});

threadSelect.addEventListener("change", async () => {
  showError(null);
  const val = threadSelect.value;
  try {
    await client.ready;
    if (!val) {
      await client.call("startNewThread", []);
    } else {
      await client.call("selectThread", [val]);
    }
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
});

deleteThreadBtn.addEventListener("click", async () => {
  const threadId = currentState.activeThreadId;
  if (!threadId) return;
  showError(null);
  try {
    await client.ready;
    await client.call("deleteThread", [threadId]);
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
});

// Open & scroll to cited source inside Sources accordion when an inline [n] chip is clicked
threadFeed.addEventListener("click", (ev) => {
  const target = (ev.target as HTMLElement | null)?.closest<HTMLAnchorElement>(".cite-chip");
  if (!target) return;
  const runId = target.dataset.citeRun;
  const citeId = target.dataset.citeId;
  if (!runId || !citeId) return;

  const sourcesDetails = document.getElementById(
    `details-sources-${runId}`,
  ) as HTMLDetailsElement | null;
  if (sourcesDetails && !sourcesDetails.open) {
    sourcesDetails.open = true;
  }
  const sourceEl = document.getElementById(`cite-${runId}-${citeId}`);
  if (sourceEl) {
    ev.preventDefault();
    sourceEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
});
