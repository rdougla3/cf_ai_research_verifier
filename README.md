# `cf_ai_research_verifier` — Citation-Verified Security & Systems Research Agent

A 100% Cloudflare-native AI research agent that retrieves authoritative security advisories and primary engineering sources (**NIST NVD**, **CISA KEV**, **OSV.dev**, **Hacker News Algolia**, **Wikipedia**, and streaming **`HTMLRewriter`** extraction) and runs an adversarial claim-by-claim citation audit before returning an answer.

Works out of the box with **zero third-party API keys**.

**Live Demo:** https://cf-ai-research-verifier.rdouglas-cf0.workers.dev

---

## Cloudflare Architecture Mapping

| Requirement | Cloudflare Primitive Used | Implementation |
| --- | --- | --- |
| **LLM** | **Cloudflare Workers AI** (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`) + optional **Cloudflare AI Gateway** | [`src/server/llm.ts`](./src/server/llm.ts) & [`src/server/verifier.ts`](./src/server/verifier.ts) — structured JSON Mode generation across query planning, multi-source synthesis, GFM report drafting, and adversarial claim auditing. |
| **Workflow / Coordination** | **Cloudflare Workflows** (`AgentWorkflow`) + **Cloudflare Agents SDK** (`agents`) | [`src/server/workflow.ts`](./src/server/workflow.ts) — durable multi-step cyclic `Retrieve ↔ Synthesize` (`Evidence Gate`) and `Draft ↔ Verify Claims` (`Validation Gate`) pipeline streaming live step progress to connected clients. |
| **User Input** | **Workers Static Assets** + **Agents SDK WebSockets** (`AgentClient` + `@callable()` RPC) | [`src/client/app.ts`](./src/client/app.ts) & [`public/index.html`](./public/index.html) — adaptive light/dark single-page chat interface with real-time 4-stage workflow stepper and interactive citation audit disclosures. |
| **Memory / State** | **Durable Object SQLite** (`this.sql` + `this.setState`) | [`src/server/agent.ts`](./src/server/agent.ts) — persists multi-turn threads, verified reports, claim-verification audits, and accumulated thread `SourceDocument` rows so follow-up questions resolve context and reuse prior primary evidence. |

---

## Verification Pipeline Architecture

```mermaid
flowchart TD
    UI["Browser Chat UI (AgentClient WebSocket)"] <-->|"Live State + @callable() RPC"| DO["ResearchAgent Durable Object (SQLite Memory)"]
    DO -->|"this.runWorkflow('RESEARCH_WORKFLOW')"| WF["ResearchWorkflow (Cloudflare Workflows)"]
    WF -.->|"this.reportProgress() -> onWorkflowProgress"| DO

    subgraph Phase1["Phase 1: Cyclic Retrieval & Synthesis"]
        Q["step.do: Plan Queries (Llama 3.3 70B)"] --> R["step.do: Zero-Key Connectors + HTMLRewriter"]
        R --> S["step.do: Synthesize Evidence & Excerpts (Llama 3.3 70B)"]
        S --> EG{"Evidence Gate: Sufficient or Round 2?"}
        EG -->|"Gaps remain"| Q
    end

    subgraph Connectors["Zero-Key Authoritative Connectors"]
        NVD["NIST NVD CVE 2.0 API"]
        KEV["CISA KEV Catalog (Workers Cache API)"]
        OSV["OSV.dev Package Advisory API"]
        WEB["HN Algolia + Wikipedia + Workers HTMLRewriter"]
    end

    R <--> Connectors

    subgraph Phase2["Phase 2: Cyclic Drafting & Claim Audit"]
        EG -->|"Sufficient"| D["step.do: Draft Cited GFM Report (Llama 3.3 70B)"]
        D --> V["step.do: Decompose Claims + Deterministic Checks A-D"]
        V --> VG{"Validation Gate: All Claims & Citations Valid?"}
        VG -->|"Revision needed"| D
    end

    VG -->|"Verified"| SAVE["step.do: Persist Report, Claims & Sources to DO SQLite"]
    SAVE --> DO
```

### Why Cyclic Claim Verification?

Standard RAG pipelines retrieve top-$k$ snippets and emit an answer in a single pass, allowing unsupported extrapolations or mismatched inline citations (`[n]`) to slip through. `ResearchWorkflow` enforces two gates:

1. **Evidence Gate (`Retrieve ↔ Synthesize`)**: Extracts verbatim excerpts per `source_id` and checks whether all sub-questions (e.g., CVSS vector, CISA KEV active-exploitation status, affected/fixed versions, mitigation) are covered before drafting. If gaps remain, it plans targeted follow-up queries.
2. **Validation Gate (`Draft ↔ Verify Claims`)**: Combines an LLM fact-checking pass (decomposing the draft into atomic claims, matching each against full retrieved source text, and copying a verbatim `supporting_excerpt`) with **four deterministic integrity checks** in [`src/server/verifier.ts`](./src/server/verifier.ts):
   - **Check A**: No duplicate `citation_id` entries.
   - **Check B**: Every cited `source_id` exists in retrieved evidence with non-empty content (blocks hallucinated references).
   - **Check C**: Bidirectional `[n]` marker integrity (no unexpanded `[1-3]` ranges, no dangling inline `[n]`, and no unreferenced bibliography entries).
   - **Check D**: Every factual claim must either be `supported` with an inline citation or explicitly qualified as disputed/uncertain (`handled_in_draft = true`).

If any check fails, the workflow feeds concrete revision instructions back into `Draft` before persisting the verified output.

---

## Quickstart (Zero Third-Party API Keys)

### Prerequisites

- **Node.js 20+** and **npm**
- A free or paid **Cloudflare account** authenticated via Wrangler (`npx wrangler login`) — Workers AI inference runs remotely on Cloudflare's edge during `wrangler dev`.

### 1. Install Dependencies

```bash
npm install
```

### 2. Run Locally

```bash
npm run dev
```

Open `http://127.0.0.1:8788` in your browser. Click one of the starter prompts (e.g., **CVE-2023-44487 · HTTP/2 Rapid Reset**) or enter any security/systems research question, then ask follow-up questions in the same thread to exercise Durable Object SQLite memory.

### 3. Run Unit Tests & Typechecks

```bash
npm test
npm run build
```

### 4. Deploy to Cloudflare Workers

```bash
npm run deploy
```

---

## Optional Configuration

No secrets are required. Two optional enhancements are supported:

1. **Cloudflare AI Gateway** (caching, analytics, rate limiting):
   Set `"AI_GATEWAY_ID"` in [`wrangler.jsonc`](./wrangler.jsonc) to route all `env.AI.run(...)` Llama 3.3 calls through your AI Gateway instance.
2. **Additive Tavily Web Search**:
   If you want broader general-web search alongside NVD, CISA KEV, OSV.dev, HN Algolia, and Wikipedia:
   ```bash
   npx wrangler secret put TAVILY_API_KEY
   ```

---

## Security & Hardening

- **Outbound SSRF Guard** ([`isSafePublicHttpsUrl`](./src/server/retrieval.ts)): Blocks non-HTTPS URLs, non-443 ports, `localhost`, IPv6 loopback/link-local, RFC1918 private networks, and cloud metadata IPs (`169.254.169.254`) before streaming external advisories through `HTMLRewriter` (capped at 512 KB per page).
- **Strict XSS-Safe Markdown Renderer** ([`src/client/markdown.ts`](./src/client/markdown.ts)): Escapes all raw HTML characters from model output and external source titles/excerpts prior to rendering GFM formatting and `[n]` citation chips.
- **Session Rate Guard** ([`src/server/agent.ts`](./src/server/agent.ts)): Enforces a SQLite-backed per-session cap (25 verification runs/hour) on public deployments to protect Workers AI token budgets.

See [`PROMPTS.md`](./PROMPTS.md) for full system steering prompts and structured JSON schemas.
