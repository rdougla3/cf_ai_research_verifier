import { describe, expect, it, vi } from "vitest";
import { renderVerifiedMarkdown } from "../src/client/markdown";
import { callWorkersAiJson, parseStructuredJson } from "../src/server/llm";

describe("parseStructuredJson", () => {
  it("parses Workers AI JSON Mode pre-parsed object envelopes", () => {
    const out = parseStructuredJson<{ queries: Array<{ query: string }> }>({
      response: { queries: [{ query: "CVE-2024-3094" }] },
      usage: { total_tokens: 42 },
    });
    expect(out.queries[0].query).toBe("CVE-2024-3094");
  });

  it("parses fenced JSON strings inside Workers AI response envelopes", () => {
    const out = parseStructuredJson<{ sufficient: boolean }>({
      response: "```json\n{\"sufficient\": true}\n```",
    });
    expect(out.sufficient).toBe(true);
  });

  it("extracts structured arguments from Llama 3.3 tool_calls fallback envelopes", () => {
    const out = parseStructuredJson<{ queries: Array<{ query: string }> }>({
      response: "",
      tool_calls: [{ name: "query_set", arguments: { queries: [{ query: "CVE-2024-6387" }] } }],
    });
    expect(out.queries[0].query).toBe("CVE-2024-6387");
  });

  it("throws on empty metadata-only envelopes so retry logic engages", () => {
    expect(() =>
      parseStructuredJson({ response: "", usage: { prompt_tokens: 10, completion_tokens: 0 } }),
    ).toThrow(/empty response envelope/i);
  });
});

describe("callWorkersAiJson retry fallback", () => {
  it("retries with json_object fallback if attempt 0 returns an invalid empty array", async () => {
    const runMock = vi
      .fn()
      .mockResolvedValueOnce({ response: { claims: [] } })
      .mockResolvedValueOnce({
        response: JSON.stringify({
          claims: [{ claim: "CVSS is 7.5" }],
        }),
      });

    const result = await callWorkersAiJson<{ claims: Array<{ claim: string }> }>({
      env: { AI: { run: runMock } as unknown as Ai },
      temperature: 0,
      schemaName: "claim_validation",
      schema: { type: "object" },
      systemPrompt: "Audit claims",
      userPrompt: "Draft",
      validate: (parsed) => {
        if (!parsed.claims?.length) throw new Error("empty claims");
        return parsed;
      },
    });

    expect(runMock).toHaveBeenCalledTimes(2);
    expect(result.claims).toHaveLength(1);
    expect(result.claims[0].claim).toBe("CVSS is 7.5");
  });
});

describe("renderVerifiedMarkdown XSS safety and citation chips", () => {
  it("strictly escapes raw HTML tags while rendering GFM and interactive [n] chips", () => {
    const html = renderVerifiedMarkdown(
      "## Advisory Summary\nPayload `<img src=x>` and <script>alert(1)</script> mitigated [1, 2].",
      "run-123",
      new Set([1, 2]),
    );

    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("<h2>Advisory Summary</h2>");
    expect(html).toContain('data-cite-id="1"');
    expect(html).toContain('data-cite-id="2"');
  });
});
