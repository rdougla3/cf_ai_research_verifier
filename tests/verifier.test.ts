import { describe, expect, it } from "vitest";
import type { ClaimVerification, FinalReport, SourceDocument } from "../src/shared/types";
import {
  evaluateDeterministicChecks,
  extractReferencedCitationIds,
  normalizeReportCitations,
} from "../src/server/verifier";

function makeSources(): Map<number, SourceDocument> {
  return new Map<number, SourceDocument>([
    [
      1,
      {
        source_id: 1,
        url: "https://nvd.nist.gov/vuln/detail/CVE-2023-44487",
        title: "NIST NVD — CVE-2023-44487",
        date: "2023-10-10",
        connector: "nvd",
        content: "CVSS Base Score: 7.5 (HIGH). HTTP/2 Rapid Reset stream cancellation.",
      },
    ],
    [
      3,
      {
        source_id: 3,
        url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog#CVE-2023-44487",
        title: "CISA KEV — CVE-2023-44487",
        date: "2023-10-10",
        connector: "cisa-kev",
        content: "KEV Status: LISTED IN CISA KEV. Date Added: 2023-10-10.",
      },
    ],
  ]);
}

function makeSupportedClaim(overrides: Partial<ClaimVerification> = {}): ClaimVerification {
  return {
    claim: "CVE-2023-44487 has a CVSS base score of 7.5.",
    citation_ids: [1],
    supporting_excerpt: "CVSS Base Score: 7.5 (HIGH)",
    source_quality: "Primary (NIST NVD)",
    verification_label: "supported",
    verification_reason: "Directly stated in NVD record.",
    handled_in_draft: true,
    fix_suggestion: "",
    ...overrides,
  };
}

describe("extractReferencedCitationIds", () => {
  it("extracts single and comma-separated bracketed citations while ignoring markdown links", () => {
    const ids = extractReferencedCitationIds(
      "Rapid Reset exploits stream cancellation [1, 2] and is in KEV [4]. Ignore [link](https://example.com).",
    );
    expect(Array.from(ids).sort()).toEqual([1, 2, 4]);
  });
});

describe("normalizeReportCitations", () => {
  it("remaps inline [source_id] markers to sequential [1..K] citation_ids", () => {
    const sources = makeSources();
    const rawReport: FinalReport = {
      answer: "CVE-2023-44487 is listed in CISA KEV [3] and carries CVSS 7.5 [1].",
      outcome: "answered",
      citations: [
        {
          citation_id: 1,
          source_id: 3,
          source_url: sources.get(3)!.url,
          source_title: sources.get(3)!.title,
          connector: "cisa-kev",
          date: "2023-10-10",
          reference: "CISA. (2023). KEV Catalog.",
        },
        {
          citation_id: 2,
          source_id: 1,
          source_url: sources.get(1)!.url,
          source_title: sources.get(1)!.title,
          connector: "nvd",
          date: "2023-10-10",
          reference: "NIST. (2023). CVE-2023-44487.",
        },
      ],
    };

    // Note: inline [3] was source_id=3 while inline [1] matched citation_id=1 (also source_id=3);
    // Let's test pure [source_id] usage when only citation_id=1 -> source_id=3 is present:
    const singleSourceDraft: FinalReport = {
      answer: "Added to CISA KEV on 2023-10-10 [3].",
      outcome: "answered",
      citations: [rawReport.citations[0]],
    };

    const normalized = normalizeReportCitations(singleSourceDraft, sources);
    expect(normalized.answer).toBe("Added to CISA KEV on 2023-10-10 [1].");
    expect(normalized.citations).toHaveLength(1);
    expect(normalized.citations[0].citation_id).toBe(1);
    expect(normalized.citations[0].source_id).toBe(3);
  });

  it("expands compact citation ranges like [1-2]", () => {
    const sources = makeSources();
    sources.set(2, {
      source_id: 2,
      url: "https://osv.dev/vulnerability/CVE-2023-44487",
      title: "OSV — CVE-2023-44487",
      date: "2023-10-10",
      connector: "osv",
      content: "Affected HTTP/2 implementations.",
    });

    const draft: FinalReport = {
      answer: "Confirmed across advisories [1-2].",
      outcome: "answered",
      citations: [
        {
          citation_id: 1,
          source_id: 1,
          source_url: sources.get(1)!.url,
          source_title: sources.get(1)!.title,
          connector: "nvd",
          date: "2023-10-10",
          reference: "NIST.",
        },
        {
          citation_id: 2,
          source_id: 2,
          source_url: sources.get(2)!.url,
          source_title: sources.get(2)!.title,
          connector: "osv",
          date: "2023-10-10",
          reference: "OSV.",
        },
      ],
    };

    const normalized = normalizeReportCitations(draft, sources);
    expect(normalized.answer).toBe("Confirmed across advisories [1, 2].");
    expect(normalized.citations.map((c) => c.citation_id)).toEqual([1, 2]);
  });
});

describe("evaluateDeterministicChecks", () => {
  it("passes when all citations exist, match inline markers 1-to-1, and claims are handled", () => {
    const sources = makeSources();
    const report: FinalReport = {
      answer: "CVE-2023-44487 has a CVSS score of 7.5 [1].",
      outcome: "answered",
      citations: [
        {
          citation_id: 1,
          source_id: 1,
          source_url: sources.get(1)!.url,
          source_title: sources.get(1)!.title,
          connector: "nvd",
          date: "2023-10-10",
          reference: "NIST. (2023). CVE-2023-44487.",
        },
      ],
    };

    const res = evaluateDeterministicChecks(report, [makeSupportedClaim()], sources);
    expect(res.revision_needed).toBe(false);
    expect(res.feedback).toBe("");
  });

  it("flags duplicate citation_ids, hallucinated source_ids, dangling markers, and unused citations", () => {
    const sources = makeSources();
    const report: FinalReport = {
      answer: "Claim A [1] and dangling claim [9] with range [1-9].",
      outcome: "answered",
      citations: [
        {
          citation_id: 1,
          source_id: 1,
          source_url: sources.get(1)!.url,
          source_title: "NVD",
          connector: "nvd",
          date: "2023-10-10",
          reference: "Ref 1",
        },
        {
          citation_id: 1,
          source_id: 999,
          source_url: "",
          source_title: "Hallucinated",
          connector: "web",
          date: null,
          reference: "Ref dup",
        },
        {
          citation_id: 2,
          source_id: 3,
          source_url: sources.get(3)!.url,
          source_title: "KEV",
          connector: "cisa-kev",
          date: "2023-10-10",
          reference: "Unused ref",
        },
      ],
    };

    const res = evaluateDeterministicChecks(report, [makeSupportedClaim()], sources);
    expect(res.revision_needed).toBe(true);
    expect(res.feedback).toContain("Citation [1] appears 2 times");
    expect(res.feedback).toContain("source_id=999");
    expect(res.feedback).toContain("Citation range [1-9]");
    expect(res.feedback).toContain("Citation [2] is listed in citations but never referenced");
    expect(res.feedback).toContain("Inline citation marker [9]");
  });

  it("flags uncited supported claims and unhandled contradicted/insufficient claims", () => {
    const sources = makeSources();
    const report: FinalReport = {
      answer: "CVE-2023-44487 has CVSS 7.5 [1]. It affects SSH.",
      outcome: "answered",
      citations: [
        {
          citation_id: 1,
          source_id: 1,
          source_url: sources.get(1)!.url,
          source_title: "NVD",
          connector: "nvd",
          date: "2023-10-10",
          reference: "Ref 1",
        },
      ],
    };

    const claims: ClaimVerification[] = [
      makeSupportedClaim({ citation_ids: [] }),
      makeSupportedClaim({
        claim: "It affects SSH.",
        verification_label: "contradicted",
        handled_in_draft: false,
        fix_suggestion: "Remove SSH claim; advisory applies to HTTP/2.",
      }),
    ];

    const res = evaluateDeterministicChecks(report, claims, sources);
    expect(res.revision_needed).toBe(true);
    expect(res.feedback).toContain("Uncited factual claim");
    expect(res.feedback).toContain("Claim flagged as contradicted");
  });
});
