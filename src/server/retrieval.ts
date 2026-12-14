import type { SourceConnector, SourceDocument, WebQuery } from "../shared/types";

export interface RetrievalEnv {
  TAVILY_API_KEY?: string;
}

export interface RetrievedCandidate {
  url: string;
  title: string;
  date: string | null;
  connector: SourceConnector;
  content: string;
  needsHtmlExtraction?: boolean;
}

const MAX_CONTENT_CHARS = 5_500;
const MAX_DOWNLOAD_BYTES = 512_000;
const MAX_NEW_SOURCES_PER_ROUND = 6;
const USER_AGENT = "cf-ai-research-verifier/1.0 (Cloudflare Workers Security Research Agent)";

const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const GHSA_RE = /\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b/gi;

export function extractVulnIdentifiers(text: string): { cves: string[]; ghsas: string[] } {
  const cves = Array.from(new Set((text.match(CVE_RE) || []).map((id) => id.toUpperCase())));
  const ghsas = Array.from(
    new Set((text.match(GHSA_RE) || []).map((id) => `GHSA-${id.slice(5).toLowerCase()}`)),
  );
  return { cves, ghsas };
}

/**
 * Guards outbound HTMLRewriter fetches against non-HTTPS, loopback, link-local,
 * RFC1918 private networks, and non-standard ports.
 */
export function isSafePublicHttpsUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "https:") return false;
    if (u.port && u.port !== "443") return false;
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
      return false;
    }
    // IPv6 loopback / link-local / unique-local
    if (host === "::1" || host.startsWith("fe80:") || host.startsWith("fc") || host.startsWith("fd")) {
      return false;
    }
    // IPv4 literal check
    const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4Match) {
      const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
      if (
        a === 0 ||
        a === 10 ||
        a === 127 ||
        (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        (a === 100 && b >= 64 && b <= 127)
      ) {
        return false;
      }
    }
    return host.includes(".");
  } catch {
    return false;
  }
}

export function normalizeUrl(rawInput: string): string {
  let raw = (rawInput || "").trim();
  if (!raw) return "";
  if (raw.startsWith("//")) raw = `https:${raw}`;
  else if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw)) raw = `https://${raw}`;

  try {
    const u = new URL(raw);
    u.protocol = "https:";
    if (u.hostname.startsWith("www.")) u.hostname = u.hostname.slice(4);
    if (u.port === "80" || u.port === "443") u.port = "";
    if (u.pathname !== "/" && u.pathname.endsWith("/")) {
      u.pathname = u.pathname.replace(/\/+$/, "") || "/";
    }
    for (const k of Array.from(u.searchParams.keys())) {
      if (k.toLowerCase().startsWith("utm_")) u.searchParams.delete(k);
    }
    u.hash = "";
    return u.toString();
  } catch {
    return "";
  }
}

async function fetchJsonWithTimeout<T>(
  url: string,
  init: RequestInit = {},
  timeoutMs = 5500,
): Promise<T | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      ...init,
      signal: controller.signal,
      headers: {
        "User-Agent": USER_AGENT,
        Accept: "application/json",
        ...(init.headers || {}),
      },
    });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Streams up to 512 KB of an external HTTPS page through Cloudflare Workers' native
 * C++ HTMLRewriter to extract clean readable article text.
 */
export async function fetchCleanArticleText(
  url: string,
): Promise<{ resolvedUrl: string; text: string; title: string }> {
  if (!isSafePublicHttpsUrl(url)) {
    return { resolvedUrl: url, text: "", title: "" };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);

  try {
    const res = await fetch(url, {
      redirect: "follow",
      signal: controller.signal,
      headers: {
        "User-Agent": USER_AGENT,
        Accept: "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.4",
      },
    });

    if (!res.ok || !res.body) {
      return { resolvedUrl: res.url || url, text: "", title: "" };
    }
    if (res.url && !isSafePublicHttpsUrl(res.url)) {
      await res.body.cancel().catch(() => {});
      return { resolvedUrl: url, text: "", title: "" };
    }

    const ct = (res.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
    if (ct === "text/plain") {
      const txt = (await res.text()).slice(0, MAX_CONTENT_CHARS).trim();
      return { resolvedUrl: res.url || url, text: txt, title: "" };
    }
    if (ct && ct !== "text/html" && ct !== "application/xhtml+xml") {
      await res.body.cancel().catch(() => {});
      return { resolvedUrl: res.url || url, text: "", title: "" };
    }

    // Fallback when running in Node/Vitest without global HTMLRewriter
    if (typeof HTMLRewriter === "undefined") {
      const html = (await res.text()).slice(0, MAX_DOWNLOAD_BYTES);
      const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
      const stripped = html
        .replace(/<(script|style|noscript|svg|nav|footer|header|aside)[^>]*>[\s\S]*?<\/\1>/gi, " ")
        .replace(/<[^>]+>/g, " ")
        .replace(/\s+/g, " ")
        .trim()
        .slice(0, MAX_CONTENT_CHARS);
      return {
        resolvedUrl: res.url || url,
        text: stripped,
        title: titleMatch?.[1]?.replace(/\s+/g, " ").trim() || "",
      };
    }

    let seenBytes = 0;
    const reader = res.body.getReader();
    const cappedStream = new ReadableStream<Uint8Array>({
      async pull(ctrl) {
        const { done, value } = await reader.read();
        if (done || !value) {
          ctrl.close();
          return;
        }
        const remaining = MAX_DOWNLOAD_BYTES - seenBytes;
        if (value.byteLength >= remaining) {
          ctrl.enqueue(value.subarray(0, remaining));
          seenBytes += remaining;
          await reader.cancel().catch(() => {});
          ctrl.close();
          return;
        }
        seenBytes += value.byteLength;
        ctrl.enqueue(value);
      },
    });

    let pageTitle = "";
    const chunks: string[] = [];
    let charCount = 0;

    const rewriter = new HTMLRewriter()
      .on("script, style, noscript, svg, nav, footer, header, aside, form, iframe", {
        element(el) {
          el.remove();
        },
      })
      .on("title", {
        text(t) {
          if (pageTitle.length < 240) pageTitle += t.text;
        },
      })
      .on("h1, h2, h3, p, li, blockquote, td, th, pre", {
        element(el) {
          el.onEndTag(() => {
            if (charCount < MAX_CONTENT_CHARS) chunks.push("\n");
          });
        },
        text(t) {
          if (charCount < MAX_CONTENT_CHARS && t.text) {
            chunks.push(t.text);
            charCount += t.text.length;
          }
        },
      });

    const transformed = rewriter.transform(
      new Response(cappedStream, { headers: { "content-type": "text/html; charset=utf-8" } }),
    );
    if (transformed.body) {
      const drain = transformed.body.getReader();
      while (true) {
        const { done } = await drain.read();
        if (done) break;
      }
    }

    const cleaned = chunks
      .join("")
      .replace(/[ \t]+/g, " ")
      .replace(/\n{3,}/g, "\n\n")
      .trim()
      .slice(0, MAX_CONTENT_CHARS);

    return {
      resolvedUrl: res.url || url,
      text: cleaned,
      title: pageTitle.replace(/\s+/g, " ").trim(),
    };
  } catch {
    return { resolvedUrl: url, text: "", title: "" };
  } finally {
    clearTimeout(timer);
  }
}

// --- Connector 1: NIST NVD CVE 2.0 API (Keyless) ---
interface NvdResponse {
  vulnerabilities?: Array<{
    cve?: {
      id?: string;
      published?: string;
      lastModified?: string;
      vulnStatus?: string;
      descriptions?: Array<{ lang?: string; value?: string }>;
      metrics?: {
        cvssMetricV40?: Array<{
          cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string };
        }>;
        cvssMetricV31?: Array<{
          cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string };
        }>;
        cvssMetricV30?: Array<{
          cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string };
        }>;
      };
      weaknesses?: Array<{ description?: Array<{ lang?: string; value?: string }> }>;
      references?: Array<{ url?: string; source?: string; tags?: string[] }>;
    };
  }>;
}

function formatNvdCveToCandidate(
  cve: NonNullable<NonNullable<NvdResponse["vulnerabilities"]>[number]["cve"]>,
): { candidate: RetrievedCandidate; advisoryUrls: string[] } | null {
  const id = cve.id?.trim();
  if (!id) return null;

  const desc =
    cve.descriptions?.find((d) => d.lang === "en")?.value?.trim() ||
    cve.descriptions?.[0]?.value?.trim() ||
    "";
  if (!desc) return null;

  const metric =
    cve.metrics?.cvssMetricV40?.[0]?.cvssData ||
    cve.metrics?.cvssMetricV31?.[0]?.cvssData ||
    cve.metrics?.cvssMetricV30?.[0]?.cvssData;

  const cwes = Array.from(
    new Set(
      (cve.weaknesses || [])
        .flatMap((w) => w.description || [])
        .filter((d) => d.lang === "en" && d.value)
        .map((d) => d.value!.trim()),
    ),
  );

  const refs = (cve.references || [])
    .filter((r) => r.url && isSafePublicHttpsUrl(r.url))
    .slice(0, 8);

  const lines: string[] = [
    `NIST National Vulnerability Database (NVD) Record: ${id}`,
    `Published: ${cve.published || "Unknown"} | Last Modified: ${cve.lastModified || "Unknown"} | Status: ${cve.vulnStatus || "Unknown"}`,
  ];
  if (metric?.baseScore !== undefined) {
    lines.push(
      `CVSS Base Score: ${metric.baseScore} (${metric.baseSeverity || "UNSPECIFIED"}) — Vector: ${metric.vectorString || "N/A"}`,
    );
  }
  if (cwes.length > 0) {
    lines.push(`Weaknesses (CWE): ${cwes.join(", ")}`);
  }
  lines.push(`Official Description:\n${desc}`);
  if (refs.length > 0) {
    lines.push(
      `Official References:\n${refs.map((r) => `- ${r.url}${r.tags?.length ? ` [${r.tags.join(", ")}]` : ""}`).join("\n")}`,
    );
  }

  const prioritizedAdvisories = refs
    .filter(
      (r) =>
        r.tags?.some((t) => /Vendor Advisory|Patch|Technical Description|Exploit/i.test(t)) ||
        /blog\.cloudflare\.com|github\.com\/.*\/security\/advisories|openwall\.com|qualys\.com|redhat\.com|ubuntu\.com|debian\.org/i.test(
          r.url || "",
        ),
    )
    .map((r) => r.url!)
    .slice(0, 2);

  return {
    candidate: {
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`,
      title: `NIST NVD — ${id} Vulnerability Detail`,
      date: cve.published ? cve.published.slice(0, 10) : null,
      connector: "nvd",
      content: lines.join("\n\n").slice(0, MAX_CONTENT_CHARS),
    },
    advisoryUrls: prioritizedAdvisories,
  };
}

async function queryNvdByCve(
  cveId: string,
): Promise<{ candidates: RetrievedCandidate[]; advisoryUrls: string[] }> {
  const data = await fetchJsonWithTimeout<NvdResponse>(
    `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`,
    {},
    6500,
  );
  const candidates: RetrievedCandidate[] = [];
  const advisoryUrls: string[] = [];
  for (const item of data?.vulnerabilities || []) {
    if (!item.cve) continue;
    const formatted = formatNvdCveToCandidate(item.cve);
    if (formatted) {
      candidates.push(formatted.candidate);
      advisoryUrls.push(...formatted.advisoryUrls);
    }
  }
  return { candidates, advisoryUrls };
}

async function queryNvdByKeyword(keyword: string): Promise<RetrievedCandidate[]> {
  const cleaned = keyword.trim();
  if (!cleaned) return [];
  const data = await fetchJsonWithTimeout<NvdResponse>(
    `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(cleaned)}&resultsPerPage=2`,
    {},
    6500,
  );
  const out: RetrievedCandidate[] = [];
  for (const item of data?.vulnerabilities || []) {
    if (!item.cve) continue;
    const formatted = formatNvdCveToCandidate(item.cve);
    if (formatted) out.push(formatted.candidate);
  }
  return out;
}

// --- Connector 2: CISA Known Exploited Vulnerabilities (KEV) Catalog (Keyless, Edge-Cached) ---
interface CisaKevCatalog {
  title?: string;
  catalogVersion?: string;
  dateReleased?: string;
  count?: number;
  vulnerabilities?: Array<{
    cveID: string;
    vendorProject?: string;
    product?: string;
    vulnerabilityName?: string;
    dateAdded?: string;
    shortDescription?: string;
    requiredAction?: string;
    dueDate?: string;
    knownRansomwareCampaignUse?: string;
    notes?: string;
  }>;
}

let inMemoryKevCache: { expiresAt: number; data: CisaKevCatalog } | null = null;

async function loadCisaKevCatalog(): Promise<CisaKevCatalog | null> {
  const now = Date.now();
  if (inMemoryKevCache && inMemoryKevCache.expiresAt > now) {
    return inMemoryKevCache.data;
  }

  const kevUrl =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

  try {
    const edgeCache =
      typeof caches !== "undefined" && "default" in caches
        ? (caches as unknown as { default: Cache }).default
        : null;
    if (edgeCache) {
      const cached = await edgeCache.match(kevUrl);
      if (cached) {
        const parsed = (await cached.json()) as CisaKevCatalog;
        inMemoryKevCache = { expiresAt: now + 30 * 60_000, data: parsed };
        return parsed;
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6500);
    try {
      const res = await fetch(kevUrl, {
        signal: controller.signal,
        headers: { "User-Agent": USER_AGENT, Accept: "application/json" },
      });
      if (!res.ok) return null;
      const bodyText = await res.text();
      const parsed = JSON.parse(bodyText) as CisaKevCatalog;
      inMemoryKevCache = { expiresAt: now + 30 * 60_000, data: parsed };

      if (edgeCache) {
        await edgeCache
          .put(
            kevUrl,
            new Response(bodyText, {
              headers: {
                "content-type": "application/json",
                "cache-control": "public, max-age=3600",
              },
            }),
          )
          .catch(() => {});
      }
      return parsed;
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return null;
  }
}

async function queryCisaKev(cves: string[], keywords: string[]): Promise<RetrievedCandidate[]> {
  const shouldCheck =
    cves.length > 0 ||
    keywords.some((k) => /\b(kev|cisa|exploited|exploitation|ransomware|cve|zero-day|0-day)\b/i.test(k));
  if (!shouldCheck) return [];

  const catalog = await loadCisaKevCatalog();
  if (!catalog?.vulnerabilities?.length) return [];

  const byCve = new Map(catalog.vulnerabilities.map((v) => [v.cveID.toUpperCase(), v]));
  const lines: string[] = [
    `CISA Known Exploited Vulnerabilities (KEV) Catalog (Version ${catalog.catalogVersion || "latest"}, Released ${catalog.dateReleased?.slice(0, 10) || "recent"}, Total Entries: ${catalog.count || catalog.vulnerabilities.length})`,
  ];

  let matchedCount = 0;
  for (const cve of cves) {
    const entry = byCve.get(cve.toUpperCase());
    if (entry) {
      matchedCount += 1;
      lines.push(
        [
          `KEV Status for ${cve}: LISTED IN CISA KEV (Confirmed Active Exploitation)`,
          `Vulnerability Name: ${entry.vulnerabilityName || "N/A"}`,
          `Vendor / Product: ${entry.vendorProject || "N/A"} — ${entry.product || "N/A"}`,
          `Date Added to KEV: ${entry.dateAdded || "N/A"} | Federal Remediation Due Date: ${entry.dueDate || "N/A"}`,
          `Known Ransomware Campaign Use: ${entry.knownRansomwareCampaignUse || "Unknown"}`,
          `Summary: ${entry.shortDescription || "N/A"}`,
          `Required Action: ${entry.requiredAction || "N/A"}`,
          entry.notes ? `Notes: ${entry.notes}` : "",
        ]
          .filter(Boolean)
          .join("\n"),
      );
    } else {
      matchedCount += 1;
      lines.push(
        `KEV Status for ${cve}: NOT LISTED in the CISA Known Exploited Vulnerabilities catalog as of ${catalog.dateReleased?.slice(0, 10) || "latest release"} (${catalog.vulnerabilities.length} total catalog entries checked).`,
      );
    }
  }

  if (cves.length === 0) {
    const terms = keywords
      .join(" ")
      .toLowerCase()
      .split(/[^a-z0-9.-]+/)
      .filter((t) => t.length >= 4 && !["cisa", "exploited", "vulnerability", "status"].includes(t));
    if (terms.length > 0) {
      const hits = catalog.vulnerabilities
        .filter((v) => {
          const hay =
            `${v.cveID} ${v.vendorProject || ""} ${v.product || ""} ${v.vulnerabilityName || ""} ${v.shortDescription || ""}`.toLowerCase();
          return terms.every((t) => hay.includes(t));
        })
        .slice(0, 4);
      for (const entry of hits) {
        matchedCount += 1;
        lines.push(
          `${entry.cveID} (${entry.vendorProject} ${entry.product}) — ${entry.vulnerabilityName}: Added ${entry.dateAdded}. ${entry.shortDescription} Required Action: ${entry.requiredAction} (Ransomware Use: ${entry.knownRansomwareCampaignUse || "Unknown"})`,
        );
      }
    }
  }

  if (matchedCount === 0) return [];

  const suffix = cves.length > 0 ? `#${cves.join(",")}` : "";
  return [
    {
      url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog${suffix}`,
      title:
        cves.length > 0
          ? `CISA Known Exploited Vulnerabilities (KEV) Catalog — ${cves.join(", ")}`
          : "CISA Known Exploited Vulnerabilities (KEV) Catalog",
      date: catalog.dateReleased ? catalog.dateReleased.slice(0, 10) : null,
      connector: "cisa-kev",
      content: lines.join("\n\n").slice(0, MAX_CONTENT_CHARS),
    },
  ];
}

// --- Connector 3: OSV.dev Open Source Vulnerability Database (Keyless) ---
interface OsvVuln {
  id?: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  published?: string;
  modified?: string;
  affected?: Array<{
    package?: { ecosystem?: string; name?: string };
    ranges?: Array<{
      type?: string;
      events?: Array<{ introduced?: string; fixed?: string; last_affected?: string }>;
    }>;
    versions?: string[];
  }>;
  references?: Array<{ type?: string; url?: string }>;
}

async function queryOsvById(vulnId: string): Promise<RetrievedCandidate | null> {
  const data = await fetchJsonWithTimeout<OsvVuln>(
    `https://api.osv.dev/v1/vulns/${encodeURIComponent(vulnId)}`,
    {},
    5000,
  );
  if (!data?.id) return null;

  const affectedSummaries = (data.affected || []).slice(0, 12).map((a) => {
    const pkg = a.package ? `${a.package.ecosystem || "Package"}:${a.package.name || "unknown"}` : "Unknown package";
    const rangeParts = (a.ranges || []).flatMap((r) =>
      (r.events || []).map((ev) => {
        if (ev.introduced !== undefined) return `introduced=${ev.introduced}`;
        if (ev.fixed !== undefined) return `fixed=${ev.fixed}`;
        if (ev.last_affected !== undefined) return `last_affected=${ev.last_affected}`;
        return "";
      }),
    );
    return `- ${pkg}${rangeParts.length ? ` (${rangeParts.filter(Boolean).join(", ")})` : ""}`;
  });

  const lines = [
    `OSV.dev Open Source Vulnerability Record: ${data.id}`,
    data.aliases?.length ? `Aliases: ${data.aliases.join(", ")}` : "",
    `Published: ${data.published || "Unknown"} | Modified: ${data.modified || "Unknown"}`,
    data.summary ? `Summary: ${data.summary}` : "",
    data.details ? `Details:\n${data.details.slice(0, 2600)}` : "",
    affectedSummaries.length
      ? `Affected Packages & Fixed Version Ranges:\n${affectedSummaries.join("\n")}`
      : "",
  ].filter(Boolean);

  if (lines.length <= 2) return null;

  return {
    url: `https://osv.dev/vulnerability/${encodeURIComponent(data.id)}`,
    title: `OSV.dev — ${data.id}${data.summary ? `: ${data.summary.slice(0, 90)}` : ""}`,
    date: data.published ? data.published.slice(0, 10) : null,
    connector: "osv",
    content: lines.join("\n\n").slice(0, MAX_CONTENT_CHARS),
  };
}

// --- Connector 4: Hacker News Algolia Primary Engineering Article Discovery (Keyless) ---
interface HnAlgoliaResponse {
  hits?: Array<{
    title?: string;
    url?: string;
    created_at?: string;
    points?: number;
    story_text?: string;
  }>;
}

async function queryHnTechnicalArticles(query: string, limit: number): Promise<RetrievedCandidate[]> {
  const data = await fetchJsonWithTimeout<HnAlgoliaResponse>(
    `https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(query)}&tags=story&hitsPerPage=${Math.min(6, Math.max(2, limit * 2))}`,
    {},
    4500,
  );
  const out: RetrievedCandidate[] = [];
  for (const hit of data?.hits || []) {
    const url = (hit.url || "").trim();
    if (!url || !isSafePublicHttpsUrl(url)) continue;
    // Skip binary/PDF/video links that HTMLRewriter shouldn't parse
    if (/\.(pdf|zip|tar\.gz|mp4|png|jpg)(\?|$)/i.test(url)) continue;
    out.push({
      url,
      title: (hit.title || url).trim(),
      date: hit.created_at ? hit.created_at.slice(0, 10) : null,
      connector: "hn",
      content: (hit.story_text || "").trim(),
      needsHtmlExtraction: true,
    });
    if (out.length >= limit) break;
  }
  return out;
}

// --- Connector 5: Wikipedia Technical Background Connector (Keyless) ---
interface WikiSearchResponse {
  query?: {
    pages?: Record<
      string,
      {
        pageid?: number;
        title?: string;
        extract?: string;
        touched?: string;
      }
    >;
  };
}

async function queryWikipedia(query: string): Promise<RetrievedCandidate[]> {
  const apiUrl =
    `https://en.wikipedia.org/w/api.php?action=query&generator=search` +
    `&gsrsearch=${encodeURIComponent(query)}&gsrlimit=2&prop=extracts|info` +
    `&exintro=0&explaintext=1&exchars=4500&format=json`;
  const data = await fetchJsonWithTimeout<WikiSearchResponse>(apiUrl, {}, 4500);
  const pages = Object.values(data?.query?.pages || {});
  const out: RetrievedCandidate[] = [];
  for (const p of pages) {
    if (!p.title || !p.extract || p.extract.trim().length < 160) continue;
    const slug = encodeURIComponent(p.title.replace(/ /g, "_"));
    out.push({
      url: `https://en.wikipedia.org/wiki/${slug}`,
      title: `${p.title} — Wikipedia`,
      date: p.touched ? p.touched.slice(0, 10) : null,
      connector: "wikipedia",
      content: p.extract.trim().slice(0, MAX_CONTENT_CHARS),
    });
  }
  return out;
}

// --- Connector 6: Optional Additive Tavily Web Search (only if TAVILY_API_KEY is set) ---
interface TavilyHit {
  title?: string;
  url?: string;
  content?: string;
  published_date?: string;
}

async function queryTavilyOptional(
  query: string,
  maxResults: number,
  apiKey: string,
): Promise<RetrievedCandidate[]> {
  const data = await fetchJsonWithTimeout<{ results?: TavilyHit[] }>(
    "https://api.tavily.com/search",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        query: query.trim(),
        max_results: Math.max(1, Math.min(3, maxResults)),
        search_depth: "basic",
        include_answer: false,
        include_raw_content: false,
      }),
    },
    5500,
  );
  return (data?.results || [])
    .filter((hit) => hit.url && isSafePublicHttpsUrl(hit.url))
    .map((hit) => ({
      url: hit.url!.trim(),
      title: (hit.title || hit.url!).trim(),
      date: hit.published_date?.slice(0, 10) || null,
      connector: "tavily" as const,
      content: (hit.content || "").trim(),
      needsHtmlExtraction: true,
    }));
}

/**
 * Executes a round of multi-source zero-API-key security & technical retrieval,
 * enriching linked primary advisories and engineering writeups via HTMLRewriter.
 */
export async function retrieveSourcesForQueries(opts: {
  userQuestion: string;
  queries: WebQuery[];
  existingSources: SourceDocument[];
  env: RetrievalEnv;
}): Promise<{ newSources: SourceDocument[]; connectorCalls: number }> {
  const existingNormUrls = new Set(
    opts.existingSources.map((s) => normalizeUrl(s.url)).filter(Boolean),
  );
  const combinedText = [opts.userQuestion, ...opts.queries.map((q) => q.query)].join(" ");
  const { cves, ghsas } = extractVulnIdentifiers(combinedText);
  const queryStrings = opts.queries.map((q) => q.query).filter(Boolean);
  const tavilyKey = (opts.env.TAVILY_API_KEY || "").trim();

  let connectorCalls = 0;
  const tasks: Array<Promise<RetrievedCandidate[]>> = [];
  const advisoryUrlsToFetch: string[] = [];

  // 1. Exact CVE & GHSA authoritative lookups (NVD + OSV + CISA KEV)
  for (const cve of cves.slice(0, 3)) {
    connectorCalls += 2;
    tasks.push(
      queryNvdByCve(cve).then((res) => {
        advisoryUrlsToFetch.push(...res.advisoryUrls);
        return res.candidates;
      }),
    );
    tasks.push(queryOsvById(cve).then((c) => (c ? [c] : [])));
  }

  for (const ghsa of ghsas.slice(0, 3)) {
    connectorCalls += 1;
    tasks.push(queryOsvById(ghsa).then((c) => (c ? [c] : [])));
  }

  // CISA KEV catalog verification
  connectorCalls += 1;
  tasks.push(queryCisaKev(cves, [opts.userQuestion, ...queryStrings]));

  // 2. Keyword fan-out across NVD (when security-related & no explicit CVE), HN technical articles, Wikipedia, and optional Tavily
  const securityKeywordQuery = queryStrings.find((q) =>
    /\b(cve|vulnerability|exploit|backdoor|overflow|rce|xss|ssrf|bypass|patch|advisory|openssh|xz|http\/2|rapid reset|regresshion|log4j)\b/i.test(
      q,
    ),
  );
  if (cves.length === 0 && securityKeywordQuery) {
    connectorCalls += 1;
    tasks.push(queryNvdByKeyword(securityKeywordQuery));
  }

  for (const q of opts.queries.slice(0, 3)) {
    connectorCalls += 2;
    tasks.push(queryHnTechnicalArticles(q.query, Math.min(2, q.results_count)));
    tasks.push(queryWikipedia(q.query));
    if (tavilyKey) {
      connectorCalls += 1;
      tasks.push(queryTavilyOptional(q.query, q.results_count, tavilyKey));
    }
  }

  const settledBatches = await Promise.all(tasks);

  // Append top vendor advisory URLs discovered from NVD CVE references
  const allCandidates: RetrievedCandidate[] = settledBatches.flat();
  for (const advUrl of advisoryUrlsToFetch.slice(0, 3)) {
    allCandidates.push({
      url: advUrl,
      title: advUrl,
      date: null,
      connector: "web",
      content: "",
      needsHtmlExtraction: true,
    });
  }

  // Deduplicate keeping structured authoritative records first
  const uniqueCandidates: RetrievedCandidate[] = [];
  for (const cand of allCandidates) {
    const norm = normalizeUrl(cand.url);
    if (!norm || existingNormUrls.has(norm)) continue;
    existingNormUrls.add(norm);
    uniqueCandidates.push(cand);
    if (uniqueCandidates.length >= MAX_NEW_SOURCES_PER_ROUND + 2) break;
  }

  // Enrich web/advisory/HN links through HTMLRewriter in parallel
  const enriched = await Promise.all(
    uniqueCandidates.map(async (cand) => {
      if (!cand.needsHtmlExtraction && cand.content.trim().length >= 80) {
        return {
          url: cand.url,
          title: cand.title,
          date: cand.date,
          connector: cand.connector,
          content: cand.content.trim().slice(0, MAX_CONTENT_CHARS),
        };
      }
      const extracted = await fetchCleanArticleText(cand.url);
      const mergedText = (extracted.text || cand.content || "").trim().slice(0, MAX_CONTENT_CHARS);
      if (mergedText.length < 80) return null;
      return {
        url: extracted.resolvedUrl || cand.url,
        title: (extracted.title || cand.title || cand.url).trim(),
        date: cand.date,
        connector: cand.connector,
        content: mergedText,
      };
    }),
  );

  let nextId =
    opts.existingSources.reduce((max, s) => Math.max(max, s.source_id), 0) + 1;

  const newSources: SourceDocument[] = [];
  for (const item of enriched) {
    if (!item) continue;
    newSources.push({
      source_id: nextId++,
      url: item.url,
      title: item.title,
      date: item.date,
      connector: item.connector,
      content: item.content,
    });
    if (newSources.length >= MAX_NEW_SOURCES_PER_ROUND) break;
  }

  return { newSources, connectorCalls };
}
