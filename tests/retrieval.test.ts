import { describe, expect, it } from "vitest";
import {
  extractVulnIdentifiers,
  isSafePublicHttpsUrl,
  normalizeUrl,
} from "../src/server/retrieval";

describe("extractVulnIdentifiers", () => {
  it("extracts and normalizes unique CVE and GHSA identifiers", () => {
    const text =
      "Compare cve-2023-44487, CVE-2023-44487, CVE-2024-3094, and ghsa-qppj-fm5r-hxr3.";
    const res = extractVulnIdentifiers(text);
    expect(res.cves).toEqual(["CVE-2023-44487", "CVE-2024-3094"]);
    expect(res.ghsas).toEqual(["GHSA-qppj-fm5r-hxr3"]);
  });
});

describe("isSafePublicHttpsUrl", () => {
  it("allows standard public HTTPS URLs", () => {
    expect(isSafePublicHttpsUrl("https://nvd.nist.gov/vuln/detail/CVE-2023-44487")).toBe(true);
    expect(isSafePublicHttpsUrl("https://blog.cloudflare.com/technical-breakdown/")).toBe(true);
  });

  it("blocks non-HTTPS schemes, non-443 ports, localhost, RFC1918, and cloud metadata IPs", () => {
    expect(isSafePublicHttpsUrl("http://blog.cloudflare.com/post")).toBe(false);
    expect(isSafePublicHttpsUrl("https://example.com:8443/advisory")).toBe(false);
    expect(isSafePublicHttpsUrl("https://localhost/admin")).toBe(false);
    expect(isSafePublicHttpsUrl("https://sub.localhost/test")).toBe(false);
    expect(isSafePublicHttpsUrl("https://127.0.0.1/secret")).toBe(false);
    expect(isSafePublicHttpsUrl("https://10.0.0.5/internal")).toBe(false);
    expect(isSafePublicHttpsUrl("https://172.16.4.1/internal")).toBe(false);
    expect(isSafePublicHttpsUrl("https://192.168.1.1/router")).toBe(false);
    expect(isSafePublicHttpsUrl("https://169.254.169.254/latest/meta-data")).toBe(false);
    expect(isSafePublicHttpsUrl("https://[::1]/loopback")).toBe(false);
  });
});

describe("normalizeUrl", () => {
  it("canonicalizes hostname, strips utm parameters, trailing slashes, and hashes", () => {
    expect(
      normalizeUrl(
        "http://www.blog.cloudflare.com/rapid-reset/?utm_source=hn&utm_medium=social&id=42#section",
      ),
    ).toBe("https://blog.cloudflare.com/rapid-reset?id=42");
  });
});
