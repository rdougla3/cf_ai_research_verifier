/**
 * Strictly XSS-safe GitHub-Flavored Markdown renderer tailored for citation-verified reports.
 * Escapes all raw HTML characters first, then formats structural blocks, inline code/emphasis,
 * and interactive [n] citation chips.
 */

export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatInline(escapedText: string, runId: string, validCiteIds: ReadonlySet<number>): string {
  // Protect inline code spans from emphasis/citation replacements
  const codeSpans: string[] = [];
  let text = escapedText.replace(/`([^`]+)`/g, (_m, inner: string) => {
    const token = `@@CODE_${codeSpans.length}@@`;
    codeSpans.push(`<code>${inner}</code>`);
    return token;
  });

  // Bold & italic
  text = text.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  text = text.replace(/(^|[\s(])\*([^*]+)\*(?=[\s.,;:!?)-\]]|$)/g, "$1<em>$2</em>");

  // Bracketed numeric inline citations: [1] or [1, 2]
  text = text.replace(/\[(\d+(?:\s*,\s*\d+)*)\]/g, (_full, innerNums: string) => {
    const parts = innerNums
      .split(",")
      .map((t) => Number.parseInt(t.trim(), 10))
      .filter((n) => !Number.isNaN(n));
    if (parts.length === 0) return _full;
    return parts
      .map((n) => {
        if (!validCiteIds.has(n)) return `<span class="cite-chip">[${n}]</span>`;
        return `<a href="#cite-${escapeHtml(runId)}-${n}" class="cite-chip" data-cite-run="${escapeHtml(runId)}" data-cite-id="${n}">[${n}]</a>`;
      })
      .join("");
  });

  // Restore inline code spans
  return text.replace(/@@CODE_(\d+)@@/g, (_m, idxStr: string) => {
    return codeSpans[Number(idxStr)] ?? "";
  });
}

export function renderVerifiedMarkdown(
  markdown: string,
  runId: string,
  validCiteIds: ReadonlySet<number>,
): string {
  const lines = (markdown || "").replace(/\r\n/g, "\n").split("\n");
  const out: string[] = [];

  let i = 0;
  while (i < lines.length) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block
    if (trimmed.startsWith("```")) {
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(escapeHtml(lines[i]));
        i += 1;
      }
      if (i < lines.length) i += 1;
      out.push(`<pre><code>${codeLines.join("\n")}</code></pre>`);
      continue;
    }

    // ATX Headings (# .. ####)
    const headingMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (headingMatch) {
      const level = Math.min(4, headingMatch[1].length);
      const content = formatInline(escapeHtml(headingMatch[2].trim()), runId, validCiteIds);
      out.push(`<h${level}>${content}</h${level}>`);
      i += 1;
      continue;
    }

    // GFM Table
    if (
      trimmed.includes("|") &&
      i + 1 < lines.length &&
      /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])
    ) {
      const parseCells = (row: string) =>
        row
          .trim()
          .replace(/^\|/, "")
          .replace(/\|$/, "")
          .split("|")
          .map((c) => formatInline(escapeHtml(c.trim()), runId, validCiteIds));

      const headers = parseCells(rawLine);
      i += 2; // skip header & separator
      const bodyRows: string[][] = [];
      while (i < lines.length && lines[i].trim().includes("|")) {
        bodyRows.push(parseCells(lines[i]));
        i += 1;
      }

      const thead = `<thead><tr>${headers.map((h) => `<th>${h}</th>`).join("")}</tr></thead>`;
      const tbody = bodyRows.length
        ? `<tbody>${bodyRows
            .map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`)
            .join("")}</tbody>`
        : "";
      out.push(`<table>${thead}${tbody}</table>`);
      continue;
    }

    // Blockquote
    if (trimmed.startsWith(">")) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) {
        quoteLines.push(
          formatInline(escapeHtml(lines[i].trim().replace(/^>\s?/, "")), runId, validCiteIds),
        );
        i += 1;
      }
      out.push(`<blockquote><p>${quoteLines.join("<br />")}</p></blockquote>`);
      continue;
    }

    // Unordered list
    if (/^[-*+]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*+]\s+/.test(lines[i].trim())) {
        const itemText = lines[i].trim().replace(/^[-*+]\s+/, "");
        items.push(`<li>${formatInline(escapeHtml(itemText), runId, validCiteIds)}</li>`);
        i += 1;
      }
      out.push(`<ul>${items.join("")}</ul>`);
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        const itemText = lines[i].trim().replace(/^\d+\.\s+/, "");
        items.push(`<li>${formatInline(escapeHtml(itemText), runId, validCiteIds)}</li>`);
        i += 1;
      }
      out.push(`<ol>${items.join("")}</ol>`);
      continue;
    }

    // Paragraph
    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !lines[i].trim().startsWith("```") &&
      !lines[i].trim().startsWith("#") &&
      !lines[i].trim().startsWith(">") &&
      !/^[-*+]\s+/.test(lines[i].trim()) &&
      !/^\d+\.\s+/.test(lines[i].trim())
    ) {
      paraLines.push(formatInline(escapeHtml(lines[i].trim()), runId, validCiteIds));
      i += 1;
    }
    out.push(`<p>${paraLines.join(" ")}</p>`);
  }

  return out.join("\n");
}
