/**
 * Clean HTML-to-Markdown converter, metadata & JSON-LD extractor, and cryptographic receipt generator.
 * Pure Node.js with zero external dependencies.
 */

import crypto from "node:crypto";
import { safeFetch } from "./ssrf.js";

const NAMED_ENTITIES = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  mdash: "—",
  ndash: "–",
  rsquo: "’",
  lsquo: "‘",
  rdquo: "”",
  ldquo: "“",
  hellip: "…",
  copy: "©",
  reg: "®",
  trade: "™",
};

export function decodeHtmlEntities(str) {
  if (!str) return "";
  return str
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : "";
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const code = parseInt(dec, 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : "";
    })
    .replace(/&([a-zA-Z]+);/g, (full, name) => NAMED_ENTITIES[name] ?? full);
}

function stripTags(html) {
  return decodeHtmlEntities(html.replace(/<[^>]+>/g, " "))
    .replace(/\s+/g, " ")
    .trim();
}

function parseAttributes(attrStr) {
  const attrs = {};
  const re = /([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/g;
  let m;
  while ((m = re.exec(attrStr)) !== null) {
    attrs[m[1].toLowerCase()] = decodeHtmlEntities(m[2] ?? m[3] ?? m[4] ?? "");
  }
  return attrs;
}

export function extractMetadata(html, baseUrl) {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? stripTags(titleMatch[1]) : null;

  const meta = {};
  const openGraph = {};
  const twitter = {};
  const metaRe = /<meta\s+([^>]*?)\/?>/gi;
  let m;
  while ((m = metaRe.exec(html)) !== null) {
    const attrs = parseAttributes(m[1]);
    const key = attrs.name || attrs.property || attrs["http-equiv"];
    const val = attrs.content;
    if (!key || val === undefined) continue;
    const lowerKey = key.toLowerCase();
    if (lowerKey.startsWith("og:")) openGraph[lowerKey.slice(3)] = val;
    else if (lowerKey.startsWith("twitter:")) twitter[lowerKey.slice(8)] = val;
    else meta[lowerKey] = val;
  }

  let canonical = null;
  const linkRe = /<link\s+([^>]*?)\/?>/gi;
  while ((m = linkRe.exec(html)) !== null) {
    const attrs = parseAttributes(m[1]);
    if (attrs.rel && attrs.rel.toLowerCase().split(/\s+/).includes("canonical") && attrs.href) {
      try {
        canonical = new URL(attrs.href, baseUrl).toString();
      } catch {
        canonical = attrs.href;
      }
      break;
    }
  }

  const jsonLd = [];
  const ldRe = /<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  while ((m = ldRe.exec(html)) !== null) {
    const raw = m[1].trim();
    if (!raw) continue;
    try {
      jsonLd.push(JSON.parse(raw));
    } catch {
      // ignore malformed JSON-LD blocks
    }
  }

  return {
    title: title || openGraph.title || null,
    description: meta.description || openGraph.description || twitter.description || null,
    author: meta.author || null,
    canonical,
    language: html.match(/<html[^>]+lang=["']([^"']+)["']/i)?.[1] || null,
    openGraph,
    twitter,
    jsonLd,
  };
}

export function htmlToMarkdown(html, baseUrl = "https://example.com") {
  if (!html || typeof html !== "string") return { markdown: "", headings: [], links: [] };

  // Prefer <main> or <article> if present and non-trivial
  let working = html;
  const mainMatch =
    working.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i) ||
    working.match(/<article\b[^>]*>([\s\S]*?)<\/article>/i);
  if (mainMatch && mainMatch[1].replace(/<[^>]+>/g, "").trim().length > 120) {
    working = mainMatch[1];
  } else {
    const bodyMatch = working.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
    if (bodyMatch) working = bodyMatch[1];
  }

  // Strip non-content boilerplate blocks
  working = working
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<(script|style|noscript|svg|template|iframe|nav|footer|aside)\b[^>]*>[\s\S]*?<\/\1>/gi, "\n");

  const headings = [];
  const links = [];
  const seenLinks = new Set();

  // Preserve pre/code blocks first using placeholders
  const codeBlocks = [];
  working = working.replace(/<pre\b[^>]*>([\s\S]*?)<\/pre>/gi, (_, inner) => {
    const langMatch = inner.match(/class=["'][^"']*language-([a-zA-Z0-9_-]+)/i);
    const lang = langMatch ? langMatch[1] : "";
    const code = decodeHtmlEntities(inner.replace(/<[^>]+>/g, "")).trim();
    const idx = codeBlocks.length;
    codeBlocks.push(`\n\`\`\`${lang}\n${code}\n\`\`\`\n`);
    return `\n__CODE_BLOCK_${idx}__\n`;
  });

  // Inline code
  working = working.replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, inner) => {
    const txt = stripTags(inner).replace(/`/g, "'");
    return txt ? `\`${txt}\`` : "";
  });

  // Headings
  working = working.replace(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_, lvl, inner) => {
    const text = stripTags(inner);
    if (!text) return "";
    const level = Number(lvl);
    headings.push({ level, text });
    return `\n\n${"#".repeat(level)} ${text}\n\n`;
  });

  // Images
  working = working.replace(/<img\s+([^>]*?)\/?>/gi, (_, attrStr) => {
    const attrs = parseAttributes(attrStr);
    const alt = (attrs.alt || "").trim();
    const src = attrs.src || "";
    if (!src || src.startsWith("data:")) return alt ? `[Image: ${alt}]` : "";
    let absSrc = src;
    try {
      absSrc = new URL(src, baseUrl).toString();
    } catch {
      // keep raw
    }
    return `![${alt}](${absSrc})`;
  });

  // Links
  working = working.replace(/<a\s+([^>]*?)>([\s\S]*?)<\/a>/gi, (_, attrStr, inner) => {
    const attrs = parseAttributes(attrStr);
    const label = stripTags(inner);
    const href = attrs.href || "";
    if (!href || href.startsWith("#") || href.startsWith("javascript:")) {
      return label;
    }
    let absHref = href;
    try {
      absHref = new URL(href, baseUrl).toString();
    } catch {
      // keep raw
    }
    if (!seenLinks.has(absHref) && links.length < 100) {
      seenLinks.add(absHref);
      links.push({ text: label || absHref, url: absHref });
    }
    return label ? `[${label}](${absHref})` : absHref;
  });

  // Formatting & structure
  working = working
    .replace(/<(strong|b)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_, __, inner) => {
      const t = stripTags(inner);
      return t ? `**${t}**` : "";
    })
    .replace(/<(em|i)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_, __, inner) => {
      const t = stripTags(inner);
      return t ? `*${t}*` : "";
    })
    .replace(/<blockquote\b[^>]*>([\s\S]*?)<\/blockquote>/gi, (_, inner) => {
      const t = stripTags(inner);
      return t ? `\n> ${t}\n` : "";
    })
    .replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_, inner) => {
      const t = decodeHtmlEntities(inner.replace(/<[^>]+>/g, " "))
        .replace(/\s+/g, " ")
        .trim();
      return t ? `\n- ${t}` : "";
    })
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<hr\s*\/?>/gi, "\n---\n")
    .replace(/<\/(p|div|section|header|tr|ul|ol|table)>/gi, "\n\n")
    .replace(/<t[dh]\b[^>]*>/gi, " | ")
    .replace(/<[^>]+>/g, " ");

  working = decodeHtmlEntities(working);

  // Restore code blocks
  working = working.replace(/__CODE_BLOCK_(\d+)__/g, (_, i) => codeBlocks[Number(i)] || "");

  // Normalize whitespace without collapsing intentional newlines
  const markdown = working
    .split("\n")
    .map((line) => line.replace(/[ \t]+/g, " ").trimEnd())
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  return { markdown, headings, links };
}

export async function extractUrlMarkdown(rawUrl, maxChars = 40000) {
  const fetched = await safeFetch(rawUrl);
  const contentType = (fetched.headers["content-type"] || "").toLowerCase();

  let metadata = {};
  let markdown = "";
  let headings = [];
  let links = [];

  if (contentType.includes("text/plain") || contentType.includes("text/markdown") || contentType.includes("application/json")) {
    markdown = fetched.bodyText.trim();
  } else {
    metadata = extractMetadata(fetched.bodyText, fetched.finalUrl);
    const converted = htmlToMarkdown(fetched.bodyText, fetched.finalUrl);
    markdown = converted.markdown;
    headings = converted.headings;
    links = converted.links;
  }

  const truncated = markdown.length > maxChars;
  const outputMarkdown = truncated ? `${markdown.slice(0, maxChars)}\n\n...[truncated]` : markdown;
  const words = outputMarkdown ? outputMarkdown.split(/\s+/).filter(Boolean).length : 0;
  const estimatedTokens = Math.ceil(outputMarkdown.length / 4);

  const factsPayload = {
    requestedUrl: rawUrl,
    finalUrl: fetched.finalUrl,
    httpStatus: fetched.status,
    contentType,
    bytesFetched: fetched.byteLength,
    title: metadata.title || null,
    description: metadata.description || null,
    canonical: metadata.canonical || null,
    language: metadata.language || null,
    wordCount: words,
    estimatedTokens,
    truncated,
    headingsCount: headings.length,
    linksCount: links.length,
    markdown: outputMarkdown,
  };

  const factsHash = crypto
    .createHash("sha256")
    .update(JSON.stringify(factsPayload))
    .digest("hex");

  return {
    ...factsPayload,
    headings: headings.slice(0, 60),
    links: links.slice(0, 50),
    metadata: {
      author: metadata.author || null,
      openGraph: metadata.openGraph || {},
      twitter: metadata.twitter || {},
      jsonLdCount: (metadata.jsonLd || []).length,
      jsonLd: (metadata.jsonLd || []).slice(0, 5),
    },
    content_receipt: {
      timestamp: new Date().toISOString(),
      facts_hash: `sha256:${factsHash}`,
      verifier: "AgentRead-x402/1.0",
    },
  };
}
