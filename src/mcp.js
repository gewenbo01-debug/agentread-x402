/**
 * Streamable HTTP MCP Server (JSON-RPC 2.0) exposing free discovery + x402 paid web intelligence tools.
 */

import { PRICING, SERVICE_VERSION } from "./config.js";
import { auditWebsiteConsent } from "./consent.js";
import { extractUrlMarkdown } from "./extractor.js";
import { auditSiteIntel, checkAiReadiness, probeDnsAndTls } from "./intel.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

export const MCP_TOOLS = [
  {
    name: "dns_probe",
    description:
      "FREE. Inspect live DNS records (A, AAAA, MX, NS, TXT), SPF/DMARC email authentication, and TLS certificate validity for any domain.",
    annotations: {
      title: "Probe Domain DNS, SPF/DMARC & TLS",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Domain name, e.g. example.com" },
      },
      required: ["domain"],
      additionalProperties: false,
    },
  },
  {
    name: "check_ai_readiness",
    description:
      "FREE. Audit whether a website is AI-agent ready (/llms.txt, /robots.txt AI crawler rules, /sitemap.xml, /.well-known/x402.json, OpenGraph, JSON-LD) and return a 0-100 score.",
    annotations: {
      title: "Check Website AI-Agent Readiness",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", format: "uri", description: "Public http(s) URL, e.g. https://example.com" },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "extract_clean_markdown",
    description:
      "PAID ($0.005 USDC on Base via x402). Fetch a public URL with SSRF protection, convert semantic HTML into clean LLM-ready Markdown, extract OpenGraph/JSON-LD/headings/links, estimate token count, and return a SHA-256 content_receipt.",
    annotations: {
      title: "Extract Clean LLM Markdown",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", format: "uri", description: "Public http(s) URL to extract" },
        maxChars: { type: "integer", description: "Maximum markdown characters (default 40000)" },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "audit_website_tracking_consent",
    description:
      "PAID ($0.005 USDC on Base via x402). Audit any public website for pre-consent tracking cookies, Set-Cookie Secure/SameSite flags, 18 analytics/ad pixels (GA4/GTM, Meta, TikTok, Clarity, Hotjar, PostHog), CMP banners, Google Consent Mode v2, and Privacy/CCPA links.",
    annotations: {
      title: "Audit Website Tracking & Consent Compliance",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", format: "uri", description: "Public http(s) URL to audit for tracking & consent" },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "audit_site_intel",
    description:
      "PAID ($0.015 USDC on Base via x402). Full website due-diligence dossier: HTTP security headers grade (HSTS/CSP/XFO), tech-stack & CDN/framework fingerprint, DNS/SPF/DMARC/TLS cert check, AI-readiness score, and SHA-256 audit_receipt.",
    annotations: {
      title: "Audit Full Website Security & Tech Stack",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", format: "uri", description: "Public http(s) URL to audit" },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
];

function okJsonRpc(id, result) {
  return { status: 200, body: { jsonrpc: "2.0", id: id ?? null, result } };
}

function errJsonRpc(id, code, message, data = undefined, httpStatus = 200) {
  return {
    status: httpStatus,
    body: {
      jsonrpc: "2.0",
      id: id ?? null,
      error: { code, message, ...(data !== undefined ? { data } : {}) },
    },
  };
}

export async function handleMcpRequest({ body, headers = {}, baseUrl = "https://agentread.psyverse.fun" }) {
  if (!body || typeof body !== "object" || body.jsonrpc !== "2.0" || !body.method) {
    return errJsonRpc(body?.id, -32600, "Invalid JSON-RPC 2.0 Request", undefined, 400);
  }

  const { id, method, params } = body;

  if (method === "initialize") {
    return okJsonRpc(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: "agentread-x402", version: SERVICE_VERSION },
    });
  }

  if (method === "notifications/initialized" || method === "ping") {
    return okJsonRpc(id, {});
  }

  if (method === "tools/list") {
    return okJsonRpc(id, { tools: MCP_TOOLS });
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};
    const meta = params?._meta || null;

    try {
      if (toolName === "dns_probe") {
        const data = await probeDnsAndTls(args.domain);
        return okJsonRpc(id, {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
        });
      }

      if (toolName === "check_ai_readiness") {
        const data = await checkAiReadiness(args.url);
        return okJsonRpc(id, {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
        });
      }

      const paidSpec =
        toolName === "extract_clean_markdown"
          ? {
              amountAtomic: PRICING.extract.amountAtomic,
              resourceUrl: `${baseUrl}/api/extract`,
              description: PRICING.extract.description,
              run: () => extractUrlMarkdown(args.url, Number(args.maxChars) || 40000),
            }
          : toolName === "audit_website_tracking_consent"
            ? {
                amountAtomic: PRICING.consentAudit.amountAtomic,
                resourceUrl: `${baseUrl}/api/consent-audit`,
                description: PRICING.consentAudit.description,
                run: () => auditWebsiteConsent(args.url),
              }
            : toolName === "audit_site_intel"
              ? {
                  amountAtomic: PRICING.siteIntel.amountAtomic,
                  resourceUrl: `${baseUrl}/api/site-intel`,
                  description: PRICING.siteIntel.description,
                  run: () => auditSiteIntel(args.url),
                }
              : null;

      if (!paidSpec) {
        return errJsonRpc(id, -32601, `Unknown tool: ${toolName}`);
      }

      const paymentPayload = extractPaymentHeader(headers, meta);
      if (!paymentPayload) {
        const x402Body = buildPaymentRequiredBody(paidSpec);
        return errJsonRpc(id, 402, "Payment Required (x402 Base USDC)", x402Body, 402);
      }

      const settled = await verifyAndSettleX402({
        paymentPayload,
        amountAtomic: paidSpec.amountAtomic,
        resourceUrl: paidSpec.resourceUrl,
        description: paidSpec.description,
      });
      if (!settled.ok) {
        const x402Body = buildPaymentRequiredBody(paidSpec);
        return errJsonRpc(
          id,
          402,
          `Payment verification failed: ${settled.reason}`,
          { ...x402Body, verificationDetail: settled.detail || null },
          402
        );
      }

      const resultData = await paidSpec.run();
      return okJsonRpc(id, {
        content: [
          { type: "text", text: JSON.stringify({ ...resultData, x402_settlement: settled.settlement }, null, 2) },
        ],
        structuredContent: { ...resultData, x402_settlement: settled.settlement },
      });
    } catch (err) {
      return errJsonRpc(id, -32602, err.message);
    }
  }

  return errJsonRpc(id, -32601, `Method not found: ${method}`);
}
