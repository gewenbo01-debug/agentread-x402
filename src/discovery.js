/**
 * Machine-readable discovery documents for AgentRead x402:
 * - /.well-known/x402.json & /api/x402/catalog
 * - /openapi.json (OpenAPI 3.1.0)
 * - /llms.txt
 */

import { ENS_NAME, PAYMENT_PORTAL, PAY_TO_ADDRESS, PRICING } from "./config.js";
import { buildPaymentRequirements } from "./x402.js";

export function buildX402Catalog(baseUrl) {
  return {
    version: "x402/2",
    x402Version: 2,
    service: "AgentRead x402 — Clean Web-to-Markdown & Site Intelligence",
    provider: {
      name: "AgentRead x402",
      description:
        "Agent-native URL-to-Markdown extractor, DNS/TLS security probe, AI-readiness (llms.txt) scanner, and website tech-stack intelligence API + Remote MCP Server. Pay per call via Base USDC (x402).",
      ens: ENS_NAME,
      wallet: PAY_TO_ADDRESS,
      url: baseUrl,
      paymentPortal: PAYMENT_PORTAL,
    },
    mcp: {
      transport: "streamable-http",
      url: `${baseUrl}/mcp`,
      tools: ["dns_probe", "check_ai_readiness", "extract_clean_markdown", "audit_site_intel"],
    },
    resources: [
      {
        method: "GET",
        url: `${baseUrl}/api/dns?domain=example.com`,
        pricing: "FREE",
        description: "Live DNS (A/AAAA/MX/NS/TXT), SPF/DMARC email auth & TLS certificate probe",
      },
      {
        method: "GET",
        url: `${baseUrl}/api/ai-ready?url=https://example.com`,
        pricing: "FREE",
        description: "Website AI-readiness audit (llms.txt, robots.txt, sitemap, x402, JSON-LD score)",
      },
      {
        method: "GET",
        url: `${baseUrl}/api/extract`,
        pricing: `${PRICING.extract.priceUsd} USDC (Base)`,
        accepts: [
          buildPaymentRequirements({
            amountAtomic: PRICING.extract.amountAtomic,
            resourceUrl: `${baseUrl}/api/extract`,
            description: PRICING.extract.description,
          }),
        ],
      },
      {
        method: "GET",
        url: `${baseUrl}/api/site-intel`,
        pricing: `${PRICING.siteIntel.priceUsd} USDC (Base)`,
        accepts: [
          buildPaymentRequirements({
            amountAtomic: PRICING.siteIntel.amountAtomic,
            resourceUrl: `${baseUrl}/api/site-intel`,
            description: PRICING.siteIntel.description,
          }),
        ],
      },
    ],
  };
}

export function buildOpenApiSpec(baseUrl) {
  return {
    openapi: "3.1.0",
    info: {
      title: "AgentRead x402 — Web Extraction & Site Intelligence API",
      version: "1.0.0",
      description:
        "Keyless, pay-per-call URL-to-Markdown extraction, DNS/TLS probing, AI-readiness scoring, and full website security/tech-stack audits for AI agents. Settled in Base USDC via x402.",
      "x-guidance":
        "Use FREE /api/dns and /api/ai-ready to inspect domains and llms.txt readiness first. Call /api/extract ($0.005 USDC) for clean Markdown + JSON-LD extraction or /api/site-intel ($0.015 USDC) for full security/tech-stack dossiers via x402 on Base (eip155:8453), or connect via Streamable HTTP MCP at /mcp.",
      contact: {
        name: `GeWenbo (${ENS_NAME})`,
        url: PAYMENT_PORTAL,
      },
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/dns": {
        get: {
          operationId: "dnsProbe",
          summary: "FREE: DNS, SPF/DMARC & TLS certificate probe",
          security: [],
          parameters: [
            { name: "domain", in: "query", required: true, schema: { type: "string", example: "example.com" } },
          ],
          responses: { 200: { description: "DNS & TLS inspection JSON" } },
        },
      },
      "/api/ai-ready": {
        get: {
          operationId: "checkAiReadiness",
          summary: "FREE: AI-readiness score (llms.txt, robots.txt, sitemap, JSON-LD, x402)",
          security: [],
          parameters: [
            { name: "url", in: "query", required: true, schema: { type: "string", example: "https://example.com" } },
          ],
          responses: { 200: { description: "AI-readiness audit JSON" } },
        },
      },
      "/api/extract": {
        get: {
          operationId: "extractCleanMarkdown",
          summary: "PAID ($0.005 USDC Base): Clean URL-to-Markdown, metadata & JSON-LD extraction",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.005", currency: "USD" },
          },
          parameters: [
            { name: "url", in: "query", required: true, schema: { type: "string", example: "https://example.com" } },
            { name: "maxChars", in: "query", required: false, schema: { type: "integer", default: 40000 } },
          ],
          responses: {
            200: { description: "Clean Markdown, metadata, links & SHA-256 content_receipt" },
            402: { description: "x402 Payment Required (Base USDC $0.005)" },
          },
        },
      },
      "/api/site-intel": {
        get: {
          operationId: "auditSiteIntel",
          summary: "PAID ($0.015 USDC Base): Security headers, tech stack, DNS/TLS & AI-readiness dossier",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.015", currency: "USD" },
          },
          parameters: [
            { name: "url", in: "query", required: true, schema: { type: "string", example: "https://example.com" } },
          ],
          responses: {
            200: { description: "Site intelligence report & SHA-256 audit_receipt" },
            402: { description: "x402 Payment Required (Base USDC $0.015)" },
          },
        },
      },
      "/mcp": {
        post: {
          operationId: "mcpStreamableHttp",
          summary: "Streamable HTTP MCP JSON-RPC 2.0 endpoint",
          security: [],
          responses: { 200: { description: "JSON-RPC 2.0 MCP response" } },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl) {
  return `# AgentRead x402

> Agent-native URL-to-Markdown extraction, DNS/TLS probing, AI-readiness (llms.txt) auditing, and website tech-stack/security intelligence. Monetized per-call via HTTP 402 (x402 Base USDC) and Streamable HTTP MCP.

## Provider
- ENS: ${ENS_NAME}
- Wallet (Base USDC): ${PAY_TO_ADDRESS}
- Human / Batch Payment Portal: ${PAYMENT_PORTAL}
- OpenAPI: ${baseUrl}/openapi.json
- x402 Catalog: ${baseUrl}/.well-known/x402.json
- MCP Endpoint (Streamable HTTP): ${baseUrl}/mcp

## Free Endpoints
- GET ${baseUrl}/api/dns?domain=example.com — DNS records, SPF/DMARC email auth & TLS certificate inspection
- GET ${baseUrl}/api/ai-ready?url=https://example.com — AI-readiness score (llms.txt, robots.txt, sitemap, JSON-LD, x402)

## Paid Endpoints (x402 Base Mainnet USDC, eip155:8453)
- GET ${baseUrl}/api/extract?url=https://example.com — $0.005 USDC (5000 atomic). Clean HTML-to-Markdown, OpenGraph, JSON-LD, links, token estimate, SHA-256 receipt.
- GET ${baseUrl}/api/site-intel?url=https://example.com — $0.015 USDC (15000 atomic). Security headers grade, tech-stack fingerprint, DNS/TLS, AI-readiness, SHA-256 receipt.
`;
}
