/**
 * Machine-readable discovery documents for AgentRead x402 v1.1.0:
 * - /.well-known/x402.json & /api/x402/catalog
 * - /.well-known/mcp.json
 * - /openapi.json (OpenAPI 3.1.0)
 * - /llms.txt
 */

import { ENS_NAME, PAYMENT_PORTAL, PAY_TO_ADDRESS, PRICING, SERVICE_VERSION, SOVEREIGN_HUB_URL } from "./config.js";
import { buildPaymentRequirements } from "./x402.js";

export function buildX402Catalog(baseUrl) {
  return {
    version: "x402/2",
    x402Version: 2,
    service: "AgentRead x402 — Clean Web-to-Markdown, Consent Audit & Site Intelligence",
    provider: {
      name: "AgentRead x402",
      description:
        "Agent-native URL-to-Markdown extractor, GDPR/CCPA website tracking & consent auditor, DNS/TLS security probe, AI-readiness (llms.txt) scanner, and website tech-stack intelligence API + Remote MCP Server. Pay per call via Base USDC (x402).",
      ens: ENS_NAME,
      wallet: PAY_TO_ADDRESS,
      url: baseUrl,
      paymentPortal: PAYMENT_PORTAL,
      bundlePortal: SOVEREIGN_HUB_URL,
    },
    mcp: {
      transport: "streamable-http",
      url: `${baseUrl}/mcp`,
      tools: [
        "dns_probe",
        "check_ai_readiness",
        "extract_clean_markdown",
        "audit_website_tracking_consent",
        "audit_site_intel",
      ],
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
        url: `${baseUrl}/api/sample/consent-audit`,
        pricing: "FREE",
        description: "Free deterministic sample of website tracking pixel, Set-Cookie & GDPR/CCPA consent audit",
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
        url: `${baseUrl}/api/consent-audit`,
        pricing: `${PRICING.consentAudit.priceUsd} USDC (Base)`,
        accepts: [
          buildPaymentRequirements({
            amountAtomic: PRICING.consentAudit.amountAtomic,
            resourceUrl: `${baseUrl}/api/consent-audit`,
            description: PRICING.consentAudit.description,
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
      title: "AgentRead x402 — Web Extraction, Tracking Consent & Site Intelligence API",
      version: SERVICE_VERSION,
      description:
        "Keyless, pay-per-call URL-to-Markdown extraction, website tracking/cookie/GDPR consent auditing, DNS/TLS probing, AI-readiness scoring, and full website security/tech-stack audits for AI agents. Settled in Base USDC via x402.",
      "x-guidance":
        "Use FREE /api/dns, /api/ai-ready, and /api/sample/consent-audit first. Call /api/extract ($0.005 USDC), /api/consent-audit ($0.005 USDC) for Set-Cookie + 18-tracker + CMP consent compliance audit, or /api/site-intel ($0.015 USDC) via x402 on Base (eip155:8453), or connect via Streamable HTTP MCP at /mcp.",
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
      "/api/sample/consent-audit": {
        get: {
          operationId: "sampleConsentAudit",
          summary: "FREE: Deterministic sample of website tracking & GDPR/CCPA consent audit",
          security: [],
          responses: { 200: { description: "Sample tracking & consent audit JSON" } },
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
            { name: "url", in: "query", required: true, schema: { type: "string", format: "uri", example: "https://example.com" } },
            { name: "maxChars", in: "query", required: false, schema: { type: "integer", default: 40000 } },
          ],
          responses: {
            200: { description: "Clean Markdown, metadata, links & SHA-256 content_receipt" },
            402: { description: "x402 Payment Required (Base USDC $0.005)" },
          },
        },
      },
      "/api/consent-audit": {
        get: {
          operationId: "auditWebsiteConsent",
          summary: "PAID ($0.005 USDC Base): Website tracking pixels, Set-Cookie security, CMP banner & GDPR/CCPA consent audit",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.005", currency: "USD" },
          },
          parameters: [
            { name: "url", in: "query", required: true, schema: { type: "string", format: "uri", example: "https://example.com" } },
          ],
          responses: {
            200: { description: "Tracking, cookie & consent compliance report + SHA-256 audit_receipt" },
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
            { name: "url", in: "query", required: true, schema: { type: "string", format: "uri", example: "https://example.com" } },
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

> Agent-native URL-to-Markdown extraction, GDPR/CCPA website tracking & consent auditing, DNS/TLS probing, AI-readiness (llms.txt) auditing, and website tech-stack/security intelligence. Monetized per-call via HTTP 402 (x402 Base USDC) and Streamable HTTP MCP.

## Provider
- ENS: ${ENS_NAME}
- Wallet (Base USDC): ${PAY_TO_ADDRESS}
- Human / Batch Payment Portal: ${PAYMENT_PORTAL}
- Full Builder Bundle ($59): ${SOVEREIGN_HUB_URL}
- OpenAPI: ${baseUrl}/openapi.json
- x402 Catalog: ${baseUrl}/.well-known/x402.json
- MCP Discovery: ${baseUrl}/.well-known/mcp.json
- MCP Endpoint (Streamable HTTP): ${baseUrl}/mcp

## Free Endpoints
- GET ${baseUrl}/api/dns?domain=example.com — DNS records, SPF/DMARC email auth & TLS certificate inspection
- GET ${baseUrl}/api/ai-ready?url=https://example.com — AI-readiness score (llms.txt, robots.txt, sitemap, JSON-LD, x402)
- GET ${baseUrl}/api/sample/consent-audit — Free deterministic sample of website tracking & consent compliance audit

## Paid Endpoints (x402 Base Mainnet USDC, eip155:8453)
- GET/POST ${baseUrl}/api/extract?url=https://example.com — $0.005 USDC (5000 atomic). Clean HTML-to-Markdown, OpenGraph, JSON-LD, links, token estimate, SHA-256 receipt.
- GET/POST ${baseUrl}/api/consent-audit?url=https://example.com — $0.005 USDC (5000 atomic). Set-Cookie security, pre-consent tracker cookies, 18 ad/analytics pixels, CMP banner & Google Consent Mode v2 audit, SHA-256 receipt.
- GET/POST ${baseUrl}/api/site-intel?url=https://example.com — $0.015 USDC (15000 atomic). Security headers grade, tech-stack fingerprint, DNS/TLS, AI-readiness, SHA-256 receipt.
`;
}
