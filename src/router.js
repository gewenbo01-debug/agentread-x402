/**
 * Shared HTTP router for both Vercel Serverless (api/index.js) and local Node server (server.js).
 */

import { ENS_NAME, PAY_TO_ADDRESS, PRICING } from "./config.js";
import { buildLlmsTxt, buildOpenApiSpec, buildX402Catalog } from "./discovery.js";
import { extractUrlMarkdown } from "./extractor.js";
import { auditSiteIntel, checkAiReadiness, probeDnsAndTls } from "./intel.js";
import { MCP_TOOLS, handleMcpRequest } from "./mcp.js";
import { normalizeTargetUrl } from "./ssrf.js";
import {
  buildPaymentRequiredBody,
  encodeBase64Json,
  extractPaymentHeader,
  verifyAndSettleX402,
} from "./x402.js";

function corsHeaders(extra = {}) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, Authorization",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
    ...extra,
  };
}

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const payload = JSON.stringify(data, null, 2);
  res.writeHead(statusCode, corsHeaders({ "Content-Type": "application/json; charset=utf-8", ...extraHeaders }));
  res.end(payload);
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

function getBaseUrl(req) {
  const proto = req.headers["x-forwarded-proto"] || "http";
  const host = req.headers["x-forwarded-host"] || req.headers.host || "localhost:3403";
  return `${proto}://${host}`;
}

async function handlePaidEndpoint({
  req,
  res,
  baseUrl,
  amountAtomic,
  description,
  bazaarMeta,
  validateInput,
  runner,
}) {
  const resourceUrl = `${baseUrl}${new URL(req.url, baseUrl).pathname}`;
  const paymentPayload = extractPaymentHeader(req.headers);

  // 402-first for automated x402 / Bazaar discovery
  if (!paymentPayload) {
    const body = buildPaymentRequiredBody({ amountAtomic, resourceUrl, description, bazaarMeta });
    return sendJson(res, 402, body, { "PAYMENT-REQUIRED": encodeBase64Json(body) });
  }

  const inputError = validateInput ? validateInput() : null;
  if (inputError) {
    return sendJson(res, 400, { error: inputError });
  }

  const settled = await verifyAndSettleX402({
    paymentPayload,
    amountAtomic,
    resourceUrl,
    description,
  });

  if (!settled.ok) {
    const body = {
      ...buildPaymentRequiredBody({ amountAtomic, resourceUrl, description, bazaarMeta }),
      verificationFailedReason: settled.reason,
      verificationDetail: settled.detail || null,
    };
    return sendJson(res, 402, body, { "PAYMENT-REQUIRED": encodeBase64Json(body) });
  }

  const result = await runner();
  const receiptHeader = encodeBase64Json({
    success: true,
    payer: settled.payer,
    settlement: settled.settlement,
  });
  return sendJson(
    res,
    200,
    { ...result, x402_settlement: settled.settlement },
    { "PAYMENT-RESPONSE": receiptHeader, "X-PAYMENT-RESPONSE": receiptHeader }
  );
}

export async function routeRequest(req, res) {
  if (req.method === "OPTIONS") {
    res.writeHead(204, corsHeaders());
    res.end();
    return;
  }

  const baseUrl = getBaseUrl(req);
  const parsedUrl = new URL(req.url, baseUrl);
  const path = parsedUrl.pathname;

  try {
    if (path === "/api/health") {
      return sendJson(res, 200, {
        status: "ok",
        service: "agentread-x402",
        version: "1.0.0",
        payTo: PAY_TO_ADDRESS,
        ens: ENS_NAME,
        network: "eip155:8453",
        timestamp: new Date().toISOString(),
      });
    }

    if (
      path === "/api/x402/catalog" ||
      path === "/.well-known/x402" ||
      path === "/.well-known/x402.json"
    ) {
      return sendJson(res, 200, buildX402Catalog(baseUrl));
    }

    if (path === "/openapi.json") {
      return sendJson(res, 200, buildOpenApiSpec(baseUrl));
    }

    if (path === "/llms.txt") {
      res.writeHead(200, corsHeaders({ "Content-Type": "text/plain; charset=utf-8" }));
      res.end(buildLlmsTxt(baseUrl));
      return;
    }

    if (path === "/api/dns") {
      let domain = parsedUrl.searchParams.get("domain");
      if (!domain && req.method === "POST") {
        const body = await readJsonBody(req);
        domain = body.domain;
      }
      if (!domain) {
        return sendJson(res, 400, { error: "Missing `domain` parameter (e.g. ?domain=example.com)." });
      }
      const data = await probeDnsAndTls(domain);
      return sendJson(res, 200, data);
    }

    if (path === "/api/ai-ready") {
      let url = parsedUrl.searchParams.get("url");
      if (!url && req.method === "POST") {
        const body = await readJsonBody(req);
        url = body.url;
      }
      if (!url) {
        return sendJson(res, 400, { error: "Missing `url` parameter (e.g. ?url=https://example.com)." });
      }
      const data = await checkAiReadiness(url);
      return sendJson(res, 200, data);
    }

    if (path === "/api/extract") {
      let url = parsedUrl.searchParams.get("url");
      let maxChars = Number(parsedUrl.searchParams.get("maxChars") || 40000);
      if (req.method === "POST") {
        const body = await readJsonBody(req);
        url = url || body.url;
        if (body.maxChars) maxChars = Number(body.maxChars);
      }
      return await handlePaidEndpoint({
        req,
        res,
        baseUrl,
        amountAtomic: PRICING.extract.amountAtomic,
        description: PRICING.extract.description,
        bazaarMeta: {
          queryParams: { url: "https://example.com" },
          querySchema: {
            type: "object",
            properties: {
              url: { type: "string", description: "Public http(s) URL to convert into clean Markdown" },
              maxChars: { type: "integer", default: 40000 },
            },
            required: ["url"],
          },
          outputExample: {
            finalUrl: "https://example.com/",
            title: "Example Domain",
            wordCount: 28,
            markdown: "# Example Domain\n...",
            content_receipt: { facts_hash: "sha256:..." },
          },
        },
        validateInput: () => {
          if (!url) return "Missing `url` parameter.";
          try {
            normalizeTargetUrl(url);
            return null;
          } catch (e) {
            return e.message;
          }
        },
        runner: () => extractUrlMarkdown(url, Math.min(Math.max(maxChars || 40000, 500), 100000)),
      });
    }

    if (path === "/api/site-intel") {
      let url = parsedUrl.searchParams.get("url");
      if (!url && req.method === "POST") {
        const body = await readJsonBody(req);
        url = body.url;
      }
      return await handlePaidEndpoint({
        req,
        res,
        baseUrl,
        amountAtomic: PRICING.siteIntel.amountAtomic,
        description: PRICING.siteIntel.description,
        bazaarMeta: {
          queryParams: { url: "https://example.com" },
          querySchema: {
            type: "object",
            properties: {
              url: { type: "string", description: "Public http(s) URL for full domain/site intelligence audit" },
            },
            required: ["url"],
          },
          outputExample: {
            finalUrl: "https://example.com/",
            securityHeaders: { score: 65, grade: "B" },
            techStack: [{ name: "Cloudflare", category: "CDN / WAF" }],
            aiReadiness: { aiReadinessScore: 55 },
            audit_receipt: { facts_hash: "sha256:..." },
          },
        },
        validateInput: () => {
          if (!url) return "Missing `url` parameter.";
          try {
            normalizeTargetUrl(url);
            return null;
          } catch (e) {
            return e.message;
          }
        },
        runner: () => auditSiteIntel(url),
      });
    }

    if (path === "/mcp") {
      if (req.method === "GET") {
        return sendJson(res, 200, {
          name: "agentread-x402",
          transport: "streamable-http",
          protocolVersion: "2024-11-05",
          endpoint: `${baseUrl}/mcp`,
          tools: MCP_TOOLS,
        });
      }
      if (req.method === "POST") {
        const body = await readJsonBody(req);
        const mcpResult = await handleMcpRequest({ body, headers: req.headers, baseUrl });
        return sendJson(res, mcpResult.status, mcpResult.body);
      }
    }

    return sendJson(res, 404, {
      error: "Not Found",
      hint: "See /llms.txt, /openapi.json, /.well-known/x402.json, or /mcp",
    });
  } catch (err) {
    return sendJson(res, 400, { error: err.message || "Bad Request" });
  }
}
