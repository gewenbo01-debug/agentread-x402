# AgentRead x402 · 网页情报、追踪合规与 Markdown 提取接口

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-agentread-x402-04ae9b10/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-agentread-x402-04ae9b10)

Agent-native URL-to-Markdown extractor, GDPR/CCPA website tracking & consent compliance auditor, DNS/TLS security probe, AI-readiness (`llms.txt`) scanner, and site tech-stack intelligence API + Streamable HTTP & `stdio` MCP server settled via Base USDC (`x402`).

## Live Links

- **Live:** [agentread.psyverse.fun](https://agentread.psyverse.fun)
- **MCP Endpoint:** `https://agentread.psyverse.fun/mcp`
- **Glama Connector:** [AgentRead x402 on Glama](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/agentread-x402)
- **x402 Discovery:** `https://agentread.psyverse.fun/.well-known/x402.json`
- **OpenAPI 3.1:** `https://agentread.psyverse.fun/openapi.json`
- **Full 29-Kit Bundle ($59):** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)
- **Payment Portal:** [psyverse.fun/payment](https://psyverse.fun/payment)

## Endpoints

| Endpoint | Price | Purpose |
|---|---|---|
| `GET /api/dns?domain=example.com` | **FREE** | Live DNS (`A`/`AAAA`/`MX`/`NS`/`TXT`), SPF/DMARC & TLS cert expiry |
| `GET /api/ai-ready?url=https://example.com` | **FREE** | AI-readiness score (`llms.txt`, `robots.txt`, `sitemap.xml`, JSON-LD, x402) |
| `GET /api/sample/consent-audit` | **FREE** | Deterministic tracking pixel, `Set-Cookie` & GDPR/CCPA consent audit sample |
| `GET/POST /api/consent-audit?url=...` | **$0.005 USDC** | Live website tracking pixels (18 signatures), `Set-Cookie` flags, CMP banner & Consent Mode v2 audit |
| `GET/POST /api/extract?url=...` | **$0.005 USDC** | SSRF-guarded HTML-to-Markdown, OpenGraph, JSON-LD, token estimate & SHA-256 receipt |
| `GET/POST /api/site-intel?url=...` | **$0.015 USDC** | Full security headers, tech-stack fingerprint, DNS/TLS & AI-readiness dossier |

## Local CLI / stdio MCP

```bash
npx -y github:gewenbo01-debug/agentread-x402 --stdio
npx -y github:gewenbo01-debug/agentread-x402 --consent-audit https://example.com
npx -y github:gewenbo01-debug/agentread-x402 --ai-ready https://example.com
npx -y github:gewenbo01-debug/agentread-x402 --dns example.com
```
