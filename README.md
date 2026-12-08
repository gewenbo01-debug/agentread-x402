# AgentRead x402 — Web-to-Markdown, DNS/TLS & Site Intelligence API + Remote MCP

Keyless, pay-per-call web intelligence for autonomous AI agents and developers.
Settled directly in **USDC on Base (`eip155:8453`)** via **x402 v2** (`PayAI` facilitator) to `0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C` (`gewenbo.eth`).

- **Live API & Landing**: https://agentread-x402.vercel.app
- **x402scan Listing**: https://www.x402scan.com/server/a322af8e-c825-402a-99d7-ab3a798f7c4c
- **Official MCP Registry**: `io.github.gewenbo01-debug/agentread-x402` (`https://registry.modelcontextprotocol.io/v0/servers?search=gewenbo01-debug`)
- **OpenAPI 3.1**: https://agentread-x402.vercel.app/openapi.json
- **x402 Discovery Catalog**: https://agentread-x402.vercel.app/.well-known/x402.json
- **LLM Guide**: https://agentread-x402.vercel.app/llms.txt
- **Streamable HTTP MCP**: https://agentread-x402.vercel.app/mcp
- **Human / Batch Payment Portal**: https://psyverse.fun/payment

## Endpoints & MCP Tools

| Endpoint | MCP Tool | Pricing | Capability |
| :--- | :--- | :--- | :--- |
| `GET /api/dns?domain=example.com` | `dns_probe` | **FREE** | Live A/AAAA/MX/NS/TXT DNS records, SPF/DMARC email auth, TLS certificate inspection |
| `GET /api/ai-ready?url=https://example.com` | `check_ai_readiness` | **FREE** | Audits `/llms.txt`, `/robots.txt` AI crawler rules, `/sitemap.xml`, JSON-LD, x402 & scores 0–100 |
| `GET /api/extract?url=https://example.com` | `extract_clean_markdown` | **$0.005 USDC** (Base) | SSRF-guarded URL-to-Markdown conversion, OpenGraph/JSON-LD, headings, links, token estimate & SHA-256 receipt |
| `GET /api/site-intel?url=https://example.com` | `audit_site_intel` | **$0.015 USDC** (Base) | HTTP security headers grade, tech-stack fingerprint, DNS/TLS, AI-readiness & SHA-256 `audit_receipt` |

## Local Run & Verification

```bash
npm test
npm start
```
