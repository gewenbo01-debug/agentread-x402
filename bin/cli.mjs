#!/usr/bin/env node
/**
 * AgentRead x402 CLI & Local stdio MCP Server.
 * Usage:
 *   npx -y github:gewenbo01-debug/agentread-x402 --stdio
 *   npx -y github:gewenbo01-debug/agentread-x402 --consent-audit https://example.com
 *   npx -y github:gewenbo01-debug/agentread-x402 --ai-ready https://example.com
 *   npx -y github:gewenbo01-debug/agentread-x402 --dns example.com
 *   npx -y github:gewenbo01-debug/agentread-x402 --sample-consent
 */

import readline from "node:readline";
import { auditWebsiteConsent, getSampleConsentAudit } from "../src/consent.js";
import { checkAiReadiness, probeDnsAndTls } from "../src/intel.js";
import { handleMcpRequest } from "../src/mcp.js";

function parseArgs(argv) {
  const out = { stdio: false, consentAudit: "", aiReady: "", dns: "", sampleConsent: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--stdio") out.stdio = true;
    else if (a === "--sample-consent") out.sampleConsent = true;
    else if (a === "--consent-audit" && argv[i + 1]) out.consentAudit = argv[++i];
    else if (a === "--ai-ready" && argv[i + 1]) out.aiReady = argv[++i];
    else if (a === "--dns" && argv[i + 1]) out.dns = argv[++i];
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));

if (args.stdio) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const res = await handleMcpRequest({ body: req, headers: {}, baseUrl: "https://agentread.psyverse.fun" });
      process.stdout.write(`${JSON.stringify(res.body)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.sampleConsent) {
  console.log(JSON.stringify(getSampleConsentAudit(), null, 2));
} else if (args.consentAudit) {
  const out = await auditWebsiteConsent(args.consentAudit);
  console.log(JSON.stringify(out, null, 2));
} else if (args.dns) {
  const out = await probeDnsAndTls(args.dns);
  console.log(JSON.stringify(out, null, 2));
} else {
  const out = await checkAiReadiness(args.aiReady || "https://agentread.psyverse.fun");
  console.log(JSON.stringify(out, null, 2));
}
