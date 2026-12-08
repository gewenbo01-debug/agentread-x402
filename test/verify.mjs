import assert from "node:assert/strict";
import http from "node:http";
import { extractMetadata, htmlToMarkdown } from "../src/extractor.js";
import { auditSecurityHeaders, detectTechStack } from "../src/intel.js";
import { isPrivateIp, normalizeTargetUrl } from "../src/ssrf.js";
import { routeRequest } from "../src/router.js";

console.log("1) Unit test: SSRF guard blocks local & metadata IPs...");
assert.equal(isPrivateIp("127.0.0.1"), true);
assert.equal(isPrivateIp("169.254.169.254"), true);
assert.equal(isPrivateIp("10.0.0.5"), true);
assert.equal(isPrivateIp("192.168.1.1"), true);
assert.equal(isPrivateIp("8.8.8.8"), false);
assert.throws(() => normalizeTargetUrl("http://localhost:3000/secret"));
assert.throws(() => normalizeTargetUrl("http://169.254.169.254/latest/meta-data"));
assert.equal(normalizeTargetUrl("example.com/docs").toString(), "https://example.com/docs");

console.log("2) Unit test: HTML-to-Markdown, metadata & tech-stack detector...");
const sampleHtml = `<!doctype html>
<html lang="en">
<head>
  <title>Test &amp; Demo Page</title>
  <meta name="description" content="Sample description">
  <meta property="og:title" content="OG Demo">
  <script type="application/ld+json">{"@type":"SoftwareApplication","name":"AgentRead"}</script>
</head>
<body>
  <nav>Menu Skip Me</nav>
  <main>
    <h1>Hello World</h1>
    <p>Visit <a href="/pricing">Pricing</a> for <strong>fast</strong> access.</p>
    <pre><code class="language-js">console.log(42);</code></pre>
  </main>
  <script src="/_next/static/chunks/app.js"></script>
</body>
</html>`;

const meta = extractMetadata(sampleHtml, "https://example.com/blog");
assert.equal(meta.title, "Test & Demo Page");
assert.equal(meta.openGraph.title, "OG Demo");
assert.equal(meta.jsonLd.length, 1);

const md = htmlToMarkdown(sampleHtml, "https://example.com/blog");
assert.ok(md.markdown.includes("# Hello World"));
assert.ok(md.markdown.includes("[Pricing](https://example.com/pricing)"));
assert.ok(md.markdown.includes("**fast**"));
assert.ok(!md.markdown.includes("Menu Skip Me"));
assert.ok(md.markdown.includes("```js"));

const stack = detectTechStack({ "x-vercel-id": "hnd1::123" }, sampleHtml);
assert.ok(stack.some((s) => s.name === "Vercel"));
assert.ok(stack.some((s) => s.name === "Next.js"));

const sec = auditSecurityHeaders({
  "strict-transport-security": "max-age=63072000",
  "x-content-type-options": "nosniff",
});
assert.equal(sec.score, 45);
assert.equal(sec.grade, "C");

console.log("3) Integration test: Boot local HTTP server...");
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const base = `http://127.0.0.1:${port}`;

try {
  // Health & discovery endpoints
  const health = await fetch(`${base}/api/health`).then((r) => r.json());
  assert.equal(health.status, "ok");

  const catalog = await fetch(`${base}/.well-known/x402.json`).then((r) => r.json());
  assert.equal(catalog.x402Version, 2);
  assert.equal(catalog.resources.length, 4);

  const openapi = await fetch(`${base}/openapi.json`).then((r) => r.json());
  assert.equal(openapi.openapi, "3.1.0");

  const llms = await fetch(`${base}/llms.txt`).then((r) => r.text());
  assert.ok(llms.includes("AgentRead x402"));

  // Free live DNS probe
  const dnsRes = await fetch(`${base}/api/dns?domain=example.com`);
  assert.equal(dnsRes.status, 200);
  const dnsJson = await dnsRes.json();
  assert.equal(dnsJson.domain, "example.com");
  assert.ok(Array.isArray(dnsJson.records.a) && dnsJson.records.a.length > 0);
  console.log(`   -> Live DNS A records for example.com: ${dnsJson.records.a.join(", ")}`);

  // 402-first on paid endpoints (even without query params)
  const extract402 = await fetch(`${base}/api/extract`);
  assert.equal(extract402.status, 402);
  assert.ok(extract402.headers.get("payment-required"));
  const extractBody = await extract402.json();
  assert.equal(extractBody.accepts[0].amount, "5000");
  assert.equal(extractBody.extensions.bazaar.discoverable, true);

  const intel402 = await fetch(`${base}/api/site-intel?url=https://example.com`);
  assert.equal(intel402.status, 402);
  const intelBody = await intel402.json();
  assert.equal(intelBody.accepts[0].amount, "15000");

  // Fake payment header rejected by live PayAI facilitator
  const fakeSig = Buffer.from(JSON.stringify({ x402Version: 2, payload: { signature: "0xdeadbeef" } })).toString("base64");
  const rejectRes = await fetch(`${base}/api/extract?url=https://example.com`, {
    headers: { "PAYMENT-SIGNATURE": fakeSig },
  });
  assert.equal(rejectRes.status, 402);
  const rejectJson = await rejectRes.json();
  assert.ok(rejectJson.verificationFailedReason);
  console.log(`   -> Live PayAI facilitator rejected fake payment: ${rejectJson.verificationFailedReason}`);

  // MCP Streamable HTTP tools/list + free tool call + paid 402
  const mcpList = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }).then((r) => r.json());
  assert.equal(mcpList.result.tools.length, 4);

  const mcpPaid = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "extract_clean_markdown", arguments: { url: "https://example.com" } },
    }),
  });
  assert.equal(mcpPaid.status, 402);

  console.log("ALL TESTS PASSED!");
} finally {
  server.close();
}
