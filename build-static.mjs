// Render only public, parameter-independent routes. Never crawl the live service.
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import assert from "node:assert/strict";

const host = "agentread.psyverse.fun";
const { rewrites } = JSON.parse(readFileSync("vercel.json", "utf8"));
globalThis.fetch = async () => { throw new Error("Static pages must render offline"); };
const { default: handler } = await import("./api/index.js");

async function render(url, type) {
  const headers = {};
  let body;
  const res = {
    statusCode: 200,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    writeHead(code, values) {
      this.statusCode = code;
      for (const [k, v] of Object.entries(values || {})) this.setHeader(k, v);
    },
    end(value) { body = value; },
  };
  await handler({ method: "GET", url, headers: { host, "x-forwarded-proto": "https" } }, res);
  assert.equal(res.statusCode, 200, url);
  assert.equal(headers["content-type"]?.split(";")[0], type, url);
  assert(!headers["set-cookie"] && !headers["payment-required"] && body?.length, url);
  if (type === "application/json") JSON.parse(body);
  if (type === "text/html") assert.match(body, /<html\b/i);
  return body;
}

const files = new Map();
for (const [name, type] of Object.entries({
  "robots.txt": "text/plain", "llms.txt": "text/plain",
  "sitemap.xml": "application/xml", "openapi.json": "application/json",
})) {
  const body = await render("/" + name, type);
  assert(body.includes(host), name + " missing production domain");
  files.set(name, body);
}
if (!rewrites.some(r => r.source === "/") && !existsSync("public/index.html")) {
  files.set("index.html", await render("/", "text/html"));
}
for (const { source, destination } of rewrites) {
  if (!destination.startsWith("/generated/")) continue;
  assert(/^\/(?:\.well-known\/(?:mcp\/)?[\w.-]+|(?:guides|tools|benchmarks)\/[\w-]+)$/.test(source));
  assert(/^\/generated\/[\w/-]+\.(?:json|html|txt)$/.test(destination));
  const type = destination.endsWith(".html") ? "text/html" :
    destination.endsWith(".txt") ? "text/plain" : "application/json";
  files.set(destination.slice(1), await render(source, type));
}

// Use a dedicated output directory. No source, credentials or paid downloads.
mkdirSync("dist", { recursive: true });
for (const name of ["icon.svg", "og.png", "logo-400.png", "index.html"]) {
  if (existsSync("public/" + name)) copyFileSync("public/" + name, "dist/" + name);
}
for (const [name, body] of files) {
  mkdirSync(dirname("dist/" + name), { recursive: true });
  writeFileSync("dist/" + name, body);
}
console.log(host, files.size, "public routes rendered");
