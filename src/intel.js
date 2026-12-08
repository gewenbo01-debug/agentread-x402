/**
 * DNS, TLS certificate, AI-readiness (llms.txt / x402 / robots), security headers,
 * and web tech-stack intelligence analyzer.
 */

import crypto from "node:crypto";
import dns from "node:dns/promises";
import tls from "node:tls";
import { extractMetadata } from "./extractor.js";
import { assertPublicHostname, normalizeDomain, normalizeTargetUrl, safeFetch } from "./ssrf.js";

function inspectTlsCert(hostname, port = 443, timeoutMs = 5000) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, port, servername: hostname, rejectUnauthorized: false },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          const protocol = socket.getProtocol();
          socket.end();
          if (!cert || !cert.subject) {
            return resolve({ available: false, authorized });
          }
          const validToMs = cert.valid_to ? Date.parse(cert.valid_to) : null;
          const daysRemaining = validToMs
            ? Math.floor((validToMs - Date.now()) / (1000 * 60 * 60 * 24))
            : null;
          resolve({
            available: true,
            authorized,
            protocol,
            subjectCN: cert.subject?.CN || null,
            issuerO: cert.issuer?.O || cert.issuer?.CN || null,
            validFrom: cert.valid_from || null,
            validTo: cert.valid_to || null,
            daysRemaining,
            sanCount: cert.subjectaltname ? cert.subjectaltname.split(",").length : 0,
          });
        } catch (err) {
          socket.destroy();
          resolve({ available: false, error: err.message });
        }
      }
    );
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      resolve({ available: false, error: "tls_timeout" });
    });
    socket.on("error", (err) => {
      resolve({ available: false, error: err.message });
    });
  });
}

async function safeResolve(fn) {
  try {
    return await fn();
  } catch {
    return [];
  }
}

export async function probeDnsAndTls(rawDomain) {
  const domain = normalizeDomain(rawDomain);
  await assertPublicHostname(domain);

  const [a, aaaa, mx, txtRaw, ns, tlsInfo] = await Promise.all([
    safeResolve(() => dns.resolve4(domain)),
    safeResolve(() => dns.resolve6(domain)),
    safeResolve(() => dns.resolveMx(domain)),
    safeResolve(() => dns.resolveTxt(domain)),
    safeResolve(() => dns.resolveNs(domain)),
    inspectTlsCert(domain),
  ]);

  const txtRecords = txtRaw.map((chunks) => chunks.join(""));
  const spfRecord = txtRecords.find((t) => t.toLowerCase().startsWith("v=spf1")) || null;
  const dmarcRaw = await safeResolve(() => dns.resolveTxt(`_dmarc.${domain}`));
  const dmarcRecords = dmarcRaw.map((chunks) => chunks.join(""));
  const dmarcRecord = dmarcRecords.find((t) => t.toLowerCase().startsWith("v=dmarc1")) || null;

  return {
    domain,
    timestamp: new Date().toISOString(),
    records: {
      a,
      aaaa,
      mx: mx.sort((x, y) => x.priority - y.priority),
      ns,
      txtCount: txtRecords.length,
      txtSample: txtRecords.slice(0, 10),
    },
    emailAuth: {
      hasMx: mx.length > 0,
      hasSpf: Boolean(spfRecord),
      spf: spfRecord,
      hasDmarc: Boolean(dmarcRecord),
      dmarc: dmarcRecord,
    },
    tls: tlsInfo,
  };
}

async function probeOptionalPath(origin, path) {
  try {
    const res = await safeFetch(`${origin}${path}`, { timeoutMs: 4500, maxBytes: 120_000 });
    const ct = (res.headers["content-type"] || "").toLowerCase();
    const ok = res.status >= 200 && res.status < 300;
    return {
      url: `${origin}${path}`,
      status: res.status,
      present: ok,
      contentType: ct,
      bytes: res.byteLength,
      preview: ok ? res.bodyText.slice(0, 300) : null,
    };
  } catch (err) {
    return { url: `${origin}${path}`, status: null, present: false, error: err.message };
  }
}

export async function checkAiReadiness(rawUrl) {
  const parsed = normalizeTargetUrl(rawUrl);
  const origin = parsed.origin;

  const [home, llmsTxt, robotsTxt, sitemapXml, x402WellKnown] = await Promise.all([
    safeFetch(parsed.toString(), { timeoutMs: 6000, maxBytes: 400_000 }).catch((e) => ({
      status: null,
      error: e.message,
      headers: {},
      bodyText: "",
      finalUrl: parsed.toString(),
    })),
    probeOptionalPath(origin, "/llms.txt"),
    probeOptionalPath(origin, "/robots.txt"),
    probeOptionalPath(origin, "/sitemap.xml"),
    probeOptionalPath(origin, "/.well-known/x402.json"),
  ]);

  const meta = home.bodyText ? extractMetadata(home.bodyText, home.finalUrl || origin) : {};
  const robotsBody = (robotsTxt.preview || "").toLowerCase();
  const blocksMajorAiBots =
    /user-agent:\s*(gptbot|claudebot|anthropic-ai|perplexitybot|ccbot)[\s\S]{0,120}disallow:\s*\//i.test(
      robotsBody
    );

  let score = 0;
  if (home.status && home.status < 400) score += 20;
  if (llmsTxt.present && llmsTxt.bytes > 20) score += 25;
  if (robotsTxt.present) score += 10;
  if (!blocksMajorAiBots) score += 10;
  if (sitemapXml.present) score += 10;
  if (meta.title && meta.description) score += 10;
  if ((meta.jsonLd || []).length > 0) score += 10;
  if (x402WellKnown.present) score += 5;

  return {
    origin,
    checkedUrl: home.finalUrl || parsed.toString(),
    aiReadinessScore: Math.min(100, score),
    signals: {
      homepageReachable: Boolean(home.status && home.status < 400),
      llmsTxt: { present: llmsTxt.present, status: llmsTxt.status, bytes: llmsTxt.bytes || 0 },
      robotsTxt: { present: robotsTxt.present, blocksMajorAiBots },
      sitemapXml: { present: sitemapXml.present, status: sitemapXml.status },
      x402PaymentCatalog: { present: x402WellKnown.present, status: x402WellKnown.status },
      structuredData: {
        hasTitleAndDescription: Boolean(meta.title && meta.description),
        hasOpenGraph: Object.keys(meta.openGraph || {}).length > 0,
        jsonLdBlocks: (meta.jsonLd || []).length,
      },
    },
    recommendations: [
      !llmsTxt.present ? "Add /llms.txt to give AI agents a concise index of docs & endpoints." : null,
      !sitemapXml.present ? "Expose /sitemap.xml for deterministic crawl discovery." : null,
      (meta.jsonLd || []).length === 0 ? "Add JSON-LD schema markup for machine-readable entity context." : null,
      !x402WellKnown.present ? "Consider adding /.well-known/x402.json if monetizing APIs for AI agents." : null,
    ].filter(Boolean),
    timestamp: new Date().toISOString(),
  };
}

export function detectTechStack(headers, html) {
  const h = {};
  for (const [k, v] of Object.entries(headers || {})) {
    h[k.toLowerCase()] = String(v);
  }
  const body = html || "";
  const detected = [];
  const add = (name, category, evidence) => {
    if (!detected.some((x) => x.name === name)) detected.push({ name, category, evidence });
  };

  if (h["x-vercel-id"] || /vercel/i.test(h["server"] || "")) add("Vercel", "Hosting / Edge", "x-vercel-id / server");
  if (h["cf-ray"] || /cloudflare/i.test(h["server"] || "")) add("Cloudflare", "CDN / WAF", "cf-ray / server");
  if (h["x-amz-cf-id"] || /cloudfront/i.test(h["via"] || "")) add("AWS CloudFront", "CDN", "x-amz-cf-id");
  if (/nginx/i.test(h["server"] || "")) add("Nginx", "Web Server", "server header");
  if (/next\.js/i.test(h["x-powered-by"] || "") || /\/_next\/static\//i.test(body)) add("Next.js", "Framework", "_next/static or x-powered-by");
  if (/__nuxt|\/_nuxt\//i.test(body)) add("Nuxt", "Framework", "_nuxt assets");
  if (/astro-island|\/_astro\//i.test(body)) add("Astro", "Framework", "_astro assets");
  if (/wp-content|wp-includes/i.test(body)) add("WordPress", "CMS", "wp-content");
  if (/cdn\.shopify\.com|shopify/i.test(body)) add("Shopify", "E-Commerce", "cdn.shopify.com");
  if (/js\.stripe\.com/i.test(body)) add("Stripe", "Payments", "js.stripe.com");
  if (/tailwindcss|tw-/i.test(body)) add("Tailwind CSS", "Styling", "CSS utility markers");
  if (/googletagmanager\.com|gtag\(/i.test(body)) add("Google Analytics / GTM", "Analytics", "googletagmanager");
  if (/plausible\.io/i.test(body)) add("Plausible Analytics", "Analytics", "plausible.io");
  if (/x402|PAYMENT-REQUIRED/i.test(body)) add("x402 Protocol", "Agent Payments", "x402 markers");

  return detected;
}

export function auditSecurityHeaders(headers) {
  const h = {};
  for (const [k, v] of Object.entries(headers || {})) {
    h[k.toLowerCase()] = String(v);
  }
  const checks = [
    { header: "strict-transport-security", label: "HSTS", weight: 25 },
    { header: "content-security-policy", label: "CSP", weight: 25 },
    { header: "x-content-type-options", label: "X-Content-Type-Options", weight: 20 },
    { header: "x-frame-options", label: "X-Frame-Options", weight: 15 },
    { header: "referrer-policy", label: "Referrer-Policy", weight: 15 },
  ];
  let score = 0;
  const details = {};
  for (const c of checks) {
    const present = Boolean(h[c.header]);
    if (present) score += c.weight;
    details[c.label] = present ? h[c.header].slice(0, 140) : null;
  }
  const grade = score >= 85 ? "A" : score >= 65 ? "B" : score >= 40 ? "C" : "D";
  return { score, grade, headers: details };
}

export async function auditSiteIntel(rawUrl) {
  const parsed = normalizeTargetUrl(rawUrl);
  const [fetched, dnsTls, aiReady] = await Promise.all([
    safeFetch(parsed.toString(), { timeoutMs: 8000, maxBytes: 800_000 }),
    probeDnsAndTls(parsed.hostname),
    checkAiReadiness(parsed.toString()),
  ]);

  const metadata = extractMetadata(fetched.bodyText, fetched.finalUrl);
  const securityHeaders = auditSecurityHeaders(fetched.headers);
  const techStack = detectTechStack(fetched.headers, fetched.bodyText);

  const report = {
    requestedUrl: rawUrl,
    finalUrl: fetched.finalUrl,
    httpStatus: fetched.status,
    title: metadata.title || null,
    description: metadata.description || null,
    securityHeaders,
    techStack,
    dnsAndTls: dnsTls,
    aiReadiness: aiReady,
  };

  const factsHash = crypto
    .createHash("sha256")
    .update(JSON.stringify(report))
    .digest("hex");

  return {
    ...report,
    audit_receipt: {
      timestamp: new Date().toISOString(),
      facts_hash: `sha256:${factsHash}`,
      verifier: "AgentRead-x402/1.0",
    },
  };
}
