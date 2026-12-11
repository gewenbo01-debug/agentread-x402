/**
 * Strict URL validation and SSRF protection blocking private, loopback, link-local,
 * and cloud metadata IP ranges before making outbound HTTP/TLS requests.
 */

import dns from "node:dns/promises";
import net from "node:net";

function isPrivateIPv4(ip, { allowBenchProxy = false } = {}) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && parts[2] === 0) return true;
  if (a === 192 && b === 168) return true;
  if (!allowBenchProxy && a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true; // multicast / reserved
  return false;
}

function isPrivateIPv6(ip, opts = {}) {
  const lower = ip.toLowerCase();
  if (lower === "::" || lower === "::1") return true;
  if (lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")) return true;
  if (lower.startsWith("::ffff:")) {
    const mapped = lower.slice(7);
    if (net.isIPv4(mapped)) return isPrivateIPv4(mapped, opts);
  }
  return false;
}

export function isPrivateIp(ip, opts = {}) {
  const kind = net.isIP(ip);
  if (kind === 4) return isPrivateIPv4(ip, opts);
  if (kind === 6) return isPrivateIPv6(ip, opts);
  return true;
}

export function normalizeTargetUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    throw new Error("Missing `url` parameter.");
  }
  let candidate = rawUrl.trim();
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error("Invalid URL format.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http:// and https:// URLs are allowed.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("URLs with embedded credentials are not allowed.");
  }
  const host = parsed.hostname.toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    throw new Error("Private or local hostnames are blocked.");
  }
  if (net.isIP(host) && isPrivateIp(host)) {
    throw new Error("Private or reserved IP addresses are blocked.");
  }
  return parsed;
}

export function normalizeDomain(rawDomain) {
  if (!rawDomain || typeof rawDomain !== "string") {
    throw new Error("Missing `domain` parameter.");
  }
  let d = rawDomain.trim().toLowerCase();
  if (d.includes("://")) {
    d = new URL(d).hostname.toLowerCase();
  }
  d = d.replace(/\.+$/, "");
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d)) {
    throw new Error("Invalid domain name.");
  }
  if (d === "localhost" || d.endsWith(".local") || d.endsWith(".internal")) {
    throw new Error("Private or local domains are blocked.");
  }
  return d;
}

export async function assertPublicHostname(hostname) {
  if (net.isIP(hostname)) {
    if (isPrivateIp(hostname)) throw new Error("Target resolves to a private IP.");
    return [hostname];
  }
  const records = await dns.lookup(hostname, { all: true });
  if (!records || records.length === 0) {
    throw new Error(`DNS lookup returned no addresses for ${hostname}.`);
  }
  for (const rec of records) {
    if (isPrivateIp(rec.address, { allowBenchProxy: true })) {
      throw new Error(`Target hostname resolves to a blocked private IP (${rec.address}).`);
    }
  }
  return records.map((r) => r.address);
}

export async function safeFetch(targetUrl, { timeoutMs = 8000, maxBytes = 1_500_000, headers = {} } = {}) {
  const parsed = typeof targetUrl === "string" ? normalizeTargetUrl(targetUrl) : targetUrl;
  await assertPublicHostname(parsed.hostname);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    let currentUrl = parsed.toString();
    let redirects = 0;
    while (redirects <= 4) {
      const res = await fetch(currentUrl, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": "AgentRead-x402/1.1 (+https://agentread.psyverse.fun; compatible)",
          Accept: "text/html,application/xhtml+xml,text/plain,application/json;q=0.9,*/*;q=0.5",
          ...headers,
        },
      });

      if (res.status >= 300 && res.status < 400 && res.headers.get("location")) {
        const nextUrl = normalizeTargetUrl(new URL(res.headers.get("location"), currentUrl).toString());
        await assertPublicHostname(nextUrl.hostname);
        currentUrl = nextUrl.toString();
        redirects += 1;
        continue;
      }

      const buf = await readLimitedBytes(res, maxBytes);
      const setCookies =
        typeof res.headers.getSetCookie === "function"
          ? res.headers.getSetCookie()
          : res.headers.get("set-cookie")
            ? [res.headers.get("set-cookie")]
            : [];
      return {
        status: res.status,
        finalUrl: currentUrl,
        headers: Object.fromEntries(res.headers.entries()),
        setCookies,
        bodyText: buf.toString("utf8"),
        byteLength: buf.length,
      };
    }
    throw new Error("Too many redirects.");
  } finally {
    clearTimeout(timer);
  }
}

async function readLimitedBytes(res, maxBytes) {
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      chunks.push(value.subarray(0, maxBytes - (total - value.byteLength)));
      await reader.cancel().catch(() => {});
      break;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}
