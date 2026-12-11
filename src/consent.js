/**
 * Website Tracking, Cookie Security, CMP Banner & Consent Compliance Auditor.
 * Deterministic SSRF-guarded inspection targeting GDPR / ePrivacy / CCPA / Consent Mode v2 risks.
 */

import crypto from "node:crypto";
import { normalizeTargetUrl, safeFetch } from "./ssrf.js";

const TRACKER_SIGNATURES = [
  { name: "Google Analytics 4 / GTM", category: "analytics", requiresConsent: true, pattern: /googletagmanager\.com|google-analytics\.com|gtag\(/i },
  { name: "Meta (Facebook) Pixel", category: "ads", requiresConsent: true, pattern: /connect\.facebook\.net|fbq\(/i },
  { name: "TikTok Pixel", category: "ads", requiresConsent: true, pattern: /analytics\.tiktok\.com|ttq\.load/i },
  { name: "LinkedIn Insight Tag", category: "ads", requiresConsent: true, pattern: /snap\.licdn\.com|_linkedin_partner_id/i },
  { name: "X / Twitter Pixel", category: "ads", requiresConsent: true, pattern: /static\.ads-twitter\.com|twq\(/i },
  { name: "Microsoft Clarity", category: "session_replay", requiresConsent: true, pattern: /clarity\.ms\/tag/i },
  { name: "Hotjar", category: "session_replay", requiresConsent: true, pattern: /static\.hotjar\.com|hj\(/i },
  { name: "Mixpanel", category: "analytics", requiresConsent: true, pattern: /cdn\.mxpnl\.com|mixpanel\.init/i },
  { name: "PostHog", category: "analytics", requiresConsent: true, pattern: /posthog\.com|i\.posthog\.com|posthog\.init/i },
  { name: "Segment", category: "cdp", requiresConsent: true, pattern: /cdn\.segment\.com|analytics\.load/i },
  { name: "Amplitude", category: "analytics", requiresConsent: true, pattern: /cdn\.amplitude\.com|amplitude\.init/i },
  { name: "HubSpot Tracking", category: "marketing", requiresConsent: true, pattern: /js\.hs-scripts\.com|js\.hs-analytics\.net/i },
  { name: "Intercom", category: "support_widget", requiresConsent: true, pattern: /widget\.intercom\.io/i },
  { name: "Google AdSense / DoubleClick", category: "ads", requiresConsent: true, pattern: /pagead2\.googlesyndication\.com|doubleclick\.net/i },
  { name: "Microsoft / Bing UET", category: "ads", requiresConsent: true, pattern: /bat\.bing\.com/i },
  { name: "Plausible Analytics", category: "privacy_friendly_analytics", requiresConsent: false, pattern: /plausible\.io\/js/i },
  { name: "Umami Analytics", category: "privacy_friendly_analytics", requiresConsent: false, pattern: /umami\.is|data-website-id/i },
  { name: "Fathom Analytics", category: "privacy_friendly_analytics", requiresConsent: false, pattern: /cdn\.usefathom\.com/i },
];

const CMP_SIGNATURES = [
  { name: "OneTrust", pattern: /onetrust|optanon|cookielaw\.org/i },
  { name: "Cookiebot", pattern: /cookiebot\.com|CookieConsent/i },
  { name: "CookieYes", pattern: /cookieyes\.com|cky-consent/i },
  { name: "Osano", pattern: /cmp\.osano\.com/i },
  { name: "Termly", pattern: /app\.termly\.io/i },
  { name: "TrustArc", pattern: /consent\.trustarc\.com/i },
  { name: "Iubenda", pattern: /cdn\.iubenda\.com/i },
  { name: "Usercentrics", pattern: /usercentrics\.eu/i },
  { name: "Didomi", pattern: /sdk\.privacy-center\.org|didomi/i },
  { name: "Complianz", pattern: /complianz-gdpr|cmplz-/i },
  { name: "Custom Cookie Banner", pattern: /cookie[-_ ]?(consent|banner|notice|preferences)|accept all cookies|reject all cookies/i },
];

const TRACKING_COOKIE_PREFIXES = [
  "_ga",
  "_gid",
  "_gat",
  "_gcl_",
  "_fbp",
  "_fbc",
  "_ttp",
  "_hj",
  "mp_",
  "ph_",
  "ajs_",
  "__hstc",
  "hubspotutk",
  "li_fat_id",
  "_uetsid",
  "intercom-",
  "_clck",
  "_clsk",
];

function parseSetCookieHeader(raw) {
  const parts = String(raw || "").split(";").map((s) => s.trim()).filter(Boolean);
  const first = parts[0] || "";
  const eqIdx = first.indexOf("=");
  const name = eqIdx > 0 ? first.slice(0, eqIdx).trim() : first;
  const attrs = parts.slice(1).map((p) => p.toLowerCase());
  const secure = attrs.includes("secure");
  const httpOnly = attrs.includes("httponly");
  const sameSiteAttr = attrs.find((a) => a.startsWith("samesite="));
  const sameSite = sameSiteAttr ? sameSiteAttr.split("=")[1] : null;
  const lowerName = name.toLowerCase();
  const isTrackingCookie = TRACKING_COOKIE_PREFIXES.some((p) => lowerName.startsWith(p));
  return { name, secure, httpOnly, sameSite, isTrackingCookie };
}

export function analyzeConsentFromResponse({
  requestedUrl,
  finalUrl,
  status = 200,
  headers = {},
  setCookies = [],
  bodyText = "",
}) {
  const html = String(bodyText || "");
  const effectiveUrl = finalUrl || requestedUrl;
  const isHttps = /^https:\/\//i.test(effectiveUrl);

  const normalizedCookies = [...setCookies];
  if (normalizedCookies.length === 0 && headers["set-cookie"]) {
    normalizedCookies.push(headers["set-cookie"]);
  }
  const cookies = normalizedCookies.map(parseSetCookieHeader);
  const trackingCookies = cookies.filter((c) => c.isTrackingCookie);
  const insecureCookies = cookies.filter((c) => !c.secure || !c.sameSite);

  const trackers = TRACKER_SIGNATURES.filter((sig) => sig.pattern.test(html)).map((sig) => ({
    name: sig.name,
    category: sig.category,
    requiresConsent: sig.requiresConsent,
  }));
  const consentRequiredTrackers = trackers.filter((t) => t.requiresConsent);

  const detectedCmps = CMP_SIGNATURES.filter((cmp) => cmp.pattern.test(html)).map((c) => c.name);
  const hasConsentBanner = detectedCmps.length > 0;

  const hasConsentModeV2 =
    /gtag\s*\(\s*['"]consent['"]\s*,\s*['"]default['"]/i.test(html) &&
    /(ad_storage|analytics_storage|ad_user_data|ad_personalization)/i.test(html);

  const hasPrivacyLink = /href=["'][^"']*privacy[^"']*["']|privacy policy/i.test(html);
  const hasCookiePolicyLink = /href=["'][^"']*cookie[^"']*["']|cookie policy/i.test(html);
  const hasCcpaOptOut = /do not sell|your privacy choices|ccpa opt[- ]?out/i.test(html);

  let score = 100;
  const findings = [];

  if (!isHttps) {
    score -= 20;
    findings.push({
      severity: "HIGH",
      code: "NO_HTTPS",
      detail: "Page resolved over insecure HTTP; tracking and session cookies are exposed in transit.",
      fix: "Enforce HTTPS with HSTS before loading any analytics or authentication cookies.",
    });
  }

  if (trackingCookies.length > 0) {
    const penalty = Math.min(35, 20 + (trackingCookies.length - 1) * 8);
    score -= penalty;
    findings.push({
      severity: "HIGH",
      code: "PRE_CONSENT_TRACKING_COOKIES",
      detail: `Server set ${trackingCookies.length} tracking cookie(s) (${trackingCookies.map((c) => c.name).join(", ")}) on initial unconsented GET.`,
      fix: "Defer advertising/analytics cookies until explicit opt-in consent is recorded.",
    });
  }

  if (consentRequiredTrackers.length > 0 && !hasConsentBanner) {
    score -= 30;
    findings.push({
      severity: "HIGH",
      code: "TRACKERS_WITHOUT_CMP",
      detail: `Detected ${consentRequiredTrackers.length} consent-gated tracker(s) (${consentRequiredTrackers.map((t) => t.name).join(", ")}) with no CMP/consent banner detected.`,
      fix: "Gate GTM, Meta Pixel, Clarity, and ad scripts behind a CMP (CookieYes, OneTrust, Cookiebot) or switch to cookieless analytics.",
    });
  }

  const hasGoogleTags = trackers.some((t) => /Google/i.test(t.name));
  if (hasGoogleTags && !hasConsentModeV2) {
    score -= 15;
    findings.push({
      severity: "MEDIUM",
      code: "MISSING_CONSENT_MODE_V2",
      detail: "Google tag / GTM detected without gtag('consent', 'default', ...) Google Consent Mode v2 initialization.",
      fix: "Initialize gtag('consent', 'default', { ad_storage: 'denied', analytics_storage: 'denied', ad_user_data: 'denied', ad_personalization: 'denied' }) before loading gtm.js.",
    });
  }

  if (!hasPrivacyLink) {
    score -= 15;
    findings.push({
      severity: "MEDIUM",
      code: "MISSING_PRIVACY_POLICY",
      detail: "No discoverable Privacy Policy link found in initial HTML.",
      fix: "Expose a footer link to /privacy covering data processors, cookies, and contact email.",
    });
  }

  if (insecureCookies.length > 0) {
    score -= 10;
    findings.push({
      severity: "LOW",
      code: "COOKIE_ATTR_WEAKNESS",
      detail: `${insecureCookies.length} cookie(s) missing Secure or SameSite attribute.`,
      fix: "Set Secure; SameSite=Lax (or Strict) on first-party cookies.",
    });
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";

  const reportCore = {
    requestedUrl,
    finalUrl: effectiveUrl,
    httpStatus: status,
    complianceScore: score,
    grade,
    summary: {
      totalTrackersDetected: trackers.length,
      consentRequiredTrackers: consentRequiredTrackers.length,
      cookiesSetOnInitialLoad: cookies.length,
      preConsentTrackingCookies: trackingCookies.length,
      hasConsentBanner,
      detectedCmps,
      hasConsentModeV2,
      hasPrivacyLink,
      hasCookiePolicyLink,
      hasCcpaOptOut,
    },
    trackers,
    cookies,
    findings,
  };

  const factsHash = crypto.createHash("sha256").update(JSON.stringify(reportCore)).digest("hex");

  return {
    ...reportCore,
    audit_receipt: {
      timestamp: new Date().toISOString(),
      facts_hash: `sha256:${factsHash}`,
      verifier: "AgentRead-x402/1.1",
    },
  };
}

export async function auditWebsiteConsent(rawUrl) {
  const parsed = normalizeTargetUrl(rawUrl);
  const fetched = await safeFetch(parsed.toString(), { timeoutMs: 8000, maxBytes: 800_000 });
  return analyzeConsentFromResponse({
    requestedUrl: rawUrl,
    finalUrl: fetched.finalUrl,
    status: fetched.status,
    headers: fetched.headers,
    setCookies: fetched.setCookies || [],
    bodyText: fetched.bodyText,
  });
}

export function getSampleConsentAudit() {
  return analyzeConsentFromResponse({
    requestedUrl: "https://example-saas.test/",
    finalUrl: "https://example-saas.test/",
    status: 200,
    setCookies: [
      "_ga=GA1.1.123456.1700000000; Path=/; Max-Age=63072000",
      "_fbp=fb.1.1700000000.987654321; Path=/; SameSite=Lax",
    ],
    bodyText: `<!doctype html><html><head>
      <script async src="https://www.googletagmanager.com/gtag/js?id=G-DEMO1234"></script>
      <script async src="https://connect.facebook.net/en_US/fbevents.js"></script>
      <script src="https://www.clarity.ms/tag/demo"></script>
    </head><body><main><h1>Sample SaaS</h1></main><footer><a href="/terms">Terms</a></footer></body></html>`,
  });
}
