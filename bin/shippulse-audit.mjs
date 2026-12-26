#!/usr/bin/env node
/**
 * ShipPulse CLI Auditor (zero dependencies, Node 18+)
 * Usage:
 *   node bin/shippulse-audit.mjs https://example.com [--json] [--min-score 80]
 */

const args = process.argv.slice(2);
const targetArg = args.find((a) => !a.startsWith("--"));
const jsonOut = args.includes("--json");
const minScoreIdx = args.indexOf("--min-score");
const minScore = minScoreIdx !== -1 ? Number(args[minScoreIdx + 1]) : null;

if (!targetArg) {
  console.error("Usage: shippulse-audit <url> [--json] [--min-score <0-100>]");
  process.exit(2);
}

function normalizeUrl(raw) {
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  const u = new URL(withScheme);
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error("Only http:// and https:// URLs are supported.");
  }
  return u;
}

function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 55) return "D";
  return "F";
}

function matchTag(html, regex) {
  const m = html.match(regex);
  return m ? m[1].trim() : null;
}

async function fetchText(url, timeoutMs = 8000, maxBytes = 512 * 1024) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  const start = Date.now();
  try {
    const res = await fetch(url, {
      redirect: "follow",
      signal: ac.signal,
      headers: { "user-agent": "ShipPulseAuditCLI/1.0 (+https://shippulse-audit.tzyong990808.workers.dev)" },
    });
    const ttfbMs = Date.now() - start;
    const reader = res.body?.getReader();
    let total = 0;
    const chunks = [];
    if (reader) {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        chunks.push(value);
        if (total >= maxBytes) {
          await reader.cancel().catch(() => {});
          break;
        }
      }
    }
    const merged = new Uint8Array(chunks.reduce((acc, c) => acc + c.byteLength, 0));
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    const body = new TextDecoder("utf-8", { fatal: false }).decode(merged);
    return { ok: res.ok, status: res.status, headers: res.headers, ttfbMs, bytes: total, body, finalUrl: res.url };
  } finally {
    clearTimeout(timer);
  }
}

async function checkExists(url) {
  try {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 5000);
    const res = await fetch(url, { method: "GET", redirect: "follow", signal: ac.signal });
    clearTimeout(timer);
    const text = res.ok ? (await res.text()).slice(0, 4000) : "";
    return { exists: res.ok && text.trim().length > 0, status: res.status, length: text.length };
  } catch {
    return { exists: false, status: 0, length: 0 };
  }
}

async function runAudit(rawUrl) {
  const parsed = normalizeUrl(rawUrl);
  const page = await fetchText(parsed.toString());
  const origin = new URL(page.finalUrl).origin;
  const [robots, sitemap, llms] = await Promise.all([
    checkExists(`${origin}/robots.txt`),
    checkExists(`${origin}/sitemap.xml`),
    checkExists(`${origin}/llms.txt`),
  ]);

  const h = page.headers;
  const html = page.body || "";
  const title = matchTag(html, /<title[^>]*>([\s\S]*?)<\/title>/i);
  const description =
    matchTag(html, /<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i) ||
    matchTag(html, /<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["']/i);
  const canonical =
    matchTag(html, /<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']*)["']/i) ||
    matchTag(html, /<link[^>]+href=["']([^"']*)["'][^>]+rel=["']canonical["']/i);
  const ogTitle = matchTag(html, /<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']*)["']/i);
  const ogImage = matchTag(html, /<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']*)["']/i);
  const hasTwitter = /<meta[^>]+name=["']twitter:card["']/i.test(html);
  const hasJsonLd = /<script[^>]+type=["']application\/ld\+json["']/i.test(html);
  const hasViewport = /<meta[^>]+name=["']viewport["']/i.test(html);
  const headHtml = html.match(/<head[\s\S]*?<\/head>/i)?.[0] || "";
  const blockingScripts = (headHtml.match(/<script(?![^>]*\b(async|defer|type=["']application\/ld\+json["']|type=["']module["'])\b)[^>]*\bsrc=/gi) || []).length;

  const checks = [
    { id: "https", category: "Security", label: "HTTPS active", pass: page.finalUrl.startsWith("https://"), weight: 10 },
    { id: "hsts", category: "Security", label: "Strict-Transport-Security", pass: Boolean(h.get("strict-transport-security")), weight: 8 },
    { id: "csp", category: "Security", label: "Content-Security-Policy", pass: Boolean(h.get("content-security-policy")), weight: 8 },
    { id: "xcto", category: "Security", label: "X-Content-Type-Options: nosniff", pass: (h.get("x-content-type-options") || "").toLowerCase().includes("nosniff"), weight: 5 },
    { id: "xfo", category: "Security", label: "Frame protection (XFO or CSP frame-ancestors)", pass: Boolean(h.get("x-frame-options")) || /frame-ancestors/i.test(h.get("content-security-policy") || ""), weight: 5 },
    { id: "ref", category: "Security", label: "Referrer-Policy", pass: Boolean(h.get("referrer-policy")), weight: 4 },
    { id: "ttfb", category: "Speed", label: `TTFB under 600ms (${page.ttfbMs}ms)`, pass: page.ttfbMs <= 600, weight: 10 },
    { id: "blocking", category: "Speed", label: `No render-blocking <head> scripts (${blockingScripts})`, pass: blockingScripts === 0, weight: 6 },
    { id: "size", category: "Speed", label: `HTML size under 150KB (${Math.round(page.bytes / 1024)}KB)`, pass: page.bytes <= 150 * 1024, weight: 4 },
    { id: "title", category: "SEO", label: "Title tag (10–65 chars)", pass: Boolean(title && title.length >= 10 && title.length <= 65), weight: 8 },
    { id: "desc", category: "SEO", label: "Meta description (50–165 chars)", pass: Boolean(description && description.length >= 50 && description.length <= 165), weight: 7 },
    { id: "canonical", category: "SEO", label: "Canonical link tag", pass: Boolean(canonical), weight: 4 },
    { id: "viewport", category: "SEO", label: "Mobile viewport meta tag", pass: hasViewport, weight: 4 },
    { id: "og", category: "SEO", label: "Open Graph title & image", pass: Boolean(ogTitle && ogImage), weight: 4 },
    { id: "twitter", category: "SEO", label: "Twitter Card meta tag", pass: hasTwitter, weight: 2 },
    { id: "jsonld", category: "SEO", label: "JSON-LD structured data", pass: hasJsonLd, weight: 3 },
    { id: "robots", category: "AI Search", label: "robots.txt present", pass: robots.exists, weight: 2 },
    { id: "sitemap", category: "AI Search", label: "sitemap.xml present", pass: sitemap.exists, weight: 3 },
    { id: "llms", category: "AI Search", label: "llms.txt present", pass: llms.exists, weight: 3 },
  ];

  const maxWeight = checks.reduce((s, c) => s + c.weight, 0);
  const earned = checks.reduce((s, c) => s + (c.pass ? c.weight : 0), 0);
  const score = Math.round((earned / maxWeight) * 100);

  return {
    url: page.finalUrl,
    status: page.status,
    score,
    grade: gradeFromScore(score),
    metrics: { ttfbMs: page.ttfbMs, htmlBytes: page.bytes, blockingScripts },
    checks,
  };
}

runAudit(targetArg)
  .then((report) => {
    if (jsonOut) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`\nShipPulse Audit: ${report.url}`);
      console.log(`Score: ${report.score}/100 (Grade ${report.grade}) | HTTP ${report.status} | TTFB ${report.metrics.ttfbMs}ms | ${Math.round(report.metrics.htmlBytes / 1024)}KB HTML\n`);
      for (const c of report.checks) {
        console.log(`${c.pass ? "[PASS]" : "[FAIL]"} [${c.category}] ${c.label}`);
      }
      console.log("");
    }
    if (minScore !== null && !Number.isNaN(minScore) && report.score < minScore) {
      process.exit(1);
    }
  })
  .catch((err) => {
    console.error("Audit failed:", err.message);
    process.exit(1);
  });
