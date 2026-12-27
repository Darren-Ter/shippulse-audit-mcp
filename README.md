# ShipPulse Audit — Remote MCP Server & CLI

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-darren-ter-shippulse-audit-mcp-f93714a2/badge.svg)](https://www.tensorblock.co/mcp/servers/github-darren-ter-shippulse-audit-mcp-f93714a2)

Audit any public website's **edge speed (TTFB), security headers (`HSTS`, `CSP`, `XFO`, `Referrer-Policy`, `Permissions-Policy`), technical SEO, and AI-search readiness (`robots.txt`, `sitemap.xml`, `llms.txt`)** in 3 seconds — from your AI coding assistant, browser, or CI pipeline.

- **Web Auditor (free, zero signup):** https://shippulse-audit.tzyong990808.workers.dev
- **Remote MCP Endpoint (free, no auth):** `https://shippulse-audit.tzyong990808.workers.dev/mcp`

## Remote MCP Quick Setup

Add the Streamable HTTP endpoint to any MCP-compatible client (Claude Desktop/Code, Cursor, Windsurf, VS Code MCP, etc.):

```json
{
  "mcpServers": {
    "shippulse-audit": {
      "url": "https://shippulse-audit.tzyong990808.workers.dev/mcp"
    }
  }
}
```

### Exposed Tools
1. **`audit_website`** (`{ url: string }`) — Runs 20 live checks from the Cloudflare edge and returns a 0–100 score, A–F grade, pass/fail breakdown, concrete copy-paste fixes, and a shareable report permalink.
2. **`generate_llms_txt`** (`{ url: string }`) — Inspects a public site and returns a starter `/llms.txt` Markdown file plus recommended security headers.

Built with strict SSRF protection (blocks loopback, private, link-local, and cloud-metadata IP ranges; 6s timeout; 512KB cap) and per-IP rate limiting.

## Zero-Dependency CLI Auditor (Node.js 18+)

```bash
# Audit any URL
node bin/shippulse-audit.mjs https://example.com

# CI quality gate (exits 1 if score < 80)
node bin/shippulse-audit.mjs https://example.com --min-score 80

# JSON output
node bin/shippulse-audit.mjs https://example.com --json
```

## Optional Pro Kit & Same-Day Fix Sprints

Need drop-in Cloudflare Worker hardening middleware, dynamic `/llms.txt` + `/sitemap.xml` handlers, edge rate-limiting, a Web Crypto Stripe webhook verifier, or hands-on implementation?

- **Edge & AI-Search Pro Kit ($29, MIT):** https://shippulse-audit.tzyong990808.workers.dev/pro
- **Express Fix Pack ($49, 4h) & Sprints ($199 / $399):** https://shippulse-audit.tzyong990808.workers.dev/#pricing

## License

MIT — © 2026 ShipPulse Studio (`dispose@techpolyai.com`)
