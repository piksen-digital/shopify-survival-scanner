import { Hono } from "hono";

type Env = {
  DB: D1Database;
};

interface Finding {
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "INFO";
  deadline: string;
  title: string;
  detail: string;
  evidence: string[];
}

interface AuditResult {
  id: string;
  domain: string;
  riskScore: number;
  riskLevel: "CRITICAL" | "HIGH" | "LOW";
  gadgetDomains: string[];
  scriptTags: string[];
  appExtensions: string[];
  webPixels: string[];
  findings: Finding[];
  createdAt: string;
}

const app = new Hono<{ Bindings: Env }>();

function normalizeDomain(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "");
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(cleaned)) {
    throw new Error("Invalid domain name.");
  }
  return cleaned;
}

function unescapeShopifyUrl(u: string): string {
  return u
    .replace(/\\u0026/g, "&")
    .replace(/\\\//g, "/")
    .replace(/&amp;/g, "&");
}

function extractHost(rawUrl: string): string {
  try {
    const normalized = rawUrl.startsWith("//") ? `https:${rawUrl}` : rawUrl;
    return new URL(normalized).hostname.toLowerCase();
  } catch {
    return rawUrl;
  }
}

async function scanShopifyStorefront(domain: string): Promise<AuditResult> {
  const targetUrl = `https://${domain}/`;
  const res = await fetch(targetUrl, {
    headers: {
      "User-Agent":
        "Mozilla/5.0 (compatible; Shopify2027SurvivalAudit/1.0)",
      Accept: "text/html,application/xhtml+xml",
    },
    redirect: "follow",
  });

  if (!res.ok) {
    throw new Error(`Storefront returned HTTP ${res.status}`);
  }

  const html = await res.text();
  const isShopify =
    html.includes("Shopify.shop") ||
    html.includes("cdn.shopify.com") ||
    html.includes("myshopify.com");

  if (!isShopify) {
    throw new Error("Target site does not appear to be a Shopify storefront.");
  }

  // 1. Detect Gadget.dev (*.gadget.app) dependencies anywhere in storefront HTML
  const gadgetMatches = Array.from(
    new Set(
      (html.match(/https?:\/\/[a-z0-9-]+\.gadget\.app[^\s"'<>\\]*/gi) ?? []).map(
        (u) => extractHost(unescapeShopifyUrl(u))
      )
    )
  );

  // 2. Parse Shopify's asyncLoad array (legacy ScriptTag injection surface)
  const asyncLoadUrls: string[] = [];
  const asyncLoadBlockMatch = html.match(
    /function\s+asyncLoad\(\)\s*\{[\s\S]*?var\s+urls\s*=\s*\[([^\]]*)\]/
  );
  if (asyncLoadBlockMatch?.[1]) {
    const rawItems = asyncLoadBlockMatch[1].match(/"([^"]+)"|'([^']+)'/g) ?? [];
    for (const item of rawItems) {
      const clean = unescapeShopifyUrl(item.slice(1, -1));
      if (clean && !clean.startsWith("//cdn.shopify.com/shopifycloud")) {
        asyncLoadUrls.push(clean);
      }
    }
  }

  // 3. Detect Theme App Extensions (modern replacement surface)
  const appExtensions = Array.from(
    new Set(
      (
        html.match(
          /https?:\/\/cdn\.shopify\.com\/extensions\/[a-z0-9-]+\/([a-z0-9_-]+)/gi
        ) ?? []
      ).map((u) => {
        const parts = u.split("/extensions/")[1]?.split("/") ?? [];
        return parts[1] ? `${parts[1]} (${parts[0].slice(0, 8)})` : u;
      })
    )
  );

  // 4. Detect Web Pixels (Shopify Customer Events)
  const webPixels = Array.from(
    new Set(
      (html.match(/"type":"app"[^}]*"appLabel":"([^"]+)"/g) ?? []).map((m) => {
        const label = m.match(/"appLabel":"([^"]+)"/);
        return label?.[1] ?? m;
      })
    )
  );

  // 5. Detect legacy checkout.liquid / Shopify Scripts references if exposed in HTML/JS
  const legacyLiquidHits = [
    ...(html.includes("checkout.liquid") ? ["checkout.liquid reference"] : []),
    ...(html.includes("Shopify.Checkout.OrderStatus")
      ? ["Legacy OrderStatus script"]
      : []),
  ];

  // Build Risk Findings
  const findings: Finding[] = [];
  let riskScore = 0;

  if (gadgetMatches.length > 0) {
    riskScore += 55;
    findings.push({
      severity: "CRITICAL",
      deadline: "Support ends Dec 31, 2026 | Platform shutdown Mar 31, 2027",
      title: "Active Gadget.dev (*.gadget.app) Storefront Dependency Detected",
      detail:
        "This storefront loads assets or endpoints hosted on Gadget.dev. Gadget support ends Dec 31, 2026 and all apps shut down permanently on March 31, 2027. Must migrate to React Router v7 + Cloudflare Workers/own hosting with expiring offline tokens.",
      evidence: gadgetMatches,
    });
  }

  if (asyncLoadUrls.length > 0) {
    riskScore += Math.min(40, 15 + asyncLoadUrls.length * 5);
    findings.push({
      severity: "HIGH",
      deadline: "March 1, 2027 (Hard Cutoff)",
      title: `${asyncLoadUrls.length} Legacy ScriptTag(s) Will Stop Running`,
      detail:
        "Shopify stops loading ScriptTags via asyncLoad on March 1, 2027. Any pixel, widget, popup, or app logic injected here will silently disappear unless migrated to Theme App Extensions or Web Pixels.",
      evidence: asyncLoadUrls.map((u) => `${extractHost(u)} — ${u.slice(0, 90)}`),
    });
  }

  if (legacyLiquidHits.length > 0) {
    riskScore += 20;
    findings.push({
      severity: "HIGH",
      deadline: "Active / Legacy Deprecation",
      title: "Legacy Checkout / Thank-You Script Pattern Found",
      detail:
        "Detected legacy checkout/order status scripting patterns that require migration to Checkout UI Extensions / Customer Events Web Pixels.",
      evidence: legacyLiquidHits,
    });
  }

  findings.push({
    severity: "INFO",
    deadline: "Jan 1, 2027 (Public Apps) / Jan 15 (Admin Warnings) / Apr 1 (403 Cutoff)",
    title: "Backend & Admin App Audit Required (Cannot Be Scanned Externally)",
    detail:
      "External HTML scanning cannot inspect private backend apps for Jan 1, 2027 expiring offline tokens, Nov 2026 IP allowlist compliance, or internal custom apps hosted on Gadget.dev. Run the authenticated Dev/Admin check to clear hidden API breakages.",
    evidence: [
      `Modern Theme App Extensions detected: ${appExtensions.length}`,
      `Web Pixels detected: ${webPixels.length}`,
    ],
  });

  const cappedScore = Math.min(100, riskScore);
  const riskLevel =
    cappedScore >= 50 ? "CRITICAL" : cappedScore >= 15 ? "HIGH" : "LOW";

  return {
    id: crypto.randomUUID().slice(0, 8),
    domain,
    riskScore: cappedScore,
    riskLevel,
    gadgetDomains: gadgetMatches,
    scriptTags: asyncLoadUrls,
    appExtensions,
    webPixels,
    findings,
    createdAt: new Date().toISOString(),
  };
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderPage(title: string, bodyHtml: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <style>
    body{font-family:system-ui,-apple-system,sans-serif;background:#0b1020;color:#e8ecf3;margin:0;padding:32px 16px;line-height:1.5}
    .wrap{max-width:860px;margin:0 auto}
    .card{background:#131a2e;border:1px solid #26314f;border-radius:12px;padding:24px;margin-bottom:20px}
    h1,h2,h3{margin-top:0;color:#fff}
    input{width:100%;max-width:460px;padding:12px 14px;border-radius:8px;border:1px solid #35446b;background:#0b1020;color:#fff;font-size:16px}
    button{padding:12px 20px;border-radius:8px;border:none;background:#10b981;color:#052e16;font-weight:700;font-size:16px;cursor:pointer}
    button:hover{background:#34d399}
    .badge{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700}
    .CRITICAL{background:#7f1d1d;color:#fecaca}
    .HIGH{background:#78350f;color:#fde68a}
    .LOW,.INFO{background:#1e3a8a;color:#bfdbfe}
    ul{padding-left:18px}
    code{background:#0b1020;padding:2px 6px;border-radius:4px;font-size:13px;word-break:break-all}
    .cta{background:linear-gradient(135deg,#064e3b,#0f172a);border:1px solid #10b981}
  </style>
</head>
<body><div class="wrap">${bodyHtml}</div></body></html>`;
}

app.get("/", (c) => {
  return c.html(
    renderPage(
      "2027 Shopify Store Survival Scanner",
      `
      <div class="card">
        <h1>2027 Shopify Store Survival Scanner</h1>
        <p>Detects storefront <code>*.gadget.app</code> dependencies (shutting down <strong>Mar 31, 2027</strong>) and legacy <code>ScriptTags</code> (breaking <strong>Mar 1, 2027</strong>) in 5 seconds.</p>
        <form method="POST" action="/scan" style="display:flex;gap:12px;flex-wrap:wrap;margin-top:16px">
          <input name="domain" placeholder="brand.com or store.myshopify.com" required />
          <button type="submit">Run Survival Scan</button>
        </form>
      </div>
      `
    )
  );
});

app.post("/scan", async (c) => {
  try {
    const form = await c.req.formData();
    const domain = normalizeDomain(String(form.get("domain") ?? ""));
    const result = await scanShopifyStorefront(domain);

    await c.env.DB.prepare(
      `INSERT INTO audits (id, domain, risk_score, risk_level, gadget_domains_json, script_tags_json, app_extensions_json, web_pixels_json, findings_json, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`
    )
      .bind(
        result.id,
        result.domain,
        result.riskScore,
        result.riskLevel,
        JSON.stringify(result.gadgetDomains),
        JSON.stringify(result.scriptTags),
        JSON.stringify(result.appExtensions),
        JSON.stringify(result.webPixels),
        JSON.stringify(result.findings),
        result.createdAt
      )
      .run();

    return c.redirect(`/report/${result.id}`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Scan failed.";
    return c.html(
      renderPage(
        "Scan Error",
        `<div class="card"><h2>Could not scan storefront</h2><p>${escapeHtml(msg)}</p><a href="/" style="color:#34d399">Back</a></div>`
      ),
      400
    );
  }
});

app.get("/report/:id", async (c) => {
  const id = c.req.param("id");
  const row = await c.env.DB.prepare("SELECT * FROM audits WHERE id = ?1")
    .bind(id)
    .first<Record<string, unknown>>();

  if (!row) {
    return c.html(
      renderPage("Not Found", `<div class="card"><h2>Report not found</h2></div>`),
      404
    );
  }

  const findings = JSON.parse(String(row.findings_json)) as Finding[];
  const findingsHtml = findings
    .map(
      (f) => `
      <div class="card">
        <span class="badge ${f.severity}">${f.severity}</span>
        <span style="margin-left:8px;font-size:13px;color:#94a3b8">${escapeHtml(f.deadline)}</span>
        <h3 style="margin-top:10px">${escapeHtml(f.title)}</h3>
        <p>${escapeHtml(f.detail)}</p>
        ${
          f.evidence.length
            ? `<ul>${f.evidence.map((e) => `<li><code>${escapeHtml(e)}</code></li>`).join("")}</ul>`
            : ""
        }
      </div>`
    )
    .join("");

  return c.html(
    renderPage(
      `2027 Survival Report — ${String(row.domain)}`,
      `
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
          <div>
            <h1 style="margin-bottom:4px">${escapeHtml(String(row.domain))}</h1>
            <div style="color:#94a3b8;font-size:14px">Scanned ${escapeHtml(String(row.created_at))} • Shareable ID: <code>${escapeHtml(String(row.id))}</code></div>
          </div>
          <div style="text-align:right">
            <div style="font-size:32px;font-weight:800">${escapeHtml(String(row.risk_score))}/100</div>
            <span class="badge ${escapeHtml(String(row.risk_level))}">${escapeHtml(String(row.risk_level))} RISK</span>
          </div>
        </div>
      </div>
      ${findingsHtml}
      <div class="card cta">
        <h3>Need a Zero-Lock-In 2027 Migration & Full Admin Audit?</h3>
        <p>We migrate Gadget.dev custom/public apps and legacy ScriptTags onto official Shopify React Router v7 + Cloudflare Workers/D1 (you own the code, $0–$5/mo infra, zero $69/mo PaaS lock-in), with Jan 1 expiring offline tokens and IP allowlists pre-configured.</p>
        <p><strong>Reply to the sender or email to book a 48-hour Full Admin + Codebase Audit.</strong></p>
      </div>
      `
    )
  );
});

export default app;
