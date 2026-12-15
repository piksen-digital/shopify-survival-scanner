import { Hono } from "hono";

type Env = {
  DB: D1Database;
  PAYPAL_CLIENT_ID: string;
  PAYPAL_CLIENT_SECRET: string;
  PAYPAL_MODE?: string; // "sandbox" | "live"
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

const BRAND = {
  name: "One04 Digital",
  product: "2027 Shopify Survival Audit",
  email: "support@piksendigital.com", // UPDATE to your active business/PayPal contact email
};

const PRODUCTS = {
  audit_299: {
    sku: "audit_299",
    name: "48-Hr 2027 Admin & Gadget Codebase Audit",
    price: "299.00",
  },
  migration_750: {
    sku: "migration_750",
    name: "Tier-1 Gadget / ScriptTag Migration Deposit",
    price: "750.00",
  },
} as const;

type ProductSku = keyof typeof PRODUCTS;

const app = new Hono<{ Bindings: Env }>();

function paypalBaseUrl(env: Env): string {
  return env.PAYPAL_MODE === "live"
    ? "https://api-m.paypal.com"
    : "https://api-m.sandbox.paypal.com";
}

async function getPayPalAccessToken(env: Env): Promise<string> {
  if (!env.PAYPAL_CLIENT_ID || !env.PAYPAL_CLIENT_SECRET) {
    throw new Error("PayPal credentials are not configured.");
  }
  const auth = btoa(`${env.PAYPAL_CLIENT_ID}:${env.PAYPAL_CLIENT_SECRET}`);
  const res = await fetch(`${paypalBaseUrl(env)}/v1/oauth2/token`, {
    method: "POST",
    headers: {
      Authorization: `Basic ${auth}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: "grant_type=client_credentials",
  });
  if (!res.ok) {
    throw new Error(`PayPal OAuth failed (${res.status})`);
  }
  const data = (await res.json()) as { access_token: string };
  return data.access_token;
}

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
      "User-Agent": "Mozilla/5.0 (compatible; Shopify2027SurvivalAudit/1.0)",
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

  const gadgetMatches = Array.from(
    new Set(
      (html.match(/https?:\/\/[a-z0-9-]+\.gadget\.app[^\s"'<>\\]*/gi) ?? []).map(
        (u) => extractHost(unescapeShopifyUrl(u))
      )
    )
  );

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

  const webPixels = Array.from(
    new Set(
      (html.match(/\\?"type\\?":\\?"APP\\?"[^}]*\\?"appLabel\\?":\\?"([^"\\]+)\\?"/gi) ?? []).map((m) => {
        const label = m.match(/appLabel\\?":\\?"([^"\\]+)/i);
        return label?.[1] ?? m;
      })
    )
  );

  const legacyLiquidHits = [
    ...(html.includes("checkout.liquid") ? ["checkout.liquid reference"] : []),
    ...(html.includes("Shopify.Checkout.OrderStatus")
      ? ["Legacy OrderStatus script"]
      : []),
  ];

  const findings: Finding[] = [];
  let riskScore = 0;

  if (gadgetMatches.length > 0) {
    riskScore += 55;
    findings.push({
      severity: "CRITICAL",
      deadline: "Support ends Dec 31, 2026 | Shutdown Mar 31, 2027",
      title: "Active Gadget.dev (*.gadget.app) Storefront Dependency Detected",
      detail:
        "This storefront loads assets or endpoints hosted on Gadget.dev. Gadget support ends Dec 31, 2026 and all apps shut down permanently on March 31, 2027. Must migrate to React Router v7 + Cloudflare Workers/self-hosted infrastructure with expiring offline tokens.",
      evidence: gadgetMatches,
    });
  }

  if (asyncLoadUrls.length > 0) {
    riskScore += Math.min(40, 15 + asyncLoadUrls.length * 5);
    findings.push({
      severity: "HIGH",
      deadline: "March 1, 2027 (Hard Cutoff)",
      title: `${asyncLoadUrls.length} Legacy ScriptTag(s) Will Stop Executing`,
      detail:
        "Shopify stops executing ScriptTags injected via asyncLoad on March 1, 2027. Any tracking pixels, fraud scripts, financing badges, or custom proxy widgets listed below will silently vanish unless migrated to Theme App Extensions or Web Pixels.",
      evidence: asyncLoadUrls.map((u) => `${extractHost(u)} — ${u.slice(0, 95)}`),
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
    deadline: "Jan 1, 2027 (Public Apps) • Jan 15 (Admin Warnings) • Apr 1 (403 Cutoff)",
    title: "Internal Admin & Private App Exposure Check (Not Externally Visible)",
    detail:
      "Public HTML scanning cannot inspect private custom apps inside Shopify Admin for Jan 1, 2027 expiring offline tokens, Nov 2026 IP allowlist blocks, or internal Gadget.dev backend syncs. An authenticated code/read-only Admin review clears these hidden API risks.",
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
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet" />
  <style>
    :root{
      --bg:#060913;
      --card:rgba(15,23,42,0.78);
      --card-solid:#0f172a;
      --border:rgba(148,163,184,0.16);
      --border-strong:rgba(52,211,153,0.35);
      --text:#e2e8f0;
      --muted:#94a3b8;
      --accent:#10b981;
      --accent-bright:#34d399;
    }
    *{box-sizing:border-box}
    body{
      font-family:'Inter',system-ui,-apple-system,sans-serif;
      color:var(--text);
      margin:0;
      min-height:100vh;
      background-color:var(--bg);
      /* Enterprise radial spotlight + subtle architectural blueprint grid (0 external image latency) */
      background-image:
        radial-gradient(ellipse 80% 50% at 50% -15%, rgba(16,185,129,0.18), transparent 70%),
        radial-gradient(ellipse 60% 40% at 90% 10%, rgba(56,189,248,0.10), transparent 65%),
        linear-gradient(to right, rgba(148,163,184,0.045) 1px, transparent 1px),
        linear-gradient(to bottom, rgba(148,163,184,0.045) 1px, transparent 1px);
      background-size:100% 100%, 100% 100%, 40px 40px, 40px 40px;
      line-height:1.6;
      padding:28px 16px 48px;
    }
    .wrap{max-width:900px;margin:0 auto}
    .topbar{
      display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;
      margin-bottom:26px;padding-bottom:16px;border-bottom:1px solid var(--border);
    }
    .brand{display:flex;align-items:center;gap:10px;text-decoration:none;color:#fff;font-weight:700;letter-spacing:-0.02em;font-size:15px}
    .brand-mark{
      width:30px;height:30px;border-radius:8px;display:grid;place-items:center;
      background:linear-gradient(135deg,#10b981,#0284c7);color:#022c22;font-weight:800;font-size:13px;
      box-shadow:0 0 20px rgba(16,185,129,0.35);
    }
    .nav-links{display:flex;gap:18px;font-size:13px}
    .nav-links a{color:var(--muted);text-decoration:none}
    .nav-links a:hover{color:#fff}
    .card{
      background:var(--card);
      backdrop-filter:blur(12px);
      border:1px solid var(--border);
      border-radius:16px;
      padding:26px;
      margin-bottom:20px;
      box-shadow:0 20px 50px -20px rgba(0,0,0,0.75);
    }
    h1,h2,h3{margin-top:0;color:#fff;letter-spacing:-0.025em}
    h1{font-size:clamp(24px,3.2vw,32px);line-height:1.2}
    p{margin:0 0 12px;color:#cbd5e1}
    .pill{
      display:inline-flex;align-items:center;gap:6px;padding:4px 12px;border-radius:999px;
      font-size:11px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;
      border:1px solid rgba(255,255,255,0.08);
    }
    .CRITICAL{background:rgba(153,27,27,0.55);color:#fecaca;border-color:rgba(248,113,113,0.4)}
    .HIGH{background:rgba(146,64,14,0.55);color:#fde68a;border-color:rgba(251,191,36,0.35)}
    .LOW,.INFO{background:rgba(30,58,138,0.5);color:#bfdbfe;border-color:rgba(96,165,250,0.3)}
    .OK{background:rgba(6,95,70,0.65);color:#a7f3d0;border-color:rgba(52,211,153,0.45)}
    .scan-form{display:flex;gap:12px;flex-wrap:wrap;margin-top:20px}
    .scan-input{
      flex:1;min-width:240px;padding:14px 16px;border-radius:10px;
      border:1px solid rgba(148,163,184,0.28);background:rgba(2,6,23,0.85);
      color:#fff;font-size:15px;outline:none;transition:border-color .15s;
    }
    .scan-input:focus{border-color:var(--accent)}
    .btn-primary{
      padding:14px 24px;border-radius:10px;border:none;cursor:pointer;
      background:linear-gradient(135deg,#10b981,#059669);color:#022c22;
      font-weight:700;font-size:15px;box-shadow:0 8px 24px -6px rgba(16,185,129,0.5);
    }
    .btn-primary:hover{filter:brightness(1.08)}
    .timeline{
      display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-top:16px
    }
    .tl-item{
      background:rgba(2,6,23,0.65);border:1px solid var(--border);border-radius:10px;padding:12px 14px;
    }
    .tl-date{font-size:11px;font-weight:700;color:var(--accent-bright);text-transform:uppercase;letter-spacing:0.05em}
    .tl-desc{font-size:12.5px;color:#cbd5e1;margin-top:3px}
    ul{padding-left:18px;margin:10px 0 0}
    li{margin-bottom:6px;color:#cbd5e1}
    code{
      font-family:'JetBrains Mono',monospace;background:rgba(2,6,23,0.85);
      border:1px solid rgba(148,163,184,0.14);padding:3px 7px;border-radius:6px;
      font-size:12.5px;color:#e2e8f0;word-break:break-all;
    }
    .cta-card{
      background:linear-gradient(155deg,rgba(6,78,59,0.42),rgba(15,23,42,0.92));
      border:1px solid var(--border-strong);
    }
    .trust-grid{
      display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:18px 0;
    }
    .trust-box{
      background:rgba(2,6,23,0.55);border:1px solid var(--border);border-radius:10px;padding:14px;
    }
    .trust-box strong{display:block;color:#fff;font-size:13.5px;margin-bottom:4px}
    .trust-box span{font-size:12.5px;color:var(--muted);line-height:1.45;display:block}
    .sku-option{
      display:flex;align-items:flex-start;gap:12px;padding:14px 16px;margin-bottom:10px;
      border-radius:10px;border:1px solid var(--border);background:rgba(2,6,23,0.55);cursor:pointer;
    }
    .sku-option:has(input:checked){border-color:var(--accent-bright);background:rgba(16,185,129,0.09)}
    .sku-option input{margin-top:4px;accent-color:#10b981}
    .footer{
      margin-top:36px;padding-top:18px;border-top:1px solid var(--border);
      display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px;font-size:12.5px;color:var(--muted);
    }
    .footer a{color:var(--muted);text-decoration:none;margin-left:14px}
    .footer a:hover{color:#fff}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <a class="brand" href="/">
        <span class="brand-mark">27</span>
        <span>${escapeHtml(BRAND.name)} <span style="color:#64748b;font-weight:500">/ ${escapeHtml(BRAND.product)}</span></span>
      </a>
      <nav class="nav-links">
        <a href="/">New Scan</a>
        <a href="/terms">Terms &amp; Refund Policy</a>
        <a href="/privacy">Privacy Policy</a>
      </nav>
    </header>

    ${bodyHtml}

    <footer class="footer">
      <div>&copy; ${new Date().getUTCFullYear()} ${escapeHtml(BRAND.name)}. Independent Shopify Migration Engineering.</div>
      <div>
        <a href="/privacy">Privacy Policy</a>
        <a href="/terms">Terms of Service &amp; Refunds</a>
        <a href="mailto:${escapeHtml(BRAND.email)}">${escapeHtml(BRAND.email)}</a>
      </div>
    </footer>
  </div>
</body>
</html>`;
}

app.get("/", (c) => {
  return c.html(
    renderPage(
      `${BRAND.product} — ${BRAND.name}`,
      `
      <div class="card">
        <span class="pill HIGH">Urgent Platform Cutoffs: Dec 31, 2026 – Apr 1, 2027</span>
        <h1 style="margin-top:14px">2027 Shopify Store Survival Scanner</h1>
        <p>Inspect any Shopify storefront in 5 seconds for shutting-down <code>*.gadget.app</code> endpoints and legacy <code>ScriptTags</code> before customer experience and checkout scripts silently fail.</p>
        <form class="scan-form" method="POST" action="/scan">
          <input class="scan-input" name="domain" placeholder="brand.com or store.myshopify.com" required />
          <button class="btn-primary" type="submit">Run Survival Scan</button>
        </form>
        <div class="timeline">
          <div class="tl-item"><div class="tl-date">Dec 31, 2026</div><div class="tl-desc">Gadget.dev support ends</div></div>
          <div class="tl-item"><div class="tl-date">Jan 1 / Jan 15</div><div class="tl-desc">Expiring tokens enforced &amp; Admin alerts</div></div>
          <div class="tl-item"><div class="tl-date">Mar 1, 2027</div><div class="tl-desc">Legacy ScriptTags stop loading</div></div>
          <div class="tl-item"><div class="tl-date">Mar 31 / Apr 1</div><div class="tl-desc">Gadget shutdown &amp; 403 API cutoff</div></div>
        </div>
      </div>
      `
    )
  );
});

app.get("/privacy", (c) => {
  return c.html(
    renderPage(
      `Privacy Policy — ${BRAND.name}`,
      `
      <div class="card">
        <h1>Privacy Policy</h1>
        <p style="font-size:13px;color:#94a3b8">Effective Date: December 2026 • Controller: ${escapeHtml(BRAND.name)}</p>
        <h3>1. Data Collected During Public Scans</h3>
        <p>When you submit a public storefront URL, we fetch publicly accessible storefront HTML to detect exposed third-party script hosts (<code>*.gadget.app</code>, <code>asyncLoad</code> ScriptTags, and Theme App Extensions). We do not access private orders, shopper personal data, or Admin settings during public scans.</p>
        <h3>2. Audit &amp; Migration Client Data</h3>
        <p>If you purchase an audit or migration, we process your business contact email, PayPal transaction verification IDs, and only the minimal repository or read-only Store Apps metadata you voluntarily share. We never request customer PII, order histories, or payment credentials—and recommend stripping <code>.env</code> secrets prior to sharing repositories.</p>
        <h3>3. Payment Processing</h3>
        <p>Payments are processed directly via PayPal. We store only order verification references (PayPal Order ID, Capture ID, payer email, and SKU) to unlock and fulfill your engagement.</p>
        <h3>4. Contact &amp; Deletion Requests</h3>
        <p>Request report removal or data deletion anytime at <a href="mailto:${escapeHtml(BRAND.email)}" style="color:#34d399">${escapeHtml(BRAND.email)}</a>.</p>
      </div>
      `
    )
  );
});

app.get("/terms", (c) => {
  return c.html(
    renderPage(
      `Terms & Refund Policy — ${BRAND.name}`,
      `
      <div class="card">
        <h1>Terms of Service &amp; Refund Policy</h1>
        <p style="font-size:13px;color:#94a3b8">Effective Date: December 2026 • Provider: ${escapeHtml(BRAND.name)}</p>
        <h3>1. Scope of 48-Hour Full Audit ($299)</h3>
        <p>Includes an engineering review of your shared Gadget/app repository (or read-only Apps/Theme export), an itemized 2027 deprecation risk scorecard (Expiring Offline Tokens, IP Allowlist compliance, ScriptTag/Checkout deprecations), and a fixed-price migration quote delivered within 48 business hours of receiving required codebase/read-only access.</p>
        <h3>2. 100% Migration Credit &amp; Refund Guarantee</h3>
        <p>Your $299 audit fee is credited 100% toward any migration engagement booked within 30 days. If we determine no actionable migration work is needed—or if you cancel prior to submitting repository/theme access—you receive a full refund.</p>
        <h3>3. Zero Lock-In Code Ownership</h3>
        <p>All migrated applications are delivered in source-code form (Shopify React Router v7 + Cloudflare Workers/D1) directly to your organization's GitHub, Cloudflare, and Shopify Dev Dashboard accounts with no recurring platform lock-in fees.</p>
        <h3>4. Contact</h3>
        <p>Questions or refund requests: <a href="mailto:${escapeHtml(BRAND.email)}" style="color:#34d399">${escapeHtml(BRAND.email)}</a>.</p>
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
        `<div class="card"><h2>Could not scan storefront</h2><p>${escapeHtml(msg)}</p><a href="/" style="color:#34d399">&larr; Scan another domain</a></div>`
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
      renderPage("Report Not Found", `<div class="card"><h2>Report not found</h2><p><a href="/" style="color:#34d399">Run a new scan &rarr;</a></p></div>`),
      404
    );
  }

  const paidOrder = await c.env.DB.prepare(
    "SELECT * FROM orders WHERE report_id = ?1 AND status = 'COMPLETED' ORDER BY updated_at DESC LIMIT 1"
  )
    .bind(id)
    .first<Record<string, unknown>>();

  const findings = JSON.parse(String(row.findings_json)) as Finding[];
  const findingsHtml = findings
    .map(
      (f) => `
      <div class="card">
        <div style="display:flex;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:10px">
          <span class="pill ${f.severity}">${f.severity}</span>
          <span style="font-size:12.5px;color:#94a3b8;font-weight:500">${escapeHtml(f.deadline)}</span>
        </div>
        <h3 style="margin-bottom:8px">${escapeHtml(f.title)}</h3>
        <p>${escapeHtml(f.detail)}</p>
        ${
          f.evidence.length
            ? `<ul>${f.evidence.map((e) => `<li><code>${escapeHtml(e)}</code></li>`).join("")}</ul>`
            : ""
        }
      </div>`
    )
    .join("");

  const hasClientId = Boolean(
    c.env.PAYPAL_CLIENT_ID && !c.env.PAYPAL_CLIENT_ID.includes("PASTE_YOUR")
  );

  const checkoutHtml = paidOrder
    ? `
      <div class="card cta-card">
        <span class="pill OK">PAYMENT CONFIRMED</span>
        <h2 style="margin-top:12px">Your 2027 Audit / Migration Slot Is Reserved</h2>
        <p>Verified PayPal transaction <code>${escapeHtml(String(paidOrder.capture_id ?? paidOrder.paypal_order_id))}</code> for <strong>$${escapeHtml(String(paidOrder.amount_usd))} USD</strong> (<code>${escapeHtml(String(paidOrder.sku))}</code>).</p>
        <div class="trust-grid">
          <div class="trust-box">
            <strong>Option A: Zero-Store-Access Repo Audit</strong>
            <span>Send a stripped <code>.zip</code> (from <code>npx ggt pull</code>) or read-only GitHub invite + exported Theme <code>.zip</code>. Zero Shopify customer data needed.</span>
          </div>
          <div class="trust-box">
            <strong>Option B: Read-Only Apps Check</strong>
            <span>Want us to check installed Admin apps? Grant <em>Apps (View Only)</em> collaborator access—explicitly omit Orders, Customers &amp; Financials.</span>
          </div>
        </div>
        <p style="margin-top:10px"><strong>Send repo/theme export or questions to:</strong> <a href="mailto:${escapeHtml(BRAND.email)}?subject=${encodeURIComponent(`Audit Onboarding — ${String(row.domain)} (${String(row.id)})`)}" style="color:#34d399">${escapeHtml(BRAND.email)}</a></p>
      </div>`
    : `
      <div class="card cta-card">
        <span class="pill OK">Zero Lock-In • Client-Owned Deployment</span>
        <h2 style="margin-top:12px">Fix Your 2027 Risks Before Dec 31 / Jan 1 Cutoffs</h2>
        <p>We migrate Gadget.dev apps and legacy ScriptTags onto Shopify's official <strong>React Router v7 + Cloudflare Workers/D1</strong> stack—with expiring offline tokens, refresh mutex, and IP allowlists pre-configured.</p>

        <div class="trust-grid">
          <div class="trust-box">
            <strong>Zero Customer PII Required</strong>
            <span>Audit works via read-only code/theme <code>.zip</code> or read-only <em>Apps View</em> permission—never Orders or Customer data.</span>
          </div>
          <div class="trust-box">
            <strong>Zero $69/mo PaaS Lock-In</strong>
            <span>Deployed straight to your own GitHub, Cloudflare ($0–$5/mo), and Shopify Dev Dashboard—you keep 100% ownership.</span>
          </div>
          <div class="trust-box">
            <strong>100% Credited Guarantee</strong>
            <span>The $299 audit fee credits 100% toward your migration—or full refund if no actionable 2027 breakages exist.</span>
          </div>
        </div>

        <div style="margin:18px 0">
          <label class="sku-option">
            <input type="radio" name="sku" value="audit_299" checked />
            <div>
              <strong style="color:#fff">$299 USD — 48-Hr Full Codebase &amp; Apps Audit</strong>
              <div style="font-size:13px;color:#94a3b8">Itemized 2027 breakage scorecard + fixed migration quote (100% credited).</div>
            </div>
          </label>
          <label class="sku-option">
            <input type="radio" name="sku" value="migration_750" />
            <div>
              <strong style="color:#fff">$750 USD — Tier-1 Gadget / ScriptTag Migration Deposit</strong>
              <div style="font-size:13px;color:#94a3b8">Full port to React Router v7 + Cloudflare Workers/D1 on your Dev Store &amp; live store.</div>
            </div>
          </label>
        </div>

        ${
          hasClientId
            ? `<div id="paypal-button-container" style="max-width:420px;margin-top:16px"></div>`
            : `<p style="color:#fde68a"><strong>Checkout configuration pending:</strong> Set PAYPAL_CLIENT_ID in wrangler.jsonc.</p>`
        }
        <div id="pay-status" style="margin-top:10px;color:#fde68a;font-size:14px"></div>
        <p style="font-size:12px;color:#94a3b8;margin-top:12px">Protected by PayPal Buyer &amp; Seller Protection. Prefer a USD Wire/ACH invoice? Email <a href="mailto:${escapeHtml(BRAND.email)}" style="color:#cbd5e1">${escapeHtml(BRAND.email)}</a>.</p>
      </div>
      ${
        hasClientId
          ? `
      <script src="https://www.paypal.com/sdk/js?client-id=${encodeURIComponent(c.env.PAYPAL_CLIENT_ID)}&currency=USD&intent=capture"></script>
      <script>
        (function(){
          if (!window.paypal) return;
          const reportId = ${JSON.stringify(String(row.id))};
          const statusEl = document.getElementById("pay-status");
          window.paypal.Buttons({
            createOrder: async function() {
              const selected = document.querySelector('input[name="sku"]:checked')?.value || "audit_299";
              statusEl.textContent = "Creating secure PayPal order...";
              const res = await fetch("/api/paypal/create-order", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ sku: selected, reportId })
              });
              const data = await res.json();
              if (!res.ok || !data.id) {
                statusEl.textContent = data.error || "Could not start checkout.";
                throw new Error(data.error || "createOrder failed");
              }
              return data.id;
            },
            onApprove: async function(data) {
              statusEl.textContent = "Verifying capture...";
              const res = await fetch("/api/paypal/capture-order", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ orderId: data.orderID })
              });
              const result = await res.json();
              if (res.ok && result.ok) {
                window.location.reload();
              } else {
                statusEl.textContent = result.error || "Payment verification failed.";
              }
            },
            onError: function(err) {
              statusEl.textContent = "PayPal checkout error. Please retry or request an invoice.";
              console.error(err);
            }
          }).render("#paypal-button-container");
        })();
      </script>`
          : ""
      }`;

  return c.html(
    renderPage(
      `2027 Survival Report — ${String(row.domain)}`,
      `
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:16px">
          <div>
            <span class="pill ${escapeHtml(String(row.risk_level))}">${escapeHtml(String(row.risk_level))} RISK</span>
            <h1 style="margin:10px 0 6px">${escapeHtml(String(row.domain))}</h1>
            <div style="color:#94a3b8;font-size:13px">Scanned ${escapeHtml(String(row.created_at))} &bull; Report ID: <code>${escapeHtml(String(row.id))}</code></div>
          </div>
          <div style="text-align:right;background:rgba(2,6,23,0.65);border:1px solid var(--border);border-radius:14px;padding:14px 20px;min-width:130px">
            <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.06em;color:#94a3b8;font-weight:700">Exposure Score</div>
            <div style="font-size:34px;font-weight:800;color:#fff;line-height:1.15">${escapeHtml(String(row.risk_score))}<span style="font-size:16px;color:#64748b">/100</span></div>
          </div>
        </div>
      </div>
      ${findingsHtml}
      ${checkoutHtml}
      `
    )
  );
});

app.post("/api/paypal/create-order", async (c) => {
  try {
    const body = (await c.req.json()) as { sku?: string; reportId?: string };
    const sku = body.sku as ProductSku;
    const product = PRODUCTS[sku];
    if (!product || !body.reportId) {
      return c.json({ error: "Invalid SKU or reportId" }, 400);
    }

    const audit = await c.env.DB.prepare("SELECT id, domain FROM audits WHERE id = ?1")
      .bind(body.reportId)
      .first<{ id: string; domain: string }>();

    if (!audit) {
      return c.json({ error: "Audit report not found" }, 404);
    }

    const token = await getPayPalAccessToken(c.env);
    const res = await fetch(`${paypalBaseUrl(c.env)}/v2/checkout/orders`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        "PayPal-Request-Id": crypto.randomUUID(),
      },
      body: JSON.stringify({
        intent: "CAPTURE",
        application_context: {
          brand_name: `${BRAND.name} — ${BRAND.product}`,
          shipping_preference: "NO_SHIPPING",
          user_action: "PAY_NOW",
        },
        purchase_units: [
          {
            reference_id: `${audit.id}:${product.sku}`,
            custom_id: `${audit.id}:${audit.domain}:${product.sku}`,
            description: `${product.name} (${audit.domain})`,
            amount: {
              currency_code: "USD",
              value: product.price,
            },
          },
        ],
      }),
    });

    const order = (await res.json()) as { id?: string; message?: string };
    if (!res.ok || !order.id) {
      return c.json({ error: order.message ?? "PayPal create-order failed" }, 502);
    }

    const now = new Date().toISOString();
    await c.env.DB.prepare(
      `INSERT INTO orders (paypal_order_id, report_id, domain, sku, amount_usd, status, created_at, updated_at)
       VALUES (?1, ?2, ?3, ?4, ?5, 'CREATED', ?6, ?6)`
    )
      .bind(order.id, audit.id, audit.domain, product.sku, product.price, now)
      .run();

    return c.json({ id: order.id });
  } catch (err) {
    return c.json(
      { error: err instanceof Error ? err.message : "Order error" },
      500
    );
  }
});

app.post("/api/paypal/capture-order", async (c) => {
  try {
    const body = (await c.req.json()) as { orderId?: string };
    if (!body.orderId) {
      return c.json({ error: "Missing orderId" }, 400);
    }

    const existing = await c.env.DB.prepare(
      "SELECT * FROM orders WHERE paypal_order_id = ?1"
    )
      .bind(body.orderId)
      .first<{ sku: ProductSku; amount_usd: string; report_id: string }>();

    if (!existing) {
      return c.json({ error: "Order not found in D1" }, 404);
    }

    const token = await getPayPalAccessToken(c.env);
    const res = await fetch(
      `${paypalBaseUrl(c.env)}/v2/checkout/orders/${encodeURIComponent(body.orderId)}/capture`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          Prefer: "return=representation",
          "PayPal-Request-Id": crypto.randomUUID(),
        },
      }
    );

    const data = (await res.json()) as {
      status?: string;
      payer?: { email_address?: string };
      purchase_units?: Array<{
        payments?: {
          captures?: Array<{
            id?: string;
            status?: string;
            amount?: { currency_code?: string; value?: string };
          }>;
        };
      }>;
    };

    const capture = data.purchase_units?.[0]?.payments?.captures?.[0];
    const verified =
      res.ok &&
      data.status === "COMPLETED" &&
      capture?.status === "COMPLETED" &&
      capture?.amount?.currency_code === "USD" &&
      capture?.amount?.value === existing.amount_usd;

    if (!verified) {
      return c.json(
        { error: "Capture verification mismatch", status: data.status },
        400
      );
    }

    await c.env.DB.prepare(
      `UPDATE orders
       SET status = 'COMPLETED', capture_id = ?1, payer_email = ?2, raw_json = ?3, updated_at = ?4
       WHERE paypal_order_id = ?5`
    )
      .bind(
        capture?.id ?? null,
        data.payer?.email_address ?? null,
        JSON.stringify(data),
        new Date().toISOString(),
        body.orderId
      )
      .run();

    return c.json({ ok: true, captureId: capture?.id, reportId: existing.report_id });
  } catch (err) {
    return c.json(
      { error: err instanceof Error ? err.message : "Capture failed" },
      500
    );
  }
});

export default app;
