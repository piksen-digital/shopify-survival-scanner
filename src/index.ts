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
      (html.match(/"type":"app"[^}]*"appLabel":"([^"]+)"/g) ?? []).map((m) => {
        const label = m.match(/"appLabel":"([^"]+)"/);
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
    deadline:
      "Jan 1, 2027 (Public Apps) / Jan 15 (Admin Warnings) / Apr 1 (403 Cutoff)",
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
    input[type="text"],input:not([type]){width:100%;max-width:460px;padding:12px 14px;border-radius:8px;border:1px solid #35446b;background:#0b1020;color:#fff;font-size:16px}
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

  const hasClientId = Boolean(
    c.env.PAYPAL_CLIENT_ID &&
      !c.env.PAYPAL_CLIENT_ID.includes("PASTE_YOUR")
  );

  const checkoutHtml = paidOrder
    ? `
      <div class="card cta">
        <span class="badge LOW" style="background:#065f46;color:#a7f3d0">PAYMENT CONFIRMED</span>
        <h3 style="margin-top:10px">Audit / Migration Booked (${escapeHtml(String(paidOrder.sku))})</h3>
        <p>Transaction <code>${escapeHtml(String(paidOrder.capture_id ?? paidOrder.paypal_order_id))}</code> verified for <strong>$${escapeHtml(String(paidOrder.amount_usd))} USD</strong>.</p>
        <p><strong>Next Step:</strong> Reply to the email thread with collaborator access to your Shopify store (and Gadget repo if applicable) so your 48-hour build starts immediately.</p>
      </div>`
    : `
      <div class="card cta">
        <h3>Fix Your 2027 Risks Before Dec 31 / Jan 1 Cutoffs</h3>
        <p>Zero-lock-in migration from Gadget.dev &amp; legacy ScriptTags to Shopify React Router v7 + Cloudflare Workers/D1 (you own the code, $0–$5/mo infra).</p>
        <div style="margin:14px 0;line-height:1.9">
          <label style="cursor:pointer">
            <input type="radio" name="sku" value="audit_299" checked />
            <strong>$299</strong> — 48-Hr Full Admin + Codebase Audit (credited toward migration)
          </label><br/>
          <label style="cursor:pointer">
            <input type="radio" name="sku" value="migration_750" />
            <strong>$750</strong> — Tier-1 Gadget / ScriptTag Migration Deposit
          </label>
        </div>
        ${
          hasClientId
            ? `<div id="paypal-button-container" style="max-width:420px;margin-top:16px"></div>`
            : `<p style="color:#fde68a"><strong>Checkout loading setup:</strong> Add PAYPAL_CLIENT_ID in wrangler.jsonc to render live PayPal buttons.</p>`
        }
        <div id="pay-status" style="margin-top:10px;color:#fde68a;font-size:14px"></div>
        <p style="font-size:12px;color:#94a3b8;margin-top:10px">Supports PayPal &amp; Debit/Credit Cards. Need a USD ACH/Wire invoice instead? Reply to book via Payoneer/Wire.</p>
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
          brand_name: "2027 Shopify Survival Kit",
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
