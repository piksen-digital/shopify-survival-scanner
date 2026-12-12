#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

const targetDir = process.argv[2] || ".";

function walk(dir, files = []) {
  if (!fs.existsSync(dir)) return files;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === ".git") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, files);
    else files.push(full);
  }
  return files;
}

const files = walk(targetDir);
const rel = (f) => path.relative(targetDir, f).replace(/\\/g, "/");

const settingsFile = files.find((f) => rel(f) === "settings.gadget.ts");
if (!settingsFile) {
  console.error(`No settings.gadget.ts found in ${path.resolve(targetDir)}`);
  process.exit(1);
}

const settingsText = fs.readFileSync(settingsFile, "utf8");
const apiVersionMatch = settingsText.match(/apiVersion:\s*["']([^"']+)["']/);
const scopesMatch = settingsText.match(/scopes:\s*\[([^\]]+)\]/s);

const models = files.filter((f) => /^api\/models\/[^/]+\/schema\.gadget\.ts$/.test(rel(f)));
const modelActions = files.filter((f) => /^api\/models\/[^/]+\/actions\/.+\.ts$/.test(rel(f)));
const globalActions = files.filter((f) => /^api\/actions\/.+\.ts$/.test(rel(f)));
const routes = files.filter((f) => /^api\/routes\/.+\.ts$/.test(rel(f)));
const extensions = files.filter((f) => /^extensions\/[^/]+\/shopify\.extension\.toml$/.test(rel(f)));

let enqueueCount = 0;
let cronCount = 0;
let envVars = new Set();

for (const f of [...modelActions, ...globalActions, ...routes]) {
  const txt = fs.readFileSync(f, "utf8");
  enqueueCount += (txt.match(/api\.enqueue\s*\(/g) ?? []).length;
  if (/type:\s*["']scheduler["']/.test(txt)) cronCount++;
  for (const m of txt.matchAll(/process\.env\.([A-Z0-9_]+)/g)) envVars.add(m[1]);
}

const complexityPoints =
  models.length * 2 +
  modelActions.length * 2 +
  globalActions.length * 3 +
  routes.length * 2 +
  enqueueCount * 4 +
  cronCount * 3;

const tier =
  complexityPoints <= 15
    ? "Tier 1 ($500–$750 • 1–2 days)"
    : complexityPoints <= 40
    ? "Tier 2 ($1,000–$1,800 • 3–5 days)"
    : "Tier 3 ($2,500+ • Custom Architecture)";

console.log(`
=== 2027 GADGET.DEV MIGRATION AUDIT ===
Repo:                ${path.resolve(targetDir)}
Shopify API Version: ${apiVersionMatch?.[1] ?? "Unknown"}
Declared Scopes:     ${scopesMatch?.[1]?.replace(/\s+/g, " ").trim() ?? "Check settings.gadget.ts"}
Models:              ${models.length}
Model Actions:       ${modelActions.length}
Global Actions:      ${globalActions.length}
HTTP Routes:         ${routes.length}
Background Enqueues: ${enqueueCount} (replace with Queue / Webhook async handler)
Scheduled Crons:     ${cronCount} (replace with Cloudflare Cron Triggers)
Shopify Extensions:  ${extensions.length}
Env Variables Found: ${[...envVars].join(", ") || "None detected"}

Migration Complexity Score: ${complexityPoints}
Recommended Engagement Quote: ${tier}
Target Stack: React Router v7 + Cloudflare Workers + D1 + Expiring Offline Tokens + Refresh Mutex
========================================
`);
