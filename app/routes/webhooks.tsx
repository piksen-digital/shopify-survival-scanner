import { eq } from "drizzle-orm";
import type { Route } from "./+types/webhooks";
import * as schema from "../../drizzle/schema";
import { createShopify } from "../shopify.server";

export async function action({ request, context }: Route.ActionArgs) {
  const { shopify, db } = createShopify(context.cloudflare.env);
  const webhookId = request.headers.get("X-Shopify-Webhook-Id");
  const { shop, topic, session } = await shopify.authenticate.webhook(request);

  if (webhookId) {
    const existing = await db.query.processedWebhooks.findFirst({
      where: eq(schema.processedWebhooks.webhookId, webhookId),
    });
    if (existing) {
      return new Response("Duplicate webhook ignored", { status: 200 });
    }
    await db.insert(schema.processedWebhooks).values({
      webhookId,
      topic,
      shop,
      processedAt: new Date().toISOString(),
    });
  }

  switch (topic) {
    case "APP_UNINSTALLED":
      if (session) {
        await db.delete(schema.sessions).where(eq(schema.sessions.shop, shop));
      }
      break;
    case "CUSTOMERS_DATA_REQUEST":
    case "CUSTOMERS_REDACT":
    case "SHOP_REDACT":
      break;
    default:
      break;
  }

  return new Response("OK", { status: 200 });
}
