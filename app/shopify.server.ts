import "@shopify/shopify-app-react-router/adapters/node";
import {
  ApiVersion,
  AppDistribution,
  shopifyApp,
} from "@shopify/shopify-app-react-router/server";
import { drizzle } from "drizzle-orm/d1";
import * as schema from "../drizzle/schema";
import { D1SessionStorage } from "./d1-session-storage.server";
import { POLARIS_URL } from "./polaris";

export function createShopify(env: Env) {
  const db = drizzle(env.DB, { schema });
  const sessionStorage = new D1SessionStorage(db);

  const shopify = shopifyApp({
    apiKey: env.SHOPIFY_API_KEY,
    apiSecretKey: env.SHOPIFY_API_SECRET,
    apiVersion: ApiVersion.October26,
    scopes: env.SCOPES?.split(",").map((s) => s.trim()).filter(Boolean) ?? [],
    appUrl: env.SHOPIFY_APP_URL,
    authPathPrefix: "/auth",
    sessionStorage,
    distribution: AppDistribution.AppStore,
    polarisUrl: POLARIS_URL,
    future: {
      expiringOfflineAccessTokens: true,
    },
  });

  return { shopify, db };
}
