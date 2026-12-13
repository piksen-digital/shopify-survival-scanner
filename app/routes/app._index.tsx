import { useLoaderData } from "react-router";
import type { Route } from "./+types/app._index";
import { withShopRefreshMutex } from "../d1-session-storage.server";
import { createShopify } from "../shopify.server";

export async function loader({ request, context }: Route.LoaderArgs) {
  const { shopify, db } = createShopify(context.cloudflare.env);
  const { admin, session } = await shopify.authenticate.admin(request);

  const data = await withShopRefreshMutex(db, session.shop, async () => {
    const res = await admin.graphql(`#graphql
      query ShopHealth {
        shop {
          name
          plan { displayName }
        }
      }
    `);
    return res.json();
  });

  const s = session as typeof session & {
    refreshToken?: string;
    refreshTokenExpires?: Date;
  };

  return {
    shopName: data.data?.shop?.name ?? session.shop,
    plan: data.data?.shop?.plan?.displayName ?? "Unknown",
    shopDomain: session.shop,
    hasRefreshToken: Boolean(s.refreshToken),
    accessExpires: session.expires ? session.expires.toISOString() : "N/A",
    refreshExpires: s.refreshTokenExpires ? s.refreshTokenExpires.toISOString() : "N/A",
  };
}

export default function AppIndex() {
  const d = useLoaderData<typeof loader>();
  return (
    <s-page heading="2027 Migration Diagnostics">
      <s-section heading="Store & Token Health">
        <s-banner tone={d.hasRefreshToken ? "success" : "warning"}>
          <s-text>
            {d.hasRefreshToken
              ? "Expiring offline tokens active (Jan 1, 2027 compliant) & D1 refresh mutex ready."
              : "Refresh token not present yet — verify expiringOfflineAccessTokens flag."}
          </s-text>
        </s-banner>
        <s-stack direction="block" gap="base">
          <s-text>Shop: {d.shopName} ({d.shopDomain})</s-text>
          <s-text>Plan: {d.plan}</s-text>
          <s-text>Access Token Expires: {d.accessExpires}</s-text>
          <s-text>Refresh Token Expires: {d.refreshExpires}</s-text>
        </s-stack>
      </s-section>
    </s-page>
  );
}
