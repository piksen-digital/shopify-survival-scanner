import type { HeadersFunction } from "react-router";
import { Outlet, useLoaderData, useRouteError } from "react-router";
import { boundary } from "@shopify/shopify-app-react-router/server";
import { AppProvider } from "@shopify/shopify-app-react-router/react";
import type { Route } from "./+types/app";
import { createShopify } from "../shopify.server";
import { POLARIS_URL } from "../polaris";

export async function loader({ request, context }: Route.LoaderArgs) {
  const { shopify } = createShopify(context.cloudflare.env);
  await shopify.authenticate.admin(request);
  return { apiKey: context.cloudflare.env.SHOPIFY_API_KEY };
}

export default function AppLayout() {
  const { apiKey } = useLoaderData<typeof loader>();
  return (
    <AppProvider embedded apiKey={apiKey} polarisUrl={POLARIS_URL}>
      <s-app-nav>
        <s-link href="/app" rel="home">Dashboard</s-link>
      </s-app-nav>
      <Outlet />
    </AppProvider>
  );
}

export function ErrorBoundary() {
  return boundary.error(useRouteError());
}

export const headers: HeadersFunction = (headersArgs) => {
  return boundary.headers(headersArgs);
};
