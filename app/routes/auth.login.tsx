import { useActionData, useLoaderData } from "react-router";
import type { Route } from "./+types/auth.login";
import { createShopify } from "../shopify.server";

export async function loader({ request, context }: Route.LoaderArgs) {
  const { shopify } = createShopify(context.cloudflare.env);
  const errors = await shopify.login(request);
  return { errors };
}

export async function action({ request, context }: Route.ActionArgs) {
  const { shopify } = createShopify(context.cloudflare.env);
  const errors = await shopify.login(request);
  return { errors };
}

export default function AuthLogin() {
  const loaderData = useLoaderData<typeof loader>();
  const actionData = useActionData<typeof action>();
  const errors = actionData?.errors ?? loaderData?.errors;

  return (
    <main style={{ fontFamily: "system-ui", padding: "2rem", maxWidth: 420, margin: "0 auto" }}>
      <h2>Log in with Shopify Store</h2>
      <form method="post" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <input name="shop" placeholder="my-store.myshopify.com" required style={{ padding: 10 }} />
        {errors?.shop && <p style={{ color: "crimson" }}>Invalid shop domain</p>}
        <button type="submit" style={{ padding: 10 }}>Continue</button>
      </form>
    </main>
  );
}
