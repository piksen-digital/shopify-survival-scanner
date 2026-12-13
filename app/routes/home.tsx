import { redirect } from "react-router";
import type { Route } from "./+types/home";

export function loader({ request }: Route.LoaderArgs) {
  const url = new URL(request.url);
  if (url.searchParams.get("shop")) {
    throw redirect(`/app?${url.searchParams.toString()}`);
  }
  return null;
}

export default function Home() {
  return (
    <main style={{ fontFamily: "system-ui", padding: "2rem", maxWidth: 520, margin: "0 auto" }}>
      <h1>Gadget-Escape Shopify App</h1>
      <p>Install or open this app from your Shopify Admin.</p>
      <form method="post" action="/auth/login" style={{ display: "flex", gap: 8, marginTop: 16 }}>
        <input name="shop" placeholder="your-dev-store.myshopify.com" required style={{ padding: 8, flex: 1 }} />
        <button type="submit" style={{ padding: "8px 16px" }}>Log in</button>
      </form>
    </main>
  );
}
