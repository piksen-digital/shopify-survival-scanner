import { Session } from "@shopify/shopify-api";
import type { SessionStorage } from "@shopify/shopify-app-session-storage";
import { and, eq, inArray, lt, or } from "drizzle-orm";
import type { DrizzleD1Database } from "drizzle-orm/d1";
import * as schema from "../drizzle/schema";

type ExpiringSession = Session & {
  refreshToken?: string;
  refreshTokenExpires?: Date;
};

export class D1SessionStorage implements SessionStorage {
  constructor(private db: DrizzleD1Database<typeof schema>) {}

  async storeSession(session: Session): Promise<boolean> {
    const s = session as ExpiringSession;
    await this.db
      .insert(schema.sessions)
      .values({
        id: s.id,
        shop: s.shop,
        state: s.state,
        isOnline: s.isOnline,
        scope: s.scope ?? null,
        expires: s.expires ? s.expires.toISOString() : null,
        accessToken: s.accessToken ?? null,
        userId: s.onlineAccessInfo?.associated_user?.id
          ? String(s.onlineAccessInfo.associated_user.id)
          : null,
        firstName: s.onlineAccessInfo?.associated_user?.first_name ?? null,
        lastName: s.onlineAccessInfo?.associated_user?.last_name ?? null,
        email: s.onlineAccessInfo?.associated_user?.email ?? null,
        accountOwner: Boolean(s.onlineAccessInfo?.associated_user?.account_owner),
        locale: s.onlineAccessInfo?.associated_user?.locale ?? null,
        collaborator: Boolean(s.onlineAccessInfo?.associated_user?.collaborator),
        emailVerified: Boolean(s.onlineAccessInfo?.associated_user?.email_verified),
        refreshToken: s.refreshToken ?? null,
        refreshTokenExpires: s.refreshTokenExpires
          ? s.refreshTokenExpires.toISOString()
          : null,
      })
      .onConflictDoUpdate({
        target: schema.sessions.id,
        set: {
          shop: s.shop,
          state: s.state,
          isOnline: s.isOnline,
          scope: s.scope ?? null,
          expires: s.expires ? s.expires.toISOString() : null,
          accessToken: s.accessToken ?? null,
          refreshToken: s.refreshToken ?? null,
          refreshTokenExpires: s.refreshTokenExpires
            ? s.refreshTokenExpires.toISOString()
            : null,
        },
      });
    return true;
  }

  async loadSession(id: string): Promise<Session | undefined> {
    const row = await this.db.query.sessions.findFirst({
      where: eq(schema.sessions.id, id),
    });
    return row ? this.toSession(row) : undefined;
  }

  async deleteSession(id: string): Promise<boolean> {
    await this.db.delete(schema.sessions).where(eq(schema.sessions.id, id));
    return true;
  }

  async deleteSessions(ids: string[]): Promise<boolean> {
    if (ids.length === 0) return true;
    await this.db.delete(schema.sessions).where(inArray(schema.sessions.id, ids));
    return true;
  }

  async findSessionsByShop(shop: string): Promise<Session[]> {
    const rows = await this.db.query.sessions.findMany({
      where: eq(schema.sessions.shop, shop),
    });
    return rows.map((r) => this.toSession(r));
  }

  private toSession(row: typeof schema.sessions.$inferSelect): Session {
    const session = new Session({
      id: row.id,
      shop: row.shop,
      state: row.state,
      isOnline: row.isOnline,
    }) as ExpiringSession;

    if (row.scope) session.scope = row.scope;
    if (row.expires) session.expires = new Date(row.expires);
    if (row.accessToken) session.accessToken = row.accessToken;
    if (row.refreshToken) session.refreshToken = row.refreshToken;
    if (row.refreshTokenExpires) {
      session.refreshTokenExpires = new Date(row.refreshTokenExpires);
    }
    return session;
  }
}

/**
 * Prevents concurrent webhook/job bursts from racing single-use refresh tokens.
 */
export async function withShopRefreshMutex<T>(
  db: DrizzleD1Database<typeof schema>,
  shop: string,
  fn: () => Promise<T>,
  ttlMs = 10_000
): Promise<T> {
  const lockId = crypto.randomUUID();
  const deadline = Date.now() + 8_000;

  while (Date.now() < deadline) {
    const now = Date.now();
    await db
      .insert(schema.refreshLocks)
      .values({ shop, lockId, expiresAtMs: now + ttlMs })
      .onConflictDoUpdate({
        target: schema.refreshLocks.shop,
        set: { lockId, expiresAtMs: now + ttlMs },
        where: or(
          lt(schema.refreshLocks.expiresAtMs, now),
          eq(schema.refreshLocks.lockId, lockId)
        ),
      });

    const current = await db.query.refreshLocks.findFirst({
      where: and(
        eq(schema.refreshLocks.shop, shop),
        eq(schema.refreshLocks.lockId, lockId)
      ),
    });

    if (current) {
      try {
        return await fn();
      } finally {
        await db
          .delete(schema.refreshLocks)
          .where(
            and(
              eq(schema.refreshLocks.shop, shop),
              eq(schema.refreshLocks.lockId, lockId)
            )
          );
      }
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out acquiring token refresh mutex for ${shop}`);
}
