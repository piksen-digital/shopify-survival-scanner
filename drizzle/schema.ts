import { sqliteTable, text, integer } from "drizzle-orm/sqlite-core";

export const sessions = sqliteTable("sessions", {
  id: text("id").primaryKey(),
  shop: text("shop").notNull(),
  state: text("state").notNull(),
  isOnline: integer("isOnline", { mode: "boolean" }).notNull().default(false),
  scope: text("scope"),
  expires: text("expires"),
  accessToken: text("accessToken"),
  userId: text("userId"),
  firstName: text("firstName"),
  lastName: text("lastName"),
  email: text("email"),
  accountOwner: integer("accountOwner", { mode: "boolean" }).notNull().default(false),
  locale: text("locale"),
  collaborator: integer("collaborator", { mode: "boolean" }).default(false),
  emailVerified: integer("emailVerified", { mode: "boolean" }).default(false),
  refreshToken: text("refreshToken"),
  refreshTokenExpires: text("refreshTokenExpires"),
});

export const refreshLocks = sqliteTable("refresh_locks", {
  shop: text("shop").primaryKey(),
  lockId: text("lock_id").notNull(),
  expiresAtMs: integer("expires_at_ms").notNull(),
});

export const processedWebhooks = sqliteTable("processed_webhooks", {
  webhookId: text("webhook_id").primaryKey(),
  topic: text("topic").notNull(),
  shop: text("shop").notNull(),
  processedAt: text("processed_at").notNull(),
});
