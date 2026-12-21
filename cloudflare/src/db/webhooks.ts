export interface WebhookEndpointRecord {
  id: string;
  name: string;
  url: string;
  events: string[];
  isEnabled: boolean;
  notes?: string;
  ownerId?: string | null;
  createdAt: string;
  updatedAt: string;
  lastTriggeredAt?: string | null;
  lastStatus?: "success" | "failure" | null;
}

export type WebhooksEnv = {
  DB: D1Database;
  CATALOG_KV: KVNamespace;
};

export type WebhookDispatchPayload = {
  title: string;
  description?: string;
  color?: number;
  fields?: Array<{ name: string; value: string; inline?: boolean }>;
  data?: Record<string, unknown>;
  /** Tenant scope — required for tenant-owned hooks to fire. */
  ownerId?: string | null;
  /** When true, only platform/null-owner hooks receive the event. */
  platformOnly?: boolean;
};

function mapWebhookRow(r: Record<string, unknown>): WebhookEndpointRecord {
  return {
    id: String(r.id),
    name: String(r.name),
    url: String(r.url),
    events: typeof r.events === "string"
      ? JSON.parse(r.events)
      : (Array.isArray(r.events) ? r.events as string[] : ["*"]),
    isEnabled: r.isEnabled !== 0 && r.isEnabled !== false,
    notes: r.notes ? String(r.notes) : undefined,
    ownerId: r.ownerId ? String(r.ownerId) : null,
    createdAt: String(r.createdAt),
    updatedAt: String(r.updatedAt),
    lastTriggeredAt: r.lastTriggeredAt ? String(r.lastTriggeredAt) : null,
    lastStatus: (r.lastStatus === "success" || r.lastStatus === "failure" ? r.lastStatus : null) as "success" | "failure" | null,
  };
}

export async function getWebhooks(env: WebhooksEnv, ownerId?: string | null): Promise<WebhookEndpointRecord[]> {
  if (env.DB) {
    try {
      let query = "SELECT * FROM webhooks";
      const params: unknown[] = [];
      if (ownerId) {
        query += " WHERE ownerId = ?";
        params.push(ownerId);
      }
      query += " ORDER BY createdAt DESC";
      const rows = (await env.DB.prepare(query).bind(...params).all()).results as Record<string, unknown>[];
      if (rows && rows.length > 0) {
        return rows.map(mapWebhookRow);
      }
    } catch (err) {
      console.warn("[getWebhooks D1 error]", err);
    }
  }

  try {
    const list = ((await env.CATALOG_KV.get("webhooks:list", "json")) || []) as WebhookEndpointRecord[];
    if (!Array.isArray(list)) return [];
    if (ownerId) {
      return list.filter((w) => w.ownerId === ownerId);
    }
    return list;
  } catch (err) {
    console.warn("[getWebhooks error]", err);
    return [];
  }
}

export async function saveWebhooks(env: WebhooksEnv, list: WebhookEndpointRecord[]): Promise<void> {
  if (env.DB) {
    try {
      if (list.length === 0) {
        await env.DB.prepare("DELETE FROM webhooks").run();
      } else {
        const placeholders = list.map(() => "?").join(",");
        const ids = list.map((w) => w.id);
        await env.DB.prepare(`DELETE FROM webhooks WHERE id NOT IN (${placeholders})`).bind(...ids).run();
        for (const w of list) {
          await env.DB.prepare(`
            INSERT INTO webhooks (id, name, url, events, isEnabled, notes, ownerId, createdAt, updatedAt, lastTriggeredAt, lastStatus)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              name = excluded.name,
              url = excluded.url,
              events = excluded.events,
              isEnabled = excluded.isEnabled,
              notes = excluded.notes,
              ownerId = excluded.ownerId,
              updatedAt = excluded.updatedAt,
              lastTriggeredAt = excluded.lastTriggeredAt,
              lastStatus = excluded.lastStatus
          `).bind(
            w.id,
            w.name,
            w.url,
            JSON.stringify(w.events || ["*"]),
            w.isEnabled !== false ? 1 : 0,
            w.notes || null,
            w.ownerId || null,
            w.createdAt || new Date().toISOString(),
            w.updatedAt || new Date().toISOString(),
            w.lastTriggeredAt || null,
            w.lastStatus || null,
          ).run();
        }
      }
    } catch (err) {
      console.warn("[saveWebhooks D1 error]", err);
    }
  }

  try {
    await env.CATALOG_KV.put("webhooks:list", JSON.stringify(list));
  } catch (kvErr) {
    console.warn("[saveWebhooks KV put error (quota exceeded, D1 persisted)]", kvErr);
  }
}

async function updateWebhookStatus(
  env: WebhooksEnv,
  webhookId: string,
  status: "success" | "failure",
): Promise<void> {
  const nowIso = new Date().toISOString();
  if (env.DB) {
    try {
      await env.DB.prepare(
        "UPDATE webhooks SET lastTriggeredAt = ?, lastStatus = ?, updatedAt = ? WHERE id = ?",
      ).bind(nowIso, status, nowIso, webhookId).run();
    } catch (err) {
      console.warn("[updateWebhookStatus D1 error]", err);
    }
  }
}

/**
 * Deliver event to Discord-only endpoints scoped by ownerId.
 * - Tenant events: matching ownerId hooks + null-owner platform hooks.
 * - platformOnly: only null-owner hooks.
 */
export async function dispatchWebhook(
  env: WebhooksEnv,
  event: string,
  payload: WebhookDispatchPayload,
  opts?: {
    legacyWebhookUrl?: string | null;
    legacyWebhookEvents?: string[];
    avatarUrl?: string;
  },
): Promise<void> {
  try {
    const webhooks = await getWebhooks(env);
    const targets: Array<{ id?: string; url: string; events: string[] }> = [];

    for (const wh of webhooks) {
      if (wh.isEnabled === false || !wh.url) continue;

      if (payload.platformOnly) {
        if (wh.ownerId) continue;
      } else if (payload.ownerId) {
        // Tenant event: own hooks + platform (null owner) hooks
        if (wh.ownerId && wh.ownerId !== payload.ownerId) continue;
      } else if (wh.ownerId) {
        // No owner on payload and not platformOnly — skip tenant-owned to avoid leaks
        continue;
      }

      targets.push({ id: wh.id, url: wh.url.trim(), events: wh.events || [] });
    }

    if (opts?.legacyWebhookUrl?.trim()) {
      const legacyUrl = opts.legacyWebhookUrl.trim();
      if (!targets.some((t) => t.url === legacyUrl)) {
        targets.push({ url: legacyUrl, events: opts.legacyWebhookEvents || [] });
      }
    }

    if (targets.length === 0) {
      console.warn(`[dispatchWebhook] no targets for event=${event} ownerId=${payload.ownerId ?? "null"} platformOnly=${Boolean(payload.platformOnly)}`);
      return;
    }

    const deliveries: Promise<void>[] = [];

    for (const target of targets) {
      const allowedEvents = target.events || [];
      if (allowedEvents.length > 0 && !allowedEvents.includes(event) && !allowedEvents.includes("*")) {
        continue;
      }

      const isDiscord = target.url.includes("discord.com/api/webhooks") || target.url.includes("discordapp.com/api/webhooks");
      // Discord-only delivery policy
      if (!isDiscord) continue;

      const embed = {
        title: `[OpelaAuth] ${payload.title}`,
        description: payload.description || undefined,
        color: payload.color ?? (event.includes("alert") || event.includes("failed") || event.includes("suspicious") ? 0xff4d4f : 0x00d26a),
        fields: payload.fields || [],
        footer: { text: "OpelaAuth Security Gateway • Live Notification" },
        timestamp: new Date().toISOString(),
      };
      const body = JSON.stringify({
        username: "OpelaAuth Gateway",
        avatar_url: opts?.avatarUrl || "https://auth.example.com/brand-logo.png",
        embeds: [embed],
      });

      deliveries.push((async () => {
        try {
          const resp = await fetch(target.url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body,
          });
          if (target.id) {
            await updateWebhookStatus(env, target.id, resp.ok ? "success" : "failure");
          }
          if (!resp.ok) {
            const errText = await resp.text().catch(() => "");
            console.warn(`[dispatchWebhook] Discord HTTP ${resp.status} for ${event}: ${errText.slice(0, 200)}`);
          }
        } catch (err) {
          console.warn(`[dispatchWebhook fetch error to ${target.url}]`, err);
          if (target.id) {
            await updateWebhookStatus(env, target.id, "failure");
          }
        }
      })());
    }

    if (deliveries.length === 0) {
      console.warn(`[dispatchWebhook] no Discord deliveries for event=${event} (targets=${targets.length})`);
      return;
    }

    await Promise.allSettled(deliveries);
  } catch (err) {
    console.warn("[dispatchWebhook error]", err);
  }
}
