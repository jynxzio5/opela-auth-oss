/**
 * Admin webhook route helpers (extracted from worker monolith).
 * Full HTTP routing still lives in worker.ts; this module holds shared request handling pieces.
 */
export { getWebhooks, saveWebhooks, dispatchWebhook } from "../db/webhooks.js";
export type { WebhookEndpointRecord, WebhookDispatchPayload } from "../db/webhooks.js";
