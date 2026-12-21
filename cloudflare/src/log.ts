/** Structured JSON logging for Workers Logs / Logpush. */

export type LogLevel = "debug" | "info" | "warn" | "error";

export type LogFields = Record<string, string | number | boolean | null | undefined>;

export function newRequestId(): string {
  return crypto.randomUUID();
}

export function log(
  level: LogLevel,
  message: string,
  fields: LogFields = {},
): void {
  const entry = {
    level,
    message,
    ts: new Date().toISOString(),
    ...sanitize(fields),
  };
  const line = JSON.stringify(entry);
  switch (level) {
    case "error":
      console.error(line);
      break;
    case "warn":
      console.warn(line);
      break;
    case "debug":
      console.debug(line);
      break;
    default:
      console.log(line);
  }
}

function sanitize(fields: LogFields): LogFields {
  const out: LogFields = {};
  for (const [k, v] of Object.entries(fields)) {
    if (v === undefined) continue;
    // Never log secrets / tokens / passwords
    if (/password|secret|token|private|apikey|api_key|authorization/i.test(k)) {
      out[k] = "[redacted]";
      continue;
    }
    out[k] = v;
  }
  return out;
}

export function logRequest(
  requestId: string,
  request: Request,
  status: number,
  startedAt: number,
  extra: LogFields = {},
): void {
  const url = new URL(request.url);
  log(status >= 500 ? "error" : status >= 400 ? "warn" : "info", "http_request", {
    requestId,
    method: request.method,
    path: url.pathname,
    status,
    durationMs: Date.now() - startedAt,
    ip: request.headers.get("CF-Connecting-IP") || undefined,
    ...extra,
  });
}
