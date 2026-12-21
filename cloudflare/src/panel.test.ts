import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

/** Loads the panel's own helpers and row templates and feeds them hostile values. */
const html = readFileSync(new URL("../public/index.html", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]);

function extract(name: string): string {
  const m = html.match(new RegExp(`^    (?:async )?function ${name}\\([\\s\\S]*?^    }$`, "m"));
  assert.ok(m, `function ${name} not found in panel`);
  return m[0];
}

const EVIL = `x'"><img src=x onerror=alert(1)>\\`;

function sandbox(fns: string[], extra: Record<string, unknown> = {}) {
  const el: any = { innerHTML: "", value: "", querySelector: () => el, style: {} };
  const ctx: any = vm.createContext({ $: () => el, t: (_k: string, d: string) => d, renderKeyTypeBadge: () => "", ...extra });
  vm.runInContext(["escapeHtml", "jsArg", "cssUrl", ...fns].map(extract).join("\n"), ctx);
  return { ctx, el };
}

/** Browsers decode entities in an attribute before running it as script. */
const decode = (s: string) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
  .replace(/&#39;/g, "'").replace(/&amp;/g, "&");

test("panel scripts parse", () => {
  assert.ok(scripts.length > 0);
  for (const code of scripts) new vm.Script(code);
});

test("no inline handler interpolates a value inside quotes", () => {
  assert.equal(/on(?:click|change)="[^"\n]*'\$\{/.test(html), false);
});

test("activity rows escape every field", () => {
  const { ctx, el } = sandbox(["renderActivityTable"]);
  ctx.renderActivityTable("t", [{
    timestamp: EVIL, type: EVIL, username: EVIL, productId: EVIL, status: EVIL, details: EVIL, ip: EVIL,
  }]);
  assert.equal(el.innerHTML.includes("<img"), false);
});

test("key rows escape fields and pass the exact value to handlers", () => {
  const { ctx, el } = sandbox(["renderSubKeysTable"]);
  ctx.renderSubKeysTable([{ key: EVIL, status: EVIL, usedBy: EVIL, expiresAt: EVIL }]);
  assert.equal(el.innerHTML.includes("<img"), false);
  const handler = decode(el.innerHTML.match(/onclick="([^"]*)"/)![1]);
  const got: unknown[] = [];
  vm.runInNewContext(handler, { event: null, openKeyActionsMenu: (...a: unknown[]) => got.push(...a) });
  assert.deepEqual(got.slice(1), [EVIL, EVIL]);
});

test("cssUrl cannot close the url() or the attribute", () => {
  const { ctx } = sandbox([]);
  assert.equal(/["'()<>\\\s]/.test(ctx.cssUrl(EVIL + "\n)")), false);
});
