#!/usr/bin/env node

/**
 * OpelaAuth Model Context Protocol (MCP) Server
 *
 * Exposes the full OpelaAuth Developer Suite to AI agents (Cursor, Claude Code, Windsurf, Codex).
 * Allows agents to list and create products, generate license keys, manage device bans,
 * freeze subscriptions during updates, and fetch ready-to-compile SDK integration code.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const OPELA_HOST = (process.env.OPELA_HOST || "https://auth.example.com").replace(/\/$/, "");
const OPELA_API_KEY = (process.env.OPELA_API_KEY || "").trim();

if (!OPELA_API_KEY) {
  console.error("[opela-auth-mcp] Warning: OPELA_API_KEY environment variable is not set. Requests will fail with 401 Unauthorized.");
}

async function opelaRequest<T = any>(
  path: string,
  options: { method?: string; body?: any; query?: Record<string, string | number | undefined> } = {}
): Promise<T> {
  const url = new URL(path.startsWith("http") ? path : `${OPELA_HOST}${path}`);
  if (options.query) {
    for (const [k, v] of Object.entries(options.query)) {
      if (v !== undefined) url.searchParams.set(k, String(v));
    }
  }

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "User-Agent": "OpelaAuth-MCP/1.0",
  };

  if (OPELA_API_KEY) {
    headers["Authorization"] = `Bearer ${OPELA_API_KEY}`;
    headers["X-API-Key"] = OPELA_API_KEY;
  }

  const response = await fetch(url.toString(), {
    method: options.method || "GET",
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });

  const contentType = response.headers.get("content-type") || "";
  let data: any;
  if (contentType.includes("application/json")) {
    data = await response.json();
  } else {
    data = await response.text();
  }

  if (!response.ok) {
    const errorMsg = typeof data === "object" && data?.error ? data.error : `HTTP ${response.status}: ${data}`;
    throw new Error(errorMsg);
  }

  return data as T;
}

// Initialize MCP Server
const server = new McpServer({
  name: "opela-auth",
  version: "1.0.0",
});

// Tool 1: opela_whoami
server.tool(
  "opela_whoami",
  "Check authentication status, current developer username, role, and owner ID",
  {},
  async () => {
    try {
      const data = await opelaRequest("/api/admin/me");
      return {
        content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
      };
    } catch (err: any) {
      return {
        content: [{ type: "text", text: `Error checking authentication: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// Tool 2: opela_list_products
server.tool(
  "opela_list_products",
  "List all registered software products, version metadata, detection statuses, and pause states",
  {},
  async () => {
    try {
      const products = await opelaRequest("/api/admin/products");
      return {
        content: [{ type: "text", text: JSON.stringify(products, null, 2) }],
      };
    } catch (err: any) {
      return {
        content: [{ type: "text", text: `Error listing products: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// Tool 3: opela_create_product
server.tool(
  "opela_create_product",
  "Create or update a software product in the developer catalog",
  {
    name: z.string().describe("Human readable product name (e.g. Apex Hyperion)"),
    slug: z.string().describe("URL and API slug identifier (e.g. apex-hyperion)"),
    version: z.string().default("1.0.0").describe("Initial product version string (e.g. 1.0.0)"),
    description: z.string().optional().describe("Product description or change summary"),
    appId: z.string().optional().describe("Optional Steam App ID for automated update tracking (e.g. 1172470)"),
    isFeatured: z.boolean().default(false).describe("Whether to feature the product in public catalog"),
  },
  async ({ name, slug, version, description, appId, isFeatured }) => {
    try {
      const result = await opelaRequest("/api/admin/products", {
        method: "POST",
        body: {
          name,
          slug,
          version,
          description: description || "",
          appId: appId || null,
          isFeatured,
        },
      });
      return {
        content: [{ type: "text", text: `Product '${name}' created successfully:\n${JSON.stringify(result, null, 2)}` }],
      };
    } catch (err: any) {
      return {
        content: [{ type: "text", text: `Error creating product: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// Tool 4: opela_list_keys
server.tool(
  "opela_list_keys",
  "List generated license keys and check activation, expiry, and device bindings",
  {
    productId: z.string().optional().describe("Optional product ID filter (* for all products)"),
  },
  async ({ productId }) => {
    try {
      const keys = await opelaRequest("/api/admin/keys", {
        query: productId ? { productId } : undefined,
      });
      return {
        content: [{ type: "text", text: JSON.stringify(keys, null, 2) }],
      };
    } catch (err: any) {
      return {
        content: [{ type: "text", text: `Error listing license keys: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// Tool 5: opela_generate_keys
server.tool(
  "opela_generate_keys",
  "Generate new license keys in batch for a product",
  {
    productId: z.string().describe("The product ID to create keys for (or * for multi-product)"),
    keyType: z.enum(["Lifetime", "30Days", "7Days", "1Day", "Custom"]).default("30Days").describe("Duration tier"),
    count: z.number().int().min(1).max(100).default(1).describe("Number of keys to generate (1 to 100)"),
    customDays: z.number().optional().describe("Duration in days if keyType is Custom"),
    customHours: z.number().optional().describe("Duration in hours if keyType is Custom"),
    notes: z.string().optional().describe("Optional memo, batch label, or invoice ID"),
  },
  async ({ productId, keyType, count, customDays, customHours, notes }) => {
    try {
      const result = await opelaRequest("/api/admin/keys/generate", {
        method: "POST",
        body: {
          productId,
          keyType,
          count,
          customDays: customDays || null,
          customHours: customHours || null,
          notes: notes || "Generated via MCP server",
        },
      });
      return {
        content: [{ type: "text", text: `Generated ${count} key(s) successfully:\n${JSON.stringify(result, null, 2)}` }],
      };
    } catch (err: any) {
      return {
        content: [{ type: "text", text: `Error generating keys: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// Tool 6: opela_ban_device
server.tool(
  "opela_ban_device",
  "Ban a device hardware identifier or IP address across all products",
  {
    type: z.enum(["hwid", "ip"]).describe("Identifier category to ban ('hwid' or 'ip')"),
    value: z.string().describe("The exact hardware hash or IP address string"),
    reason: z.string().optional().describe("Audit explanation for the ban"),
  },
  async ({ type, value, reason }) => {
    try {
      const result = await opelaRequest("/api/admin/blacklists", {
        method: "POST",
        body: {
          type,
          value,
          reason: reason || "Banned via MCP agent",
        },
      });
      return {
        content: [{ type: "text", text: `Ban applied successfully:\n${JSON.stringify(result, null, 2)}` }],
      };
    } catch (err: any) {
      return {
        content: [{ type: "text", text: `Error banning identifier: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// Tool 7: opela_freeze_subscriptions
server.tool(
  "opela_freeze_subscriptions",
  "Pause or restore subscription expiration timers during maintenance or updates",
  {
    action: z.enum(["freeze", "unfreeze"]).describe("'freeze' to pause expiration timers; 'unfreeze' to resume and compensate elapsed time"),
    notes: z.string().optional().describe("Maintenance reason or release version"),
  },
  async ({ action, notes }) => {
    try {
      const result = await opelaRequest("/api/admin/subscriptions/freeze", {
        method: "POST",
        body: {
          action,
          notes: notes || (action === "freeze" ? "Maintenance pause via MCP" : "Maintenance completed via MCP"),
        },
      });
      return {
        content: [{ type: "text", text: `Subscription freeze state updated:\n${JSON.stringify(result, null, 2)}` }],
      };
    } catch (err: any) {
      return {
        content: [{ type: "text", text: `Error toggling subscription freeze: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// Tool 8: opela_get_sdk_code
server.tool(
  "opela_get_sdk_code",
  "Get C++ integration code pre-filled with credentials. Other languages return guidance, as they have no official client yet",
  {
    language: z.enum(["cpp", "csharp", "python", "rust"]).default("cpp").describe("Target programming language"),
  },
  async ({ language }) => {
    try {
      const data = await opelaRequest("/api/admin/sdk");
      const snippet = data?.snippets?.[language] || `// No snippet found for ${language}`;
      return {
        content: [{
          type: "text",
          text: `// OpelaAuth ONP Integration Snippet (${language.toUpperCase()})\n// Gateway Host: ${data?.gatewayHost || "auth.example.com"}\n// Owner ID: ${data?.ownerId || "YOUR_OWNER_ID"}\n\n${snippet}`,
        }],
      };
    } catch (err: any) {
      return {
        content: [{ type: "text", text: `Error fetching SDK code: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// Tool 9: opela_get_sdk_info
server.tool(
  "opela_get_sdk_info",
  "Get download URLs, build instructions, and linking guide for the official pre-compiled C++ ONP SDK",
  {},
  async () => {
    const info = {
      sdkPackageUrl: "https://auth.example.com/downloads/OpelaAuth-CPP-SDK.zip",
      documentationUrl: "https://docs.example.com/#sdk-package",
      structure: {
        "include/opela/": "C++ public headers (onp.hpp, shield.hpp, obfuscate.hpp, json.hpp)",
        "include/onp/": "C ABI headers (onp.h, onp.hpp) for iOS and other platforms",
        "lib/opela_auth.lib": "MSVC x64 pre-compiled static library (/MD runtime)",
        "src/": "Drop-in standalone C++ source files (compile directly without external linking)",
        "examples/example_windows.cpp": "Complete Windows entrypoint demo"
      },
      compilerFlags: {
        msvc: "cl.exe /EHsc /std:c++17 /MD /I include example.cpp /link lib/opela_auth.lib winhttp.lib bcrypt.lib advapi32.lib ole32.lib user32.lib",
        librariesNeeded: ["winhttp.lib", "bcrypt.lib", "advapi32.lib", "ole32.lib", "user32.lib"]
      }
    };
    return {
      content: [{ type: "text", text: JSON.stringify(info, null, 2) }],
    };
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error("[opela-auth-mcp fatal error]", error);
  process.exit(1);
});
