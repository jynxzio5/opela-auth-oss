# OpelaAuth Model Context Protocol (MCP) Server

Official Model Context Protocol (MCP) server for the **OpelaAuth Developer Suite**.

Equip AI coding agents (such as **Cursor**, **Claude Code**, **Windsurf**, and **Codex**) with direct access to your OpelaAuth developer dashboard. Agents can automatically inspect and register software products, mint license keys, query device activations, enforce hardware bans, freeze subscription clocks during updates, and fetch ready-to-compile ONP client SDK code.

---

## 🚀 Quick Setup

### 1. Generate an API Key
1. Sign in to your OpelaAuth Developer Dashboard at `https://auth.example.com/`.
2. Go to **AI & Automation** &rarr; **API Keys & MCP**.
3. Click **Generate API Key**, name it (e.g. `Cursor AI`), and copy the secret token (`opela_live_...`).

---

### 2. Configure Your AI Agent

#### A. Cursor (`.cursor/mcp.json`)
Add the server entry to your project or global `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "opela-auth": {
      "command": "npx",
      "args": ["-y", "opela-auth-mcp"],
      "env": {
        "OPELA_API_KEY": "opela_live_YOUR_KEY_HERE",
        "OPELA_HOST": "https://auth.example.com"
      }
    }
  }
}
```

#### B. Claude Code (`claude mcp add`)
Run the CLI command:
```bash
claude mcp add opela-auth npx -y opela-auth-mcp -e OPELA_API_KEY="opela_live_YOUR_KEY_HERE" -e OPELA_HOST="https://auth.example.com"
```

Or add it to `~/.claude.json`:
```json
{
  "mcpServers": {
    "opela-auth": {
      "command": "npx",
      "args": ["-y", "opela-auth-mcp"],
      "env": {
        "OPELA_API_KEY": "opela_live_YOUR_KEY_HERE",
        "OPELA_HOST": "https://auth.example.com"
      }
    }
  }
}
```

#### C. Windsurf (`~/.codeium/windsurf/mcp_config.json`)
```json
{
  "mcpServers": {
    "opela-auth": {
      "command": "npx",
      "args": ["-y", "opela-auth-mcp"],
      "env": {
        "OPELA_API_KEY": "opela_live_YOUR_KEY_HERE",
        "OPELA_HOST": "https://auth.example.com"
      }
    }
  }
}
```

> **Offline / Local Dev:** You can also point `"args"` directly to your local file `node path/to/mcp-server/dist/index.js`.

---

## 🛠️ Available MCP Tools

| Tool | Description | Key Arguments |
|---|---|---|
| `opela_whoami` | Verify connection, role, and developer Owner ID. | — |
| `opela_list_products` | Return all products, active versions, and pause status. | — |
| `opela_create_product` | Register a new software product in the catalog. | `name`, `slug`, `version`, `description`, `appId` |
| `opela_list_keys` | List license keys, activation timestamps, and bound HWID. | `productId` (optional) |
| `opela_generate_keys` | Mint batch license keys. | `productId`, `keyType` (`30Days`, `Lifetime`, etc.), `count` |
| `opela_ban_device` | Enforce hardware or IP blacklist bans. | `type` (`hwid` / `ip`), `value`, `reason` |
| `opela_freeze_subscriptions` | Pause or resume countdown clocks during maintenance. | `action` (`freeze` / `unfreeze`), `notes` |
| `opela_get_sdk_code` | Fetch pre-filled client code (C++, C#, Python, Rust). | `language` (`cpp`, `csharp`, `python`, `rust`) |
| `opela_get_sdk_info` | Get C++ static library (.lib) link flags and download links. | — |

---

## 📦 Building from Source

```bash
cd mcp-server
npm install
npm run build
```

The compiled binary will be placed in `dist/index.js`.
