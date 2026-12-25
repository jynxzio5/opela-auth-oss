<p align="center">
  <a href="https://auth.opela.lol"><img src=".github/assets/banner.png" alt="OpelaAuth: license keys and user access for your software" width="100%"></a>
</p>

<p align="center">
  <a href="https://github.com/jynxzio5/opela-auth-oss/actions/workflows/ci.yml"><img src="https://github.com/jynxzio5/opela-auth-oss/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-black" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/runs%20on-Cloudflare%20Workers-f38020?logo=cloudflare&logoColor=white" alt="Runs on Cloudflare Workers">
  <img src="https://img.shields.io/badge/SDK-C%2B%2B17-00599c?logo=cplusplus&logoColor=white" alt="C++17 SDK">
</p>

<div align="center">

[![M8ven Score](https://m8ven.ai/badge/mcp/jynxzio5-opela-auth-oss-yq4ppt?v=2a12b435d45c2bd0f385c4ac0c030323)](https://m8ven.ai/mcp/jynxzio5-opela-auth-oss-yq4ppt?s=readme)

</div>

<p align="center">
  <b><a href="https://auth.opela.lol">Open the panel</a></b> ·
  <b><a href="https://auth-docs.opela.lol">Read the docs</a></b> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#self-hosting">Self-host</a>
</p>

OpelaAuth adds license keys to your software. Create keys in a web panel, lock each one to your customer's
device, and check it from your app over an encrypted connection. Use our hosted version, or run the whole
platform on your own Cloudflare account.

<p align="center">
  <img src=".github/assets/panel-keys.png" alt="License keys page of the OpelaAuth panel, with demo data" width="100%">
</p>

## Features

| | |
|---|---|
| **License keys** | Timed, custom or lifetime keys, generated one at a time or in bulk |
| **Device locking** | Each key binds to one or more devices, and you can reset them from the panel |
| **Subscription control** | Pause, freeze or extend subscriptions during maintenance |
| **Resellers** | Give resellers credits and choose which products they can sell |
| **File delivery** | Send encrypted files to licensed users, up to 1.4 MB each |
| **Bans and webhooks** | Block devices or IP addresses, and get events in Discord |
| **AI assistants** | Manage products and keys from Cursor, Claude Code and other MCP clients |
| **Multi-tenant** | Every developer has separate products, keys, bans, webhooks and API keys |

## Hosted or self-hosted?

| | Hosted by us | Self-hosted |
|---|---|---|
| **Setup** | Create an account | Deploy to your Cloudflare account |
| **Data and signing key** | On our servers | Under your control |
| **Updates** | We handle them | You deploy them |
| **Start here** | [Quick start](#quick-start) | [Self-hosting](#self-hosting) |

## Quick start

This uses our hosted version, so there is nothing to deploy.

| Panel | Docs | C++ SDK | Gateway |
|---|---|---|---|
| [auth.opela.lol](https://auth.opela.lol) | [auth-docs.opela.lol](https://auth-docs.opela.lol) | [Download ZIP](https://auth.opela.lol/downloads/OpelaAuth-CPP-SDK.zip) | `wss://auth.opela.lol/ws` |

**1. Create your account.** Open [auth.opela.lol](https://auth.opela.lol), choose **Register**, and click
**Create Developer Account**.

**2. Add your product.** Click **Add Product** and enter its name and version. Open it with **Manage**, go to
**SDK Integration**, and copy your **Owner ID** and **Product ID**.

**3. Generate a key.** Go to **Generate Keys**, choose the product and how long the key lasts, and click
**Generate License Keys**.

**4. Connect your app.** Download the [C++ SDK](https://auth.opela.lol/downloads/OpelaAuth-CPP-SDK.zip), unzip
it, and save this as `main.cpp` in the same folder:

```cpp
#include <chrono>
#include <iostream>
#include <string>
#include <thread>
#include "opela/onp.hpp"

int main() {
    Opela::Config config;
    config.host = L"auth.opela.lol";
    config.ownerId = "YOUR_OWNER_ID";
    config.appId = "YOUR_PRODUCT_ID";
    config.version = "1.0.0";

    Opela::Client client(config);
    std::string error;
    if (!client.Connect(error)) {
        std::cerr << "Could not connect: " << error << "\n";
        return 1;
    }

    std::string key;
    std::cout << "License key: ";
    std::getline(std::cin, key);

    auto auth = client.AuthenticateKey(key);
    if (!auth.success) {
        std::cerr << "Access denied: " << auth.errorMessage << "\n";
        return 1;
    }
    std::cout << "Welcome! Expires: " << auth.expiresAt << "\n";

    // Your app runs here. Keep the session alive while it does.
    while (client.Heartbeat(error)) {
        std::this_thread::sleep_for(std::chrono::seconds(20));
    }
    std::cerr << "Session ended: " << error << "\n";
    return 1;
}
```

**5. Build and run it** from an *x64 Native Tools Command Prompt for VS*:

```bat
cl /EHsc /std:c++17 /MD /I include main.cpp /link lib\opela_auth.lib winhttp.lib bcrypt.lib advapi32.lib ole32.lib user32.lib
main.exe
```

The key locks to that PC the first time it is used.

> [!IMPORTANT]
> For the hosted version, use the SDK download above and not the `sdk/` folder in this repository. Each
> server has its own signing key, and only the download is set up for ours.

**Next:** [multiple devices](https://auth-docs.opela.lol/#multidevice) ·
[resellers](https://auth-docs.opela.lol/#resellers) ·
[webhooks](https://auth-docs.opela.lol/#webhooks) ·
[pausing subscriptions](https://auth-docs.opela.lol/#freeze-compensate) ·
[error codes](https://auth-docs.opela.lol/#errors)

## Use it from an AI assistant

Create an API key under **API Keys & MCP** in the panel, then add this to your MCP client:

```json
{
  "mcpServers": {
    "opela-auth": {
      "command": "npx",
      "args": ["-y", "opela-auth-mcp"],
      "env": {
        "OPELA_API_KEY": "opela_live_YOUR_KEY_HERE",
        "OPELA_HOST": "https://auth.opela.lol"
      }
    }
  }
}
```

Your assistant can then list and create products, generate keys, ban devices and freeze subscriptions. If you
self-host, change `OPELA_HOST` to your own address.

## How it works

```mermaid
flowchart LR
    App["Your app + C++ SDK"] <-->|"Encrypted WebSocket"| Worker
    Panel["Web panel"] -->|HTTPS| Worker
    AI["AI assistant (MCP)"] -->|HTTPS| Worker
    subgraph Cloudflare
        Worker["OpelaAuth Worker"] --> D1[("D1: products, keys, sessions")]
        Worker --> KV[("KV: cache, rate limits")]
    end
    Worker -->|Events| Discord["Discord webhooks"]
```

1. The SDK connects and checks the server's Ed25519 signature against the key built into it, so a fake server
   is rejected.
2. Both sides agree on a session key with X25519 and HKDF-SHA256, and encrypt messages with ChaCha20-Poly1305.
3. The server checks the license, its expiry and the device, then opens a session.
4. The app sends heartbeats to keep that session alive.

## Self-hosting

You need Node.js 22.2 or newer and a domain on Cloudflare.

```bash
git clone https://github.com/jynxzio5/opela-auth-oss.git
cd opela-auth-oss/cloudflare
npm install
npm run setup -- --host auth.yourdomain.com --docs docs.yourdomain.com
```

Setup creates your signing key, pins it in the server, SDK and docs, and writes your secrets to
`cloudflare/.dev.vars`. **Back that file up**, and never commit it.

Create the storage, then copy the IDs into `cloudflare/wrangler.toml`:

```bash
npx wrangler login
npx wrangler d1 create opela-auth-db
npx wrangler kv namespace create CATALOG_KV
npx wrangler kv namespace create USERS_KV
npx wrangler kv namespace create SESSIONS_KV
npx wrangler kv namespace create MANIFESTS_KV
```

Deploy:

```bash
npm run db:migrate
npx wrangler secret bulk .dev.vars
npm run deploy
cd ../docs-site && npm install && npx wrangler deploy
```

Sign in at your host with the username `admin` and the `ADMIN_PASSWORD` from `.dev.vars`.

To connect an app to your server, follow [sdk/docs/INTEGRATION.md](sdk/docs/INTEGRATION.md). Build the Windows
library with `sdk\build_windows.bat` from an *x64 Native Tools Command Prompt for VS*.

## Development

| Folder | Contents |
|---|---|
| [`cloudflare/`](cloudflare) | The Worker: panel, admin API and app gateway |
| [`sdk/`](sdk) | C++17 client for Windows, plus a C ABI and an iOS bridge |
| [`mcp-server/`](mcp-server) | MCP server for AI assistants |
| [`docs-site/`](docs-site) | Documentation site (a second Worker) |

After running setup, start a local copy and run the checks:

```bash
cd cloudflare
npx wrangler d1 migrations apply opela-auth-db --local
npm run dev
npm run typecheck && npm test
```

### Known limits

- C++ is the only official client. C#, Python and Rust clients are welcome as contributions.
- The Windows device ID includes the OS build, username and computer name, so a major Windows update can change
  it. Reset the key's devices from the panel when that happens.
- The iOS bridge shares the tested C core, but has no automated tests of its own.

## Security

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). It also covers how to
secure your own deployment.

## License

[MIT](LICENSE). Bundled libraries are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
