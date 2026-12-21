# OpelaAuth

Software licensing on Cloudflare Workers: license keys, device binding, resellers and a web panel.
Clients talk to it over an encrypted, host-pinned WebSocket protocol (ONP).

**[Start with our hosted version](https://auth.opela.lol)** · **[Docs](https://auth-docs.opela.lol)** · [Self-host](#self-hosting)

## Use our hosted version

No server, no Cloudflare account, no setup. Sign up and connect your app.

| | |
|---|---|
| **Panel** | **https://auth.opela.lol** |
| **Docs** | **https://auth-docs.opela.lol** |
| **C++ SDK** | https://auth.opela.lol/downloads/OpelaAuth-CPP-SDK.zip |
| **Gateway** | `wss://auth.opela.lol/ws` |

### 1. Create your account

Open **[auth.opela.lol](https://auth.opela.lol)**, choose **Register**, pick a username and password, and
click **Create Developer Account**.

### 2. Add your product

Click **Add Product** and fill in the name and version. Then open the product with **Manage** and go to
the **SDK Integration** tab. Copy your **Owner ID** and **Product ID**.

### 3. Generate a license key

Go to **Generate Keys**, choose your product and how long the key lasts, and click
**Generate License Keys**. This is the key you give to your customer.

### 4. Connect your app

Download the [C++ SDK](https://auth.opela.lol/downloads/OpelaAuth-CPP-SDK.zip), unzip it, and save this as
`main.cpp` in the same folder:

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

Build it from an *x64 Native Tools Command Prompt for VS*:

```bat
cl /EHsc /std:c++17 /MD /I include main.cpp /link lib\opela_auth.lib winhttp.lib bcrypt.lib advapi32.lib ole32.lib user32.lib
```

Run `main.exe` and enter your key. It locks to that PC the first time it's used. You can reset, extend
or revoke it from the panel at any time.

### 5. Go further

- [Multiple devices per key](https://auth-docs.opela.lol/#multidevice)
- [Resellers](https://auth-docs.opela.lol/#resellers)
- [Discord webhooks](https://auth-docs.opela.lol/#webhooks)
- [Pause and compensate subscriptions](https://auth-docs.opela.lol/#freeze-compensate)
- [Manage everything from an AI assistant](https://auth-docs.opela.lol/#mcp)

Your products, keys and users are stored on our servers. If you'd rather keep them on your own,
self-host it as described below.

---

# Self-hosting

The rest of this page is for running your own copy.

## What's included

| Folder | Contents |
|---|---|
| `cloudflare/` | The Worker: panel, admin API and ONP gateway. D1 stores the data. |
| `sdk/` | C++17 client for Windows, plus a C ABI and an iOS bridge |
| `mcp-server/` | MCP server, so AI tools can manage products and keys |
| `docs-site/` | Documentation site (a second Worker) |

## Features

- Timed, custom and lifetime keys, with one or more devices per key
- Multi-tenant: each developer has their own products, keys, bans, webhooks and API keys
- Resellers with credits and product allowlists
- Pause, freeze and compensate subscriptions during maintenance
- Encrypted file delivery to licensed users (up to 1.4 MB per file)
- Optional auto-pause when a Steam app gets a new build

## Deploy

To self-host, you need Node.js 22.2 or newer and a domain on Cloudflare.

```bash
cd cloudflare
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

## Local development

```bash
cd cloudflare
npx wrangler d1 migrations apply opela-auth-db --local
npm run dev
npm run typecheck && npm test
```

## Connect an app

Create a product in the panel, then follow [sdk/docs/INTEGRATION.md](sdk/docs/INTEGRATION.md).
There are no official C#, Python or Rust clients yet. Contributions are welcome.

To build the Windows library, run `sdk\build_windows.bat` from an *x64 Native Tools Command Prompt*.

## Known limits

- The Windows device ID includes the OS build, username and computer name, so a major Windows update
  can change it. Reset the key's devices from the panel when that happens.
- The iOS bridge shares the tested C core, but has no automated tests of its own.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability and for deployment advice.

## Licence

[MIT](LICENSE). Bundled libraries are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
