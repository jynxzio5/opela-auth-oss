# OpelaAuth

Software licensing on Cloudflare Workers: license keys, device binding, resellers and a web panel.
Use our [hosted version](#hosted-version) or [deploy your own](#deploy). Clients talk to it over an encrypted, host-pinned WebSocket protocol (ONP).

## Hosted version

Don't want to run your own server? Use ours:

1. Create an account at **[auth.opela.lol](https://auth.opela.lol)**.
2. Create a product and copy its `ownerId` and `appId`.
3. Download the [C++ SDK for the hosted version](https://auth.opela.lol/downloads/OpelaAuth-CPP-SDK.zip) and follow the [docs](https://auth-docs.opela.lol).

Use that download, not the `sdk/` folder in this repository. Each server has its own signing key, and
the hosted SDK is already set up for ours.

The hosted version is run by the OpelaAuth team, and your products, keys and users are stored on our
Cloudflare account. If you want full control of your data and keys, self-host it as described below.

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

To self-host, you need
You need Node.js 22.2 or newer and a domain on Cloudflare.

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
