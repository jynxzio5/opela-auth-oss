# OpelaAuth — integrate into your project (ONP + WebSocket)

Easy client setup. No panel source required.

Full docs (humans + AI): https://docs.example.com  
Machine brief: https://docs.example.com/llms.txt  
Spec JSON: https://docs.example.com/spec.json

## 1. Seller gives you

| Value | Where |
|-------|--------|
| Panel | https://auth.example.com |
| WebSocket | `wss://auth.example.com/ws` |
| `ownerId` | Shown when they create the product/app |
| `appId` | Product id from the panel |
| License keys | Generated in the panel |
| Host public key | Pin from your OpelaAuth deploy (`onp.ts`) |

## 2. Client flow (required)

1. Connect WebSocket → ONP handshake  
2. `Init` `{ ownerId, appId, version }`  
3. `License` / `AuthenticateKey` `{ key, hwid, deviceId, ownerId, appId, version }`  
4. `Heartbeat` every ~20s `{ sessionToken, hwid, deviceId }`  
5. Before launch: `AuthorizeProduct` `{ productId }` → returns short-lived **runtime grants**  
6. Download each grant via HTTPS `GET /api/blob/{grantId}` (Bearer session) → decrypt AES-256-GCM with the ONP-delivered key  

Miss heartbeat for **180s** → session dies. Relogin with the key.

### Secure runtime delivery (all products)

Product files are never served from predictable public URLs.

| Step | Channel | What |
|------|---------|------|
| `AuthorizeProduct` | ONP / WSS | Issues per-file `grantId` + AES-256 key (5 min, max 3 downloads) |
| `GET /api/blob/{grantId}` | HTTPS | Returns ciphertext only (`OB1 \|\| iv \|\| ciphertext+tag`) |
| Client | local | Decrypts and verifies the SHA-256 |

Wire format: magic `OB1` + 12-byte IV + AES-256-GCM ciphertext (tag appended).  
Keys never travel on the blob HTTP response — only inside the encrypted ONP grant.

## 3. Protections (server-side)

- ONP encrypted frames + host key pin + anti-replay  
- `ownerId` + `appId` must match the key’s product  
- HWID + deviceId required and locked on first use  
- One live session per key  
- Revoked / suspended / expired / paused app → denied  
- Public product catalog closed (HTTPS `/api/products` → 404)  
- Admin login rate-limited  

## 4. Minimal config struct (example)

```json
{
  "wsUrl": "wss://auth.example.com/ws",
  "ownerId": "YOUR_OWNER_ID",
  "appId": "your-product-id",
  "version": "1.0.0",
  "hostPublicKeyHex": "..."
}
```

## 5. ⚠ Critical Warning: Client-Side Anti-Tampering

ONP guarantees that network traffic cannot be forged, replayed, or spoofed without the host private key. However, local client binaries running on an end-user machine must be architected defensively against disassembly:

1. **Avoid Naive Boolean Checks:** Never write `if (!auth.success) exit();`. In compiled binaries, this is a single conditional jump instruction that can be inverted or NOP-ed out in seconds.
2. **Cryptographic Data Dependency:** Keep critical offsets, configuration tables, or encryption keys on the server. Deliver them dynamically inside `auth.raw` or via `client.CallRpc()`. If an actor skips the authentication call, the essential data is absent and the application crashes.
3. **Heartbeat Coupling:** Couple execution loops, background threads, or render buffers to rolling keys returned in the heartbeat. Do not allow the heartbeat to merely set an isolated boolean variable.
4. **Binary Virtualization:** Always apply code virtualization (e.g. VMProtect / Themida) over entry routines, authentication handlers, and heartbeat loops.
5. **Never Embed Raw Binaries:** Never store unencrypted payloads or executables in static byte arrays in client memory. Stream them encrypted over ONP only after successful authentication.

## 6. Built-in Anti-Tamper Shield (`Opela::Shield`)

The C++ SDK includes `Opela::Shield` (`include/opela/shield.hpp`) providing active runtime protection:

```cpp
#include "opela/onp.hpp"

int main() {
    // 1. Initialize Anti-Tamper Shield (Hides thread, records .text baseline hash)
    Opela::Shield::Initialize();

    // 2. Audit runtime environment (Debugger, Hardware BPs, Byte modifications)
    auto audit = Opela::Shield::RunAudit();
    if (!audit.isClean) {
        Opela::Shield::Poison(); // Silently poison state
    }

    Opela::Client client(config);
    client.Connect(err);

    // 3. Authenticate and request server launch authorization
    auto auth = client.AuthenticateKey("USER-LICENSE-KEY");
    auto grant = client.AuthorizeProduct("my_product");
    // grant.runtimeFiles[] → FetchRuntimeBlob(file, bytes, err) per file

    if (grant.success) {
        // 4. Derive 256-bit execution key from server entropy
        uint8_t executionKey[32] = {0};
        Opela::Shield::DeriveExecutionKey(grant.grantToken, grant.executionSeed, Opela::Client::GetHwid(), executionKey);

        // 5. Decrypt protected memory on-demand
        Opela::Shield::DecryptBuffer(encryptedPayload, payloadSize, executionKey);
    }

    // 6. Heartbeats automatically include runtime integrity telemetry
    client.Heartbeat(err);
}
```

