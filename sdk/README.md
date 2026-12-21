# OpelaAuth Native C++ SDK (ONP Protocol)

Official C++ SDK for OpelaAuth using the **Opela Nexus Protocol (ONP)**: zero-knowledge ChaCha20-Poly1305 frame encryption, dynamic opcode permutation, Ed25519 host key authentication, and hardware-bound anti-replay protection.

---

## 🚀 Quick Integration (Two Ways)

### Option A: Direct Source Drop-In (Recommended)
Add the files in `src/` and `include/` directly into your Visual Studio C++ project:
1. Add `include/opela/onp.hpp` and `include/opela/json.hpp` to your include path.
2. Add the source files to your project:
   - `opela_client.cpp`
   - `opela_session.cpp` & `opela_session.hpp`
   - `opela_device.cpp` & `opela_device.hpp`
   - `sha256.c` & `sha256.h`
   - `monocypher.c` & `monocypher.h`
   - `monocypher-ed25519.c` & `monocypher-ed25519.h`
3. Link `winhttp.lib`, `advapi32.lib`, and `ole32.lib`.
4. Compile with `/std:c++17` or `/std:c++20`. Works with both `/MT` and `/MD`.

### Option B: Link Static Library
1. Add `include/` to your Additional Include Directories.
2. Link `lib/opela_auth.lib`, `winhttp.lib`, `advapi32.lib`, `ole32.lib`.

---

## 💻 Code Example

```cpp
#include <iostream>
#include <opela/onp.hpp>

int main() {
    // 1. Initialize client
    Opela::Config config;
    config.host = L"auth.example.com";
    config.port = INTERNET_DEFAULT_HTTPS_PORT;
    config.path = L"/ws";
    config.ownerId = "YOUR_OWNER_ID";
    config.appId = "YOUR_APP_ID";

    Opela::Client client(config);

    // 2. Connect & Handshake
    std::string err;
    if (!client.Connect(err)) {
        std::cerr << "Connection failed: " << err << std::endl;
        return 1;
    }

    // 3. Authenticate Key
    auto auth = client.AuthenticateKey("XXXX-XXXX-XXXX-XXXX");
    if (!auth.success) {
        std::cerr << "Auth failed: " << auth.errorMessage << std::endl;
        return 1;
    }

    std::cout << "Logged in as: " << auth.username << std::endl;
    std::cout << "Expires: " << auth.expiresAt << std::endl;
    std::cout << "VIP: " << (auth.isVip ? "Yes" : "No") << std::endl;

    // 4. Send Heartbeat periodically (e.g. every 60s)
    client.Heartbeat(err);

    return 0;
}
```

---

## 🔒 Security Architecture
- **Transport**: WinHttp Secure WebSockets (`wss://auth.example.com/ws`)
- **Key Exchange**: Ephemeral X25519 Diffie-Hellman + Ed25519 host identity verification.
- **Payload Encryption**: IETF ChaCha20-Poly1305 with rolling 64-bit sequence numbers.
- **Opcode Protection**: Dynamic physical opcode scrambling derived via HKDF-SHA256.
- **Hardware Binding**: SHA-256 composite HWID matching OpelaAuth console multi-device rules.
