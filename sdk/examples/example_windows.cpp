#include <iostream>
#include <string>
#include <thread>
#include <chrono>
#include <vector>
#include <iomanip>
#include "../include/opela/onp.hpp"

// Link system libraries
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")

int main() {
    std::cout << "========================================================\n";
    std::cout << "   OpelaAuth Native C++ SDK with Anti-Tamper Shield     \n";
    std::cout << "========================================================\n\n";

    // -----------------------------------------------------------------
    // 1. Initialize Anti-Tamper Shield
    // -----------------------------------------------------------------
    std::cout << "[*] Initializing Opela Anti-Tamper Shield...\n";
    Opela::Shield::Initialize();

    auto audit = Opela::Shield::RunAudit();
    std::cout << "    - Text Section Checksum : 0x" << std::hex << audit.textChecksum << std::dec << "\n";
    std::cout << "    - Debugger Present      : " << (audit.debuggerPresent ? "YES (DETECTED)" : "No") << "\n";
    std::cout << "    - Hardware Breakpoints  : " << (audit.hardwareBreakpointsDetected ? "YES (DETECTED)" : "No") << "\n";
    std::cout << "    - Analysis Tools Active : " << (audit.analysisToolsDetected ? "YES (DETECTED)" : "No") << "\n";
    std::cout << "    - Integrity Status      : " << (audit.isClean ? "CLEAN" : "COMPROMISED") << "\n\n";

    if (!audit.isClean) {
        std::cerr << "[-] Security violation detected at startup. Poisoning execution context.\n";
        Opela::Shield::Poison();
    }

    // -----------------------------------------------------------------
    // 2. Configure and Connect to Opela Security Gateway
    // -----------------------------------------------------------------
    Opela::Config config;
    config.host = L"auth.example.com";
    config.port = INTERNET_DEFAULT_HTTPS_PORT;
    config.path = L"/ws";
    config.ownerId = "demo_owner";
    config.appId = "demo_app";
    config.version = "1.0.0";

    Opela::Client client(config);

    std::cout << "[+] Device ID: " << Opela::Client::GetDeviceId() << "\n";
    std::cout << "[+] HWID     : " << Opela::Client::GetHwid() << "\n\n";

    std::wcout << L"[*] Connecting to encrypted gateway: " << config.host << L"...\n";
    std::string connErr;
    if (!client.Connect(connErr)) {
        std::cerr << "[-] Connection failed: " << connErr << "\n";
        return 1;
    }
    std::cout << "[+] Encrypted session established (ChaCha20-Poly1305 with rotating opcodes).\n\n";

    // -----------------------------------------------------------------
    // 3. Authenticate License Key
    // -----------------------------------------------------------------
    std::string testKey = "DEMO-LICENSE-KEY";
    std::cout << "[*] Authenticating license key: " << testKey << "...\n";

    auto auth = client.AuthenticateKey(testKey);
    if (!auth.success) {
        std::cout << "[-] License authentication result: " << auth.errorMessage << "\n";
        std::cout << "[*] (Expected if testing with a mock key before DB creation)\n\n";
    } else {
        std::cout << "[+] License Authenticated Successfully!\n";
        std::cout << "    - User Ref     : " << auth.userRef << "\n";
        std::cout << "    - Status       : " << auth.status << "\n";
        std::cout << "    - Tier / VIP   : " << auth.tier << " (" << (auth.isVip ? "VIP" : "Standard") << ")\n";
        std::cout << "    - Expires At   : " << auth.expiresAt << "\n\n";

        // -------------------------------------------------------------
        // 4. Server-Bound Cryptographic Execution Key Derivation
        //    (The core defense: protected code cannot execute without server key)
        // -------------------------------------------------------------
        std::cout << "[*] Requesting launch authorization and cryptographic execution token...\n";
        auto grant = client.AuthorizeProduct("demo_product");
        if (grant.success) {
            std::cout << "[+] Launch grant issued by server!\n";
            std::cout << "    - Grant Token   : " << grant.grantToken << "\n";
            std::cout << "    - Execution Seed: " << grant.executionSeed << "\n\n";

            // Derive 256-bit AES/ChaCha execution key
            uint8_t executionKey[32] = {0};
            Opela::Shield::DeriveExecutionKey(grant.grantToken, grant.executionSeed, Opela::Client::GetHwid(), executionKey);

            std::cout << "[+] Derived 256-bit Execution Key from Server Entropy:\n    [ ";
            for (int i = 0; i < 8; ++i) {
                std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)executionKey[i] << " ";
            }
            std::cout << std::dec << "... ]\n\n";

            // Simulate decrypting protected module/payload
            std::string sensitivePayload = "PROTECTED_MODULE_PAYLOAD";
            std::vector<uint8_t> protectedMemory(sensitivePayload.begin(), sensitivePayload.end());

            // Decrypt on demand
            Opela::Shield::DecryptBuffer(protectedMemory.data(), protectedMemory.size(), executionKey);
            std::cout << "[+] Module decrypted in memory using server-derived key.\n\n";
        }

        // -------------------------------------------------------------
        // 5. Interlocked Heartbeat with Runtime Integrity Telemetry
        // -------------------------------------------------------------
        std::cout << "[*] Transmitting interlocked heartbeat with runtime integrity telemetry...\n";
        std::string hbErr;
        if (client.Heartbeat(hbErr)) {
            std::cout << "[+] Heartbeat acknowledged: Client environment confirmed CLEAN.\n";
        } else {
            std::cerr << "[-] Heartbeat failed / tampering signaled: " << hbErr << "\n";
        }
    }

    std::cout << "\n[*] Disconnecting...\n";
    client.Disconnect();
    std::cout << "[+] Execution complete.\n";

    return 0;
}
