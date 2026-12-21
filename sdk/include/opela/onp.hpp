#pragma once
#ifndef OPELA_ONP_HPP
#define OPELA_ONP_HPP

#include <string>
#include <vector>
#include <cstdint>
#include <memory>
#include <functional>
#include <windows.h>
#include <winhttp.h>
#include "json.hpp"
#include "shield.hpp"

namespace Opela {

struct Config {
    std::wstring host = L"auth.example.com";
    INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
    std::wstring path = L"/ws";
    std::string ownerId = "";
    std::string appId = "";
    std::string version = "1.0.0";
    std::wstring clientHeader = L"opela-sdk";
};

struct AuthResult {
    bool success = false;
    std::string userRef;
    std::string username;
    std::string sessionToken;
    std::string status = "active";
    bool isGuest = false;
    bool isVip = false;
    std::string tier = "Normal";
    std::string expiresAt;
    std::string errorMessage;
    nlohmann::json raw;
};

struct EntitlementInfo {
    std::string productId;
    bool isEntitled = false;
    std::string expiresAt; // ISO timestamp or "Lifetime"
    std::string licenseKey;
    bool isVip = false;
    std::string tier = "Normal";
};

struct RuntimeBlobFile {
    std::string fileName;
    std::string grantId;
    std::string blobUrl;
    std::string key;       // AES-256 key (base64), from ONP only
    std::string sha256;
    std::uint64_t sizeBytes = 0;
};

struct LaunchGrant {
    bool success = false;
    std::string productId;
    std::string grantToken;
    std::string executionSeed;
    std::string expiresAt;
    std::string licenseExpiresAt;
    std::string runtimeDelivery; // aes-256-gcm-blob
    std::vector<RuntimeBlobFile> runtimeFiles;
    std::string errorMessage;
};

struct InitResult {
    bool success = false;
    std::string message;
    std::string ownerId;
    std::string appId;
    std::string name;
    std::string version;
    std::string minVersion;
    std::string downloadUrl;
    std::string errorMessage;
};

using LogCallback = std::function<void(const std::string& message)>;

class Client {
public:
    explicit Client(const Config& config = Config{});
    ~Client();

    // Connection lifecycle
    bool Connect(std::string& errorMsg);
    void Disconnect();
    bool IsConnected() const;

    // Configuration
    void SetConfig(const Config& config);
    const Config& GetConfig() const;
    void SetLogger(LogCallback logger);

    // Session Management
    void RestoreSession(const std::string& token);
    std::string GetSessionToken() const;
    void ClearSession();
    void SetActiveKey(const std::string& key);
    std::string GetActiveKey() const;

    // High Level Operations
    InitResult Init(std::string& errorMsg);
    AuthResult AuthenticateKey(const std::string& key);
    AuthResult Authenticate(const std::string& username, const std::string& password);
    AuthResult Register(const std::string& username, const std::string& password);
    bool Heartbeat(std::string& errorMsg);
    std::vector<EntitlementInfo> GetEntitlements(std::string& errorMsg);
    bool ActivateKey(const std::string& productId, const std::string& licenseKey, std::string& errorMsg);
    LaunchGrant AuthorizeProduct(const std::string& productId);

    // Secure runtime blob: HTTPS /api/blob/{grantId} + AES-256-GCM decrypt (key from AuthorizeProduct).
    bool FetchRuntimeBlob(const RuntimeBlobFile& file, std::vector<uint8_t>& outPlain, std::string& errorMsg);

    // Continuous Watchdog & Lifecycle
    bool Tick();
    bool IsSessionValid() const;
    void EraseHeaders();

    // Hardware Identifiers (Static utilities)
    static std::string GetDeviceId();
    static std::string GetHwid();

    // Low Level RPC
    nlohmann::json CallRpc(const std::string& method, nlohmann::json args = nlohmann::json::object(), int timeoutMs = 15000);

private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace Opela

#endif // OPELA_ONP_HPP
