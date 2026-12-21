#include "../include/opela/onp.hpp"
#include "../include/opela/obfuscate.hpp"
#include "opela_session.hpp"
#include "opela_device.hpp"
#include <mutex>
#include <future>
#include <thread>
#include <atomic>
#include <chrono>
#include <sstream>
#include <iomanip>
#include <bcrypt.h>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

namespace Opela {

static std::string Utf8FromWide(const std::wstring& wstr) {
    if (wstr.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, NULL, 0, NULL, NULL);
    if (len <= 1) return "";
    std::string res(len - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, &res[0], len, NULL, NULL);
    return res;
}

static std::string GenerateGuid() {
    GUID guid;
    if (CoCreateGuid(&guid) == S_OK) {
        char buf[64];
        snprintf(buf, sizeof(buf), "%08x%04x%04x%02x%02x%02x%02x%02x%02x%02x%02x",
                 guid.Data1, guid.Data2, guid.Data3,
                 guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
                 guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
        return std::string(buf);
    }
    return "req-" + std::to_string(GetTickCount64());
}

static std::string SafeGetString(const nlohmann::json& j, const std::string& key, const std::string& defaultVal = "") {
    if (j.contains(key) && !j[key].is_null() && j[key].is_string()) {
        return j[key].get<std::string>();
    }
    return defaultVal;
}

static int B64Value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static std::vector<uint8_t> Base64Decode(const std::string& input) {
    std::vector<uint8_t> out;
    out.reserve(input.size() * 3 / 4);
    int val = 0;
    int valb = -8;
    for (unsigned char c : input) {
        if (c == '=' || c == '\r' || c == '\n' || c == ' ') continue;
        int d = B64Value((char)c);
        if (d < 0) {
            out.clear();
            return out;
        }
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back((uint8_t)((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

static bool DecryptOb1AesGcm(
    const std::vector<uint8_t>& encryptedBlob,
    const std::vector<uint8_t>& aesKey32,
    std::vector<uint8_t>& outPlain,
    std::string& errorMsg) {
    outPlain.clear();
    if (aesKey32.size() != 32) {
        errorMsg = "Invalid AES key length.";
        return false;
    }
    if (encryptedBlob.size() < 3 + 12 + 16 ||
        encryptedBlob[0] != 'O' || encryptedBlob[1] != 'B' || encryptedBlob[2] != '1') {
        errorMsg = "Unknown or truncated runtime blob.";
        return false;
    }

    const uint8_t* iv = encryptedBlob.data() + 3;
    const uint8_t* cipherWithTag = encryptedBlob.data() + 15;
    const size_t cipherWithTagLen = encryptedBlob.size() - 15;
    const size_t cipherLen = cipherWithTagLen - 16;
    const uint8_t* tag = cipherWithTag + cipherLen;

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0);
    if (!NT_SUCCESS(status)) {
        errorMsg = "BCryptOpenAlgorithmProvider failed.";
        return false;
    }

    status = BCryptSetProperty(
        hAlg,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)((wcslen(BCRYPT_CHAIN_MODE_GCM) + 1) * sizeof(wchar_t)),
        0);
    if (!NT_SUCCESS(status)) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        errorMsg = "Failed to set AES-GCM mode.";
        return false;
    }

    status = BCryptGenerateSymmetricKey(
        hAlg, &hKey, nullptr, 0,
        (PUCHAR)aesKey32.data(), (ULONG)aesKey32.size(), 0);
    if (!NT_SUCCESS(status)) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        errorMsg = "Failed to import AES key.";
        return false;
    }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = (PUCHAR)iv;
    authInfo.cbNonce = 12;
    authInfo.pbTag = (PUCHAR)tag;
    authInfo.cbTag = 16;

    outPlain.resize(cipherLen);
    ULONG cbResult = 0;
    status = BCryptDecrypt(
        hKey,
        (PUCHAR)cipherWithTag,
        (ULONG)cipherLen,
        &authInfo,
        nullptr,
        0,
        outPlain.empty() ? nullptr : outPlain.data(),
        (ULONG)outPlain.size(),
        &cbResult,
        0);

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    if (!NT_SUCCESS(status)) {
        outPlain.clear();
        errorMsg = "AES-GCM decryption failed.";
        return false;
    }
    outPlain.resize(cbResult);
    return true;
}

class Client::Impl {
public:
    Config config;
    HINTERNET hSession = NULL;
    HINTERNET hConnect = NULL;
    HINTERNET hWebSocket = NULL;

    Protocol::Session session;
    std::string sessionToken;
    std::string activeKey;

    std::mutex connectMutex;
    std::mutex sendMutex;
    std::mutex pendingMutex;
    std::map<std::string, std::shared_ptr<std::promise<nlohmann::json>>> pending;

    std::atomic<bool> running{false};
    std::unique_ptr<std::thread> receiveThread;
    LogCallback logger;
    std::chrono::steady_clock::time_point lastHeartbeat = std::chrono::steady_clock::now();

    explicit Impl(const Config& cfg) : config(cfg) {}

    ~Impl() {
        Disconnect();
    }

    void Log(const std::string& msg) {
        if (logger) {
            logger(msg);
        }
    }

    bool IsConnected() const {
        return running && hWebSocket != NULL && session.IsEstablished();
    }

    void CleanUpHandles() {
        const bool wasRunning = running.exchange(false);
        if (hWebSocket) {
            if (wasRunning) {
                WinHttpWebSocketShutdown(hWebSocket, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, NULL, 0);
            }
            // Closing the handle aborts the receive thread's blocking read, so the join below returns.
            WinHttpCloseHandle(hWebSocket);
        }
        if (receiveThread && receiveThread->joinable()) {
            if (receiveThread->get_id() == std::this_thread::get_id()) {
                receiveThread->detach(); // Called from a log callback on the receive thread itself.
            } else {
                receiveThread->join();
            }
        }
        receiveThread.reset();
        if (hConnect) {
            WinHttpCloseHandle(hConnect);
            hConnect = NULL;
        }
        if (hSession) {
            WinHttpCloseHandle(hSession);
            hSession = NULL;
        }

        {
            std::lock_guard<std::mutex> lock(sendMutex);
            hWebSocket = NULL;
            session.Reset();
        }

        std::lock_guard<std::mutex> lock(pendingMutex);
        for (auto& [id, prom] : pending) {
            try {
                prom->set_exception(std::make_exception_ptr(std::runtime_error("Connection disconnected.")));
            } catch (...) {}
        }
        pending.clear();
    }

    void Disconnect() {
        std::lock_guard<std::mutex> lock(connectMutex);
        if (!sessionToken.empty() && IsConnected()) {
            try {
                nlohmann::json args = {
                    { "sessionToken", sessionToken },
                    { "hwid", DeviceIdentity::GetHwid() },
                    { "deviceId", DeviceIdentity::GetDeviceId() }
                };
                SendRpc("Revoke", args, 2000); // Never reconnects: connectMutex is already held.
            } catch (...) {}
        }
        CleanUpHandles();
    }

    bool Connect(std::string& errorMsg) {
        std::lock_guard<std::mutex> lock(connectMutex);
        if (IsConnected()) {
            return true;
        }

        CleanUpHandles();
        Log("[OpelaAuth] Connecting to WebSocket gateway at " + Utf8FromWide(config.host) + "...");

        hSession = WinHttpOpen(L"OpelaAuthClient/2.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) {
            errorMsg = "Failed to initialize WinHttp session. Error: " + std::to_string(GetLastError());
            Log("[OpelaAuth] " + errorMsg);
            return false;
        }

        hConnect = WinHttpConnect(hSession, config.host.c_str(), config.port, 0);
        if (!hConnect) {
            errorMsg = "Failed to connect to gateway host. Error: " + std::to_string(GetLastError());
            Log("[OpelaAuth] " + errorMsg);
            CleanUpHandles();
            return false;
        }

        HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", config.path.c_str(), NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        if (!hRequest) {
            errorMsg = "Failed to open HTTP request for WebSocket. Error: " + std::to_string(GetLastError());
            Log("[OpelaAuth] " + errorMsg);
            CleanUpHandles();
            return false;
        }

        if (!WinHttpSetOption(hRequest, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0)) {
            errorMsg = "Failed to set WebSocket upgrade option. Error: " + std::to_string(GetLastError());
            Log("[OpelaAuth] " + errorMsg);
            WinHttpCloseHandle(hRequest);
            CleanUpHandles();
            return false;
        }

        std::wstring headerStr = L"X-Opela-Client: " + config.clientHeader + L"\r\n";
        WinHttpAddRequestHeaders(hRequest, headerStr.c_str(), -1L, WINHTTP_ADDREQ_FLAG_ADD);

        if (!WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
            errorMsg = "Failed to send WebSocket upgrade request. Error: " + std::to_string(GetLastError());
            Log("[OpelaAuth] " + errorMsg);
            WinHttpCloseHandle(hRequest);
            CleanUpHandles();
            return false;
        }

        if (!WinHttpReceiveResponse(hRequest, NULL)) {
            errorMsg = "Failed to receive WebSocket upgrade response. Error: " + std::to_string(GetLastError());
            Log("[OpelaAuth] " + errorMsg);
            WinHttpCloseHandle(hRequest);
            CleanUpHandles();
            return false;
        }

        DWORD dwStatusCode = 0;
        DWORD dwSize = sizeof(dwStatusCode);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &dwStatusCode, &dwSize, WINHTTP_NO_HEADER_INDEX);

        if (dwStatusCode != 101) {
            errorMsg = "Gateway rejected WebSocket upgrade (HTTP " + std::to_string(dwStatusCode) + ").";
            Log("[OpelaAuth] " + errorMsg);
            WinHttpCloseHandle(hRequest);
            CleanUpHandles();
            return false;
        }

        hWebSocket = WinHttpWebSocketCompleteUpgrade(hRequest, NULL);
        WinHttpCloseHandle(hRequest);

        if (!hWebSocket) {
            errorMsg = "Failed to complete WebSocket upgrade. Error: " + std::to_string(GetLastError());
            Log("[OpelaAuth] " + errorMsg);
            CleanUpHandles();
            return false;
        }

        // Automatic keep-alive pings (every 15s) to prevent Cloudflare/NAT idle drops
        DWORD keepAliveMs = 15000;
        WinHttpSetOption(hWebSocket, WINHTTP_OPTION_WEB_SOCKET_KEEPALIVE_INTERVAL, &keepAliveMs, sizeof(keepAliveMs));

        Log("[OpelaAuth] WebSocket connected. Initializing ONP cryptographic handshake...");

        // 1. Send Handshake SYN
        std::vector<uint8_t> syn;
        try {
            syn = session.CreateHandshakeSyn();
        } catch (const std::exception& ex) {
            errorMsg = ex.what();
            CleanUpHandles();
            return false;
        }
        DWORD dwErr = WinHttpWebSocketSend(hWebSocket, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, syn.data(), (DWORD)syn.size());
        if (dwErr != ERROR_SUCCESS) {
            errorMsg = "Failed to send ONP Handshake SYN.";
            CleanUpHandles();
            return false;
        }

        // 2. Receive Handshake ACK
        std::vector<uint8_t> ackBuf(1024);
        DWORD dwBytesRead = 0;
        WINHTTP_WEB_SOCKET_BUFFER_TYPE eType;
        dwErr = WinHttpWebSocketReceive(hWebSocket, ackBuf.data(), (DWORD)ackBuf.size(), &dwBytesRead, &eType);
        if (dwErr != ERROR_SUCCESS || dwBytesRead == 0) {
            errorMsg = "Failed to receive ONP Handshake ACK from gateway.";
            CleanUpHandles();
            return false;
        }

        std::string ackErr;
        if (!session.ProcessHandshakeAck(ackBuf.data(), dwBytesRead, ackErr)) {
            errorMsg = "ONP Handshake verification failed: " + ackErr;
            Log("[OpelaAuth] " + errorMsg);
            CleanUpHandles();
            return false;
        }

        running = true;
        receiveThread = std::make_unique<std::thread>(&Impl::ReceiveLoop, this, hWebSocket);

        Log("[OpelaAuth] ONP Session successfully established. ChaCha20-Poly1305 zero-knowledge encryption active.");
        return true;
    }

    void EnsureConnected() {
        if (!IsConnected()) {
            std::string err;
            if (!Connect(err)) {
                throw std::runtime_error("Failed to connect to gateway: " + err);
            }
        }
    }

    void ReceiveLoop(HINTERNET socket) {
        std::vector<uint8_t> readBuffer(65536);
        std::vector<uint8_t> messageAccumulator;

        while (running) {
            DWORD dwBytesRead = 0;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE eType;
            DWORD dwErr = WinHttpWebSocketReceive(socket, readBuffer.data(), (DWORD)readBuffer.size(), &dwBytesRead, &eType);

            if (dwErr != ERROR_SUCCESS) {
                Log("[OpelaAuth] Receive failed or closed: " + std::to_string(dwErr));
                break;
            }

            if (eType == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) {
                Log("[OpelaAuth] Remote gateway closed WebSocket.");
                break;
            }

            if (eType == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE ||
                eType == WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE) {
                messageAccumulator.insert(messageAccumulator.end(), readBuffer.begin(), readBuffer.begin() + dwBytesRead);

                if (eType == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE) {
                    uint16_t logicalOpcode = 0;
                    std::vector<uint8_t> payload;
                    std::string decErr;

                    if (session.Decrypt(messageAccumulator.data(), messageAccumulator.size(), logicalOpcode, payload, decErr)) {
                        if (logicalOpcode == Protocol::Constants::LogicalOpcode::RpcReply ||
                            logicalOpcode == Protocol::Constants::LogicalOpcode::GenericJson) {
                            try {
                                std::string jsonStr((char*)payload.data(), payload.size());
                                auto reply = nlohmann::json::parse(jsonStr);
                                std::string id = reply.value("id", "");

                                std::shared_ptr<std::promise<nlohmann::json>> prom;
                                {
                                    std::lock_guard<std::mutex> lock(pendingMutex);
                                    auto it = pending.find(id);
                                    if (it != pending.end()) {
                                        prom = it->second;
                                        pending.erase(it);
                                    }
                                }

                                if (prom) {
                                    if (reply.value("ok", false)) {
                                        prom->set_value(reply.contains("data") ? reply["data"] : nlohmann::json(nullptr));
                                    } else {
                                        std::string msg = "RPC call failed.";
                                        if (reply.contains("error") && reply["error"].contains("message")) {
                                            msg = reply["error"]["message"].get<std::string>();
                                        }
                                        prom->set_exception(std::make_exception_ptr(std::runtime_error(msg)));
                                    }
                                }
                            } catch (const std::exception& ex) {
                                Log("[OpelaAuth] Error parsing RPC reply JSON: " + std::string(ex.what()));
                            }
                        } else if (logicalOpcode == Protocol::Constants::LogicalOpcode::SysPong) {
                            Log("[OpelaAuth] Received SysPong heartbeat.");
                        }
                    } else {
                        Log("[OpelaAuth] Decrypt failed: " + decErr);
                    }

                    messageAccumulator.clear();
                }
            }
        }

        running = false;
        std::lock_guard<std::mutex> lock(pendingMutex);
        for (auto& [id, prom] : pending) {
            try {
                prom->set_exception(std::make_exception_ptr(std::runtime_error("WebSocket disconnected.")));
            } catch (...) {}
        }
        pending.clear();
    }

    nlohmann::json CallRpc(const std::string& method, nlohmann::json args = nlohmann::json::object(), int timeoutMs = 15000) {
        EnsureConnected();
        return SendRpc(method, std::move(args), timeoutMs);
    }

    nlohmann::json SendRpc(const std::string& method, nlohmann::json args, int timeoutMs) {
        std::string id = GenerateGuid();

        // Auto-inject session context
        if (!sessionToken.empty() && !args.contains("sessionToken")) {
            args["sessionToken"] = sessionToken;
        }
        if (!activeKey.empty() && !args.contains("key") && !args.contains("licenseKey")) {
            args["key"] = activeKey;
        }
        if (!args.contains("hwid")) {
            args["hwid"] = DeviceIdentity::GetHwid();
        }
        if (!args.contains("deviceId")) {
            args["deviceId"] = DeviceIdentity::GetDeviceId();
        }
        if (!config.ownerId.empty() && !args.contains("ownerId")) {
            args["ownerId"] = config.ownerId;
        }
        if (!config.appId.empty() && !args.contains("appId") && !args.contains("productId")) {
            args["appId"] = config.appId;
        }

        nlohmann::json rpcMsg = {
            { "id", id },
            { "method", method },
            { "args", args }
        };

        std::string serialized = rpcMsg.dump();

        auto prom = std::make_shared<std::promise<nlohmann::json>>();
        auto fut = prom->get_future();

        {
            std::lock_guard<std::mutex> lock(pendingMutex);
            pending[id] = prom;
        }

        try {
            std::vector<uint8_t> frame;
            {
                std::lock_guard<std::mutex> lock(sendMutex);
                frame = session.Encrypt(Protocol::Constants::LogicalOpcode::RpcCall, (const uint8_t*)serialized.data(), serialized.size());
                DWORD dwErr = WinHttpWebSocketSend(hWebSocket, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, frame.data(), (DWORD)frame.size());
                if (dwErr != ERROR_SUCCESS) {
                    throw std::runtime_error("WinHttpWebSocketSend failed: " + std::to_string(dwErr));
                }
            }

            if (fut.wait_for(std::chrono::milliseconds(timeoutMs)) == std::future_status::timeout) {
                {
                    std::lock_guard<std::mutex> lock(pendingMutex);
                    pending.erase(id);
                }
                throw std::runtime_error("RPC call timed out: " + method);
            }

            return fut.get();
        } catch (...) {
            {
                std::lock_guard<std::mutex> lock(pendingMutex);
                pending.erase(id);
            }
            throw;
        }
    }
};

Client::Client(const Config& config) : m_impl(std::make_unique<Impl>(config)) {}
Client::~Client() = default;

bool Client::Connect(std::string& errorMsg) { return m_impl->Connect(errorMsg); }
void Client::Disconnect() { m_impl->Disconnect(); }
bool Client::IsConnected() const { return m_impl->IsConnected(); }

void Client::SetConfig(const Config& config) { m_impl->config = config; }
const Config& Client::GetConfig() const { return m_impl->config; }
void Client::SetLogger(LogCallback logger) { m_impl->logger = logger; }

void Client::RestoreSession(const std::string& token) { m_impl->sessionToken = token; }
std::string Client::GetSessionToken() const { return m_impl->sessionToken; }
void Client::ClearSession() { m_impl->sessionToken.clear(); m_impl->activeKey.clear(); }
void Client::SetActiveKey(const std::string& key) { m_impl->activeKey = key; }
std::string Client::GetActiveKey() const { return m_impl->activeKey; }

std::string Client::GetDeviceId() { return DeviceIdentity::GetDeviceId(); }
std::string Client::GetHwid() { return DeviceIdentity::GetHwid(); }

nlohmann::json Client::CallRpc(const std::string& method, nlohmann::json args, int timeoutMs) {
    return m_impl->CallRpc(method, args, timeoutMs);
}

InitResult Client::Init(std::string& errorMsg) {
    InitResult res;
    try {
        nlohmann::json args = {
            { "ownerId", m_impl->config.ownerId },
            { "appId", m_impl->config.appId },
            { "version", m_impl->config.version }
        };
        auto data = m_impl->CallRpc(OPELA_OBFUSCATE("Init"), args);
        res.success = true;
        res.message = SafeGetString(data, "message", "Initialized");
        res.ownerId = SafeGetString(data, "ownerId", m_impl->config.ownerId);
        res.appId = SafeGetString(data, "appId", m_impl->config.appId);
        res.name = SafeGetString(data, "name", "");
        res.version = SafeGetString(data, "version", m_impl->config.version);
        res.minVersion = SafeGetString(data, "minVersion", "");
        res.downloadUrl = SafeGetString(data, "downloadUrl", "");
    } catch (const std::exception& ex) {
        res.success = false;
        res.errorMessage = ex.what();
        errorMsg = ex.what();
    }
    return res;
}

AuthResult Client::AuthenticateKey(const std::string& key) {
    AuthResult auth;
    try {
        auto audit = Shield::RunAudit();
        nlohmann::json args = {
            { "key", key },
            { "ownerId", m_impl->config.ownerId },
            { "appId", m_impl->config.appId },
            { "hwid", DeviceIdentity::GetHwid() },
            { "deviceId", DeviceIdentity::GetDeviceId() },
            { "checksum", audit.textChecksum },
            { "checksumHex", Shield::GetTextSectionHashHex() },
            { "isClean", audit.isClean },
            { "flags", audit.flags }
        };

        auto data = m_impl->CallRpc(OPELA_OBFUSCATE("AuthenticateKey"), args);
        auth.success = true;
        auth.raw = data;
        auth.userRef = SafeGetString(data, "userRef", "key:" + key);

        if (data.contains("account") && data["account"].is_object()) {
            auth.username = SafeGetString(data["account"], "username", key);
            auth.status = SafeGetString(data["account"], "status", "active");
            auth.isGuest = data["account"].value("isGuest", false);
            auth.isVip = data["account"].value("isVip", false);
            auth.tier = SafeGetString(data["account"], "tier", auth.isVip ? "VIP" : "Normal");
        } else {
            auth.username = SafeGetString(data, "username", key);
            auth.status = SafeGetString(data, "status", "active");
            auth.isGuest = false;
            auth.isVip = data.value("isVip", false);
            auth.tier = SafeGetString(data, "tier", auth.isVip ? "VIP" : "Normal");
        }

        auth.expiresAt = SafeGetString(data, "expiresAt", "Lifetime");
        auth.sessionToken = SafeGetString(data, "sessionToken", "");

        m_impl->sessionToken = auth.sessionToken;
        m_impl->activeKey = key;
        m_impl->lastHeartbeat = std::chrono::steady_clock::now();
    } catch (const std::exception& ex) {
        auth.success = false;
        auth.errorMessage = ex.what();
    }
    return auth;
}

AuthResult Client::Authenticate(const std::string& username, const std::string& password) {
    AuthResult auth;
    try {
        auto audit = Shield::RunAudit();
        nlohmann::json args = {
            { "username", username },
            { "password", password },
            { "hwid", DeviceIdentity::GetHwid() },
            { "deviceId", DeviceIdentity::GetDeviceId() },
            { "checksum", audit.textChecksum },
            { "checksumHex", Shield::GetTextSectionHashHex() },
            { "isClean", audit.isClean },
            { "flags", audit.flags }
        };

        auto data = m_impl->CallRpc(OPELA_OBFUSCATE("Authenticate"), args);
        auth.success = true;
        auth.raw = data;
        auth.userRef = SafeGetString(data, "userRef", "");
        auth.username = SafeGetString(data, "username", username);
        auth.sessionToken = SafeGetString(data, "sessionToken", "");
        auth.status = SafeGetString(data, "status", "active");

        if (data.contains("account") && data["account"].is_object()) {
            auth.isGuest = data["account"].value("isGuest", false);
            auth.isVip = data["account"].value("isVip", false);
            auth.tier = SafeGetString(data["account"], "tier", auth.isVip ? "VIP" : "Normal");
        }

        m_impl->sessionToken = auth.sessionToken;
        m_impl->lastHeartbeat = std::chrono::steady_clock::now();
    } catch (const std::exception& ex) {
        auth.success = false;
        auth.errorMessage = ex.what();
    }
    return auth;
}

AuthResult Client::Register(const std::string& username, const std::string& password) {
    AuthResult auth;
    try {
        nlohmann::json args = {
            { "username", username },
            { "password", password },
            { "hwid", DeviceIdentity::GetHwid() },
            { "deviceId", DeviceIdentity::GetDeviceId() }
        };

        auto data = m_impl->CallRpc(OPELA_OBFUSCATE("Register"), args);
        auth.success = true;
        auth.raw = data;
        auth.userRef = SafeGetString(data, "userRef", "");
        auth.username = SafeGetString(data, "username", username);
        auth.sessionToken = SafeGetString(data, "sessionToken", "");
        auth.status = SafeGetString(data, "status", "active");

        m_impl->sessionToken = auth.sessionToken;
    } catch (const std::exception& ex) {
        auth.success = false;
        auth.errorMessage = ex.what();
    }
    return auth;
}

bool Client::Heartbeat(std::string& errorMsg) {
    try {
        auto audit = Shield::RunAudit();
        nlohmann::json args = {
            { "hwid", DeviceIdentity::GetHwid() },
            { "deviceId", DeviceIdentity::GetDeviceId() },
            { "isClean", audit.isClean },
            { "checksum", audit.textChecksum },
            { "checksumHex", Shield::GetTextSectionHashHex() },
            { "flags", audit.flags },
            { "debugger", audit.debuggerPresent || audit.hardwareBreakpointsDetected }
        };
        m_impl->CallRpc(OPELA_OBFUSCATE("Heartbeat"), args, 12000);
        m_impl->lastHeartbeat = std::chrono::steady_clock::now();
        return audit.isClean && !Shield::IsPoisoned();
    } catch (const std::exception& ex) {
        errorMsg = ex.what();
        Shield::Poison();
        return false;
    }
}

std::vector<EntitlementInfo> Client::GetEntitlements(std::string& errorMsg) {
    std::vector<EntitlementInfo> list;
    try {
        auto data = m_impl->CallRpc(OPELA_OBFUSCATE("GetEntitlements"), nlohmann::json::object());
        if (data.is_array()) {
            for (const auto& item : data) {
                EntitlementInfo ent;
                ent.productId = SafeGetString(item, "productId", "");
                ent.isEntitled = item.value("isEntitled", false);
                ent.expiresAt = SafeGetString(item, "expiresAt", "Lifetime");
                ent.licenseKey = SafeGetString(item, "licenseKey", "");
                ent.isVip = item.value("isVip", false);
                ent.tier = SafeGetString(item, "tier", ent.isVip ? "VIP" : "Normal");
                list.push_back(ent);
            }
        }
    } catch (const std::exception& ex) {
        errorMsg = ex.what();
    }
    return list;
}

bool Client::ActivateKey(const std::string& productId, const std::string& licenseKey, std::string& errorMsg) {
    try {
        nlohmann::json args = {
            { "productId", productId },
            { "licenseKey", licenseKey },
            { "hwid", DeviceIdentity::GetHwid() },
            { "deviceId", DeviceIdentity::GetDeviceId() }
        };
        m_impl->CallRpc(OPELA_OBFUSCATE("ActivateKey"), args);
        return true;
    } catch (const std::exception& ex) {
        errorMsg = ex.what();
        return false;
    }
}

LaunchGrant Client::AuthorizeProduct(const std::string& productId) {
    LaunchGrant grant;
    try {
        auto audit = Shield::RunAudit();
        nlohmann::json args = {
            { "productId", productId },
            { "hwid", DeviceIdentity::GetHwid() },
            { "deviceId", DeviceIdentity::GetDeviceId() },
            { "checksum", audit.textChecksum },
            { "checksumHex", Shield::GetTextSectionHashHex() },
            { "isClean", audit.isClean },
            { "flags", audit.flags },
            { "debugger", audit.debuggerPresent || audit.hardwareBreakpointsDetected }
        };
        auto data = m_impl->CallRpc(OPELA_OBFUSCATE("AuthorizeProduct"), args);
        grant.success = true;
        grant.productId = SafeGetString(data, "productId", productId);
        grant.grantToken = SafeGetString(data, "grantToken", "");
        grant.executionSeed = SafeGetString(data, "executionSeed", "");
        grant.expiresAt = SafeGetString(data, "expiresAt", "");
        grant.licenseExpiresAt = SafeGetString(data, "licenseExpiresAt", "Lifetime");

        if (data.contains("runtime") && data["runtime"].is_object()) {
            const auto& runtime = data["runtime"];
            grant.runtimeDelivery = SafeGetString(runtime, "delivery", "");
            if (runtime.contains("files") && runtime["files"].is_array()) {
                for (const auto& item : runtime["files"]) {
                    if (!item.is_object()) continue;
                    RuntimeBlobFile file;
                    file.fileName = SafeGetString(item, "fileName");
                    file.grantId = SafeGetString(item, "grantId", "");
                    file.blobUrl = SafeGetString(item, "blobUrl", "");
                    file.key = SafeGetString(item, "key", "");
                    file.sha256 = SafeGetString(item, "sha256", "");
                    if (item.contains("sizeBytes") && item["sizeBytes"].is_number()) {
                        file.sizeBytes = item["sizeBytes"].get<std::uint64_t>();
                    }
                    if (!file.blobUrl.empty() && !file.key.empty()) {
                        grant.runtimeFiles.push_back(std::move(file));
                    }
                }
            }
        }

        m_impl->lastHeartbeat = std::chrono::steady_clock::now();
    } catch (const std::exception& ex) {
        grant.success = false;
        grant.errorMessage = ex.what();
    }
    return grant;
}

bool Client::FetchRuntimeBlob(const RuntimeBlobFile& file, std::vector<uint8_t>& outPlain, std::string& errorMsg) {
    outPlain.clear();
    if (file.blobUrl.empty() || file.key.empty()) {
        errorMsg = "Runtime blob descriptor is incomplete.";
        return false;
    }

    auto key = Base64Decode(file.key);
    if (key.size() != 32) {
        errorMsg = "Invalid runtime blob key.";
        return false;
    }

    std::string token = GetSessionToken();
    if (token.empty()) {
        errorMsg = "Not authenticated.";
        return false;
    }

    std::wstring wUrl(file.blobUrl.begin(), file.blobUrl.end());
    URL_COMPONENTSW urlComp = { sizeof(urlComp) };
    wchar_t hostName[256] = { 0 };
    wchar_t urlPath[2048] = { 0 };
    urlComp.lpszHostName = hostName;
    urlComp.dwHostNameLength = ARRAYSIZE(hostName);
    urlComp.lpszUrlPath = urlPath;
    urlComp.dwUrlPathLength = ARRAYSIZE(urlPath);

    if (!WinHttpCrackUrl(wUrl.c_str(), (DWORD)wUrl.length(), 0, &urlComp)) {
        errorMsg = "Invalid blob URL.";
        return false;
    }

    HINTERNET hSession = WinHttpOpen(L"OpelaAuthClient/2.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        errorMsg = "WinHttpOpen failed.";
        return false;
    }

    HINTERNET hConnect = WinHttpConnect(hSession, hostName, urlComp.nPort, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        errorMsg = "Failed to connect to blob host.";
        return false;
    }

    DWORD flags = (urlComp.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", urlPath, NULL, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        errorMsg = "Failed to create blob request.";
        return false;
    }

    std::wstring headers = L"X-Opela-Client: " + m_impl->config.clientHeader + L"\r\n";
    headers += L"Authorization: Bearer " + std::wstring(token.begin(), token.end()) + L"\r\n";

    if (!WinHttpSendRequest(hRequest, headers.c_str(), (DWORD)headers.length(),
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(hRequest, NULL)) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        errorMsg = "Blob download request failed.";
        return false;
    }

    DWORD statusCode = 0;
    DWORD statusSize = sizeof(statusCode);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);
    if (statusCode != 200) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        errorMsg = "Blob download HTTP " + std::to_string(statusCode);
        return false;
    }

    std::vector<uint8_t> encrypted;
    std::vector<char> buffer(64 * 1024);
    while (true) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &available) || available == 0) break;
        DWORD read = 0;
        DWORD toRead = (available < (DWORD)buffer.size()) ? available : (DWORD)buffer.size();
        if (!WinHttpReadData(hRequest, buffer.data(), toRead, &read) || read == 0) break;
        encrypted.insert(encrypted.end(), (uint8_t*)buffer.data(), (uint8_t*)buffer.data() + read);
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);

    if (encrypted.empty()) {
        errorMsg = "Blob download returned empty body.";
        return false;
    }

    return DecryptOb1AesGcm(encrypted, key, outPlain, errorMsg);
}

bool Client::Tick() {
    if (Shield::IsPoisoned()) {
        return false;
    }
    if (!m_impl->IsConnected() || m_impl->sessionToken.empty()) {
        return false;
    }
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - m_impl->lastHeartbeat).count();
    if (elapsed > 90) {
        Shield::Poison();
        return false;
    }
    if (Shield::HasPebDebugger()) {
        Shield::Poison();
        return false;
    }
    return true;
}

bool Client::IsSessionValid() const {
    return !Shield::IsPoisoned() && m_impl->IsConnected() && !m_impl->sessionToken.empty();
}

void Client::EraseHeaders() {
    Shield::ErasePEHeaders();
}

} // namespace Opela
