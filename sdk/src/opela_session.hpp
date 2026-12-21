#pragma once
#ifndef OPELA_SESSION_HPP
#define OPELA_SESSION_HPP

#include <cstdint>
#include <cstddef>
#include <vector>
#include <map>
#include <string>
#include <memory>

namespace Opela::Protocol {

namespace Constants {
    constexpr uint8_t Magic0 = 0x4F; // 'O'
    constexpr uint8_t Magic1 = 0x4E; // 'N'
    constexpr uint8_t ProtocolVersion = 1;
    constexpr size_t EnvelopeHeaderSize = 8;
    constexpr size_t NonceSize = 12;
    constexpr size_t MacTagSize = 16;
    constexpr size_t PublicKeySize = 32;
    constexpr size_t HandshakeNonceSize = 16;
    constexpr size_t SignatureSize = 64;

    namespace Flags {
        constexpr uint8_t HandshakeSyn = 0x01;
        constexpr uint8_t HandshakeAck = 0x02;
        constexpr uint8_t Encrypted    = 0x08;
        constexpr uint8_t Heartbeat    = 0x10;
        constexpr uint8_t Terminate    = 0x80;
    }

    namespace LogicalOpcode {
        constexpr uint16_t SysPing       = 0x0001;
        constexpr uint16_t SysPong       = 0x0002;
        constexpr uint16_t SysDisconnect = 0x0003;
        constexpr uint16_t AuthToken     = 0x0010;
        constexpr uint16_t AuthResult    = 0x0011;
        constexpr uint16_t RpcCall       = 0x0050;
        constexpr uint16_t RpcReply      = 0x0051;
        constexpr uint16_t GetProducts   = 0x0070;
        constexpr uint16_t GenericJson   = 0x00FF;
    }

    // Pinned Ed25519 Host Public Key: 0000000000000000000000000000000000000000000000000000000000000000
    inline const uint8_t HostPublicKey[32] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};
}

class AntiReplayWindow {
private:
    uint64_t m_maxSequence = 0;
    uint64_t m_bitmap = 0;

public:
    bool Check(uint64_t sequence) const;
    void Commit(uint64_t sequence);
};

class OpcodeTable {
private:
    uint8_t m_seed[32];
    std::map<uint16_t, uint16_t> m_forward;
    std::map<uint16_t, uint16_t> m_reverse;

    uint16_t derivePhysical(uint16_t logical);

public:
    explicit OpcodeTable(const uint8_t seed[32]);
    uint16_t registerLogical(uint16_t logical);
    uint16_t toPhysical(uint16_t logical);
    uint16_t toLogical(uint16_t physical);
};

class Session {
public:
    Session();
    ~Session();

    std::vector<uint8_t> CreateHandshakeSyn();
    bool ProcessHandshakeAck(const uint8_t* ackFrame, size_t ackLen, std::string& errorMsg);

    std::vector<uint8_t> Encrypt(uint16_t logicalOpcode, const uint8_t* payload, size_t payloadLen);
    bool Decrypt(const uint8_t* frame, size_t frameLen, uint16_t& outOpcode, std::vector<uint8_t>& outPayload, std::string& errorMsg);

    bool IsEstablished() const { return m_isEstablished; }
    void Reset();

private:
    bool m_isEstablished = false;
    uint8_t m_clientPrivKey[32] = {0};
    uint8_t m_clientPubKey[32] = {0};
    uint8_t m_localNonce[16] = {0};

    uint8_t m_clientWriteKey[32] = {0};
    uint8_t m_serverWriteKey[32] = {0};
    uint32_t m_epoch = 0;
    uint64_t m_sendSequence = 0;

    AntiReplayWindow m_replayWindow;
    std::unique_ptr<OpcodeTable> m_opcodeTable;
};

} // namespace Opela::Protocol

#endif // OPELA_SESSION_HPP
