#pragma once
#include "onp.h"
#include <vector>
#include <string>
#include <stdexcept>
#include <cstdint>

namespace onp {

class OnpException : public std::runtime_error {
public:
    explicit OnpException(const std::string& message) : std::runtime_error(message) {}
};

class Session {
public:
    Session() {
        m_session = onp_session_create();
        if (!m_session) {
            throw OnpException("Failed to allocate ONP session.");
        }
    }

    ~Session() {
        if (m_session) {
            onp_session_destroy(m_session);
            m_session = nullptr;
        }
    }

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    Session(Session&& other) noexcept : m_session(other.m_session) {
        other.m_session = nullptr;
    }

    Session& operator=(Session&& other) noexcept {
        if (this != &other) {
            if (m_session) {
                onp_session_destroy(m_session);
            }
            m_session = other.m_session;
            other.m_session = nullptr;
        }
        return *this;
    }

    void Reset() {
        if (m_session) {
            onp_session_reset(m_session);
        }
    }

    bool IsEstablished() const {
        return m_session ? (onp_session_is_established(m_session) != 0) : false;
    }

    std::vector<uint8_t> CreateHandshakeSyn() {
        uint8_t buf[128];
        size_t len = 0;
        int rc = onp_session_create_syn(m_session, buf, sizeof(buf), &len);
        if (rc != ONP_OK) {
            throw OnpException("Failed to create ONP Handshake SYN frame.");
        }
        return std::vector<uint8_t>(buf, buf + len);
    }

    bool ProcessHandshakeAck(const uint8_t* ackBuf, size_t ackLen, std::string& error) {
        char errBuf[256] = {0};
        int rc = onp_session_process_ack(m_session, ackBuf, ackLen, errBuf, sizeof(errBuf));
        if (rc != ONP_OK) {
            error = errBuf[0] ? errBuf : "Failed to process Handshake ACK.";
            return false;
        }
        return true;
    }

    bool ProcessHandshakeAck(const std::vector<uint8_t>& ackFrame, std::string& error) {
        return ProcessHandshakeAck(ackFrame.data(), ackFrame.size(), error);
    }

    std::vector<uint8_t> Encrypt(uint16_t logicalOpcode, const uint8_t* payload, size_t payloadLen) {
        // Upper bound for encrypted frame: Header(8) + Nonce(12) + Opcode(2) + Payload + Tag(16)
        size_t maxLen = 8 + 12 + 2 + payloadLen + 16 + 64;
        std::vector<uint8_t> out(maxLen);
        size_t actualLen = 0;

        int rc = onp_session_encrypt(m_session, logicalOpcode, payload, payloadLen, out.data(), out.size(), &actualLen);
        if (rc != ONP_OK) {
            throw OnpException("ONP encryption failed with code " + std::to_string(rc));
        }
        out.resize(actualLen);
        return out;
    }

    std::vector<uint8_t> Encrypt(uint16_t logicalOpcode, const std::string& strPayload) {
        return Encrypt(logicalOpcode, reinterpret_cast<const uint8_t*>(strPayload.data()), strPayload.size());
    }

    bool Decrypt(const uint8_t* frameBuf, size_t frameLen, uint16_t& outOpcode, std::vector<uint8_t>& outPayload, std::string& error) {
        if (frameLen < 8) {
            error = "Frame length too short.";
            return false;
        }

        std::vector<uint8_t> decBuf(frameLen);
        size_t decLen = 0;
        char errBuf[256] = {0};

        int rc = onp_session_decrypt(m_session, frameBuf, frameLen, &outOpcode, decBuf.data(), decBuf.size(), &decLen, errBuf, sizeof(errBuf));
        if (rc != ONP_OK) {
            error = errBuf[0] ? errBuf : "Decryption failed.";
            return false;
        }
        decBuf.resize(decLen);
        outPayload = std::move(decBuf);
        return true;
    }

    bool Decrypt(const std::vector<uint8_t>& frame, uint16_t& outOpcode, std::vector<uint8_t>& outPayload, std::string& error) {
        return Decrypt(frame.data(), frame.size(), outOpcode, outPayload, error);
    }

    onp_session_t* RawHandle() const { return m_session; }

private:
    onp_session_t* m_session = nullptr;
};

} // namespace onp
