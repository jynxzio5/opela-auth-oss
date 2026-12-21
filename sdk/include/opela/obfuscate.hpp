#pragma once
#ifndef OPELA_OBFUSCATE_HPP
#define OPELA_OBFUSCATE_HPP

#include <cstddef>
#include <cstdint>
#include <string>

namespace Opela {
namespace Obfuscation {

constexpr uint32_t Fnv1aHash(const char* str, uint32_t hash = 2166136261u) {
    return (*str == 0) ? hash : Fnv1aHash(str + 1, (hash ^ static_cast<uint8_t>(*str)) * 16777619u);
}

template <size_t N, uint32_t Seed>
struct ObfuscatedString {
    char m_cipher[N];

    constexpr ObfuscatedString(const char (&str)[N]) : m_cipher{} {
        for (size_t i = 0; i < N; ++i) {
            uint32_t val = Seed + static_cast<uint32_t>(i * 7);
            val = (val ^ 0x6C) * 16777619u;
            uint8_t key = static_cast<uint8_t>(val & 0xFF);
            if (key == 0) key = 0xAA;
            m_cipher[i] = static_cast<char>(str[i] ^ key);
        }
    }
};

} // namespace Obfuscation
} // namespace Opela

#define OPELA_OBF_CALC_SEED(line) (Opela::Obfuscation::Fnv1aHash(__TIME__) ^ (static_cast<uint32_t>(line) * 16777619u))

#define OPELA_OBFUSCATE(s) \
    ([]() -> const char* { \
        static constexpr uint32_t seed = OPELA_OBF_CALC_SEED(__LINE__); \
        static constexpr auto obf = Opela::Obfuscation::ObfuscatedString<sizeof(s), seed>(s); \
        thread_local char plain[sizeof(s)]; \
        for (size_t i = 0; i < sizeof(s); ++i) { \
            uint32_t val = seed + static_cast<uint32_t>(i * 7); \
            val = (val ^ 0x6C) * 16777619u; \
            uint8_t key = static_cast<uint8_t>(val & 0xFF); \
            if (key == 0) key = 0xAA; \
            plain[i] = static_cast<char>(obf.m_cipher[i] ^ key); \
        } \
        return plain; \
    }())

#define OPELA_OBFUSCATE_STR(s) (std::string(OPELA_OBFUSCATE(s)))

#endif // OPELA_OBFUSCATE_HPP
