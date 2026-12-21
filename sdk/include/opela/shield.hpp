#pragma once
#ifndef OPELA_SHIELD_HPP
#define OPELA_SHIELD_HPP

#include <windows.h>
#include <winternl.h>
#include <cstdint>
#include <string>
#include <vector>
#include <chrono>
#include <atomic>
#include <cstring>
#include <sstream>
#include <iomanip>
#include <mutex>
#include "obfuscate.hpp"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

namespace Opela {

class Shield {
public:
    struct IntegrityReport {
        bool isClean = true;
        bool debuggerPresent = false;
        bool hardwareBreakpointsDetected = false;
        bool textSectionModified = false;
        bool timingAnomalyDetected = false;
        bool analysisToolsDetected = false;
        uint64_t textChecksum = 0;
        uint32_t flags = 0;
    };

    enum ShieldFlags : uint32_t {
        FLAG_CLEAN                = 0x0000,
        FLAG_PEB_DEBUGGER         = 0x0001,
        FLAG_HARDWARE_BP          = 0x0002,
        FLAG_TEXT_PATCHED         = 0x0004,
        FLAG_TIMING_SPIKE         = 0x0008,
        FLAG_ANALYSIS_TOOL        = 0x0010,
        FLAG_THREAD_HIDE_FAILED   = 0x0020,
        FLAG_POISONED             = 0x8000
    };

    /**
     * Initializes baseline text-section hash and hides the calling thread.
     */
    static void Initialize() {
        std::call_once(s_initOnce, []() {
            LocateTextSection();
            HideCurrentThread();
            s_baselineHash = CalculateTextSectionHash();
        });
    }

    /**
     * Locates and caches the start and size of the .text section before headers might be erased.
     */
    static void LocateTextSection(HMODULE hModule = NULL) {
        if (!hModule) {
            hModule = GetModuleHandleA(NULL);
        }
        if (!hModule) return;

        auto* dosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(hModule);
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) return;

        auto* ntHeaders = reinterpret_cast<PIMAGE_NT_HEADERS>(
            reinterpret_cast<uint8_t*>(hModule) + dosHeader->e_lfanew
        );
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) return;

        PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(ntHeaders);
        for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i, ++section) {
            char name[9] = {0};
            std::memcpy(name, section->Name, 8);
            if (std::strcmp(name, OPELA_OBFUSCATE(".text")) == 0) {
                s_textStart = reinterpret_cast<const uint8_t*>(hModule) + section->VirtualAddress;
                s_textSize = section->Misc.VirtualSize;
                return;
            }
        }
    }

    /**
     * Erases the PE DOS and NT headers from memory to frustrate memory dumpers (Scylla, PeSieve).
     */
    static void ErasePEHeaders(HMODULE hModule = NULL) {
        Initialize(); // Ensure .text bounds are cached first
        if (!hModule) {
            hModule = GetModuleHandleA(NULL);
        }
        if (!hModule) return;

        auto* dosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(hModule);
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) return;

        DWORD oldProtect = 0;
        size_t headerSize = 4096;
        if (VirtualProtect(hModule, headerSize, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            std::memset(hModule, 0, headerSize);
            VirtualProtect(hModule, headerSize, oldProtect, &oldProtect);
        }
    }

    /**
     * Calculates a 64-bit FNV-1a rolling hash across the module's .text code section.
     * Detects 0x90 (NOP), 0xCC (INT 3 breakpoints), inline hooks, and jump patches.
     */
    static uint64_t CalculateTextSectionHash(HMODULE hModule = NULL) {
        if (!s_textStart || s_textSize == 0) {
            LocateTextSection(hModule);
        }
        if (!s_textStart || s_textSize == 0) return 0;

        // 64-bit FNV-1a Hash
        uint64_t hash = 14695981039346656037ULL;
        for (size_t b = 0; b < s_textSize; ++b) {
            hash ^= s_textStart[b];
            hash *= 1099511628211ULL;
        }
        return hash;
    }

    /**
     * Returns the 64-bit text section hash as a zero-padded hex string.
     */
    static std::string GetTextSectionHashHex(HMODULE hModule = NULL) {
        uint64_t hash = CalculateTextSectionHash(hModule);
        std::stringstream ss;
        ss << "0x" << std::hex << std::setw(16) << std::setfill('0') << hash;
        return ss.str();
    }

    /**
     * Audits thread context for hardware breakpoints (DR0 - DR7 registers).
     */
    static bool HasHardwareBreakpoints() {
        CONTEXT ctx = {0};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        HANDLE hThread = GetCurrentThread();

        if (GetThreadContext(hThread, &ctx)) {
            if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0) {
                return true;
            }
            if ((ctx.Dr7 & 0xFF) != 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Inspects the Process Environment Block (PEB) directly for BeingDebugged & NtGlobalFlag.
     */
    static bool HasPebDebugger() {
#if defined(_WIN64)
        auto* peb = reinterpret_cast<uint8_t*>(__readgsqword(0x60));
#else
        auto* peb = reinterpret_cast<uint8_t*>(__readfsdword(0x30));
#endif
        if (!peb) return false;

        // BeingDebugged flag at offset 0x02
        if (peb[2] != 0) {
            return true;
        }

        // NtGlobalFlag offset (0xBC on x64, 0x68 on x86)
#if defined(_WIN64)
        uint32_t ntGlobalFlag = *reinterpret_cast<uint32_t*>(peb + 0xBC);
#else
        uint32_t ntGlobalFlag = *reinterpret_cast<uint32_t*>(peb + 0x68);
#endif
        // 0x70 = FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS
        if ((ntGlobalFlag & 0x70) == 0x70) {
            return true;
        }

        return false;
    }

    /**
     * Invokes NtSetInformationThread(ThreadHideFromDebugger) to detach debuggers.
     */
    static bool HideCurrentThread() {
        typedef NTSTATUS(NTAPI* pfnNtSetInformationThread)(
            HANDLE ThreadHandle,
            ULONG ThreadInformationClass,
            PVOID ThreadInformation,
            ULONG ThreadInformationLength
        );

        HMODULE hNtdll = GetModuleHandleA(OPELA_OBFUSCATE("ntdll.dll"));
        if (!hNtdll) return false;

        auto fn = reinterpret_cast<pfnNtSetInformationThread>(
            GetProcAddress(hNtdll, OPELA_OBFUSCATE("NtSetInformationThread"))
        );
        if (!fn) return false;

        // 0x11 = ThreadHideFromDebugger
        NTSTATUS status = fn(GetCurrentThread(), 0x11, NULL, 0);
        return status == 0;
    }

    /**
     * Scans for running analysis and reverse engineering windows using encrypted string literals.
     */
    static bool HasAnalysisTools() {
        if (FindWindowA(NULL, OPELA_OBFUSCATE("x64dbg")) != NULL) return true;
        if (FindWindowA(NULL, OPELA_OBFUSCATE("x32dbg")) != NULL) return true;
        if (FindWindowA(NULL, OPELA_OBFUSCATE("IDA: Quick start")) != NULL) return true;
        if (FindWindowA(NULL, OPELA_OBFUSCATE("Cheat Engine")) != NULL) return true;
        if (FindWindowA(NULL, OPELA_OBFUSCATE("Process Hacker")) != NULL) return true;
        if (FindWindowA(NULL, OPELA_OBFUSCATE("Resource Hacker")) != NULL) return true;
        if (FindWindowA(NULL, OPELA_OBFUSCATE("Scylla")) != NULL) return true;
        if (FindWindowA(NULL, OPELA_OBFUSCATE("OLLYDBG")) != NULL) return true;
        return false;
    }

    /**
     * Executes a full diagnostic pass and returns a structured audit report.
     * Silent failure: sets internal poisoned flag instead of crashing loudly.
     */
    static IntegrityReport RunAudit() {
        Initialize();

        IntegrityReport rep;
        rep.textChecksum = CalculateTextSectionHash();

        if (HasPebDebugger()) {
            rep.debuggerPresent = true;
            rep.flags |= FLAG_PEB_DEBUGGER;
        }

        if (HasHardwareBreakpoints()) {
            rep.hardwareBreakpointsDetected = true;
            rep.flags |= FLAG_HARDWARE_BP;
        }

        if (s_baselineHash != 0 && rep.textChecksum != s_baselineHash) {
            rep.textSectionModified = true;
            rep.flags |= FLAG_TEXT_PATCHED;
        }

        if (HasAnalysisTools()) {
            rep.analysisToolsDetected = true;
            rep.flags |= FLAG_ANALYSIS_TOOL;
        }

        if (s_poisoned.load()) {
            rep.flags |= FLAG_POISONED;
        }

        rep.isClean = (rep.flags == 0);

        if (!rep.isClean) {
            s_poisoned.store(true);
        }

        return rep;
    }

    /**
     * Silently poisons internal state so subsequent operations fail without early warnings.
     */
    static void Poison() {
        s_poisoned.store(true);
    }

    static bool IsPoisoned() {
        return s_poisoned.load();
    }

    /**
     * Measures execution time between sensitive code blocks to catch single-stepping.
     */
    class TimingGuard {
    private:
        std::chrono::high_resolution_clock::time_point m_start;
        uint64_t m_maxMilliseconds;

    public:
        explicit TimingGuard(uint64_t maxMs = 500)
            : m_start(std::chrono::high_resolution_clock::now()), m_maxMilliseconds(maxMs) {}

        ~TimingGuard() {
            auto end = std::chrono::high_resolution_clock::now();
            auto diff = std::chrono::duration_cast<std::chrono::milliseconds>(end - m_start).count();
            if (diff > static_cast<int64_t>(m_maxMilliseconds)) {
                Shield::Poison();
            }
        }
    };

    /**
     * Cryptographic Key Derivation (Server Execution Material):
     * Derives a 256-bit symmetric decryption key from the server grant token and session key.
     * If an analyst routes around the network verification, this key derivation yields entropy
     * and buffer decryption fails immediately.
     */
    static void DeriveExecutionKey(
        const std::string& grantToken,
        const std::string& sessionToken,
        const std::string& hwid,
        uint8_t outKey[32]
    ) {
        // FNV-1a multi-round key expansion
        uint64_t h1 = 14695981039346656037ULL;
        uint64_t h2 = 1099511628211ULL;
        uint64_t h3 = 0xCBF29CE484222325ULL;
        uint64_t h4 = 0x100000001B3ULL;

        auto mix = [&](const std::string& s) {
            for (char c : s) {
                h1 = (h1 ^ static_cast<uint8_t>(c)) * 1099511628211ULL;
                h2 = (h2 ^ static_cast<uint8_t>(c)) * 14695981039346656037ULL;
                h3 = (h3 + static_cast<uint8_t>(c)) * 0x100000001B3ULL;
                h4 = (h4 ^ (static_cast<uint8_t>(c) << 3)) * 0x517CC1B727220A95ULL;
            }
        };

        mix(grantToken);
        mix(sessionToken);
        mix(hwid);

        if (s_poisoned.load()) {
            h1 ^= 0xDEADBEEFCAFEBABEULL;
            h2 ^= 0x0123456789ABCDEFULL;
        }

        std::memcpy(outKey, &h1, 8);
        std::memcpy(outKey + 8, &h2, 8);
        std::memcpy(outKey + 16, &h3, 8);
        std::memcpy(outKey + 24, &h4, 8);
    }

    /**
     * In-memory buffer XOR stream decryptor using the server-derived key.
     */
    static void DecryptBuffer(
        uint8_t* buffer,
        size_t size,
        const uint8_t key[32]
    ) {
        if (!buffer || size == 0) return;
        for (size_t i = 0; i < size; ++i) {
            uint8_t k = key[i % 32];
            uint8_t step = static_cast<uint8_t>((i * 17) & 0xFF);
            buffer[i] ^= (k + step);
        }
    }

    static void EncryptBuffer(
        uint8_t* buffer,
        size_t size,
        const uint8_t key[32]
    ) {
        DecryptBuffer(buffer, size, key);
    }

private:
    static inline std::once_flag s_initOnce;
    static inline const uint8_t* s_textStart = nullptr;
    static inline size_t s_textSize = 0;
    static inline uint64_t s_baselineHash = 0;
    static inline std::atomic<bool> s_poisoned{false};
};

} // namespace Opela

#endif // OPELA_SHIELD_HPP
