#include "opela_device.hpp"
#include "sha256.h"
#include <windows.h>
#include <sstream>
#include <iomanip>
#include <vector>

#pragma comment(lib, "advapi32.lib")

namespace Opela {

static std::string s_cachedDeviceId;
static std::string s_cachedHwid;

static std::string ToUtf8(const std::wstring& wstr) {
    if (wstr.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, NULL, 0, NULL, NULL);
    if (len <= 1) return "";
    std::string res(len - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, &res[0], len, NULL, NULL);
    return res;
}

static std::string ComputeSha256Hex(const std::string& input) {
    uint8_t digest[32];
    onp_sha256(reinterpret_cast<const uint8_t*>(input.data()), input.size(), digest);

    std::ostringstream oss;
    for (int i = 0; i < 32; ++i) {
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)digest[i];
    }
    return oss.str();
}

std::string DeviceIdentity::GetDeviceId() {
    if (!s_cachedDeviceId.empty()) {
        return s_cachedDeviceId;
    }

    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
        wchar_t buffer[256] = { 0 };
        DWORD bufSize = sizeof(buffer);
        DWORD type = REG_SZ;
        if (RegQueryValueExW(hKey, L"MachineGuid", NULL, &type, (LPBYTE)buffer, &bufSize) == ERROR_SUCCESS) {
            RegCloseKey(hKey);
            s_cachedDeviceId = ToUtf8(buffer);
            return s_cachedDeviceId;
        }
        RegCloseKey(hKey);
    }

    wchar_t computerName[MAX_COMPUTERNAME_LENGTH + 1] = { 0 };
    DWORD cnSize = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(computerName, &cnSize);

    wchar_t userName[256] = { 0 };
    DWORD unSize = 256;
    GetUserNameW(userName, &unSize);

    s_cachedDeviceId = ToUtf8(computerName) + "|" + ToUtf8(userName);
    return s_cachedDeviceId;
}

std::string DeviceIdentity::GetHwid() {
    if (!s_cachedHwid.empty()) {
        return s_cachedHwid;
    }

    std::string deviceId = GetDeviceId();

    wchar_t computerName[MAX_COMPUTERNAME_LENGTH + 1] = { 0 };
    DWORD cnSize = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(computerName, &cnSize);

    wchar_t userName[256] = { 0 };
    DWORD unSize = 256;
    GetUserNameW(userName, &unSize);

    SYSTEM_INFO sysInfo;
    GetSystemInfo(&sysInfo);

    std::string osVersionStr = "Microsoft Windows NT 10.0";
    typedef LONG(WINAPI* fn_RtlGetVersion)(PRTL_OSVERSIONINFOW);
    HMODULE hNtDll = GetModuleHandleW(L"ntdll.dll");
    if (hNtDll) {
        fn_RtlGetVersion pRtl = (fn_RtlGetVersion)GetProcAddress(hNtDll, "RtlGetVersion");
        if (pRtl) {
            RTL_OSVERSIONINFOW rovi = { sizeof(rovi) };
            if (pRtl(&rovi) == 0) {
                osVersionStr = "Microsoft Windows NT " +
                    std::to_string(rovi.dwMajorVersion) + "." +
                    std::to_string(rovi.dwMinorVersion) + "." +
                    std::to_string(rovi.dwBuildNumber) + ".0";
            }
        }
    }

    std::string raw = deviceId + "|" + ToUtf8(computerName) + "|" + ToUtf8(userName) + "|" + osVersionStr + "|" + std::to_string(sysInfo.dwNumberOfProcessors);
    s_cachedHwid = ComputeSha256Hex(raw);
    return s_cachedHwid;
}

} // namespace Opela
