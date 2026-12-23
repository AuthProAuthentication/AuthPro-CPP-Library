#include "../authpro.h"
#include "internal/http.h"

#include <windows.h>
#include <sddl.h>

#include <stdexcept>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")

namespace AuthPro {

namespace detail = authpro::detail;

// "<MachineGuid>:<user SID>". The format must stay stable: changing it would lock existing
// users out of HWID-bound keys. RRF_SUBKEY_WOW6464KEY makes 32-bit processes read the 64-bit
// registry view, where MachineGuid lives (WOW64 redirection otherwise hides it).
std::string api::get_hwid() {
    char machine_guid[128]{};
    DWORD size = sizeof(machine_guid);
    const LONG status = RegGetValueA(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Cryptography",
        "MachineGuid",
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
        nullptr,
        machine_guid,
        &size);
    if (status != ERROR_SUCCESS) {
        throw detail::Failure{};
    }
    if (size > 0 && machine_guid[size - 1] == '\0') {
        --size;
    }
    if (size == 0) {
        throw detail::Failure{};
    }

    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        throw detail::Failure{};
    }
    DWORD token_info_size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &token_info_size);
    std::vector<unsigned char> token_info(token_info_size);
    if (token_info_size == 0 ||
        !GetTokenInformation(token, TokenUser, token_info.data(), token_info_size, &token_info_size)) {
        CloseHandle(token);
        throw detail::Failure{};
    }
    CloseHandle(token);

    LPSTR sid_text = nullptr;
    const auto* user = reinterpret_cast<const TOKEN_USER*>(token_info.data());
    if (!ConvertSidToStringSidA(user->User.Sid, &sid_text)) {
        throw detail::Failure{};
    }
    const std::string sid(sid_text);
    LocalFree(sid_text);
    return std::string(machine_guid, size) + ":" + sid;
}

}
