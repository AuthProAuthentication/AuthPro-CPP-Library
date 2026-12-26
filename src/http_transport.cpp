#include "internal/http.h"
#include "internal/crypto.h"

#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cwchar>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

#pragma comment(lib, "winhttp.lib")

namespace authpro::detail {

namespace {

std::atomic<bool> insecure_localhost_allowed{ false };

// Close WinHTTP handles on every return and exception path.
class WinHttpHandle {
public:
    explicit WinHttpHandle(HINTERNET handle) : handle_(handle) {}

    ~WinHttpHandle() {
        if (handle_ != nullptr) {
            WinHttpCloseHandle(handle_);
        }
    }

    HINTERNET get() const {
        return handle_;
    }

    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle& operator=(const WinHttpHandle&) = delete;

private:
    HINTERNET handle_;
};

std::wstring ToLowerAscii(std::wstring value) {
    for (wchar_t& character : value) {
        if (character >= L'A' && character <= L'Z') {
            character = static_cast<wchar_t>(character - L'A' + L'a');
        }
    }
    return value;
}

}

// Called from the header-only hook that authpro.h emits when AUTHPRO_ALLOW_INSECURE_LOCALHOST is defined.
void EnableInsecureLocalhostForDevelopment() noexcept {
    insecure_localhost_allowed.store(true);
}

bool InsecureLocalhostAllowed() noexcept {
    return insecure_localhost_allowed.load();
}

std::string WideToUtf8(const std::wstring& value) {
    if (value.empty()) {
        return {};
    }
    const int required = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (required <= 0) {
        return {};
    }
    std::string output(static_cast<size_t>(required), '\0');
    if (WideCharToMultiByte(
            CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(), -1, output.data(), required, nullptr, nullptr) <= 0) {
        return {};
    }
    output.pop_back();
    return output;
}

std::wstring Utf8ToWide(const std::string& value) {
    if (value.empty()) {
        return {};
    }
    if (value.find('\0') != std::string::npos) {
        throw Failure{};
    }
    const int required = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, value.c_str(), -1, nullptr, 0);
    if (required <= 0) {
        throw Failure{};
    }
    std::wstring output(static_cast<size_t>(required), L'\0');
    if (MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS, value.c_str(), -1, output.data(), required) <= 0) {
        throw Failure{};
    }
    output.pop_back();
    return output;
}

std::string UrlEncodeComponent(const std::string& value) {
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string output;
    for (const unsigned char character : value) {
        if ((character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
            (character >= '0' && character <= '9') || character == '-' || character == '_' ||
            character == '.' || character == '~') {
            output.push_back(static_cast<char>(character));
        } else {
            output.push_back('%');
            output.push_back(digits[character >> 4]);
            output.push_back(digits[character & 0x0f]);
        }
    }
    return output;
}

bool IsLoopbackHost(const std::wstring& host) {
    const std::wstring lower = ToLowerAscii(host);
    return lower == L"localhost" || lower == L"127.0.0.1" || lower == L"::1" || lower == L"[::1]";
}

// Parse and validate the base URL before credentials or project data are sent.
bool ParseUrl(
    const std::string& server_url,
    const std::string& api_path,
    bool allow_insecure_loopback,
    UrlParts& result) {
    if (server_url.empty() || server_url.find_first_of(" \t\r\n\\") != std::string::npos) {
        return false;
    }

    std::wstring url;
    std::wstring api;
    try {
        url = Utf8ToWide(server_url);
        api = Utf8ToWide(api_path);
    } catch (const Failure&) {
        return false;
    }
    WCHAR scheme[16] = {};
    WCHAR host[256] = {};
    WCHAR path[4096] = {};
    WCHAR extra[4096] = {};
    WCHAR username[256] = {};
    WCHAR password[256] = {};

    URL_COMPONENTS components{};
    components.dwStructSize = sizeof(components);
    components.lpszScheme = scheme;
    components.dwSchemeLength = static_cast<DWORD>(std::size(scheme));
    components.lpszHostName = host;
    components.dwHostNameLength = static_cast<DWORD>(std::size(host));
    components.lpszUrlPath = path;
    components.dwUrlPathLength = static_cast<DWORD>(std::size(path));
    components.lpszExtraInfo = extra;
    components.dwExtraInfoLength = static_cast<DWORD>(std::size(extra));
    components.lpszUserName = username;
    components.dwUserNameLength = static_cast<DWORD>(std::size(username));
    components.lpszPassword = password;
    components.dwPasswordLength = static_cast<DWORD>(std::size(password));

    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &components)) {
        return false;
    }

    const std::wstring scheme_value = ToLowerAscii(std::wstring(components.lpszScheme, components.dwSchemeLength));
    if ((scheme_value != L"http" && scheme_value != L"https") ||
        components.dwUserNameLength != 0 || components.dwPasswordLength != 0 ||
        components.dwExtraInfoLength != 0) {
        return false;
    }

    result.host.assign(components.lpszHostName, components.dwHostNameLength);
    result.path.assign(components.lpszUrlPath, components.dwUrlPathLength);
    result.port = components.nPort;
    result.secure = components.nScheme == INTERNET_SCHEME_HTTPS;
    if (result.host.empty() || result.secure != (scheme_value == L"https")) {
        return false;
    }
    // Plain HTTP only for loopback, and only in builds that define AUTHPRO_ALLOW_INSECURE_LOCALHOST.
    if (!result.secure && (!allow_insecure_loopback || !IsLoopbackHost(result.host))) {
        return false;
    }

    if (result.path.empty()) {
        result.path = L"/";
    }
    if (result.path.back() != L'/') {
        result.path.push_back(L'/');
    }
    if (!api.empty() && api.front() == L'/') {
        api.erase(0, 1);
    }
    result.path += api;
    return true;
}

namespace {

bool ParseUtcIso(const std::string& value, SYSTEMTIME& utc) {
    if (value.empty()) {
        return false;
    }
    std::wstring wide;
    try {
        wide = Utf8ToWide(value);
    } catch (const Failure&) {
        return false;
    }
    int consumed = 0;
    int year = 0;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    const int matched = swscanf_s(
        wide.c_str(), L"%4d-%2d-%2dT%2d:%2d:%2d%n",
        &year, &month, &day, &hour, &minute, &second, &consumed);
    if (matched != 6 || consumed <= 0) {
        return false;
    }

    size_t position = static_cast<size_t>(consumed);
    if (position < wide.size() && wide[position] == L'.') {
        ++position;
        const size_t fraction_start = position;
        while (position < wide.size() && wide[position] >= L'0' && wide[position] <= L'9') {
            ++position;
        }
        if (position == fraction_start) {
            return false;
        }
    }
    if (position + 1 != wide.size() || wide[position] != L'Z') {
        return false;
    }

    utc.wYear = static_cast<WORD>(year);
    utc.wMonth = static_cast<WORD>(month);
    utc.wDay = static_cast<WORD>(day);
    utc.wHour = static_cast<WORD>(hour);
    utc.wMinute = static_cast<WORD>(minute);
    utc.wSecond = static_cast<WORD>(second);
    utc.wMilliseconds = 0;
    return true;
}

}

std::string FormatUtcAsLocal(const std::string& utc_value) {
    SYSTEMTIME utc{};
    if (!ParseUtcIso(utc_value, utc)) {
        return {};
    }

    SYSTEMTIME local{};
    if (!SystemTimeToTzSpecificLocalTime(nullptr, &utc, &local)) {
        return {};
    }

    wchar_t buffer[128]{};
    const int length = swprintf_s(
        buffer, std::size(buffer), L"%02d-%02d-%04d %02d:%02d:%02d",
        local.wDay, local.wMonth, local.wYear, local.wHour, local.wMinute, local.wSecond);
    if (length <= 0) {
        return {};
    }
    return WideToUtf8(std::wstring(buffer, static_cast<size_t>(length)));
}

namespace {

// Reads the whole body (capped at 51 MiB: the server's 50 MiB per-file ceiling plus headroom). Returns false on read failure or oversize.
bool ReadResponse(HINTERNET request, std::string& response) {
    constexpr size_t maximum_response_size = 51u * 1024u * 1024u;
    std::vector<char> buffer(64u * 1024u);
    for (;;) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(request, &available)) {
            return false;
        }
        if (available == 0) {
            return true;
        }

        const DWORD requested = static_cast<DWORD>(
            (std::min)(static_cast<size_t>(available), buffer.size()));
        DWORD read = 0;
        if (!WinHttpReadData(request, buffer.data(), requested, &read) ||
            read > maximum_response_size - response.size()) {
            return false;
        }
        if (read == 0) {
            return true;
        }
        response.append(buffer.data(), read);
    }
}

// Returns an empty string when the header is absent or not convertible.
std::string ReadResponseHeader(HINTERNET request, DWORD query, const wchar_t* name = WINHTTP_HEADER_NAME_BY_INDEX) {
    DWORD required_bytes = 0;
    SetLastError(ERROR_SUCCESS);
    WinHttpQueryHeaders(request, query, name, nullptr, &required_bytes, WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required_bytes < sizeof(wchar_t) ||
        required_bytes > 64u * 1024u) {
        return {};
    }

    std::vector<wchar_t> buffer(required_bytes / sizeof(wchar_t) + 1, L'\0');
    if (!WinHttpQueryHeaders(request, query, name, buffer.data(), &required_bytes, WINHTTP_NO_HEADER_INDEX)) {
        return {};
    }
    return WideToUtf8(std::wstring(buffer.data(), required_bytes / sizeof(wchar_t)));
}

long ParseRetryAfter(const std::string& value) {
    if (value.empty() || value.size() > 6) return 0;
    long seconds = 0;
    for (const char character : value) {
        if (character < '0' || character > '9') return 0;
        seconds = seconds * 10 + (character - '0');
    }
    return seconds;
}

void EnableCertificateRevocationChecks(HINTERNET request) {
    // Best effort: enable revocation checking and, where the OS supports it, tolerate an
    // unreachable CRL/OCSP responder (WINHTTP_OPTION_IGNORE_CERT_REVOCATION_OFFLINE) so offline
    // or captive networks do not hard-fail, while certificates known to be revoked are still
    // rejected. If the system rejects an option the default WinHTTP certificate checks remain.
    DWORD enable = WINHTTP_ENABLE_SSL_REVOCATION;
    if (!WinHttpSetOption(request, WINHTTP_OPTION_ENABLE_FEATURE, &enable, sizeof(enable))) {
        return;
    }
#ifdef WINHTTP_OPTION_IGNORE_CERT_REVOCATION_OFFLINE
    BOOL ignore_offline = TRUE;
    (void)WinHttpSetOption(request, WINHTTP_OPTION_IGNORE_CERT_REVOCATION_OFFLINE, &ignore_offline, sizeof(ignore_offline));
#endif
}

}

// Send bounded requests over WinHTTP, reject redirects that could forward credentials and,
// when a signing key is configured, verify the response signature before returning anything.
HttpResponse SendRequest(
    const std::string& server_url,
    const std::string& api_path,
    const wchar_t* method,
    const std::string& request_body,
    const RequestOptions& options) noexcept {
    try {
    HttpResponse failed;
    UrlParts url;
    if (!ParseUrl(server_url, api_path, InsecureLocalhostAllowed(), url) ||
        request_body.size() > 1u * 1024u * 1024u ||
        options.timeout < std::chrono::seconds(1) || options.timeout > std::chrono::seconds(120)) {
        return failed;
    }

    const bool verify = !options.signing_public_key_hex.empty();
    std::array<std::uint8_t, 64> parsed_key{};
    if (verify && !ParsePublicKeyHex(options.signing_public_key_hex, parsed_key)) {
        // Fail closed: a misconfigured key must never silently disable verification.
        failed.signature_invalid = true;
        return failed;
    }
    const std::string nonce = verify ? GenerateNonce() : std::string{};

    HINTERNET session_handle = WinHttpOpen(
        L"AuthPro/2.0",
        url.secure ? WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY : WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);
    if (session_handle == nullptr) {
        return failed;
    }
    WinHttpHandle session(session_handle);

    const DWORD timeout_ms = static_cast<DWORD>(options.timeout.count() * 1000);
    if (!WinHttpSetTimeouts(session.get(), static_cast<int>(timeout_ms), static_cast<int>(timeout_ms),
            static_cast<int>(timeout_ms), static_cast<int>(timeout_ms))) {
        return failed;
    }

    HINTERNET connection_handle = WinHttpConnect(session.get(), url.host.c_str(), url.port, 0);
    if (connection_handle == nullptr) {
        return failed;
    }
    WinHttpHandle connection(connection_handle);

    HINTERNET request_handle = WinHttpOpenRequest(
        connection.get(),
        method,
        url.path.c_str(),
        nullptr,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        url.secure ? WINHTTP_FLAG_SECURE : 0);
    if (request_handle == nullptr) {
        return failed;
    }
    WinHttpHandle request(request_handle);

    // Redirects could forward credentials elsewhere; abort if they cannot be disabled.
    DWORD disabled_features = WINHTTP_DISABLE_REDIRECTS;
    if (!WinHttpSetOption(request.get(), WINHTTP_OPTION_DISABLE_FEATURE, &disabled_features, sizeof(disabled_features))) {
        return failed;
    }
    if (url.secure) {
        EnableCertificateRevocationChecks(request.get());
    }

    std::wstring headers =
        L"Content-Type: application/json\r\n"
        L"Accept: application/json\r\n";
    if (verify) {
        headers += L"X-AuthPro-Nonce: " + std::wstring(nonce.begin(), nonce.end()) + L"\r\n"
                   L"X-AuthPro-Signature-Version: 2\r\n";
    }
    if (!WinHttpSendRequest(
            request.get(),
            headers.c_str(),
            static_cast<DWORD>(-1),
            request_body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(request_body.data()),
            static_cast<DWORD>(request_body.size()),
            static_cast<DWORD>(request_body.size()),
            0) ||
        !WinHttpReceiveResponse(request.get(), nullptr)) {
        return failed;
    }

    DWORD status_code = 0;
    DWORD status_size = sizeof(status_code);
    if (!WinHttpQueryHeaders(
            request.get(),
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &status_code,
            &status_size,
            WINHTTP_NO_HEADER_INDEX)) {
        return failed;
    }

    HttpResponse response;
    response.content_type = ReadResponseHeader(request.get(), WINHTTP_QUERY_CONTENT_TYPE);
    response.retry_after_seconds = ParseRetryAfter(ReadResponseHeader(request.get(), WINHTTP_QUERY_RETRY_AFTER));
    const std::string signature = verify
        ? ReadResponseHeader(request.get(), WINHTTP_QUERY_CUSTOM, L"X-AuthPro-Signature")
        : std::string{};
    const std::string timestamp = verify
        ? ReadResponseHeader(request.get(), WINHTTP_QUERY_CUSTOM, L"X-AuthPro-Timestamp")
        : std::string{};
    if (!ReadResponse(request.get(), response.body)) {
        return failed;
    }
    // Nothing from an unverified response is returned when a signing key is configured.
    if (verify && !VerifyResponseSignature(
            options.signing_public_key_hex, nonce, timestamp, static_cast<long>(status_code),
            WideToUtf8(method), WideToUtf8(url.path), request_body, response.body, signature)) {
        failed.signature_invalid = true;
        return failed;
    }
    response.status_code = static_cast<long>(status_code);
    return response;
    } catch (...) {
        return HttpResponse{};
    }
}

}
