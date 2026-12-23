#pragma once

#include <chrono>
#include <cstdint>
#include <string>

namespace authpro::detail {

// Internal failure signal (bad input, crypto/OS failure). It carries no text: the public api
// turns any failure into response.success = false with a short generic message.
struct Failure {};

struct HttpResponse {
    // 0 when no trustworthy response was received (connection, TLS, size or signature failure).
    long status_code{ 0 };
    std::string content_type;
    std::string body;
    // Seconds from a Retry-After header (429 responses); 0 when absent or not a plain number.
    long retry_after_seconds{ 0 };
    // True when a signing key is configured and the response signature did not verify.
    bool signature_invalid{ false };
};

struct UrlParts {
    std::wstring host;
    std::wstring path;
    std::uint16_t port{ 0 };
    bool secure{ false };
};

struct RequestOptions {
    std::chrono::seconds timeout{ 10 };
    // Non-empty enables mandatory response signature verification (130 hex chars, SEC1 uncompressed).
    std::string signing_public_key_hex;
};

// True when a translation unit of the application defined AUTHPRO_ALLOW_INSECURE_LOCALHOST.
bool InsecureLocalhostAllowed() noexcept;

// Case-insensitive loopback host check: localhost, 127.0.0.1, ::1 and [::1].
bool IsLoopbackHost(const std::wstring& host);

// Parses and validates the base URL. Plain HTTP is accepted only for loopback hosts and only
// when allow_insecure_loopback is true. Returns false on rejection.
bool ParseUrl(
    const std::string& server_url,
    const std::string& api_path,
    bool allow_insecure_loopback,
    UrlParts& result);

// Never throws. Redirects are disabled; any transport, size or signature failure yields
// status_code 0 (signature failures also set signature_invalid).
HttpResponse SendRequest(
    const std::string& server_url,
    const std::string& api_path,
    const wchar_t* method,
    const std::string& request_body,
    const RequestOptions& options) noexcept;

// Return empty strings when the timestamp/text cannot be converted.
std::string FormatUtcAsLocal(const std::string& utc_value);
std::string WideToUtf8(const std::wstring& value);
// Throws Failure on invalid UTF-8 or embedded NUL.
std::wstring Utf8ToWide(const std::string& value);
std::string UrlEncodeComponent(const std::string& value);

}
