#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace authpro::detail {

// Lowercase hexadecimal encoding.
std::string HexEncode(const void* data, size_t size);
// Accepts upper- or lowercase hex with an even number of digits.
bool HexDecode(std::string_view hex, std::vector<std::uint8_t>& output);

std::array<std::uint8_t, 32> Sha256(std::string_view data);
std::string Sha256Hex(std::string_view data);

// 16 random bytes from the system RNG (BCryptGenRandom) as 32 lowercase hex characters.
std::string GenerateNonce();

// "AUTHPRO-SIG-V2\n" + nonce + "\n" + timestamp + "\n" + status + "\n" + method + "\n" + path + "\n" +
// sha256hex(request_body) + "\n" + sha256hex(body). Covering the request means a signed answer to a
// different request (another key, HWID or route) cannot be passed off as the answer to this one.
std::string BuildSignedMessage(
    std::string_view nonce,
    std::string_view timestamp,
    long status_code,
    std::string_view method,
    std::string_view path,
    std::string_view request_body,
    std::string_view body);

// Parses a 130-hex-character SEC1 uncompressed P-256 point (04 || X || Y) into X || Y.
bool ParsePublicKeyHex(std::string_view hex, std::array<std::uint8_t, 64>& xy);

// Verifies an IEEE P1363 (r || s, 64 bytes) ECDSA P-256 signature over SHA-256(message).
bool VerifyP256Signature(
    const std::array<std::uint8_t, 64>& public_key_xy,
    std::string_view message,
    const std::vector<std::uint8_t>& signature);

// Full response check per CONTRACT section 1. Returns false for any malformed input.
bool VerifyResponseSignature(
    std::string_view public_key_hex,
    std::string_view nonce,
    std::string_view timestamp_header,
    long status_code,
    std::string_view method,
    std::string_view path,
    std::string_view request_body,
    std::string_view body,
    std::string_view signature_header);

}
