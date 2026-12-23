#include "internal/crypto.h"
#include "internal/http.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cstring>
#include <stdexcept>

#pragma comment(lib, "bcrypt.lib")

namespace authpro::detail {

namespace {

constexpr NTSTATUS kStatusSuccess = 0;

class AlgorithmHandle {
public:
    explicit AlgorithmHandle(LPCWSTR algorithm) {
        if (BCryptOpenAlgorithmProvider(&handle_, algorithm, nullptr, 0) != kStatusSuccess) {
            handle_ = nullptr;
        }
    }
    ~AlgorithmHandle() {
        if (handle_ != nullptr) BCryptCloseAlgorithmProvider(handle_, 0);
    }
    AlgorithmHandle(const AlgorithmHandle&) = delete;
    AlgorithmHandle& operator=(const AlgorithmHandle&) = delete;
    BCRYPT_ALG_HANDLE get() const { return handle_; }

private:
    BCRYPT_ALG_HANDLE handle_{ nullptr };
};

class KeyHandle {
public:
    KeyHandle() = default;
    ~KeyHandle() {
        if (handle_ != nullptr) BCryptDestroyKey(handle_);
    }
    KeyHandle(const KeyHandle&) = delete;
    KeyHandle& operator=(const KeyHandle&) = delete;
    BCRYPT_KEY_HANDLE* out() { return &handle_; }
    BCRYPT_KEY_HANDLE get() const { return handle_; }

private:
    BCRYPT_KEY_HANDLE handle_{ nullptr };
};

class HashHandle {
public:
    HashHandle() = default;
    ~HashHandle() {
        if (handle_ != nullptr) BCryptDestroyHash(handle_);
    }
    HashHandle(const HashHandle&) = delete;
    HashHandle& operator=(const HashHandle&) = delete;
    BCRYPT_HASH_HANDLE* out() { return &handle_; }
    BCRYPT_HASH_HANDLE get() const { return handle_; }

private:
    BCRYPT_HASH_HANDLE handle_{ nullptr };
};

int HexValue(char character) {
    if (character >= '0' && character <= '9') return character - '0';
    if (character >= 'a' && character <= 'f') return character - 'a' + 10;
    if (character >= 'A' && character <= 'F') return character - 'A' + 10;
    return -1;
}

bool IsLowerHex(std::string_view value) {
    for (const char character : value) {
        if (!((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f'))) {
            return false;
        }
    }
    return true;
}

}

std::string HexEncode(const void* data, size_t size) {
    static constexpr char digits[] = "0123456789abcdef";
    const auto* bytes = static_cast<const unsigned char*>(data);
    std::string output;
    output.reserve(size * 2);
    for (size_t index = 0; index < size; ++index) {
        output.push_back(digits[bytes[index] >> 4]);
        output.push_back(digits[bytes[index] & 0x0f]);
    }
    return output;
}

bool HexDecode(std::string_view hex, std::vector<std::uint8_t>& output) {
    output.clear();
    if (hex.size() % 2 != 0) return false;
    output.reserve(hex.size() / 2);
    for (size_t index = 0; index < hex.size(); index += 2) {
        const int high = HexValue(hex[index]);
        const int low = HexValue(hex[index + 1]);
        if (high < 0 || low < 0) {
            output.clear();
            return false;
        }
        output.push_back(static_cast<std::uint8_t>((high << 4) | low));
    }
    return true;
}

std::array<std::uint8_t, 32> Sha256(std::string_view data) {
    AlgorithmHandle algorithm(BCRYPT_SHA256_ALGORITHM);
    if (algorithm.get() == nullptr) {
        throw Failure{};
    }
    HashHandle hash;
    if (BCryptCreateHash(algorithm.get(), hash.out(), nullptr, 0, nullptr, 0, 0) != kStatusSuccess) {
        throw Failure{};
    }
    // Hash in chunks so bodies larger than ULONG_MAX would still be handled correctly.
    size_t offset = 0;
    while (offset < data.size()) {
        const size_t chunk = (std::min)(data.size() - offset, static_cast<size_t>(1u << 30));
        if (BCryptHashData(
                hash.get(),
                reinterpret_cast<PUCHAR>(const_cast<char*>(data.data() + offset)),
                static_cast<ULONG>(chunk),
                0) != kStatusSuccess) {
            throw Failure{};
        }
        offset += chunk;
    }
    std::array<std::uint8_t, 32> digest{};
    if (BCryptFinishHash(hash.get(), digest.data(), static_cast<ULONG>(digest.size()), 0) != kStatusSuccess) {
        throw Failure{};
    }
    return digest;
}

std::string Sha256Hex(std::string_view data) {
    const auto digest = Sha256(data);
    return HexEncode(digest.data(), digest.size());
}

std::string GenerateNonce() {
    std::uint8_t bytes[16]{};
    if (BCryptGenRandom(nullptr, bytes, static_cast<ULONG>(sizeof(bytes)), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != kStatusSuccess) {
        throw Failure{};
    }
    return HexEncode(bytes, sizeof(bytes));
}

std::string BuildSignedMessage(
    std::string_view nonce,
    std::string_view timestamp,
    long status_code,
    std::string_view method,
    std::string_view path,
    std::string_view request_body,
    std::string_view body) {
    std::string message = "AUTHPRO-SIG-V2\n";
    message.append(nonce);
    message.push_back('\n');
    message.append(timestamp);
    message.push_back('\n');
    message.append(std::to_string(status_code));
    message.push_back('\n');
    message.append(method);
    message.push_back('\n');
    message.append(path);
    message.push_back('\n');
    message.append(Sha256Hex(request_body));
    message.push_back('\n');
    message.append(Sha256Hex(body));
    return message;
}

bool ParsePublicKeyHex(std::string_view hex, std::array<std::uint8_t, 64>& xy) {
    if (hex.size() != 130) return false;
    std::vector<std::uint8_t> bytes;
    if (!HexDecode(hex, bytes) || bytes.size() != 65 || bytes[0] != 0x04) return false;
    std::memcpy(xy.data(), bytes.data() + 1, 64);
    return true;
}

bool VerifyP256Signature(
    const std::array<std::uint8_t, 64>& public_key_xy,
    std::string_view message,
    const std::vector<std::uint8_t>& signature) {
    if (signature.size() != 64) return false;

    AlgorithmHandle algorithm(BCRYPT_ECDSA_P256_ALGORITHM);
    if (algorithm.get() == nullptr) return false;

    std::uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64]{};
    BCRYPT_ECCKEY_BLOB header{};
    header.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    header.cbKey = 32;
    std::memcpy(blob, &header, sizeof(header));
    std::memcpy(blob + sizeof(header), public_key_xy.data(), public_key_xy.size());

    KeyHandle key;
    // BCryptImportKeyPair validates that the point lies on the curve.
    if (BCryptImportKeyPair(
            algorithm.get(),
            nullptr,
            BCRYPT_ECCPUBLIC_BLOB,
            key.out(),
            blob,
            static_cast<ULONG>(sizeof(blob)),
            0) != kStatusSuccess) {
        return false;
    }

    auto digest = Sha256(message);
    std::vector<std::uint8_t> signature_copy = signature;
    return BCryptVerifySignature(
               key.get(),
               nullptr,
               digest.data(),
               static_cast<ULONG>(digest.size()),
               signature_copy.data(),
               static_cast<ULONG>(signature_copy.size()),
               0) == kStatusSuccess;
}

bool VerifyResponseSignature(
    std::string_view public_key_hex,
    std::string_view nonce,
    std::string_view timestamp_header,
    long status_code,
    std::string_view method,
    std::string_view path,
    std::string_view request_body,
    std::string_view body,
    std::string_view signature_header) {
    std::array<std::uint8_t, 64> key{};
    if (!ParsePublicKeyHex(public_key_hex, key)) return false;
    if (timestamp_header.empty() || timestamp_header.size() > 19) return false;
    for (const char character : timestamp_header) {
        if (character < '0' || character > '9') return false;
    }
    // The contract specifies lowercase hex; reject anything else to keep one canonical encoding.
    if (signature_header.size() != 128 || !IsLowerHex(signature_header)) return false;
    std::vector<std::uint8_t> signature;
    if (!HexDecode(signature_header, signature)) return false;
    const std::string message = BuildSignedMessage(nonce, timestamp_header, status_code, method, path, request_body, body);
    return VerifyP256Signature(key, message, signature);
}

}
