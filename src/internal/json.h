#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace authpro::detail {

struct JsonRange {
    size_t begin{};
    size_t end{};
};

// Strict UTF-8 check (rejects overlongs, surrogates, code points above U+10FFFF, truncation).
bool IsValidUtf8(std::string_view value);

// Escapes a UTF-8 string as a quoted JSON string. Throws Failure (see http.h) when the input is
// not valid UTF-8: invalid input is rejected, never silently replaced, so two different byte
// strings (for example passwords) can never be sent as the same value.
std::string JsonEscape(const std::string& value);

bool IsJsonObject(const std::string& json);
// Start offsets of each element of a JSON array (empty for an empty or malformed array).
std::vector<size_t> ArrayElementStarts(const std::string& json);
bool IsJsonArray(const std::string& json);
bool FindObjectField(
    const std::string& json,
    size_t object_start,
    const std::string& field,
    JsonRange& range);
std::string FindStringField(
    const std::string& json,
    size_t object_start,
    const std::string& field);
bool FindBoolField(
    const std::string& json,
    size_t object_start,
    const std::string& field);
std::string FindArrayField(
    const std::string& json,
    size_t object_start,
    const std::string& field);
// Returns the raw JSON text of an object-valued field, or an empty string.
std::string FindObjectFieldText(
    const std::string& json,
    size_t object_start,
    const std::string& field);
// Reads an integer-valued field (no fraction/exponent) that fits in a long long.
bool FindIntegerField(
    const std::string& json,
    size_t object_start,
    const std::string& field,
    long long& value);

}
