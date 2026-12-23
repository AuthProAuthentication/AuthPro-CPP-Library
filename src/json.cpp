#include "internal/json.h"
#include "internal/http.h"

#include <cstdint>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>
#include <vector>

namespace authpro::detail {

bool IsValidUtf8(std::string_view value) {
    size_t position = 0;
    while (position < value.size()) {
        const unsigned char lead = static_cast<unsigned char>(value[position]);
        if (lead < 0x80) {
            ++position;
            continue;
        }
        size_t length = 0;
        uint32_t code_point = 0;
        uint32_t minimum = 0;
        if (lead >= 0xc2 && lead <= 0xdf) {
            length = 2; code_point = lead & 0x1fu; minimum = 0x80;
        } else if (lead >= 0xe0 && lead <= 0xef) {
            length = 3; code_point = lead & 0x0fu; minimum = 0x800;
        } else if (lead >= 0xf0 && lead <= 0xf4) {
            length = 4; code_point = lead & 0x07u; minimum = 0x10000;
        } else {
            return false;
        }
        if (position + length > value.size()) {
            return false;
        }
        for (size_t index = 1; index < length; ++index) {
            const unsigned char continuation = static_cast<unsigned char>(value[position + index]);
            if ((continuation & 0xc0) != 0x80) {
                return false;
            }
            code_point = (code_point << 6) | (continuation & 0x3fu);
        }
        if (code_point < minimum || code_point > 0x10ffff ||
            (code_point >= 0xd800 && code_point <= 0xdfff)) {
            return false;
        }
        position += length;
    }
    return true;
}

// Escape arbitrary user input so request fields remain valid JSON strings.
std::string JsonEscape(const std::string& value) {
    if (!IsValidUtf8(value)) {
        throw Failure{};
    }
    std::ostringstream output;
    output << '"';
    for (unsigned char character : value) {
        switch (character) {
        case '"':
            output << "\\\"";
            break;
        case '\\':
            output << "\\\\";
            break;
        case '\b':
            output << "\\b";
            break;
        case '\f':
            output << "\\f";
            break;
        case '\n':
            output << "\\n";
            break;
        case '\r':
            output << "\\r";
            break;
        case '\t':
            output << "\\t";
            break;
        default:
            if (character < 0x20) {
                output << "\\u"
                       << std::hex
                       << std::setw(4)
                       << std::setfill('0')
                       << static_cast<int>(character);
            } else {
                output << character;
            }
        }
    }
    output << '"';
    return output.str();
}

static void SkipJsonWhitespace(const std::string& json, size_t& position) {
    while (position < json.size() &&
           (json[position] == ' ' || json[position] == '\t' ||
            json[position] == '\r' || json[position] == '\n')) {
        ++position;
    }
}

static bool ReadHexQuad(const std::string& json, size_t& position, uint32_t& value) {
    if (position + 4 > json.size()) {
        return false;
    }
    value = 0;
    for (int digit = 0; digit < 4; ++digit) {
        const char character = json[position++];
        value <<= 4;
        if (character >= '0' && character <= '9') {
            value |= static_cast<uint32_t>(character - '0');
        } else if (character >= 'a' && character <= 'f') {
            value |= static_cast<uint32_t>(character - 'a' + 10);
        } else if (character >= 'A' && character <= 'F') {
            value |= static_cast<uint32_t>(character - 'A' + 10);
        } else {
            return false;
        }
    }
    return true;
}

static void AppendUtf8(std::string& output, uint32_t code_point) {
    if (code_point <= 0x7f) {
        output.push_back(static_cast<char>(code_point));
    } else if (code_point <= 0x7ff) {
        output.push_back(static_cast<char>(0xc0 | (code_point >> 6)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
    } else if (code_point <= 0xffff) {
        output.push_back(static_cast<char>(0xe0 | (code_point >> 12)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
    } else {
        output.push_back(static_cast<char>(0xf0 | (code_point >> 18)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 12) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3f)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
    }
}

static bool ParseJsonString(
    const std::string& json,
    size_t& position,
    std::string* output) {
    if (position >= json.size() || json[position] != '"') {
        return false;
    }
    ++position;
    if (output != nullptr) {
        output->clear();
    }
    while (position < json.size()) {
        const unsigned char character =
            static_cast<unsigned char>(json[position++]);
        if (character == '"') {
            return true;
        }
        if (character < 0x20) {
            return false;
        }
        if (character != '\\') {
            if (output != nullptr) {
                output->push_back(static_cast<char>(character));
            }
            continue;
        }
        if (position >= json.size()) {
            return false;
        }
        const char escaped = json[position++];
        switch (escaped) {
        case '"': case '\\': case '/':
            if (output != nullptr) output->push_back(escaped);
            break;
        case 'b': if (output != nullptr) output->push_back('\b'); break;
        case 'f': if (output != nullptr) output->push_back('\f'); break;
        case 'n': if (output != nullptr) output->push_back('\n'); break;
        case 'r': if (output != nullptr) output->push_back('\r'); break;
        case 't': if (output != nullptr) output->push_back('\t'); break;
        case 'u': {
            uint32_t code_point = 0;
            if (!ReadHexQuad(json, position, code_point)) {
                return false;
            }
            if (code_point >= 0xd800 && code_point <= 0xdbff) {
                if (position + 2 > json.size() || json[position] != '\\' ||
                    json[position + 1] != 'u') {
                    return false;
                }
                position += 2;
                uint32_t low = 0;
                if (!ReadHexQuad(json, position, low) ||
                    low < 0xdc00 || low > 0xdfff) {
                    return false;
                }
                code_point = 0x10000 + ((code_point - 0xd800) << 10) +
                    (low - 0xdc00);
            } else if (code_point >= 0xdc00 && code_point <= 0xdfff) {
                return false;
            }
            if (output != nullptr) {
                AppendUtf8(*output, code_point);
            }
            break;
        }
        default:
            return false;
        }
    }
    return false;
}

static bool SkipJsonValue(const std::string& json, size_t& position, unsigned depth) {
    if (depth > 64 || position >= json.size()) {
        return false;
    }
    SkipJsonWhitespace(json, position);
    if (position >= json.size()) {
        return false;
    }
    if (json[position] == '"') {
        return ParseJsonString(json, position, nullptr);
    }
    if (json[position] == '{') {
        ++position;
        SkipJsonWhitespace(json, position);
        if (position < json.size() && json[position] == '}') {
            ++position;
            return true;
        }
        for (;;) {
            std::string key;
            if (!ParseJsonString(json, position, &key)) {
                return false;
            }
            SkipJsonWhitespace(json, position);
            if (position >= json.size() || json[position++] != ':') {
                return false;
            }
            SkipJsonWhitespace(json, position);
            if (!SkipJsonValue(json, position, depth + 1)) {
                return false;
            }
            SkipJsonWhitespace(json, position);
            if (position >= json.size()) {
                return false;
            }
            const char separator = json[position++];
            if (separator == '}') {
                return true;
            }
            if (separator != ',') {
                return false;
            }
            SkipJsonWhitespace(json, position);
        }
    }
    if (json[position] == '[') {
        ++position;
        SkipJsonWhitespace(json, position);
        if (position < json.size() && json[position] == ']') {
            ++position;
            return true;
        }
        for (;;) {
            if (!SkipJsonValue(json, position, depth + 1)) {
                return false;
            }
            SkipJsonWhitespace(json, position);
            if (position >= json.size()) {
                return false;
            }
            const char separator = json[position++];
            if (separator == ']') {
                return true;
            }
            if (separator != ',') {
                return false;
            }
            SkipJsonWhitespace(json, position);
        }
    }
    if (json.compare(position, 4, "true") == 0) {
        position += 4;
        return true;
    }
    if (json.compare(position, 5, "false") == 0 ||
        json.compare(position, 4, "null") == 0) {
        position += json[position] == 'f' ? 5 : 4;
        return true;
    }

    const size_t start = position;
    if (json[position] == '-') ++position;
    if (position >= json.size()) return false;
    if (json[position] == '0') {
        ++position;
    } else {
        if (json[position] < '1' || json[position] > '9') return false;
        while (position < json.size() && json[position] >= '0' && json[position] <= '9') ++position;
    }
    if (position < json.size() && json[position] == '.') {
        ++position;
        const size_t fraction = position;
        while (position < json.size() && json[position] >= '0' && json[position] <= '9') ++position;
        if (position == fraction) return false;
    }
    if (position < json.size() && (json[position] == 'e' || json[position] == 'E')) {
        ++position;
        if (position < json.size() && (json[position] == '+' || json[position] == '-')) ++position;
        const size_t exponent = position;
        while (position < json.size() && json[position] >= '0' && json[position] <= '9') ++position;
        if (position == exponent) return false;
    }
    return position > start;
}

bool FindObjectField(
    const std::string& json,
    size_t objectStart,
    const std::string& field,
    JsonRange& range) {
    size_t position = objectStart;
    SkipJsonWhitespace(json, position);
    if (position >= json.size() || json[position++] != '{') {
        return false;
    }
    SkipJsonWhitespace(json, position);
    bool found = false;
    if (position < json.size() && json[position] == '}') {
        return false;
    }
    for (;;) {
        std::string key;
        if (!ParseJsonString(json, position, &key)) {
            return false;
        }
        SkipJsonWhitespace(json, position);
        if (position >= json.size() || json[position++] != ':') {
            return false;
        }
        SkipJsonWhitespace(json, position);
        const size_t valueStart = position;
        if (!SkipJsonValue(json, position, 0)) {
            return false;
        }
        if (key == field) {
            if (found) {
                return false;
            }
            found = true;
            range = { valueStart, position };
        }
        SkipJsonWhitespace(json, position);
        if (position >= json.size()) {
            return false;
        }
        const char separator = json[position++];
        if (separator == '}') {
            return found;
        }
        if (separator != ',') {
            return false;
        }
        SkipJsonWhitespace(json, position);
    }
}

bool IsJsonObject(const std::string& json) {
    size_t position = 0;
    SkipJsonWhitespace(json, position);
    if (position >= json.size() || json[position] != '{' ||
        !SkipJsonValue(json, position, 0)) {
        return false;
    }
    SkipJsonWhitespace(json, position);
    return position == json.size();
}

std::string FindStringField(
    const std::string& json,
    size_t objectStart,
    const std::string& field) {
    JsonRange range;
    if (!FindObjectField(json, objectStart, field, range) ||
        json[range.begin] != '"') {
        return {};
    }
    size_t position = range.begin;
    std::string result;
    if (!ParseJsonString(json, position, &result) || position != range.end) {
        return {};
    }
    return result;
}

bool FindBoolField(
    const std::string& json,
    size_t objectStart,
    const std::string& field) {
    JsonRange range;
    return FindObjectField(json, objectStart, field, range) &&
        json.compare(range.begin, range.end - range.begin, "true") == 0;
}

std::string FindArrayField(
    const std::string& json,
    size_t objectStart,
    const std::string& field) {
    JsonRange range;
    if (!FindObjectField(json, objectStart, field, range) ||
        json[range.begin] != '[') {
        return {};
    }
    return json.substr(range.begin, range.end - range.begin);
}

std::vector<size_t> ArrayElementStarts(const std::string& json) {
    std::vector<size_t> starts;
    size_t position = 0;
    SkipJsonWhitespace(json, position);
    if (position >= json.size() || json[position++] != '[') {
        return starts;
    }
    SkipJsonWhitespace(json, position);
    if (position < json.size() && json[position] == ']') {
        return starts;
    }
    for (;;) {
        const size_t start = position;
        if (!SkipJsonValue(json, position, 0)) {
            return {};
        }
        starts.push_back(start);
        SkipJsonWhitespace(json, position);
        if (position >= json.size()) {
            return {};
        }
        const char separator = json[position++];
        if (separator == ']') {
            return starts;
        }
        if (separator != ',') {
            return {};
        }
        SkipJsonWhitespace(json, position);
    }
}

bool IsJsonArray(const std::string& json) {
    size_t position = 0;
    SkipJsonWhitespace(json, position);
    if (position >= json.size() || json[position] != '[' ||
        !SkipJsonValue(json, position, 0)) {
        return false;
    }
    SkipJsonWhitespace(json, position);
    return position == json.size();
}

std::string FindObjectFieldText(
    const std::string& json,
    size_t objectStart,
    const std::string& field) {
    JsonRange range;
    if (!FindObjectField(json, objectStart, field, range) ||
        json[range.begin] != '{') {
        return {};
    }
    return json.substr(range.begin, range.end - range.begin);
}

bool FindIntegerField(
    const std::string& json,
    size_t objectStart,
    const std::string& field,
    long long& value) {
    JsonRange range;
    if (!FindObjectField(json, objectStart, field, range)) {
        return false;
    }
    size_t position = range.begin;
    bool negative = false;
    if (position < range.end && json[position] == '-') {
        negative = true;
        ++position;
    }
    if (position >= range.end) {
        return false;
    }
    unsigned long long magnitude = 0;
    for (; position < range.end; ++position) {
        const char character = json[position];
        if (character < '0' || character > '9') {
            return false;
        }
        const unsigned digit = static_cast<unsigned>(character - '0');
        if (magnitude > (static_cast<unsigned long long>((std::numeric_limits<long long>::max)()) - digit) / 10) {
            return false;
        }
        magnitude = magnitude * 10 + digit;
    }
    value = negative ? -static_cast<long long>(magnitude) : static_cast<long long>(magnitude);
    return true;
}

}
