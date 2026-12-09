#pragma once
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace Lan2FA::Core::JsonMini
{
    struct Value;
    using Array = std::vector<Value>;
    using Object = std::map<std::string, Value>;

    struct Value
    {
        std::variant<std::nullptr_t, bool, int64_t, double, std::string, Array, Object> data{ nullptr };

        bool IsNull() const { return std::holds_alternative<std::nullptr_t>(data); }
        bool IsBool() const { return std::holds_alternative<bool>(data); }
        bool IsInt() const { return std::holds_alternative<int64_t>(data); }
        bool IsDouble() const { return std::holds_alternative<double>(data); }
        bool IsNumber() const { return IsInt() || IsDouble(); }
        bool IsString() const { return std::holds_alternative<std::string>(data); }
        bool IsArray() const { return std::holds_alternative<Array>(data); }
        bool IsObject() const { return std::holds_alternative<Object>(data); }

        const Object& AsObject() const { return std::get<Object>(data); }
        const Array& AsArray() const { return std::get<Array>(data); }
        const std::string& AsString() const { return std::get<std::string>(data); }

        const Value* Find(const std::string& key) const
        {
            if (!IsObject()) return nullptr;
            const auto& obj = AsObject();
            auto it = obj.find(key);
            return it != obj.end() ? &it->second : nullptr;
        }

        std::string GetString(const std::string& key, const std::string& def = {}) const
        {
            const Value* v = Find(key);
            if (v && v->IsString()) return std::get<std::string>(v->data);
            return def;
        }

        int64_t GetInt(const std::string& key, int64_t def = 0) const
        {
            const Value* v = Find(key);
            if (!v) return def;
            if (v->IsInt()) return std::get<int64_t>(v->data);
            if (v->IsDouble())
            {
                double d = std::get<double>(v->data);
                if (!std::isfinite(d) ||
                    d < static_cast<double>(std::numeric_limits<int64_t>::min()) ||
                    d >= static_cast<double>(std::numeric_limits<int64_t>::max()))
                {
                    return def;
                }
                return static_cast<int64_t>(std::llround(d));
            }
            if (v->IsString())
            {
                const std::string& s = std::get<std::string>(v->data);
                if (s.empty()) return def;
                try
                {
                    size_t idx = 0;
                    int64_t parsed = std::stoll(s, &idx, 10);
                    if (idx == s.size()) return parsed;
                }
                catch (...) {}
            }
            return def;
        }

        bool GetBool(const std::string& key, bool def = false) const
        {
            const Value* v = Find(key);
            if (!v) return def;
            if (v->IsBool()) return std::get<bool>(v->data);
            if (v->IsInt())
            {
                int64_t iv = std::get<int64_t>(v->data);
                if (iv == 1) return true;
                if (iv == 0) return false;
            }
            return def;
        }
    };

    namespace Detail
    {
        inline int HexVal(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        inline void AppendUtf8CodePoint(std::string& out, uint32_t cp)
        {
            if (cp <= 0x7Fu)
            {
                out.push_back(static_cast<char>(cp));
            }
            else if (cp <= 0x7FFu)
            {
                out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            }
            else if (cp <= 0xFFFFu)
            {
                out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            }
            else if (cp <= 0x10FFFFu)
            {
                out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
                out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
                out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            }
        }
    }

    struct Parser
    {
        std::string_view src;
        size_t pos = 0;

        void SkipWs()
        {
            while (pos < src.size() && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\r' || src[pos] == '\n'))
                ++pos;
        }

        bool ParseHex4(uint16_t& out)
        {
            if (pos + 4 > src.size()) return false;
            uint16_t val = 0;
            for (int i = 0; i < 4; ++i)
            {
                int h = Detail::HexVal(src[pos++]);
                if (h < 0) return false;
                val = static_cast<uint16_t>((val << 4) | h);
            }
            out = val;
            return true;
        }

        std::optional<std::string> ParseString()
        {
            if (pos >= src.size() || src[pos] != '"') return std::nullopt;
            ++pos;
            std::string out;
            while (pos < src.size())
            {
                char c = src[pos++];
                if (c == '"') return out;
                if (c == '\\')
                {
                    if (pos >= src.size()) return std::nullopt;
                    char e = src[pos++];
                    switch (e)
                    {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u':
                    {
                        uint16_t hi = 0;
                        if (!ParseHex4(hi)) return std::nullopt;
                        uint32_t cp = hi;
                        if (hi >= 0xD800u && hi <= 0xDBFFu)
                        {
                            if (pos + 2 <= src.size() && src[pos] == '\\' && src[pos + 1] == 'u')
                            {
                                pos += 2;
                                uint16_t lo = 0;
                                if (!ParseHex4(lo)) return std::nullopt;
                                if (lo >= 0xDC00u && lo <= 0xDFFFu)
                                    cp = 0x10000u + ((static_cast<uint32_t>(hi - 0xD800u) << 10) | static_cast<uint32_t>(lo - 0xDC00u));
                                else
                                    cp = 0xFFFDu;
                            }
                            else
                            {
                                cp = 0xFFFDu;
                            }
                        }
                        else if (hi >= 0xDC00u && hi <= 0xDFFFu)
                        {
                            cp = 0xFFFDu;
                        }
                        Detail::AppendUtf8CodePoint(out, cp);
                        break;
                    }
                    default: return std::nullopt;
                    }
                }
                else
                {
                    out.push_back(c);
                }
            }
            return std::nullopt;
        }

        std::optional<Value> ParseValue(int depth = 0)
        {
            if (depth > 64) return std::nullopt;
            SkipWs();
            if (pos >= src.size()) return std::nullopt;
            char c = src[pos];
            if (c == '"')
            {
                auto s = ParseString();
                if (!s) return std::nullopt;
                return Value{ std::move(*s) };
            }
            if (c == '{')
            {
                ++pos;
                Object obj;
                SkipWs();
                if (pos < src.size() && src[pos] == '}') { ++pos; return Value{ std::move(obj) }; }
                while (pos < src.size())
                {
                    SkipWs();
                    auto key = ParseString();
                    if (!key) return std::nullopt;
                    SkipWs();
                    if (pos >= src.size() || src[pos] != ':') return std::nullopt;
                    ++pos;
                    auto val = ParseValue(depth + 1);
                    if (!val) return std::nullopt;
                    obj[std::move(*key)] = std::move(*val);
                    SkipWs();
                    if (pos < src.size() && src[pos] == ',') { ++pos; continue; }
                    if (pos < src.size() && src[pos] == '}') { ++pos; return Value{ std::move(obj) }; }
                    return std::nullopt;
                }
                return std::nullopt;
            }
            if (c == '[')
            {
                ++pos;
                Array arr;
                SkipWs();
                if (pos < src.size() && src[pos] == ']') { ++pos; return Value{ std::move(arr) }; }
                while (pos < src.size())
                {
                    auto val = ParseValue(depth + 1);
                    if (!val) return std::nullopt;
                    arr.push_back(std::move(*val));
                    SkipWs();
                    if (pos < src.size() && src[pos] == ',') { ++pos; continue; }
                    if (pos < src.size() && src[pos] == ']') { ++pos; return Value{ std::move(arr) }; }
                    return std::nullopt;
                }
                return std::nullopt;
            }
            if (src.substr(pos, 4) == "true") { pos += 4; return Value{ true }; }
            if (src.substr(pos, 5) == "false") { pos += 5; return Value{ false }; }
            if (src.substr(pos, 4) == "null") { pos += 4; return Value{ nullptr }; }
            if (c == '-' || (c >= '0' && c <= '9'))
            {
                size_t start = pos;
                bool isFloat = false;
                if (src[pos] == '-') ++pos;
                size_t digitStart = pos;
                while (pos < src.size() && std::isdigit(static_cast<unsigned char>(src[pos]))) ++pos;
                if (pos == digitStart) return std::nullopt;
                if (pos < src.size() && src[pos] == '.')
                {
                    isFloat = true;
                    ++pos;
                    while (pos < src.size() && std::isdigit(static_cast<unsigned char>(src[pos]))) ++pos;
                }
                if (pos < src.size() && (src[pos] == 'e' || src[pos] == 'E'))
                {
                    isFloat = true;
                    ++pos;
                    if (pos < src.size() && (src[pos] == '+' || src[pos] == '-')) ++pos;
                    while (pos < src.size() && std::isdigit(static_cast<unsigned char>(src[pos]))) ++pos;
                }
                std::string numStr(src.substr(start, pos - start));
                if (!isFloat)
                {
                    try
                    {
                        size_t idx = 0;
                        int64_t iv = std::stoll(numStr, &idx, 10);
                        if (idx == numStr.size()) return Value{ iv };
                    }
                    catch (...) {}
                }
                char* endPtr = nullptr;
                double d = std::strtod(numStr.c_str(), &endPtr);
                if (endPtr == numStr.c_str()) return std::nullopt;
                return Value{ d };
            }
            return std::nullopt;
        }
    };

    inline std::optional<Value> Parse(std::string_view jsonText)
    {
        Parser p{ jsonText, 0 };
        auto val = p.ParseValue(0);
        if (!val) return std::nullopt;
        p.SkipWs();
        if (p.pos != jsonText.size()) return std::nullopt;
        return val;
    }

    inline std::string EscapeString(std::string_view s)
    {
        std::string out;
        out.reserve(s.size() + 8);
        out.push_back('"');
        for (unsigned char c : s)
        {
            switch (c)
            {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20u)
                {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                }
                else
                {
                    out.push_back(static_cast<char>(c));
                }
                break;
            }
        }
        out.push_back('"');
        return out;
    }
}
