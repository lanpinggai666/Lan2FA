#include "OtpUriParser.h"
#include "Base32.h"
#include "IconService.h"
#include "JsonMini.h"
#include "ProviderCatalog.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <sstream>

namespace Lan2FA::Core
{
    namespace
    {
        std::string Trim(std::string_view sv)
        {
            size_t start = 0;
            while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start]))) ++start;
            size_t end = sv.size();
            while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1]))) --end;
            return std::string(sv.substr(start, end - start));
        }

        std::string ToLower(std::string_view sv)
        {
            std::string out;
            out.reserve(sv.size());
            for (char c : sv) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
            return out;
        }

        int HexVal(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        // Protobuf wire reader
        struct ProtoReader
        {
            const uint8_t* data;
            size_t size;
            size_t pos = 0;

            bool Eof() const { return pos >= size; }

            bool ReadVarint(uint64_t& out)
            {
                out = 0;
                int shift = 0;
                while (pos < size && shift < 64)
                {
                    uint8_t b = data[pos++];
                    out |= static_cast<uint64_t>(b & 0x7Fu) << shift;
                    if ((b & 0x80u) == 0) return true;
                    shift += 7;
                }
                return false;
            }

            bool ReadLengthDelimited(const uint8_t*& ptr, size_t& len)
            {
                uint64_t l = 0;
                if (!ReadVarint(l) || l > size - pos) return false;
                ptr = data + pos;
                len = static_cast<size_t>(l);
                pos += len;
                return true;
            }

            bool SkipField(uint32_t wireType)
            {
                switch (wireType)
                {
                case 0: { uint64_t v = 0; return ReadVarint(v); }
                case 1: { if (size - pos < 8) return false; pos += 8; return true; }
                case 2: { const uint8_t* p = nullptr; size_t l = 0; return ReadLengthDelimited(p, l); }
                case 5: { if (size - pos < 4) return false; pos += 4; return true; }
                default: return false;
                }
            }
        };

        void WriteVarint(std::vector<uint8_t>& buf, uint64_t val)
        {
            while (val >= 0x80u)
            {
                buf.push_back(static_cast<uint8_t>((val & 0x7Fu) | 0x80u));
                val >>= 7;
            }
            buf.push_back(static_cast<uint8_t>(val));
        }

        void WriteTag(std::vector<uint8_t>& buf, uint32_t fieldNum, uint32_t wireType)
        {
            WriteVarint(buf, (static_cast<uint64_t>(fieldNum) << 3) | wireType);
        }

        void WriteBytesField(std::vector<uint8_t>& buf, uint32_t fieldNum, const uint8_t* data, size_t len)
        {
            WriteTag(buf, fieldNum, 2);
            WriteVarint(buf, len);
            buf.insert(buf.end(), data, data + len);
        }

        using JsonValue = JsonMini::Value;
        using JsonArray = JsonMini::Array;
        using JsonObject = JsonMini::Object;

        std::string EscapeJsonString(std::string_view s)
        {
            return JsonMini::EscapeString(s);
        }

        std::optional<OtpAccount> AccountFromJsonEntry(const JsonValue& entry, bool allowLocalIconCache)
        {
            if (!entry.IsObject()) return std::nullopt;

            // Support Lan2FA native, Aegis (info sub-object), 2FAS (otp sub-object), and flat objects
            const JsonValue* subInfo = entry.Find("info");
            const JsonValue* subOtp = entry.Find("otp");
            const JsonValue* primary = subInfo && subInfo->IsObject() ? subInfo : (subOtp && subOtp->IsObject() ? subOtp : &entry);

            // Check if entry contains a raw uri field (e.g., Bitwarden/Ente/exports)
            std::string uriField = entry.GetString("uri");
            if (uriField.empty() && primary != &entry) uriField = primary->GetString("uri");
            if (!uriField.empty())
            {
                auto parsed = OtpUriParser::ParseOtpAuthUri(uriField);
                if (parsed)
                {
                    if (parsed->group.empty()) parsed->group = entry.GetString("group");
                    if (entry.Find("isFavorite")) parsed->isFavorite = entry.GetBool("isFavorite");
                    return parsed;
                }
            }

            std::string secret = primary->GetString("secret");
            if (secret.empty()) secret = entry.GetString("secret");
            if (secret.empty()) secret = entry.GetString("secretBase32");
            if (!Base32::IsValid(secret))
            {
                if (!secret.empty()) SecureZeroMemory(secret.data(), secret.size());
                return std::nullopt;
            }

            OtpAccount acc;
            acc.id = entry.GetString("id");
            if (acc.id.empty()) acc.id = GenerateUuidV4();

            acc.secretBase32 = Base32::Normalize(secret);
            SecureZeroMemory(secret.data(), secret.size());

            acc.issuer = entry.GetString("issuer");
            if (acc.issuer.empty() && primary != &entry) acc.issuer = primary->GetString("issuer");
            if (acc.issuer.empty()) acc.issuer = entry.GetString("name"); // 2FAS uses name for service title

            acc.name = entry.GetString("account");
            if (acc.name.empty() && primary != &entry) acc.name = primary->GetString("account");
            if (acc.name.empty()) acc.name = entry.GetString("label");
            if (acc.name.empty() && !entry.GetString("issuer").empty()) acc.name = entry.GetString("name");

            std::string typeStr = ToLower(entry.GetString("type"));
            if (typeStr.empty() && primary != &entry) typeStr = ToLower(primary->GetString("tokenType"));
            if (typeStr == "hotp") acc.type = OtpType::Hotp;
            else acc.type = OtpType::Totp;

            if (typeStr == "steam" || entry.GetBool("isSteam") || ToLower(primary->GetString("encoder")) == "steam")
            {
                acc.isSteam = true;
                acc.digits = 5;
            }

            std::string algoStr = primary->GetString("algo");
            if (algoStr.empty()) algoStr = primary->GetString("algorithm");
            if (algoStr.empty()) algoStr = entry.GetString("algorithm");
            acc.algorithm = StringToAlgorithm(algoStr);

            int64_t digits = primary->GetInt("digits", entry.GetInt("digits", acc.isSteam ? 5 : 6));
            acc.digits = acc.isSteam ? 5 : static_cast<int>(std::clamp<int64_t>(digits, 4, 10));

            int64_t period = primary->GetInt("period", entry.GetInt("period", 30));
            acc.period = (period >= 5 && period <= 3600) ? static_cast<int>(period) : 30;

            int64_t counter = primary->GetInt("counter", entry.GetInt("counter", 0));
            acc.counter = counter >= 0 ? static_cast<uint64_t>(counter) : 0;

            acc.isFavorite = entry.GetBool("isFavorite", entry.GetBool("favorite", false));
            acc.group = entry.GetString("group");
            acc.colorHex = entry.GetString("colorHex");

            // Security: strictly validate icon metadata to prevent arbitrary path / UNC Net-NTLMv2 leaks
            std::string rawIconType = ToLower(entry.GetString("iconType"));
            std::string rawIconVal = entry.GetString("iconValue");
            std::string rawIconUrl = entry.GetString("iconSourceUrl");
            if (rawIconType == "builtin")
            {
                if (ProviderCatalog::FindById(rawIconVal) != nullptr)
                {
                    acc.iconType = "builtin";
                    acc.iconValue = rawIconVal;
                }
            }
            else if (allowLocalIconCache && (rawIconType == "local" || rawIconType == "remote"))
            {
                if (IconService::IsSafeCachedIconFilename(rawIconVal))
                {
                    acc.iconType = rawIconType;
                    acc.iconValue = rawIconVal;
                    if (rawIconType == "remote")
                        acc.iconSourceUrl = rawIconUrl;
                }
            }

            if (acc.colorHex.empty()) acc.colorHex = PickDefaultAccentHex(acc.DisplayTitle());

            acc.createdAt = entry.GetInt("createdAt", GetCurrentUnixTimeSeconds());
            acc.updatedAt = entry.GetInt("updatedAt", acc.createdAt);
            return acc;
        }
    }

    std::string OtpUriParser::UrlDecode(std::string_view input, bool plusAsSpace)
    {
        std::string out;
        out.reserve(input.size());
        for (size_t i = 0; i < input.size(); ++i)
        {
            char c = input[i];
            if (c == '%' && i + 2 < input.size())
            {
                int h1 = HexVal(input[i + 1]);
                int h2 = HexVal(input[i + 2]);
                if (h1 >= 0 && h2 >= 0)
                {
                    out.push_back(static_cast<char>((h1 << 4) | h2));
                    i += 2;
                    continue;
                }
            }
            if (c == '+' && plusAsSpace)
                out.push_back(' ');
            else
                out.push_back(c);
        }
        return out;
    }

    std::string OtpUriParser::UrlEncode(std::string_view input)
    {
        static constexpr char kHex[] = "0123456789ABCDEF";
        std::string out;
        out.reserve(input.size() * 3 / 2);
        for (unsigned char c : input)
        {
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                c == '-' || c == '_' || c == '.' || c == '~')
            {
                out.push_back(static_cast<char>(c));
            }
            else
            {
                out.push_back('%');
                out.push_back(kHex[c >> 4]);
                out.push_back(kHex[c & 0x0Fu]);
            }
        }
        return out;
    }

    std::optional<std::vector<uint8_t>> OtpUriParser::Base64Decode(std::string_view input)
    {
        auto b64Val = [](unsigned char c) -> int {
            if (c >= 'A' && c <= 'Z') return c - 'A';
            if (c >= 'a' && c <= 'z') return c - 'a' + 26;
            if (c >= '0' && c <= '9') return c - '0' + 52;
            if (c == '+' || c == '-' || c == ' ') return 62; // Space handles unescaped '+' in query strings
            if (c == '/' || c == '_') return 63;
            return -1;
        };

        std::vector<uint8_t> out;
        out.reserve((input.size() * 3) / 4 + 2);
        uint32_t buf = 0;
        int bits = 0;
        for (char ch : input)
        {
            unsigned char uc = static_cast<unsigned char>(ch);
            if (uc == '=' || uc == '\r' || uc == '\n' || uc == '\t') continue;
            int v = b64Val(uc);
            if (v < 0) return std::nullopt;
            buf = (buf << 6) | static_cast<uint32_t>(v);
            bits += 6;
            if (bits >= 8)
            {
                bits -= 8;
                out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFFu));
            }
        }
        return out;
    }

    std::string OtpUriParser::Base64Encode(const uint8_t* data, size_t len)
    {
        static constexpr char kTab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        out.reserve(((len + 2) / 3) * 4);
        size_t i = 0;
        while (i < len)
        {
            uint32_t a = data[i++];
            bool hasB = i < len;
            uint32_t b = hasB ? data[i++] : 0;
            bool hasC = i < len;
            uint32_t c = hasC ? data[i++] : 0;
            uint32_t triple = (a << 16) | (b << 8) | c;
            out.push_back(kTab[(triple >> 18) & 0x3Fu]);
            out.push_back(kTab[(triple >> 12) & 0x3Fu]);
            out.push_back(hasB ? kTab[(triple >> 6) & 0x3Fu] : '=');
            out.push_back(hasC ? kTab[triple & 0x3Fu] : '=');
        }
        return out;
    }

    std::optional<OtpAccount> OtpUriParser::ParseOtpAuthUri(std::string_view rawUri)
    {
        std::string uri = Trim(rawUri);
        std::string lowerPrefix = ToLower(uri.substr(0, std::min<size_t>(uri.size(), 16)));

        // Handle steam://SECRET shorthand
        if (lowerPrefix.rfind("steam://", 0) == 0)
        {
            std::string secret = uri.substr(8);
            if (!Base32::IsValid(secret)) return std::nullopt;
            OtpAccount acc;
            acc.id = GenerateUuidV4();
            acc.issuer = "Steam";
            acc.name = "Steam Guard";
            acc.secretBase32 = Base32::Normalize(secret);
            acc.type = OtpType::Totp;
            acc.algorithm = OtpAlgorithm::Sha1;
            acc.digits = 5;
            acc.period = 30;
            acc.isSteam = true;
            acc.colorHex = PickDefaultAccentHex("Steam");
            acc.createdAt = GetCurrentUnixTimeSeconds();
            return acc;
        }

        if (lowerPrefix.rfind("otpauth://", 0) != 0)
            return std::nullopt;

        size_t restPos = 10; // after "otpauth://"
        size_t slashPos = uri.find('/', restPos);
        if (slashPos == std::string::npos) return std::nullopt;

        std::string typeToken = ToLower(uri.substr(restPos, slashPos - restPos));
        OtpType otpType = OtpType::Totp;
        bool isSteam = false;
        if (typeToken == "totp") otpType = OtpType::Totp;
        else if (typeToken == "hotp") otpType = OtpType::Hotp;
        else if (typeToken == "steam") { otpType = OtpType::Totp; isSteam = true; }
        else return std::nullopt;

        size_t qPos = uri.find('?', slashPos + 1);
        std::string rawLabel = (qPos == std::string::npos)
            ? uri.substr(slashPos + 1)
            : uri.substr(slashPos + 1, qPos - (slashPos + 1));
        std::string query = (qPos == std::string::npos) ? "" : uri.substr(qPos + 1);

        std::string decodedLabel = UrlDecode(rawLabel, false);
        std::string labelIssuer;
        std::string labelName = decodedLabel;

        size_t colonPos = decodedLabel.find(':');
        if (colonPos != std::string::npos)
        {
            labelIssuer = Trim(decodedLabel.substr(0, colonPos));
            labelName = Trim(decodedLabel.substr(colonPos + 1));
        }

        // Parse query parameters
        std::map<std::string, std::string> params;
        size_t p = 0;
        while (p < query.size())
        {
            size_t amp = query.find('&', p);
            std::string pair = (amp == std::string::npos) ? query.substr(p) : query.substr(p, amp - p);
            size_t eq = pair.find('=');
            if (eq != std::string::npos)
            {
                std::string k = ToLower(UrlDecode(pair.substr(0, eq), true));
                std::string v = UrlDecode(pair.substr(eq + 1), true);
                params[k] = v;
            }
            if (amp == std::string::npos) break;
            p = amp + 1;
        }

        auto secIt = params.find("secret");
        if (secIt == params.end() || !Base32::IsValid(secIt->second))
            return std::nullopt;

        OtpAccount acc;
        acc.id = GenerateUuidV4();
        acc.type = otpType;
        acc.secretBase32 = Base32::Normalize(secIt->second);
        acc.issuer = params.count("issuer") && !Trim(params["issuer"]).empty() ? Trim(params["issuer"]) : labelIssuer;
        acc.name = labelName;
        acc.isSteam = isSteam;

        if (params.count("encoder") && ToLower(params["encoder"]) == "steam")
            acc.isSteam = true;

        if (params.count("algorithm"))
            acc.algorithm = StringToAlgorithm(params["algorithm"]);

        if (acc.isSteam)
        {
            acc.digits = 5;
        }
        else if (params.count("digits"))
        {
            try
            {
                int d = std::stoi(params["digits"]);
                if (d >= 4 && d <= 10) acc.digits = d;
            }
            catch (...) {}
        }

        if (params.count("period"))
        {
            try
            {
                int per = std::stoi(params["period"]);
                if (per > 0 && per <= 3600) acc.period = per;
            }
            catch (...) {}
        }

        if (params.count("counter"))
        {
            try
            {
                acc.counter = std::stoull(params["counter"]);
            }
            catch (...) {}
        }

        if (acc.issuer.empty() && acc.isSteam) acc.issuer = "Steam";
        acc.colorHex = PickDefaultAccentHex(acc.DisplayTitle());
        acc.createdAt = GetCurrentUnixTimeSeconds();
        return acc;
    }

    std::vector<OtpAccount> OtpUriParser::ParseGoogleMigrationUri(std::string_view rawUri)
    {
        std::vector<OtpAccount> results;
        std::string uri = Trim(rawUri);
        if (ToLower(uri.substr(0, std::min<size_t>(uri.size(), 20))).rfind("otpauth-migration://", 0) != 0)
            return results;

        size_t qPos = uri.find('?');
        if (qPos == std::string::npos) return results;

        std::string query = uri.substr(qPos + 1);
        std::string encodedData;
        size_t p = 0;
        while (p < query.size())
        {
            size_t amp = query.find('&', p);
            std::string pair = (amp == std::string::npos) ? query.substr(p) : query.substr(p, amp - p);
            size_t eq = pair.find('=');
            if (eq != std::string::npos)
            {
                std::string k = ToLower(pair.substr(0, eq));
                if (k == "data")
                {
                    encodedData = UrlDecode(pair.substr(eq + 1), false);
                    break;
                }
            }
            if (amp == std::string::npos) break;
            p = amp + 1;
        }

        if (encodedData.empty()) return results;
        auto payloadBytes = Base64Decode(encodedData);
        if (!payloadBytes || payloadBytes->empty()) return results;

        ProtoReader root{ payloadBytes->data(), payloadBytes->size(), 0 };
        while (!root.Eof())
        {
            uint64_t tag = 0;
            if (!root.ReadVarint(tag)) break;
            uint32_t fieldNum = static_cast<uint32_t>(tag >> 3);
            uint32_t wireType = static_cast<uint32_t>(tag & 0x07u);

            if (fieldNum == 1 && wireType == 2)
            {
                const uint8_t* msgPtr = nullptr;
                size_t msgLen = 0;
                if (!root.ReadLengthDelimited(msgPtr, msgLen)) break;

                ProtoReader sub{ msgPtr, msgLen, 0 };
                OtpAccount acc;
                acc.id = GenerateUuidV4();
                acc.createdAt = GetCurrentUnixTimeSeconds();
                std::vector<uint8_t> secretBytes;

                while (!sub.Eof())
                {
                    uint64_t subTag = 0;
                    if (!sub.ReadVarint(subTag)) break;
                    uint32_t sf = static_cast<uint32_t>(subTag >> 3);
                    uint32_t sw = static_cast<uint32_t>(subTag & 0x07u);

                    if (sf == 1 && sw == 2)
                    {
                        const uint8_t* ptr = nullptr;
                        size_t len = 0;
                        if (!sub.ReadLengthDelimited(ptr, len)) break;
                        secretBytes.assign(ptr, ptr + len);
                    }
                    else if (sf == 2 && sw == 2)
                    {
                        const uint8_t* ptr = nullptr;
                        size_t len = 0;
                        if (!sub.ReadLengthDelimited(ptr, len)) break;
                        acc.name.assign(reinterpret_cast<const char*>(ptr), len);
                    }
                    else if (sf == 3 && sw == 2)
                    {
                        const uint8_t* ptr = nullptr;
                        size_t len = 0;
                        if (!sub.ReadLengthDelimited(ptr, len)) break;
                        acc.issuer.assign(reinterpret_cast<const char*>(ptr), len);
                    }
                    else if (sf == 4 && sw == 0)
                    {
                        uint64_t algo = 0;
                        if (!sub.ReadVarint(algo)) break;
                        if (algo == 2) acc.algorithm = OtpAlgorithm::Sha256;
                        else if (algo == 3) acc.algorithm = OtpAlgorithm::Sha512;
                        else acc.algorithm = OtpAlgorithm::Sha1;
                    }
                    else if (sf == 5 && sw == 0)
                    {
                        uint64_t digitsEnum = 0;
                        if (!sub.ReadVarint(digitsEnum)) break;
                        acc.digits = (digitsEnum == 2) ? 8 : 6;
                    }
                    else if (sf == 6 && sw == 0)
                    {
                        uint64_t typeEnum = 0;
                        if (!sub.ReadVarint(typeEnum)) break;
                        acc.type = (typeEnum == 1) ? OtpType::Hotp : OtpType::Totp;
                    }
                    else if (sf == 7 && sw == 0)
                    {
                        uint64_t counter = 0;
                        if (!sub.ReadVarint(counter)) break;
                        acc.counter = counter;
                    }
                    else
                    {
                        if (!sub.SkipField(sw)) break;
                    }
                }

                if (!secretBytes.empty())
                {
                    acc.secretBase32 = Base32::Encode(secretBytes, false);
                    SecureZeroMemory(secretBytes.data(), secretBytes.size());
                    if (acc.issuer.empty())
                    {
                        size_t colon = acc.name.find(':');
                        if (colon != std::string::npos)
                        {
                            acc.issuer = Trim(acc.name.substr(0, colon));
                            acc.name = Trim(acc.name.substr(colon + 1));
                        }
                    }
                    acc.colorHex = PickDefaultAccentHex(acc.DisplayTitle());
                    results.push_back(std::move(acc));
                }
            }
            else
            {
                if (!root.SkipField(wireType)) break;
            }
        }

        if (!payloadBytes->empty())
            SecureZeroMemory(payloadBytes->data(), payloadBytes->size());
        if (!encodedData.empty())
            SecureZeroMemory(encodedData.data(), encodedData.size());
        return results;
    }

    std::string OtpUriParser::BuildGoogleMigrationUri(const std::vector<OtpAccount>& accounts)
    {
        std::vector<uint8_t> root;
        for (const auto& acc : accounts)
        {
            auto secret = Base32::Decode(acc.secretBase32);
            if (!secret) continue;

            std::vector<uint8_t> entry;
            WriteBytesField(entry, 1, secret->data(), secret->size());
            if (!secret->empty()) SecureZeroMemory(secret->data(), secret->size());
            if (!acc.name.empty())
                WriteBytesField(entry, 2, reinterpret_cast<const uint8_t*>(acc.name.data()), acc.name.size());
            if (!acc.issuer.empty())
                WriteBytesField(entry, 3, reinterpret_cast<const uint8_t*>(acc.issuer.data()), acc.issuer.size());

            uint64_t algoVal = 1;
            if (acc.algorithm == OtpAlgorithm::Sha256) algoVal = 2;
            else if (acc.algorithm == OtpAlgorithm::Sha512) algoVal = 3;
            WriteTag(entry, 4, 0);
            WriteVarint(entry, algoVal);

            uint64_t digitVal = (acc.digits == 8) ? 2 : 1;
            WriteTag(entry, 5, 0);
            WriteVarint(entry, digitVal);

            uint64_t typeVal = (acc.type == OtpType::Hotp) ? 1 : 2;
            WriteTag(entry, 6, 0);
            WriteVarint(entry, typeVal);

            if (acc.type == OtpType::Hotp && acc.counter > 0)
            {
                WriteTag(entry, 7, 0);
                WriteVarint(entry, acc.counter);
            }

            WriteBytesField(root, 1, entry.data(), entry.size());
            if (!entry.empty()) SecureZeroMemory(entry.data(), entry.size());
        }

        // version = 1, batch_size = 1, batch_index = 0
        WriteTag(root, 2, 0); WriteVarint(root, 1);
        WriteTag(root, 3, 0); WriteVarint(root, 1);
        WriteTag(root, 4, 0); WriteVarint(root, 0);

        std::string b64 = Base64Encode(root.data(), root.size());
        if (!root.empty()) SecureZeroMemory(root.data(), root.size());
        std::string out = "otpauth-migration://offline?data=" + UrlEncode(b64);
        if (!b64.empty()) SecureZeroMemory(b64.data(), b64.size());
        return out;
    }

    std::string OtpUriParser::BuildOtpAuthUri(const OtpAccount& acc)
    {
        std::string typeStr = (acc.type == OtpType::Hotp) ? "hotp" : "totp";
        std::string label;
        if (!acc.issuer.empty() && !acc.name.empty())
            label = UrlEncode(acc.issuer) + ":" + UrlEncode(acc.name);
        else if (!acc.issuer.empty())
            label = UrlEncode(acc.issuer);
        else
            label = UrlEncode(acc.name.empty() ? "Account" : acc.name);

        std::ostringstream oss;
        oss << "otpauth://" << typeStr << "/" << label << "?secret=" << Base32::Normalize(acc.secretBase32);
        if (!acc.issuer.empty())
            oss << "&issuer=" << UrlEncode(acc.issuer);
        if (acc.algorithm != OtpAlgorithm::Sha1)
            oss << "&algorithm=" << AlgorithmToString(acc.algorithm);
        if (acc.isSteam)
            oss << "&digits=5&encoder=steam";
        else if (acc.digits != 6)
            oss << "&digits=" << acc.digits;
        if (acc.type == OtpType::Totp && acc.period != 30)
            oss << "&period=" << acc.period;
        if (acc.type == OtpType::Hotp)
            oss << "&counter=" << acc.counter;
        return oss.str();
    }

    std::vector<OtpAccount> OtpUriParser::ParseJsonAccounts(std::string_view jsonText, bool allowLocalIconCache)
    {
        std::vector<OtpAccount> out;
        auto root = JsonMini::Parse(jsonText);
        if (!root) return out;

        const JsonArray* entries = nullptr;
        if (root->IsArray())
        {
            entries = &root->AsArray();
        }
        else if (root->IsObject())
        {
            if (auto* accs = root->Find("accounts"); accs && accs->IsArray())
                entries = &accs->AsArray();
            else if (auto* services = root->Find("services"); services && services->IsArray())
                entries = &services->AsArray();
            else if (auto* items = root->Find("entries"); items && items->IsArray())
                entries = &items->AsArray();
            else if (auto* db = root->Find("db"); db && db->IsObject())
            {
                if (auto* dbEntries = db->Find("entries"); dbEntries && dbEntries->IsArray())
                    entries = &dbEntries->AsArray();
            }
        }

        if (!entries) return out;
        for (const auto& item : *entries)
        {
            if (auto acc = AccountFromJsonEntry(item, allowLocalIconCache))
                out.push_back(std::move(*acc));
        }
        return out;
    }

    std::vector<OtpAccount> OtpUriParser::ParseAnyText(std::string_view text)
    {
        std::string trimmed = Trim(text);
        if (trimmed.empty()) return {};

        // 1. Try JSON if starts with { or [
        if (trimmed.front() == '{' || trimmed.front() == '[')
        {
            auto jsonAccounts = ParseJsonAccounts(trimmed);
            if (!jsonAccounts.empty()) return jsonAccounts;
        }

        // 2. Parse line-by-line (handles multi-line URI lists, migration URIs, and mixed notes)
        std::vector<OtpAccount> results;
        std::istringstream iss(trimmed);
        std::string line;
        while (std::getline(iss, line))
        {
            std::string t = Trim(line);
            if (t.empty()) continue;

            // Scan for embedded URIs within a line too
            size_t searchPos = 0;
            bool matchedInLine = false;
            while (searchPos < t.size())
            {
                std::string lowerRem = ToLower(t.substr(searchPos));
                size_t posMig = lowerRem.find("otpauth-migration://");
                size_t posOtp = lowerRem.find("otpauth://");
                size_t posSteam = lowerRem.find("steam://");

                size_t best = std::min({ posMig, posOtp, posSteam });
                if (best == std::string::npos) break;

                size_t absStart = searchPos + best;
                size_t absEnd = absStart;
                while (absEnd < t.size() && !std::isspace(static_cast<unsigned char>(t[absEnd])) &&
                       t[absEnd] != '"' && t[absEnd] != '\'' && t[absEnd] != '<' && t[absEnd] != '>')
                {
                    ++absEnd;
                }

                std::string token = t.substr(absStart, absEnd - absStart);
                if (best == posMig)
                {
                    auto migrated = ParseGoogleMigrationUri(token);
                    for (auto& a : migrated) results.push_back(std::move(a));
                    if (!migrated.empty()) matchedInLine = true;
                }
                else
                {
                    if (auto acc = ParseOtpAuthUri(token))
                    {
                        results.push_back(std::move(*acc));
                        matchedInLine = true;
                    }
                }
                searchPos = absEnd;
            }
            (void)matchedInLine;
        }

        return results;
    }

    std::string OtpUriParser::ExportAccountsToJson(const std::vector<OtpAccount>& accounts)
    {
        return ExportVaultBundleToJson(accounts, {}, SyncLockMode::None);
    }

    std::string OtpUriParser::ExportVaultBundleToJson(
        const std::vector<OtpAccount>& accounts,
        const std::vector<DeletedAccountTombstone>& tombstones,
        SyncLockMode lockMode)
    {
        std::ostringstream oss;
        oss << "{\n  \"format\": \"Lan2FA\",\n  \"version\": 1,\n";
        oss << "  \"lockMode\": " << EscapeJsonString(SyncLockModeToString(lockMode)) << ",\n";
        oss << "  \"lockEnabled\": " << (lockMode != SyncLockMode::None ? "true" : "false") << ",\n";
        oss << "  \"accounts\": [\n";
        for (size_t i = 0; i < accounts.size(); ++i)
        {
            const auto& a = accounts[i];
            int64_t upd = (a.updatedAt > 0) ? a.updatedAt : a.createdAt;
            oss << "    {\n";
            oss << "      \"id\": " << EscapeJsonString(a.id) << ",\n";
            oss << "      \"issuer\": " << EscapeJsonString(a.issuer) << ",\n";
            oss << "      \"account\": " << EscapeJsonString(a.name) << ",\n";
            oss << "      \"secret\": " << EscapeJsonString(a.secretBase32) << ",\n";
            oss << "      \"type\": " << EscapeJsonString(a.type == OtpType::Hotp ? "hotp" : "totp") << ",\n";
            oss << "      \"algorithm\": " << EscapeJsonString(AlgorithmToString(a.algorithm)) << ",\n";
            oss << "      \"digits\": " << a.digits << ",\n";
            oss << "      \"period\": " << a.period << ",\n";
            oss << "      \"counter\": " << a.counter << ",\n";
            oss << "      \"isSteam\": " << (a.isSteam ? "true" : "false") << ",\n";
            oss << "      \"isFavorite\": " << (a.isFavorite ? "true" : "false") << ",\n";
            oss << "      \"group\": " << EscapeJsonString(a.group) << ",\n";
            oss << "      \"colorHex\": " << EscapeJsonString(a.colorHex) << ",\n";
            if (!a.iconType.empty())
                oss << "      \"iconType\": " << EscapeJsonString(a.iconType) << ",\n";
            if (!a.iconValue.empty())
                oss << "      \"iconValue\": " << EscapeJsonString(a.iconValue) << ",\n";
            if (!a.iconSourceUrl.empty())
                oss << "      \"iconSourceUrl\": " << EscapeJsonString(a.iconSourceUrl) << ",\n";
            oss << "      \"createdAt\": " << a.createdAt << ",\n";
            oss << "      \"updatedAt\": " << upd << "\n";
            oss << "    }" << (i + 1 < accounts.size() ? "," : "") << "\n";
        }
        oss << "  ],\n  \"tombstones\": [\n";
        for (size_t i = 0; i < tombstones.size(); ++i)
        {
            oss << "    { \"id\": " << EscapeJsonString(tombstones[i].id)
                << ", \"deletedAt\": " << tombstones[i].deletedAt << " }"
                << (i + 1 < tombstones.size() ? "," : "") << "\n";
        }
        oss << "  ]\n}\n";
        return oss.str();
    }

    bool OtpUriParser::ParseVaultBundleJson(
        std::string_view jsonText,
        std::vector<OtpAccount>& outAccounts,
        std::vector<DeletedAccountTombstone>& outTombstones,
        SyncLockMode& outLockMode,
        bool allowLocalIconCache)
    {
        outAccounts.clear();
        outTombstones.clear();
        outLockMode = SyncLockMode::None;

        auto root = JsonMini::Parse(jsonText);
        if (!root) return false;

        const JsonArray* entries = nullptr;
        if (root->IsArray())
        {
            entries = &root->AsArray();
        }
        else if (root->IsObject())
        {
            bool lockEnabled = root->GetBool("lockEnabled", false);
            std::string lockModeStr = root->GetString("lockMode");
            outLockMode = StringToSyncLockMode(lockModeStr, lockEnabled);
            if (auto* tombs = root->Find("tombstones"); tombs && tombs->IsArray())
            {
                for (const auto& t : tombs->AsArray())
                {
                    if (!t.IsObject()) continue;
                    std::string id = t.GetString("id");
                    int64_t ts = t.GetInt("deletedAt", 0);
                    if (!id.empty() && ts > 0)
                        outTombstones.push_back({ std::move(id), ts });
                }
            }

            if (auto* accs = root->Find("accounts"); accs && accs->IsArray())
                entries = &accs->AsArray();
            else if (auto* services = root->Find("services"); services && services->IsArray())
                entries = &services->AsArray();
            else if (auto* items = root->Find("entries"); items && items->IsArray())
                entries = &items->AsArray();
            else if (auto* db = root->Find("db"); db && db->IsObject())
            {
                if (auto* dbEntries = db->Find("entries"); dbEntries && dbEntries->IsArray())
                    entries = &dbEntries->AsArray();
            }
        }

        if (entries)
        {
            outAccounts.reserve(entries->size());
            for (const auto& item : *entries)
            {
                if (auto acc = AccountFromJsonEntry(item, allowLocalIconCache))
                    outAccounts.push_back(std::move(*acc));
            }
        }
        return true;
    }

    std::string OtpUriParser::ExportAccountsToUriList(const std::vector<OtpAccount>& accounts)
    {
        std::ostringstream oss;
        for (const auto& a : accounts)
        {
            oss << BuildOtpAuthUri(a) << "\n";
        }
        return oss.str();
    }

    std::string OtpUriParser::SerializeSettings(const AppSettings& s)
    {
        std::ostringstream oss;
        oss << "{\n";
        oss << "  \"theme\": " << s.theme << ",\n";
        oss << "  \"backdrop\": " << s.backdrop << ",\n";
        oss << "  \"hideCodes\": " << (s.hideCodes ? "true" : "false") << ",\n";
        oss << "  \"hideWindowOnCapture\": " << (s.hideWindowOnCapture ? "true" : "false") << ",\n";
        oss << "  \"showNextCode\": " << (s.showNextCode ? "true" : "false") << ",\n";
        oss << "  \"copyWithoutSpaces\": " << (s.copyWithoutSpaces ? "true" : "false") << ",\n";
        oss << "  \"lockEnabled\": " << (s.lockEnabled ? "true" : "false") << ",\n";
        oss << "  \"useWindowsHello\": " << (s.useWindowsHello ? "true" : "false") << ",\n";
        oss << "  \"passwordSaltHex\": " << EscapeJsonString(s.passwordSaltHex) << ",\n";
        oss << "  \"passwordHashHex\": " << EscapeJsonString(s.passwordHashHex) << ",\n";
        oss << "  \"passwordKdfIterations\": " << s.passwordKdfIterations << ",\n";
        oss << "  \"autoLockMinutes\": " << s.autoLockMinutes << ",\n";
        oss << "  \"syncEnabled\": " << (s.syncEnabled ? "true" : "false") << ",\n";
        oss << "  \"syncProviderMode\": " << s.syncProviderMode << ",\n";
        oss << "  \"syncAuthMode\": " << s.syncAuthMode << ",\n";
        oss << "  \"syncServerUrl\": " << EscapeJsonString(s.syncServerUrl) << ",\n";
        oss << "  \"syncOAuthClientId\": " << EscapeJsonString(s.syncOAuthClientId) << ",\n";
        oss << "  \"syncAccountEmail\": " << EscapeJsonString(s.syncAccountEmail) << ",\n";
        oss << "  \"syncDeviceId\": " << EscapeJsonString(s.syncDeviceId) << ",\n";
        oss << "  \"syncAutoEnabled\": " << (s.syncAutoEnabled ? "true" : "false") << ",\n";
        oss << "  \"syncRemoteLockRequired\": " << (s.syncRemoteLockRequired ? "true" : "false") << ",\n";
        oss << "  \"syncRemoteLockMode\": " << s.syncRemoteLockMode << ",\n";
        oss << "  \"syncLastRevision\": " << s.syncLastRevision << ",\n";
        oss << "  \"syncLastTime\": " << s.syncLastTime << ",\n";
        oss << "  \"localLockSetAt\": " << s.localLockSetAt << ",\n";
        oss << "  \"lastHandledResetAt\": " << s.lastHandledResetAt << ",\n";
        oss << "  \"syncResetAtByAccount\": {";
        bool firstReset = true;
        for (const auto& [k, v] : s.syncResetAtByAccount)
        {
            if (v <= 0) continue;
            if (!firstReset) oss << ",";
            oss << "\n    " << EscapeJsonString(k) << ": " << v;
            firstReset = false;
        }
        if (!firstReset) oss << "\n  ";
        oss << "}\n";
        oss << "}\n";
        return oss.str();
    }

    AppSettings OtpUriParser::DeserializeSettings(std::string_view jsonText)
    {
        AppSettings s;
        auto root = JsonMini::Parse(jsonText);
        if (!root || !root->IsObject()) return s;
        s.theme = std::clamp(static_cast<int>(root->GetInt("theme", 0)), 0, 2);
        s.backdrop = std::clamp(static_cast<int>(root->GetInt("backdrop", 0)), 0, 2);
        s.hideCodes = root->GetBool("hideCodes", false);
        s.hideWindowOnCapture = root->GetBool("hideWindowOnCapture", true);
        s.showNextCode = root->GetBool("showNextCode", true);
        s.copyWithoutSpaces = root->GetBool("copyWithoutSpaces", true);
        s.lockEnabled = root->GetBool("lockEnabled", false);
        s.useWindowsHello = root->GetBool("useWindowsHello", false);
        s.passwordSaltHex = root->GetString("passwordSaltHex");
        s.passwordHashHex = root->GetString("passwordHashHex");
        int64_t kdfIter = root->GetInt("passwordKdfIterations", 200000);
        s.passwordKdfIterations = (kdfIter >= 10000 && kdfIter <= 5000000) ? static_cast<uint32_t>(kdfIter) : 200000u;
        int autoLock = static_cast<int>(root->GetInt("autoLockMinutes", 0));
        if (autoLock == -1 || autoLock == 0 || autoLock == 1 || autoLock == 5 || autoLock == 15)
            s.autoLockMinutes = autoLock;
        else
            s.autoLockMinutes = 0;

        s.syncEnabled = root->GetBool("syncEnabled", false);
        s.syncProviderMode = std::clamp(static_cast<int>(root->GetInt("syncProviderMode", 0)), 0, 1);
        s.syncAuthMode = std::clamp(static_cast<int>(root->GetInt("syncAuthMode", 0)), 0, 1);
        s.syncServerUrl = root->GetString("syncServerUrl");
        s.syncOAuthClientId = root->GetString("syncOAuthClientId");
        s.syncAccountEmail = root->GetString("syncAccountEmail");
        s.syncDeviceId = root->GetString("syncDeviceId");
        s.syncAutoEnabled = root->GetBool("syncAutoEnabled", true);
        s.syncRemoteLockRequired = root->GetBool("syncRemoteLockRequired", false);
        int defaultLockMode = s.syncRemoteLockRequired ? static_cast<int>(SyncLockMode::SyncPassword) : static_cast<int>(SyncLockMode::None);
        s.syncRemoteLockMode = std::clamp(static_cast<int>(root->GetInt("syncRemoteLockMode", defaultLockMode)), 0, 2);
        s.syncLastRevision = std::max<int64_t>(0, root->GetInt("syncLastRevision", 0));
        s.syncLastTime = std::max<int64_t>(0, root->GetInt("syncLastTime", 0));
        s.localLockSetAt = std::max<int64_t>(0, root->GetInt("localLockSetAt", 0));
        s.lastHandledResetAt = std::max<int64_t>(0, root->GetInt("lastHandledResetAt", 0));
        if (const auto* mapVal = root->Find("syncResetAtByAccount"); mapVal && mapVal->IsObject())
        {
            for (const auto& [k, v] : mapVal->AsObject())
            {
                if (!k.empty() && v.IsInt())
                {
                    int64_t ts = std::max<int64_t>(0, std::get<int64_t>(v.data));
                    if (ts > 0) s.syncResetAtByAccount[k] = ts;
                }
            }
        }
        return s;
    }

    std::string OtpUriParser::SerializeSyncCredentials(const SyncCredentials& c)
    {
        // Security: NEVER persist plaintext syncPassword / app lock password on disk!
        std::ostringstream oss;
        oss << "{\n";
        oss << "  \"accessToken\": " << EscapeJsonString(c.accessToken) << ",\n";
        oss << "  \"refreshToken\": " << EscapeJsonString(c.refreshToken) << ",\n";
        oss << "  \"tokenExpiresAt\": " << c.tokenExpiresAt << ",\n";
        oss << "  \"apiKey\": " << EscapeJsonString(c.apiKey) << ",\n";
        oss << "  \"vaultKey\": " << EscapeJsonString(c.vaultKey) << "\n";
        oss << "}\n";
        return oss.str();
    }

    SyncCredentials OtpUriParser::DeserializeSyncCredentials(std::string_view jsonText)
    {
        SyncCredentials c;
        auto root = JsonMini::Parse(jsonText);
        if (!root || !root->IsObject()) return c;
        c.accessToken = root->GetString("accessToken");
        c.refreshToken = root->GetString("refreshToken");
        c.tokenExpiresAt = root->GetInt("tokenExpiresAt", 0);
        c.apiKey = root->GetString("apiKey");
        // Security: intentionally ignore any legacy persisted "syncPassword" field
        c.vaultKey = root->GetString("vaultKey");
        return c;
    }
}
