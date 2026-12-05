#include "Base32.h"
#include <cctype>

namespace Lan2FA::Core
{
    namespace
    {
        int CharToVal(unsigned char c)
        {
            if (c >= 'A' && c <= 'Z') return c - 'A';
            if (c >= 'a' && c <= 'z') return c - 'a';
            if (c >= '2' && c <= '7') return (c - '2') + 26;
            return -1;
        }

        constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    }

    std::string Base32::Normalize(std::string_view input)
    {
        std::string out;
        out.reserve(input.size());
        for (char c : input)
        {
            unsigned char uc = static_cast<unsigned char>(c);
            if (uc == ' ' || uc == '-' || uc == '\t' || uc == '\r' || uc == '\n' || uc == '=')
                continue;
            out.push_back(static_cast<char>(std::toupper(uc)));
        }
        return out;
    }

    std::optional<std::vector<uint8_t>> Base32::Decode(std::string_view input)
    {
        std::vector<uint8_t> out;
        out.reserve((input.size() * 5) / 8 + 1);

        uint32_t buffer = 0;
        int bitsLeft = 0;
        bool seenPadding = false;
        size_t validChars = 0;

        for (char ch : input)
        {
            unsigned char uc = static_cast<unsigned char>(ch);
            if (uc == ' ' || uc == '-' || uc == '\t' || uc == '\r' || uc == '\n')
                continue;
            if (uc == '=')
            {
                seenPadding = true;
                continue;
            }
            if (seenPadding)
                return std::nullopt;

            int val = CharToVal(uc);
            if (val < 0)
                return std::nullopt;

            ++validChars;
            buffer = (buffer << 5) | static_cast<uint32_t>(val);
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                bitsLeft -= 8;
                out.push_back(static_cast<uint8_t>((buffer >> bitsLeft) & 0xFFu));
            }
        }

        if (validChars == 0 || out.empty())
            return std::nullopt;

        return out;
    }

    std::string Base32::Encode(const uint8_t* data, size_t len, bool padding)
    {
        if (!data || len == 0) return {};

        std::string out;
        out.reserve(((len + 4) / 5) * 8);

        uint32_t buffer = 0;
        int bitsLeft = 0;
        for (size_t i = 0; i < len; ++i)
        {
            buffer = (buffer << 8) | data[i];
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                bitsLeft -= 5;
                out.push_back(kAlphabet[(buffer >> bitsLeft) & 0x1Fu]);
            }
        }
        if (bitsLeft > 0)
        {
            out.push_back(kAlphabet[(buffer << (5 - bitsLeft)) & 0x1Fu]);
        }
        if (padding)
        {
            while (out.size() % 8 != 0)
                out.push_back('=');
        }
        return out;
    }

    std::string Base32::Encode(const std::vector<uint8_t>& data, bool padding)
    {
        return Encode(data.data(), data.size(), padding);
    }

    bool Base32::IsValid(std::string_view input)
    {
        return Decode(input).has_value();
    }
}
