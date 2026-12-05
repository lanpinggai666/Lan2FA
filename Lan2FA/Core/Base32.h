#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Lan2FA::Core
{
    class Base32
    {
    public:
        static std::optional<std::vector<uint8_t>> Decode(std::string_view input);
        static std::string Encode(const uint8_t* data, size_t len, bool padding = false);
        static std::string Encode(const std::vector<uint8_t>& data, bool padding = false);
        static std::string Normalize(std::string_view input);
        static bool IsValid(std::string_view input);
    };
}
