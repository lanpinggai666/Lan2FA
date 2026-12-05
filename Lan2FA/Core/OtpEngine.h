#pragma once
#include "OtpModels.h"
#include <cstdint>
#include <string>
#include <vector>

namespace Lan2FA::Core
{
    class OtpEngine
    {
    public:
        static std::vector<uint8_t> ComputeHmac(
            OtpAlgorithm algorithm,
            const uint8_t* key, size_t keyLen,
            const uint8_t* message, size_t messageLen);

        static std::string GenerateHotp(
            const uint8_t* secret,
            size_t secretLen,
            uint64_t counter,
            OtpAlgorithm algorithm = OtpAlgorithm::Sha1,
            int digits = 6,
            bool isSteam = false);

        static std::string GenerateHotp(
            const std::vector<uint8_t>& secret,
            uint64_t counter,
            OtpAlgorithm algorithm = OtpAlgorithm::Sha1,
            int digits = 6,
            bool isSteam = false);

        static std::string GenerateTotp(
            const OtpAccount& account,
            int64_t unixTimeSeconds,
            int stepOffset = 0);

        static std::string GenerateCode(
            const OtpAccount& account,
            int64_t unixTimeSeconds);

        static std::string GenerateNextCode(
            const OtpAccount& account,
            int64_t unixTimeSeconds);

        static std::string FormatCodeForDisplay(const std::string& rawCode, bool isSteam = false);
        static double GetRemainingSeconds(int period, double unixTimeSeconds);
    };
}
