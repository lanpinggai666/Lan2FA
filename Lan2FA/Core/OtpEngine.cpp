#include "OtpEngine.h"
#include "Base32.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cmath>
#include <cstring>

namespace Lan2FA::Core
{
    namespace
    {
        constexpr char kSteamAlphabet[] = "23456789BCDFGHJKMNPQRTVWXY";
        constexpr size_t kSteamAlphabetLen = 26;

        // Cached thread-safe CNG HMAC provider handles (opened once per algorithm, zero per-call overhead)
        struct CachedHmacAlg
        {
            BCRYPT_ALG_HANDLE handle = nullptr;
            DWORD objSize = 0;
            DWORD hashLen = 0;

            explicit CachedHmacAlg(LPCWSTR algId)
            {
                if (BCryptOpenAlgorithmProvider(&handle, algId, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) >= 0)
                {
                    DWORD cb = 0;
                    if (BCryptGetProperty(handle, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objSize), sizeof(DWORD), &cb, 0) < 0 ||
                        BCryptGetProperty(handle, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(DWORD), &cb, 0) < 0)
                    {
                        BCryptCloseAlgorithmProvider(handle, 0);
                        handle = nullptr;
                        objSize = 0;
                        hashLen = 0;
                    }
                }
            }

            ~CachedHmacAlg()
            {
                if (handle) BCryptCloseAlgorithmProvider(handle, 0);
            }
        };

        const CachedHmacAlg& GetCachedAlg(OtpAlgorithm algo)
        {
            static const CachedHmacAlg kSha1(BCRYPT_SHA1_ALGORITHM);
            static const CachedHmacAlg kSha256(BCRYPT_SHA256_ALGORITHM);
            static const CachedHmacAlg kSha512(BCRYPT_SHA512_ALGORITHM);
            switch (algo)
            {
            case OtpAlgorithm::Sha256: return kSha256;
            case OtpAlgorithm::Sha512: return kSha512;
            case OtpAlgorithm::Sha1:
            default: return kSha1;
            }
        }

        // Zero-allocation HMAC into caller stack buffer; returns digest bytes written (0 on error)
        size_t ComputeHmacInto(
            OtpAlgorithm algorithm,
            const uint8_t* key, size_t keyLen,
            const uint8_t* message, size_t messageLen,
            uint8_t* outDigest, size_t outCapacity)
        {
            const auto& alg = GetCachedAlg(algorithm);
            if (!alg.handle || alg.hashLen == 0 || alg.hashLen > outCapacity) return 0;

            uint8_t stackObj[1024];
            std::vector<uint8_t> heapObj;
            uint8_t* objPtr = stackObj;
            if (alg.objSize > sizeof(stackObj))
            {
                heapObj.resize(alg.objSize);
                objPtr = heapObj.data();
            }

            uint8_t dummyKey = 0;
            PUCHAR keyPtr = (key && keyLen > 0) ? const_cast<PUCHAR>(key) : &dummyKey;

            BCRYPT_HASH_HANDLE hHash = nullptr;
            if (BCryptCreateHash(alg.handle, &hHash, objPtr, alg.objSize, keyPtr, static_cast<ULONG>(keyLen), 0) < 0)
            {
                SecureZeroMemory(stackObj, sizeof(stackObj));
                if (!heapObj.empty()) SecureZeroMemory(heapObj.data(), heapObj.size());
                return 0;
            }

            uint8_t dummyMsg = 0;
            PUCHAR msgPtr = (message && messageLen > 0) ? const_cast<PUCHAR>(message) : &dummyMsg;

            size_t written = 0;
            if (BCryptHashData(hHash, msgPtr, static_cast<ULONG>(messageLen), 0) >= 0 &&
                BCryptFinishHash(hHash, outDigest, alg.hashLen, 0) >= 0)
            {
                written = alg.hashLen;
            }
            BCryptDestroyHash(hHash);
            SecureZeroMemory(stackObj, sizeof(stackObj));
            if (!heapObj.empty()) SecureZeroMemory(heapObj.data(), heapObj.size());
            return written;
        }
    }

    std::vector<uint8_t> OtpEngine::ComputeHmac(
        OtpAlgorithm algorithm,
        const uint8_t* key, size_t keyLen,
        const uint8_t* message, size_t messageLen)
    {
        uint8_t digest[64]{};
        size_t n = ComputeHmacInto(algorithm, key, keyLen, message, messageLen, digest, sizeof(digest));
        if (n == 0) return {};
        return std::vector<uint8_t>(digest, digest + n);
    }

    std::string OtpEngine::GenerateHotp(
        const uint8_t* secret,
        size_t secretLen,
        uint64_t counter,
        OtpAlgorithm algorithm,
        int digits,
        bool isSteam)
    {
        if (!secret || secretLen == 0) return {};

        uint8_t counterBytes[8]{};
        for (int i = 7; i >= 0; --i)
        {
            counterBytes[i] = static_cast<uint8_t>(counter & 0xFFu);
            counter >>= 8;
        }

        uint8_t hmac[64]{};
        size_t hmacLen = ComputeHmacInto(algorithm, secret, secretLen, counterBytes, sizeof(counterBytes), hmac, sizeof(hmac));
        if (hmacLen < 20)
        {
            SecureZeroMemory(hmac, sizeof(hmac));
            return {};
        }

        size_t offset = hmac[hmacLen - 1] & 0x0Fu;
        if (offset + 4 > hmacLen)
        {
            SecureZeroMemory(hmac, sizeof(hmac));
            return {};
        }

        uint32_t binary =
            ((static_cast<uint32_t>(hmac[offset]) & 0x7Fu) << 24) |
            ((static_cast<uint32_t>(hmac[offset + 1]) & 0xFFu) << 16) |
            ((static_cast<uint32_t>(hmac[offset + 2]) & 0xFFu) << 8) |
            (static_cast<uint32_t>(hmac[offset + 3]) & 0xFFu);
        SecureZeroMemory(hmac, sizeof(hmac));

        if (isSteam)
        {
            char buf[5];
            for (int i = 0; i < 5; ++i)
            {
                buf[i] = kSteamAlphabet[binary % kSteamAlphabetLen];
                binary /= static_cast<uint32_t>(kSteamAlphabetLen);
            }
            return std::string(buf, 5);
        }

        digits = std::clamp(digits, 4, 10);
        static constexpr uint64_t kPow10[] = {
            1ULL, 10ULL, 100ULL, 1000ULL, 10000ULL, 100000ULL,
            1000000ULL, 10000000ULL, 100000000ULL, 1000000000ULL, 10000000000ULL
        };

        uint64_t otp = static_cast<uint64_t>(binary) % kPow10[digits];
        char buf[16];
        for (int i = digits - 1; i >= 0; --i)
        {
            buf[i] = static_cast<char>('0' + (otp % 10));
            otp /= 10;
        }
        return std::string(buf, static_cast<size_t>(digits));
    }

    std::string OtpEngine::GenerateHotp(
        const std::vector<uint8_t>& secret,
        uint64_t counter,
        OtpAlgorithm algorithm,
        int digits,
        bool isSteam)
    {
        return GenerateHotp(secret.data(), secret.size(), counter, algorithm, digits, isSteam);
    }

    std::string OtpEngine::GenerateTotp(
        const OtpAccount& account,
        int64_t unixTimeSeconds,
        int stepOffset)
    {
        auto secret = Base32::Decode(account.secretBase32);
        if (!secret) return {};

        int period = account.period > 0 ? account.period : 30;
        int64_t step = (unixTimeSeconds / period) + stepOffset;
        if (step < 0) step = 0;

        std::string code = GenerateHotp(secret->data(), secret->size(), static_cast<uint64_t>(step), account.algorithm, account.digits, account.isSteam);
        if (!secret->empty()) SecureZeroMemory(secret->data(), secret->size());
        return code;
    }

    std::string OtpEngine::GenerateCode(const OtpAccount& account, int64_t unixTimeSeconds)
    {
        if (account.type == OtpType::Hotp)
        {
            auto secret = Base32::Decode(account.secretBase32);
            if (!secret) return {};
            std::string code = GenerateHotp(secret->data(), secret->size(), account.counter, account.algorithm, account.digits, account.isSteam);
            if (!secret->empty()) SecureZeroMemory(secret->data(), secret->size());
            return code;
        }
        return GenerateTotp(account, unixTimeSeconds, 0);
    }

    std::string OtpEngine::GenerateNextCode(const OtpAccount& account, int64_t unixTimeSeconds)
    {
        if (account.type == OtpType::Hotp)
        {
            auto secret = Base32::Decode(account.secretBase32);
            if (!secret) return {};
            std::string code = GenerateHotp(secret->data(), secret->size(), account.counter + 1, account.algorithm, account.digits, account.isSteam);
            if (!secret->empty()) SecureZeroMemory(secret->data(), secret->size());
            return code;
        }
        return GenerateTotp(account, unixTimeSeconds, 1);
    }

    std::string OtpEngine::FormatCodeForDisplay(const std::string& rawCode, bool isSteam)
    {
        if (isSteam || rawCode.size() <= 5) return rawCode;
        if (rawCode.size() == 6) return rawCode.substr(0, 3) + " " + rawCode.substr(3);
        if (rawCode.size() == 8) return rawCode.substr(0, 4) + " " + rawCode.substr(4);
        if (rawCode.size() == 7) return rawCode.substr(0, 3) + " " + rawCode.substr(3);
        std::string formatted;
        formatted.reserve(rawCode.size() + rawCode.size() / 3);
        for (size_t i = 0; i < rawCode.size(); ++i)
        {
            if (i > 0 && i % 3 == 0) formatted.push_back(' ');
            formatted.push_back(rawCode[i]);
        }
        return formatted;
    }

    double OtpEngine::GetRemainingSeconds(int period, double unixTimeSeconds)
    {
        if (period <= 0) period = 30;
        double elapsed = std::fmod(unixTimeSeconds, static_cast<double>(period));
        if (elapsed < 0.0) elapsed += static_cast<double>(period);
        double remaining = static_cast<double>(period) - elapsed;
        if (remaining <= 0.0) remaining = static_cast<double>(period);
        return remaining;
    }
}
