#include "SecurityService.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

namespace Lan2FA::Core
{
    namespace
    {
        constexpr size_t kSaltBytes = 16;
        constexpr size_t kHashBytes = 32;
        constexpr size_t kNonceBytes = 12;
        constexpr size_t kTagBytes = 16;
        constexpr uint8_t kLanpMagic[8] = { 'L', 'A', 'N', 'P', 1, 0, 0, 0 };
        constexpr size_t kLanpAadSize = 8 + 4 + kSaltBytes + kNonceBytes; // 40 bytes
        constexpr size_t kLanpHeaderSize = kLanpAadSize + kTagBytes + 4;  // 60 bytes

        void WriteLe32(uint8_t* dst, uint32_t v)
        {
            dst[0] = static_cast<uint8_t>(v & 0xFFu);
            dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
            dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
            dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        }

        uint32_t ReadLe32(const uint8_t* src)
        {
            return static_cast<uint32_t>(src[0]) |
                   (static_cast<uint32_t>(src[1]) << 8) |
                   (static_cast<uint32_t>(src[2]) << 16) |
                   (static_cast<uint32_t>(src[3]) << 24);
        }

        std::string BytesToHex(const uint8_t* data, size_t len)
        {
            static constexpr char kHex[] = "0123456789abcdef";
            std::string out;
            out.reserve(len * 2);
            for (size_t i = 0; i < len; ++i)
            {
                out.push_back(kHex[(data[i] >> 4) & 0x0Fu]);
                out.push_back(kHex[data[i] & 0x0Fu]);
            }
            return out;
        }

        int HexDigit(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        bool HexToBytes(std::string_view hex, uint8_t* out, size_t expectedBytes)
        {
            if (hex.size() != expectedBytes * 2) return false;
            for (size_t i = 0; i < expectedBytes; ++i)
            {
                int hi = HexDigit(hex[i * 2]);
                int lo = HexDigit(hex[i * 2 + 1]);
                if (hi < 0 || lo < 0) return false;
                out[i] = static_cast<uint8_t>((hi << 4) | lo);
            }
            return true;
        }

        bool DerivePbkdf2Sha256(
            std::string_view password,
            const uint8_t* salt,
            size_t saltLen,
            uint32_t iterations,
            uint8_t* outKey,
            size_t outKeyLen)
        {
            BCRYPT_ALG_HANDLE hAlg = nullptr;
            NTSTATUS st = BCryptOpenAlgorithmProvider(
                &hAlg,
                BCRYPT_SHA256_ALGORITHM,
                nullptr,
                BCRYPT_ALG_HANDLE_HMAC_FLAG);
            if (st < 0 || !hAlg) return false;

            std::vector<uint8_t> pwBuf(password.begin(), password.end());
            st = BCryptDeriveKeyPBKDF2(
                hAlg,
                pwBuf.empty() ? nullptr : pwBuf.data(),
                static_cast<ULONG>(pwBuf.size()),
                const_cast<PUCHAR>(salt),
                static_cast<ULONG>(saltLen),
                static_cast<ULONGLONG>(iterations),
                outKey,
                static_cast<ULONG>(outKeyLen),
                0);

            if (!pwBuf.empty()) SecureZeroMemory(pwBuf.data(), pwBuf.size());
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return st >= 0;
        }
    }

    bool SecurityService::HashPassword(
        std::string_view password,
        std::string& outSaltHex,
        std::string& outHashHex,
        uint32_t iterations)
    {
        outSaltHex.clear();
        outHashHex.clear();
        if (password.size() < static_cast<size_t>(kMinPasswordLength))
            return false;
        if (iterations < 10000u || iterations > 5000000u)
            iterations = kPbkdf2Iterations;

        std::array<uint8_t, kSaltBytes> salt{};
        NTSTATUS st = BCryptGenRandom(
            nullptr,
            salt.data(),
            static_cast<ULONG>(salt.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (st < 0) return false;

        std::array<uint8_t, kHashBytes> hash{};
        bool ok = DerivePbkdf2Sha256(
            password, salt.data(), salt.size(),
            iterations,
            hash.data(), hash.size());
        if (ok)
        {
            outSaltHex = BytesToHex(salt.data(), salt.size());
            outHashHex = BytesToHex(hash.data(), hash.size());
        }

        SecureZeroMemory(salt.data(), salt.size());
        SecureZeroMemory(hash.data(), hash.size());
        return ok;
    }

    bool SecurityService::VerifyPassword(
        std::string_view password,
        std::string_view saltHex,
        std::string_view expectedHashHex,
        uint32_t iterations)
    {
        if (password.empty()) return false;
        if (iterations < 10000u || iterations > 5000000u)
            return false;

        std::array<uint8_t, kSaltBytes> salt{};
        std::array<uint8_t, kHashBytes> expected{};
        if (!HexToBytes(saltHex, salt.data(), salt.size()) ||
            !HexToBytes(expectedHashHex, expected.data(), expected.size()))
        {
            SecureZeroMemory(salt.data(), salt.size());
            SecureZeroMemory(expected.data(), expected.size());
            return false;
        }

        std::array<uint8_t, kHashBytes> derived{};
        bool ok = DerivePbkdf2Sha256(
            password, salt.data(), salt.size(),
            iterations,
            derived.data(), derived.size());
        if (!ok)
        {
            SecureZeroMemory(salt.data(), salt.size());
            SecureZeroMemory(expected.data(), expected.size());
            SecureZeroMemory(derived.data(), derived.size());
            return false;
        }

        volatile uint8_t diff = 0;
        for (size_t i = 0; i < kHashBytes; ++i)
            diff = static_cast<uint8_t>(diff | (derived[i] ^ expected[i]));

        SecureZeroMemory(salt.data(), salt.size());
        SecureZeroMemory(expected.data(), expected.size());
        SecureZeroMemory(derived.data(), derived.size());
        return diff == 0;
    }

    bool SecurityService::IsLanpData(const uint8_t* data, size_t size)
    {
        if (!data || size < sizeof(kLanpMagic)) return false;
        return std::memcmp(data, kLanpMagic, sizeof(kLanpMagic)) == 0;
    }

    bool SecurityService::EncryptLanpBackup(
        std::string_view plaintextJson,
        std::string_view password,
        std::vector<uint8_t>& outBytes)
    {
        outBytes.clear();
        if (password.size() < static_cast<size_t>(kMinPasswordLength))
            return false;
        if (plaintextJson.size() > 64u * 1024u * 1024u)
            return false;

        std::array<uint8_t, kSaltBytes> salt{};
        std::array<uint8_t, kNonceBytes> nonce{};
        if (BCryptGenRandom(nullptr, salt.data(), static_cast<ULONG>(salt.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 ||
            BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        {
            return false;
        }

        std::array<uint8_t, 32> key{};
        if (!DerivePbkdf2Sha256(password, salt.data(), salt.size(), kLanpKdfIterations, key.data(), key.size()))
        {
            SecureZeroMemory(key.data(), key.size());
            return false;
        }

        outBytes.resize(kLanpHeaderSize + plaintextJson.size());
        std::memcpy(outBytes.data(), kLanpMagic, sizeof(kLanpMagic));
        WriteLe32(outBytes.data() + 8, kLanpKdfIterations);
        std::memcpy(outBytes.data() + 12, salt.data(), kSaltBytes);
        std::memcpy(outBytes.data() + 28, nonce.data(), kNonceBytes);
        WriteLe32(outBytes.data() + 56, static_cast<uint32_t>(plaintextJson.size()));

        BCRYPT_ALG_HANDLE hAes = nullptr;
        BCRYPT_KEY_HANDLE hKey = nullptr;
        bool ok = false;

        if (BCryptOpenAlgorithmProvider(&hAes, BCRYPT_AES_ALGORITHM, nullptr, 0) >= 0)
        {
            wchar_t mode[] = BCRYPT_CHAIN_MODE_GCM;
            if (BCryptSetProperty(hAes, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(mode), sizeof(mode), 0) >= 0 &&
                BCryptGenerateSymmetricKey(hAes, &hKey, nullptr, 0, key.data(), static_cast<ULONG>(key.size()), 0) >= 0)
            {
                BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
                BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
                authInfo.pbNonce = outBytes.data() + 28;
                authInfo.cbNonce = static_cast<ULONG>(kNonceBytes);
                authInfo.pbAuthData = outBytes.data();
                authInfo.cbAuthData = static_cast<ULONG>(kLanpAadSize);
                authInfo.pbTag = outBytes.data() + 40;
                authInfo.cbTag = static_cast<ULONG>(kTagBytes);

                ULONG written = 0;
                NTSTATUS st = BCryptEncrypt(
                    hKey,
                    reinterpret_cast<PUCHAR>(const_cast<char*>(plaintextJson.data())),
                    static_cast<ULONG>(plaintextJson.size()),
                    &authInfo,
                    nullptr, 0,
                    outBytes.data() + kLanpHeaderSize,
                    static_cast<ULONG>(plaintextJson.size()),
                    &written,
                    0);
                ok = (st >= 0 && written == plaintextJson.size());
            }
        }

        if (hKey) BCryptDestroyKey(hKey);
        if (hAes) BCryptCloseAlgorithmProvider(hAes, 0);
        SecureZeroMemory(key.data(), key.size());
        SecureZeroMemory(salt.data(), salt.size());
        SecureZeroMemory(nonce.data(), nonce.size());

        if (!ok) outBytes.clear();
        return ok;
    }

    bool SecurityService::DecryptLanpBackup(
        const uint8_t* data,
        size_t size,
        std::string_view password,
        std::string& outPlaintextJson)
    {
        outPlaintextJson.clear();
        if (!data || size < kLanpHeaderSize || password.empty())
            return false;
        if (!IsLanpData(data, size))
            return false;

        uint32_t iterations = ReadLe32(data + 8);
        if (iterations < 10000u || iterations > 5000000u)
            return false;

        uint32_t ctLen = ReadLe32(data + 56);
        if (static_cast<size_t>(ctLen) != size - kLanpHeaderSize || ctLen > 64u * 1024u * 1024u)
            return false;

        const uint8_t* salt = data + 12;
        std::array<uint8_t, kNonceBytes> nonce{};
        std::array<uint8_t, kTagBytes> tag{};
        std::memcpy(nonce.data(), data + 28, kNonceBytes);
        std::memcpy(tag.data(), data + 40, kTagBytes);

        std::array<uint8_t, 32> key{};
        if (!DerivePbkdf2Sha256(password, salt, kSaltBytes, iterations, key.data(), key.size()))
        {
            SecureZeroMemory(key.data(), key.size());
            return false;
        }

        std::string plain(ctLen, '\0');
        BCRYPT_ALG_HANDLE hAes = nullptr;
        BCRYPT_KEY_HANDLE hKey = nullptr;
        bool ok = false;

        if (BCryptOpenAlgorithmProvider(&hAes, BCRYPT_AES_ALGORITHM, nullptr, 0) >= 0)
        {
            wchar_t mode[] = BCRYPT_CHAIN_MODE_GCM;
            if (BCryptSetProperty(hAes, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(mode), sizeof(mode), 0) >= 0 &&
                BCryptGenerateSymmetricKey(hAes, &hKey, nullptr, 0, key.data(), static_cast<ULONG>(key.size()), 0) >= 0)
            {
                BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
                BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
                authInfo.pbNonce = nonce.data();
                authInfo.cbNonce = static_cast<ULONG>(kNonceBytes);
                authInfo.pbAuthData = const_cast<PUCHAR>(data);
                authInfo.cbAuthData = static_cast<ULONG>(kLanpAadSize);
                authInfo.pbTag = tag.data();
                authInfo.cbTag = static_cast<ULONG>(kTagBytes);

                ULONG outLen = 0;
                NTSTATUS st = BCryptDecrypt(
                    hKey,
                    const_cast<PUCHAR>(data + kLanpHeaderSize),
                    ctLen,
                    &authInfo,
                    nullptr, 0,
                    plain.empty() ? nullptr : reinterpret_cast<PUCHAR>(plain.data()),
                    ctLen,
                    &outLen,
                    0);
                ok = (st >= 0 && outLen == ctLen);
            }
        }

        if (hKey) BCryptDestroyKey(hKey);
        if (hAes) BCryptCloseAlgorithmProvider(hAes, 0);
        SecureZeroMemory(key.data(), key.size());
        SecureZeroMemory(nonce.data(), nonce.size());
        SecureZeroMemory(tag.data(), tag.size());

        if (ok)
        {
            outPlaintextJson = std::move(plain);
            return true;
        }
        if (!plain.empty()) SecureZeroMemory(plain.data(), plain.size());
        return false;
    }
}
