#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace Lan2FA::Core
{
    class SecurityService
    {
    public:
        static constexpr int kPbkdf2Iterations = 200000;
        static constexpr uint32_t kLanpKdfIterations = 300000;
        static constexpr int kMinPasswordLength = 4;

        // Derives a PBKDF2-HMAC-SHA256 hash with a fresh 128-bit cryptographic salt (Windows CNG).
        static bool HashPassword(
            std::string_view password,
            std::string& outSaltHex,
            std::string& outHashHex);

        // Constant-time verification of a password against a stored hex salt + PBKDF2-HMAC-SHA256 hash.
        static bool VerifyPassword(
            std::string_view password,
            std::string_view saltHex,
            std::string_view expectedHashHex);

        // Checks whether a raw byte buffer starts with the ".lanp" encrypted backup magic header.
        static bool IsLanpData(const uint8_t* data, size_t size);

        // Encrypts UTF-8 backup JSON into authenticated ".lanp" binary format
        // (PBKDF2-HMAC-SHA256 300k iterations + AES-256-GCM with header AAD).
        static bool EncryptLanpBackup(
            std::string_view plaintextJson,
            std::string_view password,
            std::vector<uint8_t>& outBytes);

        // Authenticates and decrypts a ".lanp" encrypted backup buffer using the user's password.
        // Returns false on wrong password, corrupted data, or tampered header/ciphertext.
        static bool DecryptLanpBackup(
            const uint8_t* data,
            size_t size,
            std::string_view password,
            std::string& outPlaintextJson);
    };
}
