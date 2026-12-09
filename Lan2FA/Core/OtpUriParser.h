#pragma once
#include "OtpModels.h"
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Lan2FA::Core
{
    class OtpUriParser
    {
    public:
        // Parses a single otpauth:// or steam:// URI
        static std::optional<OtpAccount> ParseOtpAuthUri(std::string_view uri);

        // Parses Google Authenticator otpauth-migration://offline?data=... URI (can contain many accounts)
        static std::vector<OtpAccount> ParseGoogleMigrationUri(std::string_view uri);

        // Parses any single QR payload or text block (URI, migration URI, multi-line URIs, or JSON)
        static std::vector<OtpAccount> ParseAnyText(std::string_view text);

        // Builds a canonical otpauth:// URI for an account
        static std::string BuildOtpAuthUri(const OtpAccount& account);

        // Builds a Google Authenticator migration URI (useful for export & testing)
        static std::string BuildGoogleMigrationUri(const std::vector<OtpAccount>& accounts);

        // JSON serialization & multi-format deserialization (Lan2FA, Aegis, 2FAS, flat arrays)
        static std::string ExportAccountsToJson(const std::vector<OtpAccount>& accounts);
        static std::string ExportVaultBundleToJson(
            const std::vector<OtpAccount>& accounts,
            const std::vector<DeletedAccountTombstone>& tombstones,
            SyncLockMode lockMode = SyncLockMode::None);
        static bool ParseVaultBundleJson(
            std::string_view jsonText,
            std::vector<OtpAccount>& outAccounts,
            std::vector<DeletedAccountTombstone>& outTombstones,
            SyncLockMode& outLockMode,
            bool allowLocalIconCache = false);
        static std::string ExportAccountsToUriList(const std::vector<OtpAccount>& accounts);
        static std::vector<OtpAccount> ParseJsonAccounts(std::string_view jsonText, bool allowLocalIconCache = false);

        // Settings & Sync credentials JSON helpers
        static std::string SerializeSettings(const AppSettings& settings);
        static AppSettings DeserializeSettings(std::string_view jsonText);
        static std::string SerializeSyncCredentials(const SyncCredentials& cred);
        static SyncCredentials DeserializeSyncCredentials(std::string_view jsonText);

        // URL & Base64 helpers
        static std::string UrlDecode(std::string_view input, bool plusAsSpace = false);
        static std::string UrlEncode(std::string_view input);
        static std::optional<std::vector<uint8_t>> Base64Decode(std::string_view input);
        static std::string Base64Encode(const uint8_t* data, size_t len);
    };
}
