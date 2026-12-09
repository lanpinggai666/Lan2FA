#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace Lan2FA::Core
{
    enum class OtpType : int
    {
        Totp = 0,
        Hotp = 1
    };

    enum class OtpAlgorithm : int
    {
        Sha1 = 0,
        Sha256 = 1,
        Sha512 = 2
    };

    struct OtpAccount
    {
        std::string id;
        std::string issuer;
        std::string name;
        std::string secretBase32;
        OtpType type = OtpType::Totp;
        OtpAlgorithm algorithm = OtpAlgorithm::Sha1;
        int digits = 6;
        int period = 30;
        uint64_t counter = 0;
        bool isSteam = false;
        bool isFavorite = false;
        std::string group;
        std::string colorHex;
        std::string iconType;       // "", "builtin", "local", "remote"
        std::string iconValue;      // builtin provider id or cached filename in icons dir
        std::string iconSourceUrl;  // optional original remote URL/domain
        int64_t createdAt = 0;
        int64_t updatedAt = 0;

        std::string DisplayTitle() const
        {
            if (!issuer.empty()) return issuer;
            if (!name.empty()) return name;
            return "未命名";
        }

        std::string DisplaySubtitle() const
        {
            if (!issuer.empty() && !name.empty()) return name;
            return {};
        }

        std::string DedupKey() const;
        void ClearSecure();
    };

    struct DeletedAccountTombstone
    {
        std::string id;
        int64_t deletedAt = 0;
    };

    enum class SyncProviderMode : int
    {
        Official = 0,
        SelfHosted = 1
    };

    enum class SyncAuthMode : int
    {
        WebOAuth = 0,
        ApiKey = 1
    };

    enum class SyncLockMode : int
    {
        None = 0,         // No app lock enabled on any device -> auto-encrypted with per-account vault_key (no password prompt)
        AppPassword = 1,  // App Password lock enabled (no Windows Hello on any device) -> encrypted/verified with App Lock Password
        SyncPassword = 2  // Windows Hello enabled on any device -> encrypted/verified with dedicated Sync Password
    };

    inline SyncLockMode MaxSyncLockMode(SyncLockMode a, SyncLockMode b)
    {
        return static_cast<int>(a) >= static_cast<int>(b) ? a : b;
    }

    // Stored ONLY encrypted inside DPAPI-protected sync_cred.dat (never in plaintext settings.json)
    // Note: syncPassword is held ONLY in RAM during an unlocked session and NEVER persisted to disk.
    struct SyncCredentials
    {
        std::string accessToken;
        std::string refreshToken;
        int64_t tokenExpiresAt = 0;
        std::string apiKey;
        std::string syncPassword; // In-memory session cache only (AppPassword or SyncPassword mode); never written to disk
        std::string vaultKey;     // Per-account 256-bit key provided over TLS ONLY when lock_mode == "none"

        SyncCredentials() = default;
        SyncCredentials(const SyncCredentials&) = default;
        SyncCredentials& operator=(const SyncCredentials&) = default;
        SyncCredentials(SyncCredentials&&) noexcept = default;
        SyncCredentials& operator=(SyncCredentials&&) noexcept = default;
        ~SyncCredentials() { ClearSecure(); }

        bool HasAuthMaterial() const { return !accessToken.empty() || !apiKey.empty(); }
        bool HasSyncPassword() const { return !syncPassword.empty(); }
        bool HasVaultKey() const { return !vaultKey.empty(); }
        void ClearSecure();
    };

    struct AppSettings
    {
        int theme = 0;                 // 0 = System, 1 = Light, 2 = Dark
        int backdrop = 0;              // 0 = Mica, 1 = MicaAlt, 2 = Acrylic
        bool hideCodes = false;        // Privacy mask
        bool hideWindowOnCapture = true;
        bool showNextCode = true;
        bool copyWithoutSpaces = true;

        // Optional security protection (OFF by default)
        bool lockEnabled = false;
        bool useWindowsHello = false;
        std::string passwordSaltHex;
        std::string passwordHashHex;
        uint32_t passwordKdfIterations = 200000; // Legacy default 200k; newly hashed passwords use 600k
        int autoLockMinutes = 0;       // 0 = launch only, -1 = on minimize, 1 / 5 / 15 = idle minutes

        // Optional E2EE Cloud Sync metadata (OFF by default; tokens & keys live in DPAPI sync_cred.dat)
        bool syncEnabled = false;
        int syncProviderMode = 0;      // 0 = Official (OAuth), 1 = SelfHosted (OAuth or API Key)
        int syncAuthMode = 0;          // 0 = Web OAuth 2.0 PKCE, 1 = Self-hosted API Key
        std::string syncServerUrl;     // Custom HTTPS base URL for SelfHosted mode
        std::string syncOAuthClientId; // Optional custom OAuth Client ID for SelfHosted OAuth
        std::string syncAccountEmail;  // Display label of connected cloud account
        std::string syncDeviceId;      // Persistent random device UUID
        bool syncAutoEnabled = true;   // Auto-sync after account add/edit/delete
        bool syncRemoteLockRequired = false;
        int syncRemoteLockMode = 0;    // 0 = None, 1 = AppPassword, 2 = SyncPassword
        int64_t syncLastRevision = 0;
        int64_t syncLastTime = 0;
        int64_t localLockSetAt = 0;    // Unix seconds when local lock / password / Windows Hello was actively set or changed (0 if disabled)
        int64_t lastHandledResetAt = 0;// Most recent server lock_reset_at consumed for active account
        std::map<std::string, int64_t> syncResetAtByAccount; // Per-account isolated last_handled_reset_at

        std::string BuildSyncResetScopeKey(std::string_view serverUrlOverride = {}, std::string_view emailOverride = {}) const;
        int64_t GetLastHandledResetAt(std::string_view serverUrlOverride = {}, std::string_view emailOverride = {}) const;
        void SetLastHandledResetAt(int64_t ts, std::string_view serverUrlOverride = {}, std::string_view emailOverride = {});

        bool HasAppPassword() const
        {
            return !passwordSaltHex.empty() && !passwordHashHex.empty();
        }

        bool IsSecurityActive() const
        {
            return lockEnabled && (useWindowsHello || HasAppPassword());
        }

        SyncLockMode LocalSyncLockMode() const
        {
            if (!IsSecurityActive()) return SyncLockMode::None;
            if (useWindowsHello) return SyncLockMode::SyncPassword;
            return SyncLockMode::AppPassword;
        }

        SyncLockMode RemoteSyncLockMode() const
        {
            if (syncRemoteLockMode >= 0 && syncRemoteLockMode <= 2)
                return static_cast<SyncLockMode>(syncRemoteLockMode);
            return syncRemoteLockRequired ? SyncLockMode::SyncPassword : SyncLockMode::None;
        }

        SyncLockMode EffectiveSyncLockMode() const
        {
            return MaxSyncLockMode(LocalSyncLockMode(), RemoteSyncLockMode());
        }
    };

    std::wstring Utf8ToWide(std::string_view utf8);
    std::string WideToUtf8(std::wstring_view wide);
    std::string GenerateUuidV4();
    int64_t GetCurrentUnixTimeSeconds();
    double GetCurrentUnixTimeDouble();
    std::string AlgorithmToString(OtpAlgorithm algo);
    OtpAlgorithm StringToAlgorithm(std::string_view s);
    std::string SyncLockModeToString(SyncLockMode mode);
    SyncLockMode StringToSyncLockMode(std::string_view s, bool fallbackLockRequired = false);
    std::string PickDefaultAccentHex(std::string_view seed);
}
