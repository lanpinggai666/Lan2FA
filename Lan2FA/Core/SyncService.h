#pragma once
#include "OtpModels.h"
#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace Lan2FA::Core
{
    enum class SyncStatus : int
    {
        Ok = 0,
        OfficialNotConfigured,
        InvalidServerUrl,
        NetworkError,
        AuthFailed,
        Cancelled,
        SyncPasswordRequired,
        SyncUpgradePasswordRequired, // Remote vault is in AppPassword mode and needs a new SyncPassword for Windows Hello
        SyncPasswordMismatch,
        CorruptedPayload,
        ServerError
    };

    struct SyncAccountInfo
    {
        SyncStatus status = SyncStatus::NetworkError;
        int httpStatus = 0;
        std::string email;
        std::string displayName;
        SyncLockMode lockMode = SyncLockMode::None;
        SyncLockMode otherDevicesLockMode = SyncLockMode::None;
        bool lockRequired = false;
        bool hasVault = false;
        int64_t revision = 0;
        std::string vaultKey;
        std::string errorMessage;
    };

    struct OAuthLoginResult
    {
        SyncStatus status = SyncStatus::NetworkError;
        SyncCredentials credentials;
        SyncAccountInfo accountInfo;
        std::string errorMessage;
    };

    struct SyncVaultOptions
    {
        SyncLockMode localDeviceLockMode = SyncLockMode::None;
        int64_t knownRevision = 0;
        bool allowDowngrade = false;
        bool forcePush = false;
        std::string overrideDecryptSecret;
        std::string overrideEncryptSecret;
    };

    struct SyncVaultResult
    {
        SyncStatus status = SyncStatus::NetworkError;
        int64_t newRevision = 0;
        SyncLockMode remoteLockMode = SyncLockMode::None;
        SyncLockMode otherDevicesLockMode = SyncLockMode::None;
        bool remoteLockRequired = false;
        bool remoteHasVault = false;
        bool localChanged = false;
        bool pushedToCloud = false;
        std::vector<OtpAccount> mergedAccounts;
        std::vector<DeletedAccountTombstone> mergedTombstones;
        std::string errorMessage;
    };

    class SyncService
    {
    public:
        // Validates and normalizes server base URL (enforces HTTPS except localhost/127.0.0.1).
        static bool NormalizeAndValidateServerUrl(std::string_view rawUrl, std::string& outNormalized, std::string& outError);

        // Resolves the active server base URL from settings (Official pre-reserved vs SelfHosted).
        static bool ResolveServerBaseUrl(const AppSettings& settings, std::string& outBaseUrl, std::string& outError);

        // Computes lowercase SHA-256 hex digest using Windows CNG.
        static std::string ComputeSha256Hex(const uint8_t* data, size_t size);

        // RFC 7636 PKCE helpers (public for unit testing)
        static std::string GenerateRandomBase64Url(size_t numRandomBytes);
        static std::string ComputePkceChallengeS256(std::string_view codeVerifier);

        // Deterministic LWW bidirectional vault merge with deletion tombstones.
        static void MergeVaults(
            const std::vector<OtpAccount>& localAccounts,
            const std::vector<DeletedAccountTombstone>& localTombstones,
            const std::vector<OtpAccount>& remoteAccounts,
            const std::vector<DeletedAccountTombstone>& remoteTombstones,
            std::vector<OtpAccount>& outMergedAccounts,
            std::vector<DeletedAccountTombstone>& outMergedTombstones,
            bool& outLocalChanged,
            bool& outRemoteDiffers);

        // RFC 8252 Browser OAuth 2.0 + PKCE (S256) login via ephemeral 127.0.0.1 loopback listener.
        static OAuthLoginResult RunWebOAuthLogin(
            std::string_view serverBaseUrl,
            std::string_view clientId,
            std::string_view deviceId,
            std::atomic<bool>* cancelFlag = nullptr,
            int timeoutSeconds = 180);

        // Verifies Bearer token or self-hosted API Key and queries account/lock/vault status.
        static SyncAccountInfo VerifyConnection(
            std::string_view serverBaseUrl,
            SyncAuthMode authMode,
            SyncCredentials& inOutCred,
            std::string_view clientId,
            std::string_view deviceId,
            bool& outCredUpdated,
            bool requestVaultKey = false);

        // Full encrypted bidirectional sync: pull -> AES-256-GCM decrypt -> LWW merge -> AES-256-GCM encrypt -> push.
        // Supports all 3 lock modes: None (vault_key), AppPassword (App Lock Password), SyncPassword (Windows Hello).
        static SyncVaultResult SyncVault(
            std::string_view serverBaseUrl,
            SyncAuthMode authMode,
            SyncCredentials& inOutCred,
            std::string_view clientId,
            std::string_view deviceId,
            const SyncVaultOptions& options,
            const std::vector<OtpAccount>& localAccounts,
            const std::vector<DeletedAccountTombstone>& localTombstones,
            bool& outCredUpdated);

        // Force-pushes the local vault encrypted with the active key for targetLockMode.
        static SyncVaultResult PushEncryptedVault(
            std::string_view serverBaseUrl,
            SyncAuthMode authMode,
            SyncCredentials& inOutCred,
            std::string_view clientId,
            std::string_view deviceId,
            SyncLockMode localDeviceLockMode,
            SyncLockMode targetLockMode,
            int64_t baseRevision,
            const std::vector<OtpAccount>& accounts,
            const std::vector<DeletedAccountTombstone>& tombstones,
            bool& outCredUpdated);

        // Best-effort remote token revocation on sign-out.
        static void RevokeSession(
            std::string_view serverBaseUrl,
            SyncAuthMode authMode,
            const SyncCredentials& cred,
            std::string_view deviceId);
    };
}
