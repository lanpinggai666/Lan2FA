#pragma once
#include "OtpModels.h"
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace Lan2FA::Core
{
    enum class VaultProtection : uint32_t
    {
        None = 0,
        PasswordOnly = 1,
        WindowsHelloOnly = 2,
        WindowsHelloAndPassword = 3
    };

    inline VaultProtection DetermineVaultProtection(const AppSettings& settings)
    {
        if (!settings.IsSecurityActive())
            return VaultProtection::None;
        if (settings.useWindowsHello && settings.HasAppPassword())
            return VaultProtection::WindowsHelloAndPassword;
        if (settings.useWindowsHello)
            return VaultProtection::WindowsHelloOnly;
        return VaultProtection::PasswordOnly;
    }

    class VaultStorage
    {
    public:
        explicit VaultStorage(std::wstring customDir = {});

        std::wstring GetStorageDir() const { return m_dir; }
        std::wstring GetVaultPath() const;
        std::wstring GetSettingsPath() const;
        std::wstring GetSecurityPolicyPath() const;
        std::wstring GetSyncCredPath() const;

        // Inspects the vault file header to determine enforced protection even if settings.json was modified/deleted.
        VaultProtection InspectVaultProtection() const;
        bool VaultFileExists() const;

        bool LoadAccounts(std::vector<OtpAccount>& outAccounts, std::string_view appPassword = {}) const;
        bool SaveAccounts(
            const std::vector<OtpAccount>& accounts,
            VaultProtection protection = VaultProtection::None,
            std::string_view appPassword = {}) const;

        bool LoadVaultData(
            std::vector<OtpAccount>& outAccounts,
            std::vector<DeletedAccountTombstone>& outTombstones,
            std::string_view appPassword = {}) const;
        bool SaveVaultData(
            const std::vector<OtpAccount>& accounts,
            const std::vector<DeletedAccountTombstone>& tombstones,
            VaultProtection protection = VaultProtection::None,
            std::string_view appPassword = {}) const;

        AppSettings LoadSettings() const;
        bool SaveSettings(const AppSettings& settings) const;

        bool LoadSyncCredentials(SyncCredentials& outCred, std::string_view appPassword = {}) const;
        bool SaveSyncCredentials(
            const SyncCredentials& cred,
            VaultProtection protection = VaultProtection::None,
            std::string_view appPassword = {}) const;
        void ClearSyncCredentials() const;

    private:
        std::wstring m_dir;
        static std::wstring ResolveDefaultDir();
        static bool AtomicWriteFile(const std::wstring& path, const uint8_t* data, size_t size);
        static bool ReadWholeFile(const std::wstring& path, std::vector<uint8_t>& out);
        bool SaveSecurityPolicy(const AppSettings& settings) const;
        bool LoadSecurityPolicy(AppSettings& inOutSettings) const;
    };
}
