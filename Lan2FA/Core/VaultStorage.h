#pragma once
#include "OtpModels.h"
#include <string>
#include <vector>

namespace Lan2FA::Core
{
    class VaultStorage
    {
    public:
        explicit VaultStorage(std::wstring customDir = {});

        std::wstring GetStorageDir() const { return m_dir; }
        std::wstring GetVaultPath() const;
        std::wstring GetSettingsPath() const;
        std::wstring GetSyncCredPath() const;

        bool LoadAccounts(std::vector<OtpAccount>& outAccounts) const;
        bool SaveAccounts(const std::vector<OtpAccount>& accounts) const;
        bool LoadVaultData(
            std::vector<OtpAccount>& outAccounts,
            std::vector<DeletedAccountTombstone>& outTombstones) const;
        bool SaveVaultData(
            const std::vector<OtpAccount>& accounts,
            const std::vector<DeletedAccountTombstone>& tombstones) const;

        AppSettings LoadSettings() const;
        bool SaveSettings(const AppSettings& settings) const;

        bool LoadSyncCredentials(SyncCredentials& outCred) const;
        bool SaveSyncCredentials(const SyncCredentials& cred) const;
        void ClearSyncCredentials() const;

    private:
        std::wstring m_dir;
        static std::wstring ResolveDefaultDir();
        static bool AtomicWriteFile(const std::wstring& path, const uint8_t* data, size_t size);
        static bool ReadWholeFile(const std::wstring& path, std::vector<uint8_t>& out);
    };
}
