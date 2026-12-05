#include "VaultStorage.h"
#include "OtpUriParser.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <dpapi.h>
#include <shlobj.h>
#include <cstring>

namespace Lan2FA::Core
{
    namespace
    {
        constexpr char kVaultMagic[8] = { 'L', '2', 'F', 'A', 1, 0, 0, 0 };
        constexpr char kEntropy[] = "Lan2FA.Vault.DPAPI.v1";
        constexpr char kSyncCredMagic[8] = { 'L', '2', 'S', 'C', 1, 0, 0, 0 };
        constexpr char kSyncCredEntropy[] = "Lan2FA.SyncCred.DPAPI.v1";

        void EnsureDirectoryExists(const std::wstring& dir)
        {
            if (!dir.empty())
            {
                SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
            }
        }
    }

    VaultStorage::VaultStorage(std::wstring customDir)
        : m_dir(customDir.empty() ? ResolveDefaultDir() : std::move(customDir))
    {
        EnsureDirectoryExists(m_dir);
    }

    std::wstring VaultStorage::ResolveDefaultDir()
    {
        PWSTR localAppData = nullptr;
        std::wstring result;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localAppData)) && localAppData)
        {
            result = std::wstring(localAppData) + L"\\Lan2FA";
            CoTaskMemFree(localAppData);
        }
        else
        {
            wchar_t buf[MAX_PATH]{};
            DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
            if (n > 0 && n < MAX_PATH)
                result = std::wstring(buf) + L"\\Lan2FA";
            else
                result = L".\\Lan2FA_Data";
        }
        return result;
    }

    std::wstring VaultStorage::GetVaultPath() const
    {
        return m_dir + L"\\vault.dat";
    }

    std::wstring VaultStorage::GetSettingsPath() const
    {
        return m_dir + L"\\settings.json";
    }

    std::wstring VaultStorage::GetSyncCredPath() const
    {
        return m_dir + L"\\sync_cred.dat";
    }

    bool VaultStorage::ReadWholeFile(const std::wstring& path, std::vector<uint8_t>& out)
    {
        out.clear();
        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;

        LARGE_INTEGER sz{};
        if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 64 * 1024 * 1024)
        {
            CloseHandle(h);
            return false;
        }

        out.resize(static_cast<size_t>(sz.QuadPart));
        DWORD totalRead = 0;
        while (totalRead < out.size())
        {
            DWORD chunk = 0;
            if (!ReadFile(h, out.data() + totalRead, static_cast<DWORD>(out.size() - totalRead), &chunk, nullptr) || chunk == 0)
                break;
            totalRead += chunk;
        }
        CloseHandle(h);
        out.resize(totalRead);
        return true;
    }

    bool VaultStorage::AtomicWriteFile(const std::wstring& path, const uint8_t* data, size_t size)
    {
        std::wstring tmpPath = path + L".tmp";
        HANDLE h = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;

        size_t writtenTotal = 0;
        bool ok = true;
        while (writtenTotal < size)
        {
            DWORD chunk = 0;
            DWORD toWrite = static_cast<DWORD>(std::min<size_t>(size - writtenTotal, 1024 * 1024));
            if (!WriteFile(h, data + writtenTotal, toWrite, &chunk, nullptr) || chunk == 0)
            {
                ok = false;
                break;
            }
            writtenTotal += chunk;
        }
        if (ok) FlushFileBuffers(h);
        CloseHandle(h);

        if (!ok)
        {
            DeleteFileW(tmpPath.c_str());
            return false;
        }

        if (!MoveFileExW(tmpPath.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        {
            DeleteFileW(tmpPath.c_str());
            return false;
        }
        return true;
    }

    bool VaultStorage::SaveAccounts(const std::vector<OtpAccount>& accounts) const
    {
        return SaveVaultData(accounts, {});
    }

    bool VaultStorage::SaveVaultData(
        const std::vector<OtpAccount>& accounts,
        const std::vector<DeletedAccountTombstone>& tombstones) const
    {
        EnsureDirectoryExists(m_dir);
        std::string json = OtpUriParser::ExportVaultBundleToJson(accounts, tombstones, SyncLockMode::None);

        DATA_BLOB inBlob{};
        inBlob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(json.data()));
        inBlob.cbData = static_cast<DWORD>(json.size());

        DATA_BLOB entropyBlob{};
        entropyBlob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy));
        entropyBlob.cbData = static_cast<DWORD>(sizeof(kEntropy) - 1);

        DATA_BLOB outBlob{};
        BOOL ok = CryptProtectData(&inBlob, L"Lan2FA Vault", &entropyBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob);
        if (!json.empty()) SecureZeroMemory(json.data(), json.size());
        if (!ok) return false;

        std::vector<uint8_t> payload(sizeof(kVaultMagic) + outBlob.cbData);
        std::memcpy(payload.data(), kVaultMagic, sizeof(kVaultMagic));
        std::memcpy(payload.data() + sizeof(kVaultMagic), outBlob.pbData, outBlob.cbData);
        LocalFree(outBlob.pbData);

        return AtomicWriteFile(GetVaultPath(), payload.data(), payload.size());
    }

    bool VaultStorage::LoadAccounts(std::vector<OtpAccount>& outAccounts) const
    {
        std::vector<DeletedAccountTombstone> ignored;
        return LoadVaultData(outAccounts, ignored);
    }

    bool VaultStorage::LoadVaultData(
        std::vector<OtpAccount>& outAccounts,
        std::vector<DeletedAccountTombstone>& outTombstones) const
    {
        outAccounts.clear();
        outTombstones.clear();
        std::vector<uint8_t> raw;
        if (!ReadWholeFile(GetVaultPath(), raw))
            return false;

        if (raw.size() <= sizeof(kVaultMagic) || std::memcmp(raw.data(), kVaultMagic, sizeof(kVaultMagic)) != 0)
            return false;

        DATA_BLOB inBlob{};
        inBlob.pbData = raw.data() + sizeof(kVaultMagic);
        inBlob.cbData = static_cast<DWORD>(raw.size() - sizeof(kVaultMagic));

        DATA_BLOB entropyBlob{};
        entropyBlob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy));
        entropyBlob.cbData = static_cast<DWORD>(sizeof(kEntropy) - 1);

        DATA_BLOB outBlob{};
        if (!CryptUnprotectData(&inBlob, nullptr, &entropyBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob))
            return false;

        std::string json(reinterpret_cast<const char*>(outBlob.pbData), outBlob.cbData);
        SecureZeroMemory(outBlob.pbData, outBlob.cbData);
        LocalFree(outBlob.pbData);

        SyncLockMode dummyLock = SyncLockMode::None;
        bool parsed = OtpUriParser::ParseVaultBundleJson(json, outAccounts, outTombstones, dummyLock);
        if (!json.empty()) SecureZeroMemory(json.data(), json.size());
        return parsed;
    }

    bool VaultStorage::SaveSyncCredentials(const SyncCredentials& cred) const
    {
        EnsureDirectoryExists(m_dir);
        std::string json = OtpUriParser::SerializeSyncCredentials(cred);

        DATA_BLOB inBlob{};
        inBlob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(json.data()));
        inBlob.cbData = static_cast<DWORD>(json.size());

        DATA_BLOB entropyBlob{};
        entropyBlob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kSyncCredEntropy));
        entropyBlob.cbData = static_cast<DWORD>(sizeof(kSyncCredEntropy) - 1);

        DATA_BLOB outBlob{};
        BOOL ok = CryptProtectData(&inBlob, L"Lan2FA Sync Credentials", &entropyBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob);
        if (!json.empty()) SecureZeroMemory(json.data(), json.size());
        if (!ok) return false;

        std::vector<uint8_t> payload(sizeof(kSyncCredMagic) + outBlob.cbData);
        std::memcpy(payload.data(), kSyncCredMagic, sizeof(kSyncCredMagic));
        std::memcpy(payload.data() + sizeof(kSyncCredMagic), outBlob.pbData, outBlob.cbData);
        LocalFree(outBlob.pbData);

        return AtomicWriteFile(GetSyncCredPath(), payload.data(), payload.size());
    }

    bool VaultStorage::LoadSyncCredentials(SyncCredentials& outCred) const
    {
        outCred.ClearSecure();
        std::vector<uint8_t> raw;
        if (!ReadWholeFile(GetSyncCredPath(), raw))
            return false;

        if (raw.size() <= sizeof(kSyncCredMagic) || std::memcmp(raw.data(), kSyncCredMagic, sizeof(kSyncCredMagic)) != 0)
            return false;

        DATA_BLOB inBlob{};
        inBlob.pbData = raw.data() + sizeof(kSyncCredMagic);
        inBlob.cbData = static_cast<DWORD>(raw.size() - sizeof(kSyncCredMagic));

        DATA_BLOB entropyBlob{};
        entropyBlob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kSyncCredEntropy));
        entropyBlob.cbData = static_cast<DWORD>(sizeof(kSyncCredEntropy) - 1);

        DATA_BLOB outBlob{};
        if (!CryptUnprotectData(&inBlob, nullptr, &entropyBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob))
            return false;

        std::string json(reinterpret_cast<const char*>(outBlob.pbData), outBlob.cbData);
        SecureZeroMemory(outBlob.pbData, outBlob.cbData);
        LocalFree(outBlob.pbData);

        outCred = OtpUriParser::DeserializeSyncCredentials(json);
        if (!json.empty()) SecureZeroMemory(json.data(), json.size());
        return true;
    }

    void VaultStorage::ClearSyncCredentials() const
    {
        std::wstring path = GetSyncCredPath();
        // Best-effort zero-overwrite before deleting
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE)
        {
            LARGE_INTEGER sz{};
            if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart < 1024 * 1024)
            {
                std::vector<uint8_t> zeros(static_cast<size_t>(sz.QuadPart), 0);
                DWORD w = 0;
                WriteFile(h, zeros.data(), static_cast<DWORD>(zeros.size()), &w, nullptr);
                FlushFileBuffers(h);
            }
            CloseHandle(h);
        }
        DeleteFileW(path.c_str());
    }

    AppSettings VaultStorage::LoadSettings() const
    {
        std::vector<uint8_t> raw;
        if (!ReadWholeFile(GetSettingsPath(), raw) || raw.empty())
            return AppSettings{};
        std::string text(reinterpret_cast<const char*>(raw.data()), raw.size());
        return OtpUriParser::DeserializeSettings(text);
    }

    bool VaultStorage::SaveSettings(const AppSettings& settings) const
    {
        EnsureDirectoryExists(m_dir);
        std::string json = OtpUriParser::SerializeSettings(settings);
        return AtomicWriteFile(GetSettingsPath(), reinterpret_cast<const uint8_t*>(json.data()), json.size());
    }
}
