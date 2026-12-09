#include "VaultStorage.h"
#include "JsonMini.h"
#include "OtpUriParser.h"
#include "SecurityService.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <dpapi.h>
#include <shlobj.h>
#include <algorithm>
#include <atomic>
#include <cstring>
#include <sstream>

namespace Lan2FA::Core
{
    namespace
    {
        constexpr char kVaultMagicV1[8] = { 'L', '2', 'F', 'A', 1, 0, 0, 0 };
        constexpr char kVaultMagicV2[8] = { 'L', '2', 'F', 'A', 2, 0, 0, 0 };
        constexpr char kEntropyV1[] = "Lan2FA.Vault.DPAPI.v1";
        constexpr char kEntropyV2Pwd[] = "Lan2FA.Vault.DPAPI.v2.Pwd";
        constexpr char kEntropyV2Hello[] = "Lan2FA.Vault.DPAPI.v2.Hello";
        constexpr char kEntropyV2HelloPwd[] = "Lan2FA.Vault.DPAPI.v2.HelloPwd";

        constexpr char kSyncCredMagicV1[8] = { 'L', '2', 'S', 'C', 1, 0, 0, 0 };
        constexpr char kSyncCredMagicV2[8] = { 'L', '2', 'S', 'C', 2, 0, 0, 0 };
        constexpr char kSyncCredEntropyV1[] = "Lan2FA.SyncCred.DPAPI.v1";
        constexpr char kSyncCredEntropyV2Pwd[] = "Lan2FA.SyncCred.DPAPI.v2.Pwd";

        constexpr char kSecPolicyMagic[8] = { 'L', '2', 'S', 'P', 1, 0, 0, 0 };
        constexpr char kSecPolicyEntropy[] = "Lan2FA.SecPolicy.DPAPI.v1";

        std::atomic<uint64_t> g_tmpCounter{ 0 };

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

        const char* EntropyForV2Protection(VaultProtection prot, size_t& outLen)
        {
            switch (prot)
            {
            case VaultProtection::PasswordOnly:
                outLen = sizeof(kEntropyV2Pwd) - 1;
                return kEntropyV2Pwd;
            case VaultProtection::WindowsHelloOnly:
                outLen = sizeof(kEntropyV2Hello) - 1;
                return kEntropyV2Hello;
            case VaultProtection::WindowsHelloAndPassword:
                outLen = sizeof(kEntropyV2HelloPwd) - 1;
                return kEntropyV2HelloPwd;
            default:
                outLen = sizeof(kEntropyV1) - 1;
                return kEntropyV1;
            }
        }

        void EnsureDirectoryExists(const std::wstring& dir)
        {
            if (!dir.empty())
            {
                SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
            }
        }

        bool DpapiProtect(
            const uint8_t* plain,
            size_t plainSize,
            const char* entropy,
            size_t entropyLen,
            LPCWSTR description,
            std::vector<uint8_t>& outCipher)
        {
            outCipher.clear();
            DATA_BLOB inBlob{};
            inBlob.pbData = const_cast<BYTE*>(plain);
            inBlob.cbData = static_cast<DWORD>(plainSize);

            DATA_BLOB entropyBlob{};
            entropyBlob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(entropy));
            entropyBlob.cbData = static_cast<DWORD>(entropyLen);

            DATA_BLOB outBlob{};
            if (!CryptProtectData(&inBlob, description, &entropyBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob))
                return false;

            outCipher.assign(outBlob.pbData, outBlob.pbData + outBlob.cbData);
            LocalFree(outBlob.pbData);
            return true;
        }

        bool DpapiUnprotect(
            const uint8_t* cipher,
            size_t cipherSize,
            const char* entropy,
            size_t entropyLen,
            std::vector<uint8_t>& outPlain)
        {
            outPlain.clear();
            DATA_BLOB inBlob{};
            inBlob.pbData = const_cast<BYTE*>(cipher);
            inBlob.cbData = static_cast<DWORD>(cipherSize);

            DATA_BLOB entropyBlob{};
            entropyBlob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(entropy));
            entropyBlob.cbData = static_cast<DWORD>(entropyLen);

            DATA_BLOB outBlob{};
            if (!CryptUnprotectData(&inBlob, nullptr, &entropyBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob))
                return false;

            outPlain.assign(outBlob.pbData, outBlob.pbData + outBlob.cbData);
            SecureZeroMemory(outBlob.pbData, outBlob.cbData);
            LocalFree(outBlob.pbData);
            return true;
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

    std::wstring VaultStorage::GetSecurityPolicyPath() const
    {
        return m_dir + L"\\security.dat";
    }

    std::wstring VaultStorage::GetSyncCredPath() const
    {
        return m_dir + L"\\sync_cred.dat";
    }

    bool VaultStorage::VaultFileExists() const
    {
        DWORD attr = GetFileAttributesW(GetVaultPath().c_str());
        return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
    }

    VaultProtection VaultStorage::InspectVaultProtection() const
    {
        HANDLE h = CreateFileW(
            GetVaultPath().c_str(),
            GENERIC_READ,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (h == INVALID_HANDLE_VALUE)
            return VaultProtection::None;

        uint8_t header[12]{};
        DWORD read = 0;
        BOOL ok = ReadFile(h, header, sizeof(header), &read, nullptr);
        CloseHandle(h);
        if (!ok || read < sizeof(header))
            return VaultProtection::None;

        if (std::memcmp(header, kVaultMagicV2, sizeof(kVaultMagicV2)) != 0)
            return VaultProtection::None;

        uint32_t flags = ReadLe32(header + 8);
        if (flags == static_cast<uint32_t>(VaultProtection::PasswordOnly))
            return VaultProtection::PasswordOnly;
        if (flags == static_cast<uint32_t>(VaultProtection::WindowsHelloOnly))
            return VaultProtection::WindowsHelloOnly;
        if (flags == static_cast<uint32_t>(VaultProtection::WindowsHelloAndPassword))
            return VaultProtection::WindowsHelloAndPassword;
        return VaultProtection::None;
    }

    bool VaultStorage::ReadWholeFile(const std::wstring& path, std::vector<uint8_t>& out)
    {
        out.clear();
        HANDLE h = CreateFileW(
            path.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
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
        uint64_t seq = ++g_tmpCounter;
        std::wstring tmpPath = path + L".tmp." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(seq);
        HANDLE h = CreateFileW(
            tmpPath.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (h == INVALID_HANDLE_VALUE)
        {
            // Retry with a fresh random suffix if name collided
            tmpPath = path + L".tmp." + Utf8ToWide(GenerateUuidV4());
            h = CreateFileW(
                tmpPath.c_str(),
                GENERIC_WRITE,
                0,
                nullptr,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr);
            if (h == INVALID_HANDLE_VALUE) return false;
        }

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

    bool VaultStorage::SaveAccounts(
        const std::vector<OtpAccount>& accounts,
        VaultProtection protection,
        std::string_view appPassword) const
    {
        return SaveVaultData(accounts, {}, protection, appPassword);
    }

    bool VaultStorage::SaveVaultData(
        const std::vector<OtpAccount>& accounts,
        const std::vector<DeletedAccountTombstone>& tombstones,
        VaultProtection protection,
        std::string_view appPassword) const
    {
        EnsureDirectoryExists(m_dir);
        std::string json = OtpUriParser::ExportVaultBundleToJson(accounts, tombstones, SyncLockMode::None);

        if (protection == VaultProtection::None)
        {
            std::vector<uint8_t> dpapiOut;
            bool ok = DpapiProtect(
                reinterpret_cast<const uint8_t*>(json.data()),
                json.size(),
                kEntropyV1,
                sizeof(kEntropyV1) - 1,
                L"Lan2FA Vault",
                dpapiOut);
            if (!json.empty()) SecureZeroMemory(json.data(), json.size());
            if (!ok) return false;

            std::vector<uint8_t> payload(sizeof(kVaultMagicV1) + dpapiOut.size());
            std::memcpy(payload.data(), kVaultMagicV1, sizeof(kVaultMagicV1));
            std::memcpy(payload.data() + sizeof(kVaultMagicV1), dpapiOut.data(), dpapiOut.size());
            return AtomicWriteFile(GetVaultPath(), payload.data(), payload.size());
        }

        // Vault v2: Protection-bound envelope
        std::vector<uint8_t> innerBytes;
        if (protection == VaultProtection::PasswordOnly)
        {
            if (appPassword.empty())
            {
                if (!json.empty()) SecureZeroMemory(json.data(), json.size());
                return false;
            }
            bool encOk = SecurityService::EncryptLanpBackup(json, appPassword, innerBytes);
            if (!json.empty()) SecureZeroMemory(json.data(), json.size());
            if (!encOk || innerBytes.empty())
                return false;
        }
        else
        {
            innerBytes.assign(
                reinterpret_cast<const uint8_t*>(json.data()),
                reinterpret_cast<const uint8_t*>(json.data()) + json.size());
            if (!json.empty()) SecureZeroMemory(json.data(), json.size());
        }

        size_t entLen = 0;
        const char* ent = EntropyForV2Protection(protection, entLen);
        std::vector<uint8_t> dpapiOut;
        bool ok = DpapiProtect(innerBytes.data(), innerBytes.size(), ent, entLen, L"Lan2FA Vault v2", dpapiOut);
        if (!innerBytes.empty()) SecureZeroMemory(innerBytes.data(), innerBytes.size());
        if (!ok) return false;

        std::vector<uint8_t> payload(sizeof(kVaultMagicV2) + 4 + dpapiOut.size());
        std::memcpy(payload.data(), kVaultMagicV2, sizeof(kVaultMagicV2));
        WriteLe32(payload.data() + 8, static_cast<uint32_t>(protection));
        std::memcpy(payload.data() + 12, dpapiOut.data(), dpapiOut.size());
        return AtomicWriteFile(GetVaultPath(), payload.data(), payload.size());
    }

    bool VaultStorage::LoadAccounts(std::vector<OtpAccount>& outAccounts, std::string_view appPassword) const
    {
        std::vector<DeletedAccountTombstone> ignored;
        return LoadVaultData(outAccounts, ignored, appPassword);
    }

    bool VaultStorage::LoadVaultData(
        std::vector<OtpAccount>& outAccounts,
        std::vector<DeletedAccountTombstone>& outTombstones,
        std::string_view appPassword) const
    {
        outAccounts.clear();
        outTombstones.clear();
        std::vector<uint8_t> raw;
        if (!ReadWholeFile(GetVaultPath(), raw))
            return false;

        // Legacy v1 DPAPI vault
        if (raw.size() > sizeof(kVaultMagicV1) &&
            std::memcmp(raw.data(), kVaultMagicV1, sizeof(kVaultMagicV1)) == 0)
        {
            std::vector<uint8_t> plainBytes;
            if (!DpapiUnprotect(
                    raw.data() + sizeof(kVaultMagicV1),
                    raw.size() - sizeof(kVaultMagicV1),
                    kEntropyV1,
                    sizeof(kEntropyV1) - 1,
                    plainBytes))
            {
                return false;
            }
            std::string json(reinterpret_cast<const char*>(plainBytes.data()), plainBytes.size());
            if (!plainBytes.empty()) SecureZeroMemory(plainBytes.data(), plainBytes.size());

            SyncLockMode dummyLock = SyncLockMode::None;
            bool parsed = OtpUriParser::ParseVaultBundleJson(json, outAccounts, outTombstones, dummyLock, /*allowLocalIconCache=*/true);
            if (!json.empty()) SecureZeroMemory(json.data(), json.size());
            return parsed;
        }

        // Vault v2 protection-bound envelope
        if (raw.size() > sizeof(kVaultMagicV2) + 4 &&
            std::memcmp(raw.data(), kVaultMagicV2, sizeof(kVaultMagicV2)) == 0)
        {
            uint32_t flags = ReadLe32(raw.data() + 8);
            if (flags < 1u || flags > 3u)
                return false;

            VaultProtection prot = static_cast<VaultProtection>(flags);
            size_t entLen = 0;
            const char* ent = EntropyForV2Protection(prot, entLen);

            std::vector<uint8_t> innerBytes;
            if (!DpapiUnprotect(
                    raw.data() + 12,
                    raw.size() - 12,
                    ent,
                    entLen,
                    innerBytes))
            {
                return false;
            }

            std::string json;
            if (prot == VaultProtection::PasswordOnly)
            {
                if (appPassword.empty() ||
                    !SecurityService::DecryptLanpBackup(innerBytes.data(), innerBytes.size(), appPassword, json))
                {
                    if (!innerBytes.empty()) SecureZeroMemory(innerBytes.data(), innerBytes.size());
                    return false;
                }
                if (!innerBytes.empty()) SecureZeroMemory(innerBytes.data(), innerBytes.size());
            }
            else
            {
                json.assign(reinterpret_cast<const char*>(innerBytes.data()), innerBytes.size());
                if (!innerBytes.empty()) SecureZeroMemory(innerBytes.data(), innerBytes.size());
            }

            SyncLockMode dummyLock = SyncLockMode::None;
            bool parsed = OtpUriParser::ParseVaultBundleJson(json, outAccounts, outTombstones, dummyLock, /*allowLocalIconCache=*/true);
            if (!json.empty()) SecureZeroMemory(json.data(), json.size());
            return parsed;
        }

        return false;
    }

    bool VaultStorage::SaveSyncCredentials(
        const SyncCredentials& cred,
        VaultProtection protection,
        std::string_view appPassword) const
    {
        EnsureDirectoryExists(m_dir);
        // SerializeSyncCredentials intentionally NEVER writes syncPassword to disk
        std::string json = OtpUriParser::SerializeSyncCredentials(cred);

        if (protection == VaultProtection::PasswordOnly && !appPassword.empty())
        {
            std::vector<uint8_t> innerCipher;
            bool encOk = SecurityService::EncryptLanpBackup(json, appPassword, innerCipher);
            if (!json.empty()) SecureZeroMemory(json.data(), json.size());
            if (!encOk || innerCipher.empty()) return false;

            std::vector<uint8_t> dpapiOut;
            bool ok = DpapiProtect(
                innerCipher.data(),
                innerCipher.size(),
                kSyncCredEntropyV2Pwd,
                sizeof(kSyncCredEntropyV2Pwd) - 1,
                L"Lan2FA Sync Credentials v2",
                dpapiOut);
            SecureZeroMemory(innerCipher.data(), innerCipher.size());
            if (!ok) return false;

            std::vector<uint8_t> payload(sizeof(kSyncCredMagicV2) + dpapiOut.size());
            std::memcpy(payload.data(), kSyncCredMagicV2, sizeof(kSyncCredMagicV2));
            std::memcpy(payload.data() + sizeof(kSyncCredMagicV2), dpapiOut.data(), dpapiOut.size());
            return AtomicWriteFile(GetSyncCredPath(), payload.data(), payload.size());
        }

        std::vector<uint8_t> dpapiOut;
        bool ok = DpapiProtect(
            reinterpret_cast<const uint8_t*>(json.data()),
            json.size(),
            kSyncCredEntropyV1,
            sizeof(kSyncCredEntropyV1) - 1,
            L"Lan2FA Sync Credentials",
            dpapiOut);
        if (!json.empty()) SecureZeroMemory(json.data(), json.size());
        if (!ok) return false;

        std::vector<uint8_t> payload(sizeof(kSyncCredMagicV1) + dpapiOut.size());
        std::memcpy(payload.data(), kSyncCredMagicV1, sizeof(kSyncCredMagicV1));
        std::memcpy(payload.data() + sizeof(kSyncCredMagicV1), dpapiOut.data(), dpapiOut.size());
        return AtomicWriteFile(GetSyncCredPath(), payload.data(), payload.size());
    }

    bool VaultStorage::LoadSyncCredentials(SyncCredentials& outCred, std::string_view appPassword) const
    {
        outCred.ClearSecure();
        std::vector<uint8_t> raw;
        if (!ReadWholeFile(GetSyncCredPath(), raw))
            return false;

        if (raw.size() > sizeof(kSyncCredMagicV1) &&
            std::memcmp(raw.data(), kSyncCredMagicV1, sizeof(kSyncCredMagicV1)) == 0)
        {
            std::vector<uint8_t> plainBytes;
            if (!DpapiUnprotect(
                    raw.data() + sizeof(kSyncCredMagicV1),
                    raw.size() - sizeof(kSyncCredMagicV1),
                    kSyncCredEntropyV1,
                    sizeof(kSyncCredEntropyV1) - 1,
                    plainBytes))
            {
                return false;
            }
            std::string json(reinterpret_cast<const char*>(plainBytes.data()), plainBytes.size());
            if (!plainBytes.empty()) SecureZeroMemory(plainBytes.data(), plainBytes.size());
            outCred = OtpUriParser::DeserializeSyncCredentials(json);
            if (!json.empty()) SecureZeroMemory(json.data(), json.size());
            return true;
        }

        if (raw.size() > sizeof(kSyncCredMagicV2) &&
            std::memcmp(raw.data(), kSyncCredMagicV2, sizeof(kSyncCredMagicV2)) == 0)
        {
            if (appPassword.empty())
                return false;

            std::vector<uint8_t> innerCipher;
            if (!DpapiUnprotect(
                    raw.data() + sizeof(kSyncCredMagicV2),
                    raw.size() - sizeof(kSyncCredMagicV2),
                    kSyncCredEntropyV2Pwd,
                    sizeof(kSyncCredEntropyV2Pwd) - 1,
                    innerCipher))
            {
                return false;
            }

            std::string json;
            bool decOk = SecurityService::DecryptLanpBackup(innerCipher.data(), innerCipher.size(), appPassword, json);
            if (!innerCipher.empty()) SecureZeroMemory(innerCipher.data(), innerCipher.size());
            if (!decOk) return false;

            outCred = OtpUriParser::DeserializeSyncCredentials(json);
            if (!json.empty()) SecureZeroMemory(json.data(), json.size());
            return true;
        }

        return false;
    }

    void VaultStorage::ClearSyncCredentials() const
    {
        std::wstring path = GetSyncCredPath();
        // Best-effort zero-overwrite before deleting
        HANDLE h = CreateFileW(
            path.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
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

    bool VaultStorage::SaveSecurityPolicy(const AppSettings& s) const
    {
        EnsureDirectoryExists(m_dir);
        std::ostringstream oss;
        oss << "{\n"
            << "  \"lockEnabled\": " << (s.lockEnabled ? "true" : "false") << ",\n"
            << "  \"useWindowsHello\": " << (s.useWindowsHello ? "true" : "false") << ",\n"
            << "  \"passwordSaltHex\": " << JsonMini::EscapeString(s.passwordSaltHex) << ",\n"
            << "  \"passwordHashHex\": " << JsonMini::EscapeString(s.passwordHashHex) << ",\n"
            << "  \"passwordKdfIterations\": " << s.passwordKdfIterations << ",\n"
            << "  \"autoLockMinutes\": " << s.autoLockMinutes << ",\n"
            << "  \"syncRemoteLockRequired\": " << (s.syncRemoteLockRequired ? "true" : "false") << ",\n"
            << "  \"syncRemoteLockMode\": " << s.syncRemoteLockMode << ",\n"
            << "  \"localLockSetAt\": " << s.localLockSetAt << ",\n"
            << "  \"lastHandledResetAt\": " << s.lastHandledResetAt << ",\n"
            << "  \"syncResetAtByAccount\": {";
        bool firstReset = true;
        for (const auto& [k, v] : s.syncResetAtByAccount)
        {
            if (v <= 0) continue;
            if (!firstReset) oss << ",";
            oss << "\n    " << JsonMini::EscapeString(k) << ": " << v;
            firstReset = false;
        }
        if (!firstReset) oss << "\n  ";
        oss << "}\n"
            << "}\n";
        std::string json = oss.str();

        std::vector<uint8_t> dpapiOut;
        bool ok = DpapiProtect(
            reinterpret_cast<const uint8_t*>(json.data()),
            json.size(),
            kSecPolicyEntropy,
            sizeof(kSecPolicyEntropy) - 1,
            L"Lan2FA Security Policy",
            dpapiOut);
        if (!json.empty()) SecureZeroMemory(json.data(), json.size());
        if (!ok) return false;

        std::vector<uint8_t> payload(sizeof(kSecPolicyMagic) + dpapiOut.size());
        std::memcpy(payload.data(), kSecPolicyMagic, sizeof(kSecPolicyMagic));
        std::memcpy(payload.data() + sizeof(kSecPolicyMagic), dpapiOut.data(), dpapiOut.size());
        return AtomicWriteFile(GetSecurityPolicyPath(), payload.data(), payload.size());
    }

    bool VaultStorage::LoadSecurityPolicy(AppSettings& s) const
    {
        std::vector<uint8_t> raw;
        if (!ReadWholeFile(GetSecurityPolicyPath(), raw))
            return false;
        if (raw.size() <= sizeof(kSecPolicyMagic) ||
            std::memcmp(raw.data(), kSecPolicyMagic, sizeof(kSecPolicyMagic)) != 0)
            return false;

        std::vector<uint8_t> plainBytes;
        if (!DpapiUnprotect(
                raw.data() + sizeof(kSecPolicyMagic),
                raw.size() - sizeof(kSecPolicyMagic),
                kSecPolicyEntropy,
                sizeof(kSecPolicyEntropy) - 1,
                plainBytes))
        {
            return false;
        }

        std::string json(reinterpret_cast<const char*>(plainBytes.data()), plainBytes.size());
        if (!plainBytes.empty()) SecureZeroMemory(plainBytes.data(), plainBytes.size());

        auto root = JsonMini::Parse(json);
        if (!json.empty()) SecureZeroMemory(json.data(), json.size());
        if (!root || !root->IsObject()) return false;

        s.lockEnabled = root->GetBool("lockEnabled", s.lockEnabled);
        s.useWindowsHello = root->GetBool("useWindowsHello", s.useWindowsHello);
        s.passwordSaltHex = root->GetString("passwordSaltHex");
        s.passwordHashHex = root->GetString("passwordHashHex");
        int64_t kdfIter = root->GetInt("passwordKdfIterations", 200000);
        s.passwordKdfIterations = (kdfIter >= 10000 && kdfIter <= 5000000) ? static_cast<uint32_t>(kdfIter) : 200000u;
        int autoLock = static_cast<int>(root->GetInt("autoLockMinutes", s.autoLockMinutes));
        if (autoLock == -1 || autoLock == 0 || autoLock == 1 || autoLock == 5 || autoLock == 15)
            s.autoLockMinutes = autoLock;
        s.syncRemoteLockRequired = root->GetBool("syncRemoteLockRequired", s.syncRemoteLockRequired);
        s.syncRemoteLockMode = std::clamp(static_cast<int>(root->GetInt("syncRemoteLockMode", s.syncRemoteLockMode)), 0, 2);
        s.localLockSetAt = std::max<int64_t>(0, root->GetInt("localLockSetAt", s.localLockSetAt));
        s.lastHandledResetAt = std::max<int64_t>(0, root->GetInt("lastHandledResetAt", s.lastHandledResetAt));
        if (const auto* mapVal = root->Find("syncResetAtByAccount"); mapVal && mapVal->IsObject())
        {
            for (const auto& [k, v] : mapVal->AsObject())
            {
                if (!k.empty() && v.IsInt())
                {
                    int64_t ts = std::max<int64_t>(0, std::get<int64_t>(v.data));
                    if (ts > 0) s.syncResetAtByAccount[k] = ts;
                }
            }
        }
        return true;
    }

    AppSettings VaultStorage::LoadSettings() const
    {
        AppSettings s;
        std::vector<uint8_t> raw;
        if (ReadWholeFile(GetSettingsPath(), raw) && !raw.empty())
        {
            std::string text(reinterpret_cast<const char*>(raw.data()), raw.size());
            s = OtpUriParser::DeserializeSettings(text);
        }

        // Authoritative DPAPI-protected security policy overrides plaintext settings.json
        LoadSecurityPolicy(s);

        // Cross-check vault.dat binary protection header so even deleting BOTH settings.json
        // and security.dat cannot bypass an active vault lock!
        VaultProtection vaultProt = InspectVaultProtection();
        if (vaultProt == VaultProtection::PasswordOnly)
        {
            s.lockEnabled = true;
            s.useWindowsHello = false;
        }
        else if (vaultProt == VaultProtection::WindowsHelloOnly)
        {
            s.lockEnabled = true;
            s.useWindowsHello = true;
        }
        else if (vaultProt == VaultProtection::WindowsHelloAndPassword)
        {
            s.lockEnabled = true;
            s.useWindowsHello = true;
        }

        return s;
    }

    bool VaultStorage::SaveSettings(const AppSettings& settings) const
    {
        EnsureDirectoryExists(m_dir);
        bool policyOk = SaveSecurityPolicy(settings);
        // Strip password salt/hash out of plaintext settings.json when security policy is saved securely?
        // Keep UI settings in settings.json; security.dat is authoritative on load.
        AppSettings sanitizedForPlaintext = settings;
        if (policyOk)
        {
            // Avoid exposing password hash/salt in plaintext settings.json when security.dat succeeded
            sanitizedForPlaintext.passwordSaltHex.clear();
            sanitizedForPlaintext.passwordHashHex.clear();
        }
        std::string json = OtpUriParser::SerializeSettings(sanitizedForPlaintext);
        bool settingsOk = AtomicWriteFile(GetSettingsPath(), reinterpret_cast<const uint8_t*>(json.data()), json.size());
        return policyOk && settingsOk;
    }
}
