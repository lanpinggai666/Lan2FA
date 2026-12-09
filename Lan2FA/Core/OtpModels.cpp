#include "OtpModels.h"
#include "ProviderCatalog.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <random>

namespace Lan2FA::Core
{
    namespace
    {
        std::string NormalizeScopePart(std::string_view sv)
        {
            while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) sv.remove_prefix(1);
            while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '/')) sv.remove_suffix(1);
            std::string out;
            out.reserve(sv.size());
            for (char c : sv)
                out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
            return out;
        }
    }

    std::string AppSettings::BuildSyncResetScopeKey(
        std::string_view serverUrlOverride,
        std::string_view emailOverride) const
    {
        std::string serverPart = !serverUrlOverride.empty()
            ? NormalizeScopePart(serverUrlOverride)
            : (syncProviderMode == static_cast<int>(SyncProviderMode::SelfHosted)
                ? NormalizeScopePart(syncServerUrl)
                : std::string("official"));
        if (serverPart.empty()) serverPart = "default";

        std::string emailPart = !emailOverride.empty()
            ? NormalizeScopePart(emailOverride)
            : NormalizeScopePart(syncAccountEmail);
        return emailPart.empty() ? (serverPart + "|_device") : (serverPart + "|" + emailPart);
    }

    int64_t AppSettings::GetLastHandledResetAt(
        std::string_view serverUrlOverride,
        std::string_view emailOverride) const
    {
        std::string key = BuildSyncResetScopeKey(serverUrlOverride, emailOverride);
        auto it = syncResetAtByAccount.find(key);
        if (it != syncResetAtByAccount.end())
            return std::max<int64_t>(0, it->second);
        // Only fall back to unscoped lastHandledResetAt when no per-account map exists yet
        if (syncResetAtByAccount.empty())
            return std::max<int64_t>(0, lastHandledResetAt);
        return 0;
    }

    void AppSettings::SetLastHandledResetAt(
        int64_t ts,
        std::string_view serverUrlOverride,
        std::string_view emailOverride)
    {
        ts = std::max<int64_t>(0, ts);
        lastHandledResetAt = ts;
        std::string key = BuildSyncResetScopeKey(serverUrlOverride, emailOverride);
        if (ts > 0)
        {
            syncResetAtByAccount[key] = ts;
            if (syncResetAtByAccount.size() > 32)
            {
                // Cap map size by erasing oldest timestamps except current active key
                auto minIt = syncResetAtByAccount.begin();
                for (auto it = syncResetAtByAccount.begin(); it != syncResetAtByAccount.end(); ++it)
                {
                    if (it->first != key && (minIt->first == key || it->second < minIt->second))
                        minIt = it;
                }
                if (minIt != syncResetAtByAccount.end() && minIt->first != key)
                    syncResetAtByAccount.erase(minIt);
            }
        }
        else
        {
            syncResetAtByAccount.erase(key);
        }
    }

    std::string OtpAccount::DedupKey() const
    {
        std::string normSecret;
        normSecret.reserve(secretBase32.size());
        for (char c : secretBase32)
        {
            if (c != ' ' && c != '-' && c != '=' && c != '\t' && c != '\r' && c != '\n')
            {
                normSecret.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
            }
        }
        return normSecret + "|" + std::to_string(static_cast<int>(type)) + "|" +
               std::to_string(static_cast<int>(algorithm)) + "|" + std::to_string(digits) + "|" +
               std::to_string(period) + "|" + (isSteam ? "1" : "0");
    }

    void OtpAccount::ClearSecure()
    {
        if (!secretBase32.empty())
        {
            SecureZeroMemory(secretBase32.data(), secretBase32.size());
            secretBase32.clear();
        }
    }

    void SyncCredentials::ClearSecure()
    {
        auto wipe = [](std::string& s) {
            if (!s.empty())
            {
                SecureZeroMemory(s.data(), s.size());
                s.clear();
            }
        };
        wipe(accessToken);
        wipe(refreshToken);
        wipe(apiKey);
        wipe(syncPassword);
        wipe(vaultKey);
        tokenExpiresAt = 0;
    }

    std::wstring Utf8ToWide(std::string_view utf8)
    {
        if (utf8.empty()) return {};
        int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
        if (needed <= 0) return {};
        std::wstring out(static_cast<size_t>(needed), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
        return out;
    }

    std::string WideToUtf8(std::wstring_view wide)
    {
        if (wide.empty()) return {};
        int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
        if (needed <= 0) return {};
        std::string out(static_cast<size_t>(needed), '\0');
        WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
        return out;
    }

    std::string GenerateUuidV4()
    {
        std::array<uint8_t, 16> bytes{};
        if (BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        {
            // Fallback CSPRNG mixing OS entropy sources rather than raw timestamp alone
            std::random_device rd;
            LARGE_INTEGER qpc{};
            QueryPerformanceCounter(&qpc);
            uint64_t mix = static_cast<uint64_t>(qpc.QuadPart) ^
                (static_cast<uint64_t>(GetCurrentProcessId()) << 32) ^
                static_cast<uint64_t>(GetCurrentThreadId()) ^
                static_cast<uint64_t>(std::chrono::high_resolution_clock::now().time_since_epoch().count());
            for (size_t i = 0; i < 16; i += 4)
            {
                uint32_t r = rd() ^ static_cast<uint32_t>(mix >> ((i % 2) * 32));
                mix = mix * 6364136223846793005ULL + 1442695040888963407ULL;
                bytes[i + 0] = static_cast<uint8_t>(r & 0xFFu);
                bytes[i + 1] = static_cast<uint8_t>((r >> 8) & 0xFFu);
                bytes[i + 2] = static_cast<uint8_t>((r >> 16) & 0xFFu);
                bytes[i + 3] = static_cast<uint8_t>((r >> 24) & 0xFFu);
            }
        }
        bytes[6] = static_cast<uint8_t>((bytes[6] & 0x0F) | 0x40);
        bytes[8] = static_cast<uint8_t>((bytes[8] & 0x3F) | 0x80);

        char buf[37]{};
        std::snprintf(buf, sizeof(buf),
            "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5],
            bytes[6], bytes[7],
            bytes[8], bytes[9],
            bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
        return std::string(buf);
    }

    int64_t GetCurrentUnixTimeSeconds()
    {
        using namespace std::chrono;
        return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
    }

    double GetCurrentUnixTimeDouble()
    {
        using namespace std::chrono;
        return duration_cast<duration<double>>(system_clock::now().time_since_epoch()).count();
    }

    std::string AlgorithmToString(OtpAlgorithm algo)
    {
        switch (algo)
        {
        case OtpAlgorithm::Sha256: return "SHA256";
        case OtpAlgorithm::Sha512: return "SHA512";
        case OtpAlgorithm::Sha1:
        default: return "SHA1";
        }
    }

    OtpAlgorithm StringToAlgorithm(std::string_view s)
    {
        std::string upper;
        upper.reserve(s.size());
        for (char c : s)
        {
            if (c != '-' && c != '_' && c != ' ')
                upper.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
        }
        if (upper == "SHA256") return OtpAlgorithm::Sha256;
        if (upper == "SHA512") return OtpAlgorithm::Sha512;
        return OtpAlgorithm::Sha1;
    }

    std::string SyncLockModeToString(SyncLockMode mode)
    {
        switch (mode)
        {
        case SyncLockMode::AppPassword: return "password";
        case SyncLockMode::SyncPassword: return "sync_password";
        case SyncLockMode::None:
        default: return "none";
        }
    }

    SyncLockMode StringToSyncLockMode(std::string_view s, bool fallbackLockRequired)
    {
        std::string lower;
        lower.reserve(s.size());
        for (char c : s)
        {
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n')
                lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        if (lower == "none") return SyncLockMode::None;
        if (lower == "password" || lower == "app_password") return SyncLockMode::AppPassword;
        if (lower == "sync_password" || lower == "windows_hello") return SyncLockMode::SyncPassword;
        return fallbackLockRequired ? SyncLockMode::SyncPassword : SyncLockMode::None;
    }

    std::string PickDefaultAccentHex(std::string_view seed)
    {
        if (const auto* prov = ProviderCatalog::MatchByIssuer(seed))
        {
            if (prov->brandColorHex && prov->brandColorHex[0] != '\0')
                return std::string(prov->brandColorHex);
        }

        // Fluent Design curated semantic & vibrant accent palette
        static constexpr std::array<const char*, 10> kPalette = {
            "#0078D4", // Fluent Blue
            "#008272", // Fluent Teal
            "#5C2D91", // Fluent Purple
            "#C239B3", // Fluent Magenta
            "#CA5010", // Fluent Orange
            "#107C10", // Fluent Green
            "#038387", // Fluent Cyan
            "#8764B8", // Fluent Iris
            "#D13438", // Fluent Crimson
            "#4F6BED"  // Fluent Indigo
        };

        std::string lower;
        lower.reserve(seed.size());
        for (char c : seed)
            lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));

        uint32_t hash = 2166136261u;
        for (unsigned char c : lower)
        {
            hash ^= c;
            hash *= 16777619u;
        }
        return kPalette[hash % kPalette.size()];
    }
}
