#pragma once
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace Lan2FA::Core
{
    enum class UpdateChannel : int
    {
        Installer = 0,     // Unpackaged (Inno Setup / Portable) -> GitHub Releases
        MicrosoftStore = 1 // Packaged (MSIX / Microsoft Store) -> Windows::Services::Store
    };

    enum class UpdateCheckStatus : int
    {
        UpToDate = 0,
        UpdateAvailable,
        NetworkError,
        ServerError
    };

    struct UpdateReleaseInfo
    {
        UpdateCheckStatus status = UpdateCheckStatus::NetworkError;
        UpdateChannel channel = UpdateChannel::Installer;
        std::string currentVersion;
        std::string latestVersion;
        std::string releaseTag;
        std::string releaseNotes;
        std::string releasePageUrl;
        std::string installerAssetName;
        std::string installerDownloadUrl;
        std::string checksumsDownloadUrl;
        int64_t installerSizeBytes = 0;
        std::string errorMessage;
    };

    struct UpdateDownloadResult
    {
        bool ok = false;
        std::wstring localFilePath;
        bool checksumVerified = false;
        std::string errorMessage;
    };

    class UpdateService
    {
    public:
        // Detects whether the process has MSIX / Microsoft Store package identity.
        static bool IsPackagedStoreApp();

        // Returns the active update channel (MicrosoftStore vs Installer).
        static UpdateChannel GetUpdateChannel();

        // Returns the current app version string (e.g. "1.0.0").
        // For packaged MSIX/Store builds, reads PACKAGE_VERSION via GetCurrentPackageId;
        // for unpackaged builds, uses AppVersion::kVersion.
        static std::string GetCurrentVersionString();

        // Compares two semantic version strings (ignoring leading 'v'/'V' and pre-release tags).
        // Returns >0 if a > b, 0 if equal, <0 if a < b.
        static int CompareSemVer(std::string_view a, std::string_view b);

        // Queries GitHub Releases latest endpoint over TLS 1.2/1.3 for Installer/Portable builds.
        static UpdateReleaseInfo CheckGitHubRelease();

        // Downloads the Inno Setup installer over HTTPS (strict TLS 1.2/1.3, verified against SHA256SUMS.txt if available).
        static UpdateDownloadResult DownloadInstaller(
            const UpdateReleaseInfo& info,
            const std::function<void(int64_t downloaded, int64_t total)>& onProgress = nullptr);

        // Launches the downloaded Inno Setup installer with /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS.
        static bool LaunchInstaller(const std::wstring& installerPath);

        // Opens the Microsoft Store product page (ms-windows-store:// with HTTPS web fallback).
        static void OpenMicrosoftStorePage();

        // Opens any HTTPS URL safely in the user's default browser.
        static void OpenExternalUrl(std::wstring_view url);
    };
}
