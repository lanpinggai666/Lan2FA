#pragma once
#include <string_view>

namespace Lan2FA::Core::AppVersion
{
    // Automatically updated by .github/workflows/release.yml during Release builds
    inline constexpr std::string_view kVersion = "1.1.0";

    // Microsoft Store product identifiers (Lan2FA on Microsoft Store)
    inline constexpr std::string_view kStoreProductId = "9N9XC01Q37HX";
    inline constexpr std::wstring_view kStoreProtocolUri = L"ms-windows-store://pdp/?ProductId=9N9XC01Q37HX";
    inline constexpr std::wstring_view kStoreWebUrl = L"https://apps.microsoft.com/detail/9N9XC01Q37HX?referrer=appbadge&mode=full";

    // GitHub Releases endpoint for non-Store (Inno Setup / Portable) updates
    inline constexpr std::string_view kGitHubRepoOwner = "lanpinggai666";
    inline constexpr std::string_view kGitHubRepoName = "Lan2FA";
    inline constexpr std::string_view kGitHubLatestReleaseApi = "https://api.github.com/repos/lanpinggai666/Lan2FA/releases/latest";
    inline constexpr std::wstring_view kGitHubReleasesPageUrl = L"https://github.com/lanpinggai666/Lan2FA/releases/latest";
}
