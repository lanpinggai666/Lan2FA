#pragma once
#include <optional>
#include <string>
#include <string_view>

namespace Lan2FA::Core
{
    class IconService
    {
    public:
        static std::wstring GetIconsDirectory(const std::wstring& customBaseDir = {});

        // Import a local image file (PNG/JPG/BMP/WebP/ICO/GIF/SVG) into the local icon cache.
        // Raster images are cleanly scaled to <= 128x128 PNG to keep memory & disk tiny.
        // Returns the cached filename (e.g. "icon_<uuid>.png" or ".svg").
        static std::optional<std::string> ImportLocalIcon(
            const std::wstring& sourcePath,
            const std::wstring& customBaseDir = {});

        // Download a remote image URL (or bare domain like "github.com" -> favicon) via WinHTTP,
        // decode & resize to <= 128x128 PNG (or preserve SVG), and save in the icon cache.
        static std::optional<std::string> DownloadRemoteIcon(
            std::string_view urlOrDomain,
            const std::wstring& customBaseDir = {});

        // Strict allowlist check for locally cached icon filenames ("icon_<uuid>.png" or ".svg").
        static bool IsSafeCachedIconFilename(std::string_view filename);

        // Validates SVG payload size and rejects dangerous/external markup (scripts, XXE, external hrefs).
        static bool IsSafeSvgContent(const uint8_t* data, size_t size);

        // Resolve a cached icon filename (never accepts arbitrary/UNC/traversal paths) to a full local path.
        static std::wstring ResolveIconPath(
            std::string_view iconValue,
            const std::wstring& customBaseDir = {});

        // Resolve a built-in provider id (e.g. "google") to <exeDir>\Assets\Providers\[dark\]<id>.svg
        static std::wstring ResolveBuiltinLogoPath(std::string_view providerId, bool darkMode = false);

        // Delete a previously cached icon file if it exists inside the icons directory.
        static void DeleteCachedIcon(
            std::string_view iconValue,
            const std::wstring& customBaseDir = {});
    };
}
