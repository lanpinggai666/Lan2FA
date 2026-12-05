#include "IconService.h"
#include "OtpModels.h"
#include "VaultStorage.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>
#include <wincodec.h>
#include <shlobj.h>
#include <wrl/client.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <vector>

namespace Lan2FA::Core
{
    namespace
    {
        constexpr UINT kMaxIconDim = 128;
        constexpr size_t kMaxDownloadBytes = 2 * 1024 * 1024; // 2 MB cap

        std::string TrimStr(std::string_view sv)
        {
            size_t a = 0;
            while (a < sv.size() && std::isspace(static_cast<unsigned char>(sv[a]))) ++a;
            size_t b = sv.size();
            while (b > a && std::isspace(static_cast<unsigned char>(sv[b - 1]))) --b;
            return std::string(sv.substr(a, b - a));
        }

        bool IsSvgPath(const std::wstring& path)
        {
            size_t dot = path.rfind(L'.');
            if (dot == std::wstring::npos) return false;
            std::wstring ext = path.substr(dot);
            std::transform(ext.begin(), ext.end(), ext.begin(), ::towlower);
            return ext == L".svg";
        }

        bool LooksLikeSvgBytes(const std::vector<uint8_t>& data)
        {
            size_t i = 0;
            while (i < data.size() && i < 64 && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n' || data[i] == 0xEF || data[i] == 0xBB || data[i] == 0xBF))
                ++i;
            if (i >= data.size()) return false;
            std::string head(reinterpret_cast<const char*>(data.data() + i), std::min<size_t>(data.size() - i, 256));
            std::transform(head.begin(), head.end(), head.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            return head.find("<svg") != std::string::npos;
        }

        bool WriteBytesToFile(const std::wstring& path, const uint8_t* data, size_t size)
        {
            HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h == INVALID_HANDLE_VALUE) return false;
            DWORD written = 0;
            bool ok = (WriteFile(h, data, static_cast<DWORD>(size), &written, nullptr) != FALSE) && (written == size);
            CloseHandle(h);
            if (!ok) DeleteFileW(path.c_str());
            return ok;
        }

        bool TranscodeAndScaleToPng(
            IWICImagingFactory* factory,
            IWICBitmapDecoder* decoder,
            const std::wstring& destPngPath)
        {
            Microsoft::WRL::ComPtr<IWICBitmapFrameDecode> frame;
            if (FAILED(decoder->GetFrame(0, &frame))) return false;

            UINT w = 0, h = 0;
            if (FAILED(frame->GetSize(&w, &h)) || w == 0 || h == 0 || w > 16384 || h > 16384)
                return false;

            Microsoft::WRL::ComPtr<IWICBitmapSource> source = frame;

            if (w > kMaxIconDim || h > kMaxIconDim)
            {
                double scale = static_cast<double>(kMaxIconDim) / static_cast<double>(std::max(w, h));
                UINT nw = std::max<UINT>(1, static_cast<UINT>(w * scale + 0.5));
                UINT nh = std::max<UINT>(1, static_cast<UINT>(h * scale + 0.5));

                Microsoft::WRL::ComPtr<IWICBitmapScaler> scaler;
                if (SUCCEEDED(factory->CreateBitmapScaler(&scaler)) &&
                    SUCCEEDED(scaler->Initialize(frame.Get(), nw, nh, WICBitmapInterpolationModeFant)))
                {
                    source = scaler;
                    w = nw;
                    h = nh;
                }
            }

            Microsoft::WRL::ComPtr<IWICFormatConverter> converter;
            if (FAILED(factory->CreateFormatConverter(&converter)) ||
                FAILED(converter->Initialize(
                    source.Get(), GUID_WICPixelFormat32bppPBGRA,
                    WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom)))
            {
                return false;
            }

            Microsoft::WRL::ComPtr<IWICStream> outStream;
            Microsoft::WRL::ComPtr<IWICBitmapEncoder> encoder;
            Microsoft::WRL::ComPtr<IWICBitmapFrameEncode> outFrame;
            if (FAILED(factory->CreateStream(&outStream)) ||
                FAILED(outStream->InitializeFromFilename(destPngPath.c_str(), GENERIC_WRITE)) ||
                FAILED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder)) ||
                FAILED(encoder->Initialize(outStream.Get(), WICBitmapEncoderNoCache)) ||
                FAILED(encoder->CreateNewFrame(&outFrame, nullptr)) ||
                FAILED(outFrame->Initialize(nullptr)) ||
                FAILED(outFrame->SetSize(w, h)))
            {
                return false;
            }

            WICPixelFormatGUID fmt = GUID_WICPixelFormat32bppPBGRA;
            if (FAILED(outFrame->SetPixelFormat(&fmt)) ||
                FAILED(outFrame->WriteSource(converter.Get(), nullptr)) ||
                FAILED(outFrame->Commit()) ||
                FAILED(encoder->Commit()))
            {
                return false;
            }
            return true;
        }

        bool HttpGetBytes(const std::wstring& fullUrl, std::vector<uint8_t>& outBytes)
        {
            outBytes.clear();

            URL_COMPONENTSW uc{};
            uc.dwStructSize = sizeof(uc);
            wchar_t hostBuf[256]{};
            wchar_t pathBuf[2048]{};
            uc.lpszHostName = hostBuf;
            uc.dwHostNameLength = static_cast<DWORD>(std::size(hostBuf));
            uc.lpszUrlPath = pathBuf;
            uc.dwUrlPathLength = static_cast<DWORD>(std::size(pathBuf));

            if (!WinHttpCrackUrl(fullUrl.c_str(), static_cast<DWORD>(fullUrl.size()), 0, &uc))
                return false;

            bool isHttps = (uc.nScheme == INTERNET_SCHEME_HTTPS);
            if (!isHttps && uc.nScheme != INTERNET_SCHEME_HTTP)
                return false;

            HINTERNET hSession = WinHttpOpen(
                L"Lan2FA/1.0",
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                WINHTTP_NO_PROXY_NAME,
                WINHTTP_NO_PROXY_BYPASS,
                0);
            if (!hSession) return false;

            WinHttpSetTimeouts(hSession, 5000, 5000, 5000, 8000);

            bool ok = false;
            HINTERNET hConnect = WinHttpConnect(hSession, uc.lpszHostName, uc.nPort, 0);
            if (hConnect)
            {
                DWORD flags = isHttps ? WINHTTP_FLAG_SECURE : 0;
                HINTERNET hRequest = WinHttpOpenRequest(
                    hConnect, L"GET", uc.lpszUrlPath[0] ? uc.lpszUrlPath : L"/",
                    nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
                if (hRequest)
                {
                    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
                    WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));

                    if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                        WinHttpReceiveResponse(hRequest, nullptr))
                    {
                        DWORD statusCode = 0;
                        DWORD scSize = sizeof(statusCode);
                        WinHttpQueryHeaders(
                            hRequest,
                            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX,
                            &statusCode, &scSize, WINHTTP_NO_HEADER_INDEX);

                        if (statusCode >= 200 && statusCode < 300)
                        {
                            DWORD avail = 0;
                            while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0)
                            {
                                if (outBytes.size() + avail > kMaxDownloadBytes)
                                {
                                    outBytes.clear();
                                    break;
                                }
                                size_t oldSz = outBytes.size();
                                outBytes.resize(oldSz + avail);
                                DWORD read = 0;
                                if (!WinHttpReadData(hRequest, outBytes.data() + oldSz, avail, &read) || read == 0)
                                {
                                    outBytes.resize(oldSz);
                                    break;
                                }
                                outBytes.resize(oldSz + read);
                            }
                            ok = !outBytes.empty();
                        }
                    }
                    WinHttpCloseHandle(hRequest);
                }
                WinHttpCloseHandle(hConnect);
            }

            WinHttpCloseHandle(hSession);
            return ok;
        }
    }

    std::wstring IconService::GetIconsDirectory(const std::wstring& customBaseDir)
    {
        std::wstring base = customBaseDir;
        if (base.empty())
        {
            VaultStorage v;
            base = v.GetStorageDir();
        }
        std::wstring dir = base + L"\\icons";
        SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
        return dir;
    }

    std::optional<std::string> IconService::ImportLocalIcon(
        const std::wstring& sourcePath,
        const std::wstring& customBaseDir)
    {
        if (sourcePath.empty()) return std::nullopt;
        std::wstring iconsDir = GetIconsDirectory(customBaseDir);

        // SVG files are copied verbatim (WinUI SvgImageSource renders them natively at infinite DPI)
        if (IsSvgPath(sourcePath))
        {
            std::string fname = "icon_" + GenerateUuidV4() + ".svg";
            std::wstring dst = iconsDir + L"\\" + Utf8ToWide(fname);
            if (CopyFileW(sourcePath.c_str(), dst.c_str(), FALSE))
                return fname;
            return std::nullopt;
        }

        std::string fname = "icon_" + GenerateUuidV4() + ".png";
        std::wstring dst = iconsDir + L"\\" + Utf8ToWide(fname);

        HRESULT hrInit = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        bool didInit = (hrInit == S_OK || hrInit == S_FALSE);
        bool ok = false;
        {
            Microsoft::WRL::ComPtr<IWICImagingFactory> factory;
            if (SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory))))
            {
                Microsoft::WRL::ComPtr<IWICBitmapDecoder> decoder;
                if (SUCCEEDED(factory->CreateDecoderFromFilename(
                        sourcePath.c_str(), nullptr, GENERIC_READ, WICDecodeMetadataCacheOnLoad, &decoder)))
                {
                    ok = TranscodeAndScaleToPng(factory.Get(), decoder.Get(), dst);
                }
            }
        }
        if (didInit) CoUninitialize();

        if (!ok)
        {
            DeleteFileW(dst.c_str());
            return std::nullopt;
        }
        return fname;
    }

    std::optional<std::string> IconService::DownloadRemoteIcon(
        std::string_view urlOrDomain,
        const std::wstring& customBaseDir)
    {
        std::string input = TrimStr(urlOrDomain);
        if (input.empty()) return std::nullopt;

        std::vector<std::wstring> candidateUrls;
        std::string lower = input;
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

        if (lower.rfind("http://", 0) == 0 || lower.rfind("https://", 0) == 0)
        {
            candidateUrls.push_back(Utf8ToWide(input));
        }
        else
        {
            // Bare domain entered (e.g. "github.com") -> try high-res favicon service then direct favicon.ico
            std::string domain = input;
            size_t slash = domain.find('/');
            if (slash != std::string::npos) domain = domain.substr(0, slash);
            candidateUrls.push_back(Utf8ToWide("https://www.google.com/s2/favicons?domain=" + domain + "&sz=128"));
            candidateUrls.push_back(Utf8ToWide("https://" + domain + "/favicon.ico"));
        }

        std::vector<uint8_t> downloaded;
        for (const auto& url : candidateUrls)
        {
            if (HttpGetBytes(url, downloaded) && !downloaded.empty())
                break;
        }
        if (downloaded.empty()) return std::nullopt;

        std::wstring iconsDir = GetIconsDirectory(customBaseDir);

        if (LooksLikeSvgBytes(downloaded))
        {
            std::string fname = "icon_" + GenerateUuidV4() + ".svg";
            std::wstring dst = iconsDir + L"\\" + Utf8ToWide(fname);
            if (WriteBytesToFile(dst, downloaded.data(), downloaded.size()))
                return fname;
            return std::nullopt;
        }

        std::string fname = "icon_" + GenerateUuidV4() + ".png";
        std::wstring dst = iconsDir + L"\\" + Utf8ToWide(fname);

        HRESULT hrInit = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        bool didInit = (hrInit == S_OK || hrInit == S_FALSE);
        bool ok = false;
        {
            Microsoft::WRL::ComPtr<IWICImagingFactory> factory;
            if (SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory))))
            {
                Microsoft::WRL::ComPtr<IWICStream> memStream;
                if (SUCCEEDED(factory->CreateStream(&memStream)) &&
                    SUCCEEDED(memStream->InitializeFromMemory(downloaded.data(), static_cast<DWORD>(downloaded.size()))))
                {
                    Microsoft::WRL::ComPtr<IWICBitmapDecoder> decoder;
                    if (SUCCEEDED(factory->CreateDecoderFromStream(
                            memStream.Get(), nullptr, WICDecodeMetadataCacheOnLoad, &decoder)))
                    {
                        ok = TranscodeAndScaleToPng(factory.Get(), decoder.Get(), dst);
                    }
                }
            }
        }
        if (didInit) CoUninitialize();

        if (!ok)
        {
            DeleteFileW(dst.c_str());
            return std::nullopt;
        }
        return fname;
    }

    std::wstring IconService::ResolveIconPath(
        std::string_view iconValue,
        const std::wstring& customBaseDir)
    {
        if (iconValue.empty()) return {};
        std::wstring w = Utf8ToWide(iconValue);
        // If already absolute path, return as-is
        if (w.size() >= 2 && (w[1] == L':' || (w[0] == L'\\' && w[1] == L'\\')))
            return w;
        return GetIconsDirectory(customBaseDir) + L"\\" + w;
    }

    std::wstring IconService::ResolveBuiltinLogoPath(std::string_view providerId, bool darkMode)
    {
        if (providerId.empty()) return {};
        // Sanitize: allow only [a-z0-9_-]
        for (char c : providerId)
        {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'))
                return {};
        }

        static const std::wstring s_exeDir = []() -> std::wstring {
            wchar_t path[MAX_PATH]{};
            DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
            if (n == 0 || n >= MAX_PATH) return L".";
            std::wstring s(path, n);
            size_t slash = s.rfind(L'\\');
            return (slash != std::wstring::npos) ? s.substr(0, slash) : L".";
        }();

        std::wstring baseId = Utf8ToWide(providerId);
        if (darkMode)
        {
            std::wstring darkSvg = s_exeDir + L"\\Assets\\Providers\\dark\\" + baseId + L".svg";
            if (GetFileAttributesW(darkSvg.c_str()) != INVALID_FILE_ATTRIBUTES)
                return darkSvg;
        }

        std::wstring lightSvg = s_exeDir + L"\\Assets\\Providers\\" + baseId + L".svg";
        if (GetFileAttributesW(lightSvg.c_str()) != INVALID_FILE_ATTRIBUTES)
            return lightSvg;

        std::wstring fallbackPng = s_exeDir + L"\\Assets\\Providers\\" + baseId + L".png";
        if (GetFileAttributesW(fallbackPng.c_str()) != INVALID_FILE_ATTRIBUTES)
            return fallbackPng;

        return {};
    }

    void IconService::DeleteCachedIcon(
        std::string_view iconValue,
        const std::wstring& customBaseDir)
    {
        if (iconValue.empty()) return;
        // Only delete plain filenames (never traverse paths)
        if (iconValue.find('\\') != std::string_view::npos || iconValue.find('/') != std::string_view::npos)
            return;
        std::wstring full = GetIconsDirectory(customBaseDir) + L"\\" + Utf8ToWide(iconValue);
        DeleteFileW(full.c_str());
    }
}
