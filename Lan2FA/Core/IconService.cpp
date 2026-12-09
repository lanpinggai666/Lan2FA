#include "IconService.h"
#include "OtpModels.h"
#include "VaultStorage.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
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
        constexpr size_t kMaxDownloadBytes = 2 * 1024 * 1024; // 2 MB cap for raster images
        constexpr size_t kMaxSvgBytes = 512 * 1024;           // 512 KB cap for SVG files
        constexpr int kMaxRedirects = 3;

        std::string TrimStr(std::string_view sv)
        {
            size_t a = 0;
            while (a < sv.size() && std::isspace(static_cast<unsigned char>(sv[a]))) ++a;
            size_t b = sv.size();
            while (b > a && std::isspace(static_cast<unsigned char>(sv[b - 1]))) --b;
            return std::string(sv.substr(a, b - a));
        }

        std::string ToLowerAscii(std::string_view sv)
        {
            std::string out;
            out.reserve(sv.size());
            for (char c : sv)
                out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
            return out;
        }

        bool IsSvgPath(const std::wstring& path)
        {
            size_t dot = path.rfind(L'.');
            if (dot == std::wstring::npos) return false;
            std::wstring ext = path.substr(dot);
            std::transform(ext.begin(), ext.end(), ext.begin(), ::towlower);
            return ext == L".svg";
        }

        bool IsValidPublicDomain(std::string_view domain)
        {
            if (domain.empty() || domain.size() > 253) return false;
            if (domain.front() == '.' || domain.back() == '.') return false;
            bool hasDot = false;
            bool prevDot = false;
            bool allDigitsOrDots = true;
            for (unsigned char c : domain)
            {
                bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '-' || c == '.';
                if (!ok) return false;
                if (c == '.')
                {
                    if (prevDot) return false;
                    hasDot = true;
                    prevDot = true;
                }
                else
                {
                    prevDot = false;
                    if (!(c >= '0' && c <= '9')) allDigitsOrDots = false;
                }
            }
            if (!hasDot || allDigitsOrDots) return false;
            std::string lower = ToLowerAscii(domain);
            auto endsWith = [&](std::string_view suf) {
                return lower.size() >= suf.size() &&
                       lower.compare(lower.size() - suf.size(), suf.size(), suf) == 0;
            };
            if (endsWith(".local") || endsWith(".localhost") || endsWith(".internal") || endsWith(".lan"))
                return false;
            return true;
        }

        bool IsPrivateOrReservedIpv4(uint32_t ipHostOrder)
        {
            uint8_t a = static_cast<uint8_t>((ipHostOrder >> 24) & 0xFFu);
            uint8_t b = static_cast<uint8_t>((ipHostOrder >> 16) & 0xFFu);
            uint8_t c = static_cast<uint8_t>((ipHostOrder >> 8) & 0xFFu);
            if (a == 0) return true;                                  // 0.0.0.0/8
            if (a == 10) return true;                                 // 10.0.0.0/8
            if (a == 100 && (b & 0xC0u) == 64u) return true;          // 100.64.0.0/10 (CGNAT)
            if (a == 127) return true;                                // 127.0.0.0/8 (loopback)
            if (a == 169 && b == 254) return true;                    // 169.254.0.0/16 (link-local / cloud metadata)
            if (a == 172 && (b & 0xF0u) == 16u) return true;          // 172.16.0.0/12
            if (a == 192 && b == 0 && c == 0) return true;            // 192.0.0.0/24
            if (a == 192 && b == 0 && c == 2) return true;            // TEST-NET-1
            if (a == 192 && b == 168) return true;                    // 192.168.0.0/16
            if (a == 198 && (b & 0xFEu) == 18u) return true;          // 198.18.0.0/15
            if (a == 198 && b == 51 && c == 100) return true;         // TEST-NET-2
            if (a == 203 && b == 0 && c == 113) return true;          // TEST-NET-3
            if (a >= 224) return true;                                // Multicast & reserved
            return false;
        }

        bool IsPrivateOrReservedIpv6(const uint8_t bytes[16])
        {
            bool allZero = true;
            for (int i = 0; i < 15; ++i)
            {
                if (bytes[i] != 0) { allZero = false; break; }
            }
            if (allZero && (bytes[15] == 0 || bytes[15] == 1))
                return true; // :: or ::1

            // IPv4-mapped IPv6 ::ffff:a.b.c.d
            bool v4Mapped = true;
            for (int i = 0; i < 10; ++i) if (bytes[i] != 0) { v4Mapped = false; break; }
            if (v4Mapped && bytes[10] == 0xFF && bytes[11] == 0xFF)
            {
                uint32_t v4 = (static_cast<uint32_t>(bytes[12]) << 24) |
                              (static_cast<uint32_t>(bytes[13]) << 16) |
                              (static_cast<uint32_t>(bytes[14]) << 8) |
                              static_cast<uint32_t>(bytes[15]);
                return IsPrivateOrReservedIpv4(v4);
            }

            if ((bytes[0] & 0xFEu) == 0xFCu) return true;                  // fc00::/7 (ULA)
            if (bytes[0] == 0xFEu && (bytes[1] & 0xC0u) == 0x80u) return true; // fe80::/10 (link-local)
            if (bytes[0] == 0xFEu && (bytes[1] & 0xC0u) == 0xC0u) return true; // fec0::/10 (site-local)
            if (bytes[0] == 0xFFu) return true;                            // ff00::/8 (multicast)
            return false;
        }

        bool IsPublicHost(const wchar_t* host)
        {
            if (!host || host[0] == L'\0') return false;
            std::wstring lower(host);
            std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
            if (lower == L"localhost" || lower.ends_with(L".localhost") ||
                lower.ends_with(L".local") || lower.ends_with(L".internal"))
            {
                return false;
            }

            WSADATA wsa{};
            bool wsaStarted = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

            ADDRINFOW hints{};
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_STREAM;
            PADDRINFOW res = nullptr;
            bool allowed = false;

            if (GetAddrInfoW(host, nullptr, &hints, &res) == 0 && res != nullptr)
            {
                allowed = true;
                for (PADDRINFOW p = res; p != nullptr; p = p->ai_next)
                {
                    if (p->ai_family == AF_INET)
                    {
                        const auto* sin = reinterpret_cast<const sockaddr_in*>(p->ai_addr);
                        uint32_t ipHost = ntohl(sin->sin_addr.s_addr);
                        if (IsPrivateOrReservedIpv4(ipHost))
                        {
                            allowed = false;
                            break;
                        }
                    }
                    else if (p->ai_family == AF_INET6)
                    {
                        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(p->ai_addr);
                        if (IsPrivateOrReservedIpv6(sin6->sin6_addr.u.Byte))
                        {
                            allowed = false;
                            break;
                        }
                    }
                    else
                    {
                        allowed = false;
                        break;
                    }
                }
                FreeAddrInfoW(res);
            }

            if (wsaStarted) WSACleanup();
            return allowed;
        }

        bool WriteBytesToFile(const std::wstring& path, const uint8_t* data, size_t size)
        {
            HANDLE h = CreateFileW(
                path.c_str(),
                GENERIC_WRITE,
                0,
                nullptr,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr);
            if (h == INVALID_HANDLE_VALUE) return false;
            DWORD written = 0;
            bool ok = (WriteFile(h, data, static_cast<DWORD>(size), &written, nullptr) != FALSE) && (written == size);
            CloseHandle(h);
            if (!ok) DeleteFileW(path.c_str());
            return ok;
        }

        bool ReadSmallFile(const std::wstring& path, size_t maxBytes, std::vector<uint8_t>& out)
        {
            out.clear();
            HANDLE h = CreateFileW(
                path.c_str(),
                GENERIC_READ,
                FILE_SHARE_READ,
                nullptr,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                nullptr);
            if (h == INVALID_HANDLE_VALUE) return false;
            LARGE_INTEGER sz{};
            if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || static_cast<uint64_t>(sz.QuadPart) > maxBytes)
            {
                CloseHandle(h);
                return false;
            }
            out.resize(static_cast<size_t>(sz.QuadPart));
            DWORD read = 0;
            BOOL ok = ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &read, nullptr);
            CloseHandle(h);
            if (!ok || read != out.size())
            {
                out.clear();
                return false;
            }
            return true;
        }

        bool TranscodeAndScaleToPng(
            IWICImagingFactory* factory,
            IWICBitmapDecoder* decoder,
            const std::wstring& destPngPath)
        {
            Microsoft::WRL::ComPtr<IWICBitmapFrameDecode> frame;
            if (FAILED(decoder->GetFrame(0, &frame))) return false;

            UINT w = 0, h = 0;
            if (FAILED(frame->GetSize(&w, &h)) || w == 0 || h == 0 || w > 8192 || h > 8192)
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

        // Strict HTTPS-only, TLS 1.2+, SSRF-safe GET with manual bounded redirect validation
        bool HttpGetBytes(const std::wstring& initialUrl, std::vector<uint8_t>& outBytes)
        {
            outBytes.clear();
            std::wstring currentUrl = initialUrl;

            HINTERNET hSession = WinHttpOpen(
                L"Lan2FA/1.0",
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                WINHTTP_NO_PROXY_NAME,
                WINHTTP_NO_PROXY_BYPASS,
                0);
            if (!hSession) return false;

            WinHttpSetTimeouts(hSession, 5000, 5000, 5000, 8000);
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
            DWORD secureProtocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#else
            DWORD secureProtocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#endif
            if (!WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &secureProtocols, sizeof(secureProtocols)))
            {
                DWORD tls12Only = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
                WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls12Only, sizeof(tls12Only));
            }

            bool ok = false;
            for (int hop = 0; hop <= kMaxRedirects; ++hop)
            {
                URL_COMPONENTSW uc{};
                uc.dwStructSize = sizeof(uc);
                wchar_t hostBuf[256]{};
                wchar_t pathBuf[2048]{};
                uc.lpszHostName = hostBuf;
                uc.dwHostNameLength = static_cast<DWORD>(std::size(hostBuf));
                uc.lpszUrlPath = pathBuf;
                uc.dwUrlPathLength = static_cast<DWORD>(std::size(pathBuf));

                if (!WinHttpCrackUrl(currentUrl.c_str(), static_cast<DWORD>(currentUrl.size()), 0, &uc))
                    break;

                // Strictly enforce HTTPS only (never plain HTTP or HTTPS->HTTP downgrade)
                if (uc.nScheme != INTERNET_SCHEME_HTTPS || uc.dwHostNameLength == 0)
                    break;

                // Block SSRF to loopback, private networks, and link-local/cloud metadata IPs
                if (!IsPublicHost(uc.lpszHostName))
                    break;

                HINTERNET hConnect = WinHttpConnect(hSession, uc.lpszHostName, uc.nPort, 0);
                if (!hConnect) break;

                HINTERNET hRequest = WinHttpOpenRequest(
                    hConnect, L"GET", uc.lpszUrlPath[0] ? uc.lpszUrlPath : L"/",
                    nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);

                bool followRedirect = false;
                std::wstring nextUrl;

                if (hRequest)
                {
                    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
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

                        if (statusCode == 301 || statusCode == 302 || statusCode == 303 || statusCode == 307 || statusCode == 308)
                        {
                            wchar_t locBuf[2048]{};
                            DWORD locSize = sizeof(locBuf);
                            if (WinHttpQueryHeaders(
                                    hRequest,
                                    WINHTTP_QUERY_LOCATION,
                                    WINHTTP_HEADER_NAME_BY_INDEX,
                                    locBuf, &locSize, WINHTTP_NO_HEADER_INDEX) && locBuf[0] != L'\0')
                            {
                                std::wstring loc(locBuf);
                                if (loc.rfind(L"https://", 0) == 0 || loc.rfind(L"HTTPS://", 0) == 0)
                                {
                                    nextUrl = loc;
                                    followRedirect = true;
                                }
                                else if (!loc.empty() && loc[0] == L'/' && (loc.size() < 2 || loc[1] != L'/'))
                                {
                                    std::wstring origin = L"https://" + std::wstring(uc.lpszHostName, uc.dwHostNameLength);
                                    if (uc.nPort != INTERNET_DEFAULT_HTTPS_PORT && uc.nPort != 0)
                                        origin += L":" + std::to_wstring(uc.nPort);
                                    nextUrl = origin + loc;
                                    followRedirect = true;
                                }
                            }
                        }
                        else if (statusCode >= 200 && statusCode < 300)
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

                if (ok || !followRedirect) break;
                currentUrl = std::move(nextUrl);
            }

            WinHttpCloseHandle(hSession);
            return ok;
        }
    }

    bool IconService::IsSafeCachedIconFilename(std::string_view filename)
    {
        if (filename.size() < 10 || filename.size() > 80) return false;
        if (filename.rfind("icon_", 0) != 0) return false;

        size_t dot = filename.rfind('.');
        if (dot == std::string_view::npos) return false;
        std::string_view ext = filename.substr(dot);
        if (ext != ".png" && ext != ".svg") return false;

        std::string_view stem = filename.substr(0, dot);
        for (char c : stem)
        {
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '_' || c == '-';
            if (!ok) return false;
        }
        return true;
    }

    bool IconService::IsSafeSvgContent(const uint8_t* data, size_t size)
    {
        if (!data || size == 0 || size > kMaxSvgBytes) return false;

        // Reject embedded NUL bytes
        for (size_t i = 0; i < size; ++i)
        {
            if (data[i] == 0) return false;
        }

        std::string lower;
        lower.reserve(size);
        for (size_t i = 0; i < size; ++i)
            lower.push_back(static_cast<char>(std::tolower(data[i])));

        // Must start with optional BOM/whitespace/XML declaration and contain <svg
        if (lower.find("<svg") == std::string::npos)
            return false;

        // Block XXE/DTD entity expansion, scripting, foreignObject, and external URI schemes
        static constexpr const char* kForbiddenTokens[] = {
            "<!doctype",
            "<!entity",
            "<script",
            "<foreignobject",
            "<iframe",
            "<object",
            "<embed",
            "javascript:",
            "vbscript:",
            "data:text/html",
            "file://",
            "http://",
            "https://"
        };
        for (const char* tok : kForbiddenTokens)
        {
            // Allow standard XML namespace URLs (xmlns="http://www.w3.org/...") by checking href/src/url() separately
            if (std::strcmp(tok, "http://") == 0 || std::strcmp(tok, "https://") == 0)
                continue;
            if (lower.find(tok) != std::string::npos)
                return false;
        }

        // Block inline event handlers (e.g., onload=, onclick=)
        for (size_t pos = 0; pos + 3 < lower.size(); ++pos)
        {
            if ((std::isspace(static_cast<unsigned char>(lower[pos])) || lower[pos] == '/' || lower[pos] == '<') &&
                lower[pos + 1] == 'o' && lower[pos + 2] == 'n')
            {
                size_t p = pos + 3;
                while (p < lower.size() && lower[p] >= 'a' && lower[p] <= 'z') ++p;
                if (p > pos + 3)
                {
                    while (p < lower.size() && std::isspace(static_cast<unsigned char>(lower[p]))) ++p;
                    if (p < lower.size() && lower[p] == '=')
                        return false;
                }
            }
        }

        // Block external references in href / xlink:href / url(...) (allow only internal #id refs)
        auto hasExternalRef = [&](std::string_view attr) -> bool {
            size_t pos = 0;
            while ((pos = lower.find(attr, pos)) != std::string::npos)
            {
                size_t p = pos + attr.size();
                while (p < lower.size() && (std::isspace(static_cast<unsigned char>(lower[p])) || lower[p] == '=' || lower[p] == '"' || lower[p] == '\'' || lower[p] == '('))
                    ++p;
                if (p < lower.size() && lower[p] != '#')
                    return true;
                pos = p;
            }
            return false;
        };
        if (hasExternalRef("href") || hasExternalRef("src") || hasExternalRef("url("))
            return false;

        return true;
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

        // SVG files are size-checked & sanitized before caching
        if (IsSvgPath(sourcePath))
        {
            std::vector<uint8_t> svgBytes;
            if (!ReadSmallFile(sourcePath, kMaxSvgBytes, svgBytes))
                return std::nullopt;
            if (!IsSafeSvgContent(svgBytes.data(), svgBytes.size()))
                return std::nullopt;

            std::string fname = "icon_" + GenerateUuidV4() + ".svg";
            std::wstring dst = iconsDir + L"\\" + Utf8ToWide(fname);
            if (WriteBytesToFile(dst, svgBytes.data(), svgBytes.size()))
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
        std::string lower = ToLowerAscii(input);

        if (lower.rfind("https://", 0) == 0)
        {
            candidateUrls.push_back(Utf8ToWide(input));
        }
        else if (lower.rfind("http://", 0) == 0)
        {
            // Upgrade plain http:// input to https:// (never fetch remote icons over unencrypted HTTP)
            candidateUrls.push_back(Utf8ToWide("https://" + input.substr(7)));
        }
        else
        {
            // Bare domain entered (e.g. "github.com") -> fetch directly over HTTPS without leaking domain to third parties
            std::string domain = input;
            size_t slash = domain.find('/');
            if (slash != std::string::npos) domain = domain.substr(0, slash);
            if (!IsValidPublicDomain(domain))
                return std::nullopt;
            candidateUrls.push_back(Utf8ToWide("https://" + domain + "/apple-touch-icon.png"));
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

        // If response looks like SVG, require strict SVG safety validation
        if (IsSafeSvgContent(downloaded.data(), downloaded.size()))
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
        // Security: strictly confine icon resolution to safe filenames inside iconsDir.
        // Never allow arbitrary absolute paths, UNC shares (Net-NTLMv2 leak), or traversal ("..").
        if (!IsSafeCachedIconFilename(iconValue))
            return {};

        std::wstring iconsDir = GetIconsDirectory(customBaseDir);
        std::wstring candidate = iconsDir + L"\\" + Utf8ToWide(iconValue);

        wchar_t canonDir[MAX_PATH]{};
        wchar_t canonFile[MAX_PATH]{};
        DWORD dirLen = GetFullPathNameW(iconsDir.c_str(), MAX_PATH, canonDir, nullptr);
        DWORD fileLen = GetFullPathNameW(candidate.c_str(), MAX_PATH, canonFile, nullptr);
        if (dirLen == 0 || dirLen >= MAX_PATH || fileLen == 0 || fileLen >= MAX_PATH)
            return {};

        std::wstring dirPrefix(canonDir, dirLen);
        if (!dirPrefix.empty() && dirPrefix.back() != L'\\')
            dirPrefix.push_back(L'\\');
        std::wstring fullFile(canonFile, fileLen);

        if (fullFile.size() <= dirPrefix.size() ||
            _wcsnicmp(fullFile.c_str(), dirPrefix.c_str(), dirPrefix.size()) != 0)
        {
            return {};
        }
        return fullFile;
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
        std::wstring full = ResolveIconPath(iconValue, customBaseDir);
        if (!full.empty())
            DeleteFileW(full.c_str());
    }
}
