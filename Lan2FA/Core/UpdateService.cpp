#include "UpdateService.h"
#include "AppVersion.h"
#include "OtpModels.h"
#include "SyncService.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <appmodel.h>
#include <shellapi.h>
#include <winhttp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <vector>

namespace Lan2FA::Core
{
    namespace
    {
        std::string ToLowerAscii(std::string_view sv)
        {
            std::string out;
            out.reserve(sv.size());
            for (char c : sv)
                out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
            return out;
        }

        std::string StripLeadingV(std::string_view v)
        {
            while (!v.empty() && std::isspace(static_cast<unsigned char>(v.front()))) v.remove_prefix(1);
            if (!v.empty() && (v.front() == 'v' || v.front() == 'V')) v.remove_prefix(1);
            while (!v.empty() && std::isspace(static_cast<unsigned char>(v.back()))) v.remove_suffix(1);
            return std::string(v);
        }

        struct ParsedVer
        {
            int major = 0;
            int minor = 0;
            int patch = 0;
            bool hasPrerelease = false;
        };

        ParsedVer ParseVersion(std::string_view raw)
        {
            ParsedVer pv;
            std::string s = StripLeadingV(raw);
            size_t dash = s.find('-');
            if (dash != std::string::npos)
            {
                pv.hasPrerelease = true;
                s = s.substr(0, dash);
            }
            size_t plus = s.find('+');
            if (plus != std::string::npos) s = s.substr(0, plus);

            int parts[3] = { 0, 0, 0 };
            size_t idx = 0;
            size_t start = 0;
            while (idx < 3 && start < s.size())
            {
                size_t dot = s.find('.', start);
                std::string tok = (dot == std::string::npos) ? s.substr(start) : s.substr(start, dot - start);
                try { parts[idx] = std::stoi(tok); } catch (...) { parts[idx] = 0; }
                ++idx;
                if (dot == std::string::npos) break;
                start = dot + 1;
            }
            pv.major = parts[0];
            pv.minor = parts[1];
            pv.patch = parts[2];
            return pv;
        }

        struct HttpResult
        {
            bool ok = false;
            int statusCode = 0;
            std::string body;
            std::string error;
        };

        bool EnforceHttpsUrl(std::wstring_view wUrl, URL_COMPONENTSW& uc, wchar_t* hostBuf, size_t hostLen, wchar_t* pathBuf, size_t pathLen)
        {
            std::memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.lpszHostName = hostBuf;
            uc.dwHostNameLength = static_cast<DWORD>(hostLen);
            uc.lpszUrlPath = pathBuf;
            uc.dwUrlPathLength = static_cast<DWORD>(pathLen);
            if (!WinHttpCrackUrl(wUrl.data(), static_cast<DWORD>(wUrl.size()), 0, &uc))
                return false;
            return (uc.nScheme == INTERNET_SCHEME_HTTPS && uc.dwHostNameLength > 0);
        }

        void ConfigureTls(HINTERNET hSession)
        {
            WinHttpSetTimeouts(hSession, 10000, 10000, 15000, 30000);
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
        }

        HttpResult HttpsGetText(std::string_view url, std::string_view acceptHeader)
        {
            HttpResult res;
            std::wstring wUrl = Utf8ToWide(url);
            URL_COMPONENTSW uc{};
            wchar_t hostBuf[256]{};
            wchar_t pathBuf[2048]{};
            if (!EnforceHttpsUrl(wUrl, uc, hostBuf, std::size(hostBuf), pathBuf, std::size(pathBuf)))
            {
                res.error = "无效的 HTTPS 更新地址";
                return res;
            }

            std::wstring ua = L"Lan2FA-Windows/" + Utf8ToWide(UpdateService::GetCurrentVersionString());
            HINTERNET hSession = WinHttpOpen(
                ua.c_str(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                WINHTTP_NO_PROXY_NAME,
                WINHTTP_NO_PROXY_BYPASS,
                0);
            if (!hSession)
            {
                res.error = "无法初始化网络会话";
                return res;
            }
            ConfigureTls(hSession);

            HINTERNET hConnect = WinHttpConnect(hSession, uc.lpszHostName, uc.nPort, 0);
            if (hConnect)
            {
                HINTERNET hRequest = WinHttpOpenRequest(
                    hConnect,
                    L"GET",
                    uc.lpszUrlPath[0] ? uc.lpszUrlPath : L"/",
                    nullptr,
                    WINHTTP_NO_REFERER,
                    WINHTTP_DEFAULT_ACCEPT_TYPES,
                    WINHTTP_FLAG_SECURE);
                if (hRequest)
                {
                    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
                    WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));

                    std::wstring headers;
                    if (!acceptHeader.empty())
                        headers += L"Accept: " + Utf8ToWide(acceptHeader) + L"\r\n";
                    headers += L"X-GitHub-Api-Version: 2022-11-28\r\n";
                    WinHttpAddRequestHeaders(hRequest, headers.c_str(), static_cast<DWORD>(headers.size()), WINHTTP_ADDREQ_FLAG_ADD);

                    if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                        WinHttpReceiveResponse(hRequest, nullptr))
                    {
                        DWORD sc = 0, scSize = sizeof(sc);
                        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &sc, &scSize, WINHTTP_NO_HEADER_INDEX);
                        res.statusCode = static_cast<int>(sc);
                        res.ok = true;

                        DWORD avail = 0;
                        constexpr size_t kMaxBytes = 4u * 1024u * 1024u;
                        while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0)
                        {
                            if (res.body.size() + avail > kMaxBytes) break;
                            size_t oldSz = res.body.size();
                            res.body.resize(oldSz + avail);
                            DWORD read = 0;
                            if (!WinHttpReadData(hRequest, res.body.data() + oldSz, avail, &read) || read == 0)
                            {
                                res.body.resize(oldSz);
                                break;
                            }
                            res.body.resize(oldSz + read);
                        }
                    }
                    else
                    {
                        DWORD err = GetLastError();
                        res.error = (err == ERROR_WINHTTP_TIMEOUT)
                            ? "连接更新服务器超时"
                            : ("无法连接更新服务器（错误码 " + std::to_string(err) + "）");
                    }
                    WinHttpCloseHandle(hRequest);
                }
                WinHttpCloseHandle(hConnect);
            }
            else
            {
                res.error = "无法连接到更新服务器";
            }

            WinHttpCloseHandle(hSession);
            return res;
        }

        // Minimal JSON string/int extractor for GitHub Release API response
        int HexNibble(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        bool ParseJsonStringAt(std::string_view src, size_t& pos, std::string& out)
        {
            out.clear();
            if (pos >= src.size() || src[pos] != '"') return false;
            ++pos;
            while (pos < src.size())
            {
                char c = src[pos++];
                if (c == '"') return true;
                if (c == '\\' && pos < src.size())
                {
                    char e = src[pos++];
                    switch (e)
                    {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u':
                        if (pos + 4 <= src.size())
                        {
                            uint32_t cp = 0;
                            bool ok = true;
                            for (int i = 0; i < 4; ++i)
                            {
                                int h = HexNibble(src[pos + i]);
                                if (h < 0) { ok = false; break; }
                                cp = (cp << 4) | static_cast<uint32_t>(h);
                            }
                            pos += 4;
                            if (ok)
                            {
                                if (cp <= 0x7Fu) out.push_back(static_cast<char>(cp));
                                else if (cp <= 0x7FFu)
                                {
                                    out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                                    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                                }
                                else
                                {
                                    out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                                    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                                    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                                }
                            }
                        }
                        break;
                    default: out.push_back(e); break;
                    }
                }
                else
                {
                    out.push_back(c);
                }
            }
            return false;
        }

        std::string FindTopLevelOrFirstJsonString(std::string_view src, std::string_view key, size_t startPos = 0)
        {
            std::string needle = "\"" + std::string(key) + "\"";
            size_t pos = startPos;
            while (pos < src.size())
            {
                size_t hit = src.find(needle, pos);
                if (hit == std::string_view::npos) return {};
                size_t p = hit + needle.size();
                while (p < src.size() && std::isspace(static_cast<unsigned char>(src[p]))) ++p;
                if (p < src.size() && src[p] == ':')
                {
                    ++p;
                    while (p < src.size() && std::isspace(static_cast<unsigned char>(src[p]))) ++p;
                    if (p < src.size() && src[p] == '"')
                    {
                        std::string val;
                        if (ParseJsonStringAt(src, p, val)) return val;
                    }
                }
                pos = hit + 1;
            }
            return {};
        }

        int64_t FindJsonInt(std::string_view src, std::string_view key, size_t startPos = 0)
        {
            std::string needle = "\"" + std::string(key) + "\"";
            size_t pos = startPos;
            while (pos < src.size())
            {
                size_t hit = src.find(needle, pos);
                if (hit == std::string_view::npos) return 0;
                size_t p = hit + needle.size();
                while (p < src.size() && std::isspace(static_cast<unsigned char>(src[p]))) ++p;
                if (p < src.size() && src[p] == ':')
                {
                    ++p;
                    while (p < src.size() && std::isspace(static_cast<unsigned char>(src[p]))) ++p;
                    size_t numStart = p;
                    if (p < src.size() && src[p] == '-') ++p;
                    while (p < src.size() && std::isdigit(static_cast<unsigned char>(src[p]))) ++p;
                    if (p > numStart)
                    {
                        try { return std::stoll(std::string(src.substr(numStart, p - numStart))); }
                        catch (...) { return 0; }
                    }
                }
                pos = hit + 1;
            }
            return 0;
        }

        void ParseGitHubAssets(std::string_view json, UpdateReleaseInfo& info)
        {
            size_t assetsKey = json.find("\"assets\"");
            if (assetsKey == std::string_view::npos) return;
            size_t arrStart = json.find('[', assetsKey);
            if (arrStart == std::string_view::npos) return;

            // Scan asset objects by locating each "browser_download_url"
            size_t pos = arrStart;
            while (pos < json.size())
            {
                size_t urlKey = json.find("\"browser_download_url\"", pos);
                if (urlKey == std::string_view::npos) break;

                // Find enclosing asset object start ('{' before urlKey)
                size_t objStart = json.rfind("\"name\"", urlKey);
                if (objStart == std::string_view::npos || objStart < arrStart)
                {
                    pos = urlKey + 22;
                    continue;
                }

                std::string assetName = FindTopLevelOrFirstJsonString(json, "name", objStart);
                std::string dlUrl = FindTopLevelOrFirstJsonString(json, "browser_download_url", urlKey);
                int64_t sz = FindJsonInt(json, "size", objStart);

                std::string lowerName = ToLowerAscii(assetName);
                if (lowerName == "sha256sums.txt" && !dlUrl.empty())
                {
                    info.checksumsDownloadUrl = dlUrl;
                }
                else if (lowerName.size() >= 4 &&
                         lowerName.substr(lowerName.size() - 4) == ".exe" &&
                         lowerName.find("setup") != std::string::npos &&
                         !dlUrl.empty())
                {
                    // Prefer x64 installer
                    if (info.installerDownloadUrl.empty() || lowerName.find("x64") != std::string::npos)
                    {
                        info.installerAssetName = assetName;
                        info.installerDownloadUrl = dlUrl;
                        info.installerSizeBytes = sz;
                    }
                }

                pos = urlKey + 22;
            }
        }

        std::string LookupExpectedSha256(std::string_view sumsText, std::string_view fileName)
        {
            std::string target = ToLowerAscii(fileName);
            std::istringstream iss{ std::string(sumsText) };
            std::string line;
            while (std::getline(iss, line))
            {
                while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' '))
                    line.pop_back();
                if (line.size() < 66) continue;
                std::string hash = ToLowerAscii(line.substr(0, 64));
                bool hexOk = true;
                for (char c : hash)
                {
                    if (!std::isxdigit(static_cast<unsigned char>(c))) { hexOk = false; break; }
                }
                if (!hexOk) continue;
                size_t p = 64;
                while (p < line.size() && (line[p] == ' ' || line[p] == '\t' || line[p] == '*')) ++p;
                if (ToLowerAscii(line.substr(p)) == target)
                    return hash;
            }
            return {};
        }
    }

    bool UpdateService::IsPackagedStoreApp()
    {
        UINT32 len = 0;
        LONG rc = GetCurrentPackageFullName(&len, nullptr);
        return (rc == ERROR_INSUFFICIENT_BUFFER || rc == ERROR_SUCCESS);
    }

    UpdateChannel UpdateService::GetUpdateChannel()
    {
        return IsPackagedStoreApp() ? UpdateChannel::MicrosoftStore : UpdateChannel::Installer;
    }

    std::string UpdateService::GetCurrentVersionString()
    {
        if (IsPackagedStoreApp())
        {
            UINT32 bufLen = 0;
            LONG rc = GetCurrentPackageId(&bufLen, nullptr);
            if (rc == ERROR_INSUFFICIENT_BUFFER && bufLen > 0)
            {
                std::vector<BYTE> buf(bufLen);
                if (GetCurrentPackageId(&bufLen, buf.data()) == ERROR_SUCCESS)
                {
                    const auto* pkgId = reinterpret_cast<const PACKAGE_ID*>(buf.data());
                    char ver[48]{};
                    std::snprintf(ver, sizeof(ver), "%u.%u.%u",
                        pkgId->version.Major, pkgId->version.Minor, pkgId->version.Build);
                    return std::string(ver);
                }
            }
        }
        return std::string(AppVersion::kVersion);
    }

    int UpdateService::CompareSemVer(std::string_view a, std::string_view b)
    {
        ParsedVer pa = ParseVersion(a);
        ParsedVer pb = ParseVersion(b);
        if (pa.major != pb.major) return pa.major > pb.major ? 1 : -1;
        if (pa.minor != pb.minor) return pa.minor > pb.minor ? 1 : -1;
        if (pa.patch != pb.patch) return pa.patch > pb.patch ? 1 : -1;
        // Stable release > pre-release with same major.minor.patch
        if (pa.hasPrerelease != pb.hasPrerelease) return pa.hasPrerelease ? -1 : 1;
        return 0;
    }

    UpdateReleaseInfo UpdateService::CheckGitHubRelease()
    {
        UpdateReleaseInfo info;
        info.channel = GetUpdateChannel();
        info.currentVersion = GetCurrentVersionString();

        auto resp = HttpsGetText(AppVersion::kGitHubLatestReleaseApi, "application/vnd.github+json");
        if (!resp.ok)
        {
            info.status = UpdateCheckStatus::NetworkError;
            info.errorMessage = resp.error;
            return info;
        }

        if (resp.statusCode == 404)
        {
            info.status = UpdateCheckStatus::UpToDate;
            info.latestVersion = info.currentVersion;
            return info;
        }

        if (resp.statusCode < 200 || resp.statusCode >= 300)
        {
            info.status = UpdateCheckStatus::ServerError;
            info.errorMessage = (resp.statusCode == 403)
                ? "GitHub API 访问频率受限，请稍后再试"
                : ("检查更新失败 (HTTP " + std::to_string(resp.statusCode) + ")");
            return info;
        }

        info.releaseTag = FindTopLevelOrFirstJsonString(resp.body, "tag_name");
        info.latestVersion = StripLeadingV(info.releaseTag);
        info.releasePageUrl = FindTopLevelOrFirstJsonString(resp.body, "html_url");
        info.releaseNotes = FindTopLevelOrFirstJsonString(resp.body, "body");
        ParseGitHubAssets(resp.body, info);

        if (info.latestVersion.empty())
        {
            info.status = UpdateCheckStatus::ServerError;
            info.errorMessage = "未解析到有效版本号";
            return info;
        }

        if (CompareSemVer(info.latestVersion, info.currentVersion) > 0)
            info.status = UpdateCheckStatus::UpdateAvailable;
        else
            info.status = UpdateCheckStatus::UpToDate;

        return info;
    }

    UpdateDownloadResult UpdateService::DownloadInstaller(
        const UpdateReleaseInfo& info,
        const std::function<void(int64_t downloaded, int64_t total)>& onProgress)
    {
        UpdateDownloadResult res;
        if (info.installerDownloadUrl.empty())
        {
            res.errorMessage = "当前版本未附带安装包文件";
            return res;
        }

        std::wstring wUrl = Utf8ToWide(info.installerDownloadUrl);
        URL_COMPONENTSW uc{};
        wchar_t hostBuf[256]{};
        wchar_t pathBuf[2048]{};
        if (!EnforceHttpsUrl(wUrl, uc, hostBuf, std::size(hostBuf), pathBuf, std::size(pathBuf)))
        {
            res.errorMessage = "仅允许通过 HTTPS 下载更新安装包";
            return res;
        }

        // Prepare safe temp directory: %TEMP%\Lan2FA_Update\<safeFileName>
        wchar_t tmpDirBuf[MAX_PATH]{};
        if (!GetTempPathW(MAX_PATH, tmpDirBuf))
        {
            res.errorMessage = "无法获取临时目录";
            return res;
        }
        std::wstring updateDir = std::wstring(tmpDirBuf) + L"Lan2FA_Update";
        CreateDirectoryW(updateDir.c_str(), nullptr);

        std::string safeName = info.installerAssetName.empty() ? "Lan2FA-Setup-x64.exe" : info.installerAssetName;
        for (char& c : safeName)
        {
            if (c == '\\' || c == '/' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
                c = '_';
        }
        std::wstring destPath = updateDir + L"\\" + Utf8ToWide(safeName);
        std::wstring partPath = destPath + L".part";

        std::wstring ua = L"Lan2FA-Windows/" + Utf8ToWide(GetCurrentVersionString());
        HINTERNET hSession = WinHttpOpen(ua.c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession)
        {
            res.errorMessage = "无法初始化下载会话";
            return res;
        }
        ConfigureTls(hSession);
        WinHttpSetTimeouts(hSession, 10000, 15000, 20000, 60000);

        bool downloadedOk = false;
        std::vector<uint8_t> allBytes;

        HINTERNET hConnect = WinHttpConnect(hSession, uc.lpszHostName, uc.nPort, 0);
        if (hConnect)
        {
            HINTERNET hRequest = WinHttpOpenRequest(
                hConnect, L"GET", uc.lpszUrlPath[0] ? uc.lpszUrlPath : L"/",
                nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
            if (hRequest)
            {
                DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
                WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));

                if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                    WinHttpReceiveResponse(hRequest, nullptr))
                {
                    DWORD sc = 0, scSize = sizeof(sc);
                    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &sc, &scSize, WINHTTP_NO_HEADER_INDEX);

                    int64_t totalBytes = info.installerSizeBytes;
                    wchar_t clBuf[32]{};
                    DWORD clSize = sizeof(clBuf);
                    if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_CONTENT_LENGTH,
                        WINHTTP_HEADER_NAME_BY_INDEX, clBuf, &clSize, WINHTTP_NO_HEADER_INDEX))
                    {
                        try { totalBytes = std::stoll(clBuf); } catch (...) {}
                    }

                    if (sc >= 200 && sc < 300)
                    {
                        HANDLE hFile = CreateFileW(partPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                        if (hFile != INVALID_HANDLE_VALUE)
                        {
                            std::vector<uint8_t> chunk(64 * 1024);
                            int64_t writtenTotal = 0;
                            constexpr int64_t kMaxInstallerBytes = 200LL * 1024 * 1024;
                            bool ioOk = true;
                            DWORD avail = 0;
                            while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0)
                            {
                                DWORD toRead = static_cast<DWORD>(std::min<size_t>(avail, chunk.size()));
                                DWORD read = 0;
                                if (!WinHttpReadData(hRequest, chunk.data(), toRead, &read) || read == 0)
                                    break;
                                if (writtenTotal + read > kMaxInstallerBytes)
                                {
                                    ioOk = false;
                                    res.errorMessage = "安装包体积超出安全限制";
                                    break;
                                }
                                DWORD w = 0;
                                if (!WriteFile(hFile, chunk.data(), read, &w, nullptr) || w != read)
                                {
                                    ioOk = false;
                                    res.errorMessage = "写入临时安装包失败";
                                    break;
                                }
                                allBytes.insert(allBytes.end(), chunk.begin(), chunk.begin() + read);
                                writtenTotal += read;
                                if (onProgress) onProgress(writtenTotal, totalBytes);
                            }
                            FlushFileBuffers(hFile);
                            CloseHandle(hFile);

                            // Basic PE header sanity check ("MZ")
                            if (ioOk && allBytes.size() > 1024 && allBytes[0] == 'M' && allBytes[1] == 'Z')
                            {
                                downloadedOk = true;
                            }
                            else if (ioOk)
                            {
                                res.errorMessage = "下载的安装包文件无效";
                            }
                        }
                        else
                        {
                            res.errorMessage = "无法创建临时安装包文件";
                        }
                    }
                    else
                    {
                        res.errorMessage = "下载安装包失败 (HTTP " + std::to_string(sc) + ")";
                    }
                }
                else
                {
                    res.errorMessage = "下载安装包网络连接失败";
                }
                WinHttpCloseHandle(hRequest);
            }
            WinHttpCloseHandle(hConnect);
        }
        WinHttpCloseHandle(hSession);

        if (!downloadedOk)
        {
            DeleteFileW(partPath.c_str());
            return res;
        }

        // Verify SHA-256 against SHA256SUMS.txt if published with this release
        if (!info.checksumsDownloadUrl.empty() && !info.installerAssetName.empty())
        {
            auto sumsResp = HttpsGetText(info.checksumsDownloadUrl, "text/plain");
            if (sumsResp.ok && sumsResp.statusCode >= 200 && sumsResp.statusCode < 300)
            {
                std::string expectedSha = LookupExpectedSha256(sumsResp.body, info.installerAssetName);
                if (!expectedSha.empty())
                {
                    std::string actualSha = SyncService::ComputeSha256Hex(allBytes.data(), allBytes.size());
                    if (actualSha != expectedSha)
                    {
                        DeleteFileW(partPath.c_str());
                        res.errorMessage = "安装包 SHA-256 完整性校验失败，已自动删除";
                        return res;
                    }
                    res.checksumVerified = true;
                }
            }
        }

        if (!MoveFileExW(partPath.c_str(), destPath.c_str(), MOVEFILE_REPLACE_EXISTING))
        {
            DeleteFileW(partPath.c_str());
            res.errorMessage = "无法保存安装包文件";
            return res;
        }

        res.ok = true;
        res.localFilePath = destPath;
        return res;
    }

    bool UpdateService::LaunchInstaller(const std::wstring& installerPath)
    {
        if (installerPath.empty() || GetFileAttributesW(installerPath.c_str()) == INVALID_FILE_ATTRIBUTES)
            return false;
        HINSTANCE h = ShellExecuteW(
            nullptr,
            L"open",
            installerPath.c_str(),
            L"/CLOSEAPPLICATIONS /RESTARTAPPLICATIONS",
            nullptr,
            SW_SHOWNORMAL);
        return reinterpret_cast<intptr_t>(h) > 32;
    }

    void UpdateService::OpenMicrosoftStorePage()
    {
        HINSTANCE h = ShellExecuteW(nullptr, L"open", AppVersion::kStoreProtocolUri.data(), nullptr, nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<intptr_t>(h) <= 32)
        {
            ShellExecuteW(nullptr, L"open", AppVersion::kStoreWebUrl.data(), nullptr, nullptr, SW_SHOWNORMAL);
        }
    }

    void UpdateService::OpenExternalUrl(std::wstring_view url)
    {
        if (url.empty()) return;
        std::wstring s(url);
        ShellExecuteW(nullptr, L"open", s.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
}
