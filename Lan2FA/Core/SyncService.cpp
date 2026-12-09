#include "SyncService.h"
#include "JsonMini.h"
#include "OtpUriParser.h"
#include "SecurityService.h"
#include "SyncConfig.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <shellapi.h>
#include <winhttp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace Lan2FA::Core
{
    namespace
    {
        struct HttpResponse
        {
            bool transportOk = false;
            int statusCode = 0;
            std::string body;
            std::string error;
        };

        std::string TrimStr(std::string_view sv)
        {
            size_t a = 0;
            while (a < sv.size() && std::isspace(static_cast<unsigned char>(sv[a]))) ++a;
            size_t b = sv.size();
            while (b > a && std::isspace(static_cast<unsigned char>(sv[b - 1]))) --b;
            return std::string(sv.substr(a, b - a));
        }

        std::string ToLowerStr(std::string_view sv)
        {
            std::string out;
            out.reserve(sv.size());
            for (char c : sv) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
            return out;
        }

        std::string BytesToHexLower(const uint8_t* data, size_t len)
        {
            static constexpr char kHex[] = "0123456789abcdef";
            std::string out;
            out.reserve(len * 2);
            for (size_t i = 0; i < len; ++i)
            {
                out.push_back(kHex[(data[i] >> 4) & 0x0Fu]);
                out.push_back(kHex[data[i] & 0x0Fu]);
            }
            return out;
        }

        std::string Base64UrlEncode(const uint8_t* data, size_t len)
        {
            std::string b64 = OtpUriParser::Base64Encode(data, len);
            std::string out;
            out.reserve(b64.size());
            for (char c : b64)
            {
                if (c == '+') out.push_back('-');
                else if (c == '/') out.push_back('_');
                else if (c != '=') out.push_back(c);
            }
            return out;
        }

        void WipeString(std::string& s)
        {
            if (!s.empty())
            {
                SecureZeroMemory(s.data(), s.size());
                s.clear();
            }
        }

        void WipeWString(std::wstring& s)
        {
            if (!s.empty())
            {
                SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
                s.clear();
            }
        }

        bool IsSafeHeaderValue(std::string_view sv)
        {
            for (unsigned char c : sv)
            {
                if (c < 0x20u || c == 0x7Fu)
                    return false;
            }
            return true;
        }

        std::string EscapeJson(std::string_view s)
        {
            return JsonMini::EscapeString(s);
        }

        // Standards-compliant recursive-descent JSON reader (replaces naive substring search)
        struct ApiJsonReader
        {
            std::optional<JsonMini::Value> root;

            explicit ApiJsonReader(std::string_view src)
                : root(JsonMini::Parse(src))
            {
            }

            std::string GetString(std::string_view key, const std::string& def = {}) const
            {
                if (!root || !root->IsObject()) return def;
                return root->GetString(std::string(key), def);
            }

            int64_t GetInt(std::string_view key, int64_t def = 0) const
            {
                if (!root || !root->IsObject()) return def;
                return root->GetInt(std::string(key), def);
            }

            bool GetBool(std::string_view key, bool def = false) const
            {
                if (!root || !root->IsObject()) return def;
                return root->GetBool(std::string(key), def);
            }
        };

        bool IsLocalhostHost(std::wstring_view host)
        {
            std::wstring lower(host);
            std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
            return lower == L"localhost" || lower == L"127.0.0.1" || lower == L"::1" || lower == L"[::1]";
        }

        HttpResponse SendHttpJson(
            std::string_view method,
            std::string_view fullUrl,
            std::string_view jsonBody,
            std::string_view authHeaderName,
            std::string_view authHeaderValue,
            std::string_view deviceId)
        {
            HttpResponse res;
            std::wstring wUrl = Utf8ToWide(fullUrl);
            URL_COMPONENTSW uc{};
            uc.dwStructSize = sizeof(uc);
            wchar_t hostBuf[256]{};
            wchar_t pathBuf[2048]{};
            uc.lpszHostName = hostBuf;
            uc.dwHostNameLength = static_cast<DWORD>(std::size(hostBuf));
            uc.lpszUrlPath = pathBuf;
            uc.dwUrlPathLength = static_cast<DWORD>(std::size(pathBuf));

            if (!WinHttpCrackUrl(wUrl.c_str(), static_cast<DWORD>(wUrl.size()), 0, &uc))
            {
                res.error = "无效的服务器地址";
                return res;
            }

            bool isHttps = (uc.nScheme == INTERNET_SCHEME_HTTPS);
            if (!isHttps && !(uc.nScheme == INTERNET_SCHEME_HTTP && IsLocalhostHost(uc.lpszHostName)))
            {
                res.error = "出于安全要求，远程云同步必须使用 HTTPS";
                return res;
            }

            HINTERNET hSession = WinHttpOpen(
                L"Lan2FA-Windows/1.0",
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                WINHTTP_NO_PROXY_NAME,
                WINHTTP_NO_PROXY_BYPASS,
                0);
            if (!hSession)
            {
                res.error = "无法初始化网络会话";
                return res;
            }

            WinHttpSetTimeouts(hSession, 8000, 8000, 10000, 15000);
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

            if (!IsSafeHeaderValue(authHeaderName) ||
                !IsSafeHeaderValue(authHeaderValue) ||
                !IsSafeHeaderValue(deviceId))
            {
                res.error = "请求头包含非法控制字符，已拒绝发送";
                return res;
            }

            HINTERNET hConnect = WinHttpConnect(hSession, uc.lpszHostName, uc.nPort, 0);
            if (hConnect)
            {
                DWORD flags = isHttps ? WINHTTP_FLAG_SECURE : 0;
                std::wstring wMethod = Utf8ToWide(method);
                HINTERNET hRequest = WinHttpOpenRequest(
                    hConnect,
                    wMethod.c_str(),
                    uc.lpszUrlPath[0] ? uc.lpszUrlPath : L"/",
                    nullptr,
                    WINHTTP_NO_REFERER,
                    WINHTTP_DEFAULT_ACCEPT_TYPES,
                    flags);
                if (hRequest)
                {
                    // Security: NEVER follow HTTP redirects automatically on authenticated sync API calls
                    // (prevents cross-origin Authorization/X-API-Key leakage and localhost HTTP->remote HTTP bypass)
                    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
                    WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));

                    std::wstring headers = L"Accept: application/json\r\n";
                    if (!jsonBody.empty())
                        headers += L"Content-Type: application/json; charset=utf-8\r\n";
                    if (!authHeaderName.empty() && !authHeaderValue.empty())
                        headers += Utf8ToWide(authHeaderName) + L": " + Utf8ToWide(authHeaderValue) + L"\r\n";
                    if (!deviceId.empty())
                        headers += L"X-Device-Id: " + Utf8ToWide(deviceId) + L"\r\n";

                    WinHttpAddRequestHeaders(hRequest, headers.c_str(), static_cast<DWORD>(headers.size()), WINHTTP_ADDREQ_FLAG_ADD);
                    WipeWString(headers);

                    BOOL sent = WinHttpSendRequest(
                        hRequest,
                        WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                        jsonBody.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(jsonBody.data()),
                        static_cast<DWORD>(jsonBody.size()),
                        static_cast<DWORD>(jsonBody.size()),
                        0);

                    if (sent && WinHttpReceiveResponse(hRequest, nullptr))
                    {
                        DWORD sc = 0;
                        DWORD scSize = sizeof(sc);
                        WinHttpQueryHeaders(
                            hRequest,
                            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX,
                            &sc, &scSize, WINHTTP_NO_HEADER_INDEX);
                        res.statusCode = static_cast<int>(sc);
                        res.transportOk = true;

                        DWORD avail = 0;
                        constexpr size_t kMaxRespBytes = 16u * 1024u * 1024u;
                        while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0)
                        {
                            if (res.body.size() + avail > kMaxRespBytes) break;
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
                        if (err == ERROR_WINHTTP_SECURE_FAILURE)
                            res.error = "TLS/SSL 证书校验失败，已阻止不安全连接";
                        else if (err == ERROR_WINHTTP_TIMEOUT)
                            res.error = "连接云同步服务器超时";
                        else
                            res.error = "无法连接到云同步服务器（错误码 " + std::to_string(err) + "）";
                    }
                    WinHttpCloseHandle(hRequest);
                }
                WinHttpCloseHandle(hConnect);
            }
            else
            {
                res.error = "无法连接到指定主机";
            }

            WinHttpCloseHandle(hSession);
            return res;
        }

        bool TryRefreshOAuthToken(
            std::string_view serverBaseUrl,
            std::string_view clientId,
            std::string_view deviceId,
            SyncCredentials& inOutCred)
        {
            if (inOutCred.refreshToken.empty()) return false;
            std::string url = std::string(serverBaseUrl) + std::string(SyncConfig::kOAuthTokenPath);
            std::ostringstream body;
            body << "{"
                 << "\"grant_type\":\"refresh_token\","
                 << "\"refresh_token\":" << EscapeJson(inOutCred.refreshToken) << ","
                 << "\"client_id\":" << EscapeJson(clientId) << ","
                 << "\"device_id\":" << EscapeJson(deviceId)
                 << "}";

            std::string bodyStr = body.str();
            auto resp = SendHttpJson("POST", url, bodyStr, {}, {}, deviceId);
            WipeString(bodyStr);
            if (!resp.transportOk || resp.statusCode < 200 || resp.statusCode >= 300)
            {
                WipeString(resp.body);
                return false;
            }

            ApiJsonReader jr{ resp.body };
            WipeString(resp.body);
            std::string newAccess = jr.GetString("access_token");
            if (newAccess.empty()) return false;

            WipeString(inOutCred.accessToken);
            inOutCred.accessToken = std::move(newAccess);
            std::string newRefresh = jr.GetString("refresh_token");
            if (!newRefresh.empty())
            {
                WipeString(inOutCred.refreshToken);
                inOutCred.refreshToken = std::move(newRefresh);
            }
            int64_t expiresIn = jr.GetInt("expires_in", 3600);
            inOutCred.tokenExpiresAt = GetCurrentUnixTimeSeconds() + std::max<int64_t>(60, expiresIn);
            return true;
        }

        HttpResponse SendAuthorizedJson(
            std::string_view method,
            std::string_view fullUrl,
            std::string_view jsonBody,
            std::string_view serverBaseUrl,
            SyncAuthMode authMode,
            SyncCredentials& inOutCred,
            std::string_view clientId,
            std::string_view deviceId,
            bool& outCredUpdated)
        {
            auto makeAuth = [&]() -> std::pair<std::string, std::string> {
                if (authMode == SyncAuthMode::ApiKey)
                    return { "X-API-Key", inOutCred.apiKey };
                return { "Authorization", "Bearer " + inOutCred.accessToken };
            };

            if (authMode == SyncAuthMode::WebOAuth &&
                inOutCred.tokenExpiresAt > 0 &&
                GetCurrentUnixTimeSeconds() + 30 >= inOutCred.tokenExpiresAt &&
                !inOutCred.refreshToken.empty())
            {
                if (TryRefreshOAuthToken(serverBaseUrl, clientId, deviceId, inOutCred))
                    outCredUpdated = true;
            }

            auto [hName, hVal] = makeAuth();
            auto resp = SendHttpJson(method, fullUrl, jsonBody, hName, hVal, deviceId);
            WipeString(hVal);

            if (resp.transportOk && resp.statusCode == 401 &&
                authMode == SyncAuthMode::WebOAuth && !inOutCred.refreshToken.empty())
            {
                if (TryRefreshOAuthToken(serverBaseUrl, clientId, deviceId, inOutCred))
                {
                    outCredUpdated = true;
                    WipeString(resp.body);
                    auto [hName2, hVal2] = makeAuth();
                    resp = SendHttpJson(method, fullUrl, jsonBody, hName2, hVal2, deviceId);
                    WipeString(hVal2);
                }
            }
            return resp;
        }

        void SendLoopbackHtml(SOCKET clientSock, bool success, const std::string& title, const std::string& desc)
        {
            std::string accent = success ? "#0078D4" : "#D13438";
            std::string icon = success ? "&#10003;" : "!";
            std::string html =
                "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
                "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                "<title>Lan2FA</title>"
                "<style>"
                "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
                "font-family:'Segoe UI Variable','Segoe UI','Microsoft YaHei UI',sans-serif;"
                "background:#F3F3F3;color:#1C1C1C;}"
                "@media(prefers-color-scheme:dark){body{background:#202020;color:#F3F3F3;}"
                ".card{background:#2B2B2B!important;border-color:#3A3A3A!important;}.sub{color:#B5B5B5!important;}}"
                ".card{background:#FFFFFF;border:1px solid #E5E5E5;border-radius:12px;padding:32px 36px;"
                "max-width:380px;text-align:center;box-shadow:0 8px 24px rgba(0,0,0,.08);}"
                ".badge{width:52px;height:52px;border-radius:14px;background:" + accent + ";color:#fff;"
                "display:flex;align-items:center;justify-content:center;font-size:24px;font-weight:700;margin:0 auto 16px;}"
                "h2{margin:0 0 8px;font-size:20px;font-weight:600;}"
                ".sub{margin:0;font-size:13px;color:#5E5E5E;line-height:1.5;}"
                "</style></head><body><div class=\"card\">"
                "<div class=\"badge\">" + icon + "</div>"
                "<h2>" + title + "</h2><p class=\"sub\">" + desc + "</p>"
                "</div></body></html>";

            std::ostringstream resp;
            resp << "HTTP/1.1 200 OK\r\n"
                 << "Content-Type: text/html; charset=utf-8\r\n"
                 << "Content-Length: " << html.size() << "\r\n"
                 << "Cache-Control: no-store\r\n"
                 << "Connection: close\r\n\r\n"
                 << html;
            std::string raw = resp.str();
            send(clientSock, raw.data(), static_cast<int>(raw.size()), 0);
        }

        bool ConstantTimeEqual(std::string_view a, std::string_view b)
        {
            if (a.size() != b.size()) return false;
            volatile uint8_t diff = 0;
            for (size_t i = 0; i < a.size(); ++i)
                diff = static_cast<uint8_t>(diff | (static_cast<uint8_t>(a[i]) ^ static_cast<uint8_t>(b[i])));
            return diff == 0;
        }

        void ClearRevokedAuthTokens(SyncAuthMode authMode, SyncCredentials& cred, bool& outCredUpdated)
        {
            if (!cred.accessToken.empty())
            {
                WipeString(cred.accessToken);
                outCredUpdated = true;
            }
            if (!cred.refreshToken.empty())
            {
                WipeString(cred.refreshToken);
                outCredUpdated = true;
            }
            if (cred.tokenExpiresAt != 0)
            {
                cred.tokenExpiresAt = 0;
                outCredUpdated = true;
            }
            if (!cred.vaultKey.empty())
            {
                WipeString(cred.vaultKey);
                outCredUpdated = true;
            }
            if (authMode == SyncAuthMode::ApiKey && !cred.apiKey.empty())
            {
                WipeString(cred.apiKey);
                outCredUpdated = true;
            }
        }
    }

    SyncAccountInfo::~SyncAccountInfo()
    {
        WipeString(vaultKey);
    }

    SyncVaultOptions::~SyncVaultOptions()
    {
        WipeString(overrideDecryptSecret);
        WipeString(overrideEncryptSecret);
    }

    bool SyncService::NormalizeAndValidateServerUrl(std::string_view rawUrl, std::string& outNormalized, std::string& outError)
    {
        outNormalized.clear();
        outError.clear();
        std::string trimmed = TrimStr(rawUrl);
        if (trimmed.empty())
        {
            outError = "请输入自部署服务器地址";
            return false;
        }

        // Reject whitespace, control characters, query strings, fragments, and userinfo
        for (unsigned char c : trimmed)
        {
            if (c <= 0x20u || c == 0x7Fu || c == '?' || c == '#' || c == '@' || c == '"' || c == '\'' || c == '<' || c == '>')
            {
                outError = "服务器 URL 包含不允许的字符或查询参数";
                return false;
            }
        }

        // Default to https:// if user omitted scheme
        std::string lower = ToLowerStr(trimmed);
        if (lower.rfind("https://", 0) != 0 && lower.rfind("http://", 0) != 0)
            trimmed = "https://" + trimmed;

        while (!trimmed.empty() && trimmed.back() == '/')
            trimmed.pop_back();

        std::wstring wUrl = Utf8ToWide(trimmed);
        URL_COMPONENTSW uc{};
        uc.dwStructSize = sizeof(uc);
        wchar_t hostBuf[256]{};
        wchar_t pathBuf[1024]{};
        wchar_t userBuf[64]{};
        wchar_t passBuf[64]{};
        wchar_t extraBuf[64]{};
        uc.lpszHostName = hostBuf;
        uc.dwHostNameLength = static_cast<DWORD>(std::size(hostBuf));
        uc.lpszUrlPath = pathBuf;
        uc.dwUrlPathLength = static_cast<DWORD>(std::size(pathBuf));
        uc.lpszUserName = userBuf;
        uc.dwUserNameLength = static_cast<DWORD>(std::size(userBuf));
        uc.lpszPassword = passBuf;
        uc.dwPasswordLength = static_cast<DWORD>(std::size(passBuf));
        uc.lpszExtraInfo = extraBuf;
        uc.dwExtraInfoLength = static_cast<DWORD>(std::size(extraBuf));

        if (!WinHttpCrackUrl(wUrl.c_str(), static_cast<DWORD>(wUrl.size()), 0, &uc) || uc.dwHostNameLength == 0)
        {
            outError = "服务器 URL 格式无效";
            return false;
        }

        if (uc.dwUserNameLength > 0 || uc.dwPasswordLength > 0 || uc.dwExtraInfoLength > 0)
        {
            outError = "服务器 URL 不允许包含凭据或查询参数";
            return false;
        }

        bool isHttps = (uc.nScheme == INTERNET_SCHEME_HTTPS);
        bool isLocalHttp = (uc.nScheme == INTERNET_SCHEME_HTTP && IsLocalhostHost(uc.lpszHostName));
        if (!isHttps && !isLocalHttp)
        {
            outError = "远程同步服务器必须使用 HTTPS 加密传输";
            return false;
        }

        // Canonical reconstruction from parsed URL components
        std::string host = WideToUtf8(std::wstring_view(uc.lpszHostName, uc.dwHostNameLength));
        std::string path = WideToUtf8(std::wstring_view(uc.lpszUrlPath, uc.dwUrlPathLength));
        while (!path.empty() && path.back() == '/')
            path.pop_back();

        std::string canonical = isHttps ? "https://" : "http://";
        canonical += host;
        bool defaultPort = (isHttps && uc.nPort == INTERNET_DEFAULT_HTTPS_PORT) ||
                           (!isHttps && uc.nPort == INTERNET_DEFAULT_HTTP_PORT);
        if (!defaultPort && uc.nPort != 0)
            canonical += ":" + std::to_string(uc.nPort);
        canonical += path;

        outNormalized = std::move(canonical);
        return true;
    }

    bool SyncService::ResolveServerBaseUrl(const AppSettings& settings, std::string& outBaseUrl, std::string& outError)
    {
        if (settings.syncProviderMode == static_cast<int>(SyncProviderMode::Official))
        {
            if (!SyncConfig::IsOfficialServiceConfigured())
            {
                outError = "官方云服务接口已预留，部署网站并配置地址后即可启用；当前可先选择「自部署服务」连接。";
                return false;
            }
            return NormalizeAndValidateServerUrl(SyncConfig::kOfficialServerBaseUrl, outBaseUrl, outError);
        }
        return NormalizeAndValidateServerUrl(settings.syncServerUrl, outBaseUrl, outError);
    }

    bool SyncService::BuildForgetUrl(std::string_view serverBaseUrl, std::string_view focus, std::string& outUrl, std::string& outError)
    {
        outUrl.clear();
        std::string normUrl;
        if (!NormalizeAndValidateServerUrl(serverBaseUrl, normUrl, outError))
            return false;

        std::string safeFocus = (focus == "account") ? "account" : "sync";
        outUrl = normUrl + std::string(SyncConfig::kForgetPath) + "?focus=" + safeFocus;
        return true;
    }

    bool SyncService::OpenServerForgetPage(std::string_view serverBaseUrl, std::string_view focus, std::string& outError)
    {
        std::string forgetUrl;
        if (!BuildForgetUrl(serverBaseUrl, focus, forgetUrl, outError))
            return false;
        std::wstring wUrl = Utf8ToWide(forgetUrl);
        HINSTANCE h = ShellExecuteW(nullptr, L"open", wUrl.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<INT_PTR>(h) <= 32)
        {
            outError = "无法启动系统默认浏览器";
            return false;
        }
        return true;
    }

    bool SyncService::ShouldApplyGlobalLockReset(
        SyncLockMode remoteLockMode,
        int64_t remoteLockResetAt,
        int64_t lastHandledResetAt,
        int64_t localLockSetAt)
    {
        return remoteLockMode == SyncLockMode::None &&
               remoteLockResetAt > 0 &&
               remoteLockResetAt > lastHandledResetAt &&
               remoteLockResetAt >= localLockSetAt;
    }

    std::string SyncService::ComputeSha256Hex(const uint8_t* data, size_t size)
    {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_HASH_HANDLE hHash = nullptr;
        std::array<uint8_t, 32> digest{};
        bool ok = false;

        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0)
        {
            if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) >= 0)
            {
                if (BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0) >= 0 &&
                    BCryptFinishHash(hHash, digest.data(), static_cast<ULONG>(digest.size()), 0) >= 0)
                {
                    ok = true;
                }
            }
        }

        if (hHash) BCryptDestroyHash(hHash);
        if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
        return ok ? BytesToHexLower(digest.data(), digest.size()) : std::string{};
    }

    std::string SyncService::GenerateRandomBase64Url(size_t numRandomBytes)
    {
        if (numRandomBytes == 0) return {};
        std::vector<uint8_t> buf(numRandomBytes, 0);
        NTSTATUS st = BCryptGenRandom(nullptr, buf.data(), static_cast<ULONG>(buf.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (st < 0)
        {
            SecureZeroMemory(buf.data(), buf.size());
            return {};
        }
        std::string out = Base64UrlEncode(buf.data(), buf.size());
        SecureZeroMemory(buf.data(), buf.size());
        return out;
    }

    std::string SyncService::ComputePkceChallengeS256(std::string_view codeVerifier)
    {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_HASH_HANDLE hHash = nullptr;
        std::array<uint8_t, 32> digest{};
        bool ok = false;

        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0)
        {
            if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) >= 0)
            {
                if (BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(codeVerifier.data())),
                        static_cast<ULONG>(codeVerifier.size()), 0) >= 0 &&
                    BCryptFinishHash(hHash, digest.data(), static_cast<ULONG>(digest.size()), 0) >= 0)
                {
                    ok = true;
                }
            }
        }
        if (hHash) BCryptDestroyHash(hHash);
        if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
        return ok ? Base64UrlEncode(digest.data(), digest.size()) : std::string{};
    }

    void SyncService::MergeVaults(
        const std::vector<OtpAccount>& localAccounts,
        const std::vector<DeletedAccountTombstone>& localTombstones,
        const std::vector<OtpAccount>& remoteAccounts,
        const std::vector<DeletedAccountTombstone>& remoteTombstones,
        std::vector<OtpAccount>& outMergedAccounts,
        std::vector<DeletedAccountTombstone>& outMergedTombstones,
        bool& outLocalChanged,
        bool& outRemoteDiffers)
    {
        outMergedAccounts.clear();
        outMergedTombstones.clear();
        outLocalChanged = false;
        outRemoteDiffers = false;

        int64_t now = GetCurrentUnixTimeSeconds();
        constexpr int64_t kTombstoneRetentionSec = 90LL * 24 * 3600;

        // 1. Merge tombstones (max deletedAt per account id)
        std::unordered_map<std::string, int64_t> tombs;
        auto addTomb = [&](const DeletedAccountTombstone& t) {
            if (t.id.empty() || t.deletedAt <= 0) return;
            if (now - t.deletedAt > kTombstoneRetentionSec) return;
            auto it = tombs.find(t.id);
            if (it == tombs.end() || t.deletedAt > it->second)
                tombs[t.id] = t.deletedAt;
        };
        for (const auto& t : localTombstones) addTomb(t);
        for (const auto& t : remoteTombstones) addTomb(t);

        // 2. Merge accounts by id (LWW via updatedAt), then deduplicate identical DedupKey
        std::unordered_map<std::string, OtpAccount> byId;
        auto accountTime = [](const OtpAccount& a) -> int64_t {
            return a.updatedAt > 0 ? a.updatedAt : a.createdAt;
        };
        auto ingest = [&](const OtpAccount& src) {
            if (src.id.empty()) return;
            int64_t ts = accountTime(src);
            auto tombIt = tombs.find(src.id);
            if (tombIt != tombs.end() && tombIt->second >= ts)
                return; // Deleted more recently than this version

            auto it = byId.find(src.id);
            if (it == byId.end())
            {
                OtpAccount copy = src;
                if (copy.updatedAt == 0) copy.updatedAt = copy.createdAt;
                byId.emplace(copy.id, std::move(copy));
            }
            else if (ts > accountTime(it->second))
            {
                OtpAccount copy = src;
                if (copy.updatedAt == 0) copy.updatedAt = copy.createdAt;
                it->second = std::move(copy);
            }
        };

        for (const auto& a : localAccounts) ingest(a);
        for (const auto& a : remoteAccounts) ingest(a);

        // Deduplicate accounts that were independently added on two devices with the exact same secret+params
        std::unordered_map<std::string, std::string> dedupToId;
        std::vector<std::string> dropIds;
        for (auto& [id, acc] : byId)
        {
            std::string dk = acc.DedupKey();
            auto it = dedupToId.find(dk);
            if (it == dedupToId.end())
            {
                dedupToId[dk] = id;
            }
            else
            {
                auto& existing = byId[it->second];
                if (accountTime(acc) > accountTime(existing))
                {
                    if (existing.isFavorite) acc.isFavorite = true;
                    dropIds.push_back(it->second);
                    it->second = id;
                }
                else
                {
                    if (acc.isFavorite) existing.isFavorite = true;
                    dropIds.push_back(id);
                }
            }
        }
        for (const auto& id : dropIds) byId.erase(id);

        outMergedAccounts.reserve(byId.size());
        for (auto& [id, acc] : byId)
            outMergedAccounts.push_back(std::move(acc));

        std::sort(outMergedAccounts.begin(), outMergedAccounts.end(), [](const OtpAccount& a, const OtpAccount& b) {
            return a.id < b.id;
        });

        outMergedTombstones.reserve(tombs.size());
        for (const auto& [id, ts] : tombs)
            outMergedTombstones.push_back({ id, ts });
        std::sort(outMergedTombstones.begin(), outMergedTombstones.end(), [](const DeletedAccountTombstone& a, const DeletedAccountTombstone& b) {
            return a.id < b.id;
        });

        auto accountsEqual = [](const OtpAccount& a, const OtpAccount& b) -> bool {
            int64_t aUpd = a.updatedAt > 0 ? a.updatedAt : a.createdAt;
            int64_t bUpd = b.updatedAt > 0 ? b.updatedAt : b.createdAt;
            return a.id == b.id &&
                   a.issuer == b.issuer &&
                   a.name == b.name &&
                   a.secretBase32 == b.secretBase32 &&
                   a.type == b.type &&
                   a.algorithm == b.algorithm &&
                   a.digits == b.digits &&
                   a.period == b.period &&
                   a.counter == b.counter &&
                   a.isSteam == b.isSteam &&
                   a.isFavorite == b.isFavorite &&
                   a.group == b.group &&
                   a.colorHex == b.colorHex &&
                   a.iconType == b.iconType &&
                   a.iconValue == b.iconValue &&
                   a.iconSourceUrl == b.iconSourceUrl &&
                   a.createdAt == b.createdAt &&
                   aUpd == bUpd;
        };

        auto vaultDiffers = [&](const std::vector<OtpAccount>& rawAccs, const std::vector<DeletedAccountTombstone>& rawTms) -> bool {
            if (rawAccs.size() != outMergedAccounts.size() || rawTms.size() != outMergedTombstones.size())
                return true;

            std::vector<const OtpAccount*> sortedAccs;
            sortedAccs.reserve(rawAccs.size());
            for (const auto& a : rawAccs) sortedAccs.push_back(&a);
            std::sort(sortedAccs.begin(), sortedAccs.end(), [](const OtpAccount* a, const OtpAccount* b) { return a->id < b->id; });
            for (size_t i = 0; i < sortedAccs.size(); ++i)
            {
                if (!accountsEqual(*sortedAccs[i], outMergedAccounts[i]))
                    return true;
            }

            std::vector<const DeletedAccountTombstone*> sortedTms;
            sortedTms.reserve(rawTms.size());
            for (const auto& t : rawTms) sortedTms.push_back(&t);
            std::sort(sortedTms.begin(), sortedTms.end(), [](const DeletedAccountTombstone* a, const DeletedAccountTombstone* b) { return a->id < b->id; });
            for (size_t i = 0; i < sortedTms.size(); ++i)
            {
                if (sortedTms[i]->id != outMergedTombstones[i].id || sortedTms[i]->deletedAt != outMergedTombstones[i].deletedAt)
                    return true;
            }
            return false;
        };

        outLocalChanged = vaultDiffers(localAccounts, localTombstones);
        outRemoteDiffers = vaultDiffers(remoteAccounts, remoteTombstones);
    }

    OAuthLoginResult SyncService::RunWebOAuthLogin(
        std::string_view serverBaseUrl,
        std::string_view clientId,
        std::string_view deviceId,
        std::atomic<bool>* cancelFlag,
        int timeoutSeconds)
    {
        OAuthLoginResult res;

        std::string normUrl, urlErr;
        if (!NormalizeAndValidateServerUrl(serverBaseUrl, normUrl, urlErr))
        {
            res.status = SyncStatus::InvalidServerUrl;
            res.errorMessage = urlErr;
            return res;
        }

        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        {
            res.status = SyncStatus::NetworkError;
            res.errorMessage = "无法启动本地 OAuth 回调监听";
            return res;
        }

        SOCKET listenSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listenSock == INVALID_SOCKET)
        {
            WSACleanup();
            res.status = SyncStatus::NetworkError;
            res.errorMessage = "无法创建本地回环端口";
            return res;
        }

        // Prevent local port hijacking on Windows
        BOOL exclusiveAddr = TRUE;
        setsockopt(listenSock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusiveAddr), sizeof(exclusiveAddr));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // Strictly 127.0.0.1 only
        addr.sin_port = 0; // Ephemeral random free port

        if (bind(listenSock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(listenSock, 4) != 0)
        {
            closesocket(listenSock);
            WSACleanup();
            res.status = SyncStatus::NetworkError;
            res.errorMessage = "无法绑定本地回环端口";
            return res;
        }

        sockaddr_in bound{};
        int boundLen = sizeof(bound);
        getsockname(listenSock, reinterpret_cast<sockaddr*>(&bound), &boundLen);
        uint16_t port = ntohs(bound.sin_port);

        std::string codeVerifier = GenerateRandomBase64Url(32);
        std::string codeChallenge = ComputePkceChallengeS256(codeVerifier);
        std::string state = GenerateRandomBase64Url(16);
        if (codeVerifier.empty() || codeChallenge.empty() || state.empty())
        {
            WipeString(codeVerifier);
            WipeString(state);
            closesocket(listenSock);
            WSACleanup();
            res.status = SyncStatus::NetworkError;
            res.errorMessage = "无法生成安全随机参数";
            return res;
        }
        std::string redirectUri = "http://127.0.0.1:" + std::to_string(port) + "/callback";
        std::string cid = clientId.empty() ? std::string(SyncConfig::kDefaultSelfHostedClientId) : std::string(clientId);

        std::ostringstream authUrl;
        authUrl << normUrl << SyncConfig::kOAuthAuthorizePath
                << "?response_type=code"
                << "&client_id=" << OtpUriParser::UrlEncode(cid)
                << "&redirect_uri=" << OtpUriParser::UrlEncode(redirectUri)
                << "&code_challenge=" << OtpUriParser::UrlEncode(codeChallenge)
                << "&code_challenge_method=S256"
                << "&state=" << OtpUriParser::UrlEncode(state)
                << "&scope=" << OtpUriParser::UrlEncode(SyncConfig::kOAuthScope)
                << "&device_id=" << OtpUriParser::UrlEncode(deviceId)
                << "&device_name=Lan2FA-Windows";

        std::wstring wAuthUrl = Utf8ToWide(authUrl.str());
        ShellExecuteW(nullptr, L"open", wAuthUrl.c_str(), nullptr, nullptr, SW_SHOWNORMAL);

        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSeconds);
        std::string authCode;
        std::string oauthError;
        bool receivedCallback = false;
        const std::string expectedHost1 = "127.0.0.1:" + std::to_string(port);
        const std::string expectedHost2 = "localhost:" + std::to_string(port);

        while (std::chrono::steady_clock::now() < deadline)
        {
            if (cancelFlag && cancelFlag->load())
            {
                closesocket(listenSock);
                WSACleanup();
                WipeString(codeVerifier);
                WipeString(state);
                res.status = SyncStatus::Cancelled;
                res.errorMessage = "已取消网页登录";
                return res;
            }

            fd_set readfds;
            FD_ZERO(&readfds);
            FD_SET(listenSock, &readfds);
            timeval tv{ 0, 200000 }; // 200ms poll slice
            int sel = select(0, &readfds, nullptr, nullptr, &tv);
            if (sel <= 0) continue;

            SOCKET clientSock = accept(listenSock, nullptr, nullptr);
            if (clientSock == INVALID_SOCKET) continue;

            DWORD rcvTimeout = 3000;
            setsockopt(clientSock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcvTimeout), sizeof(rcvTimeout));

            std::string reqBuf(8192, '\0');
            int totalRead = 0;
            while (totalRead < static_cast<int>(reqBuf.size()) - 1)
            {
                int n = recv(clientSock, reqBuf.data() + totalRead, static_cast<int>(reqBuf.size()) - 1 - totalRead, 0);
                if (n <= 0) break;
                totalRead += n;
                if (std::string_view(reqBuf.data(), static_cast<size_t>(totalRead)).find("\r\n\r\n") != std::string_view::npos)
                    break;
            }

            if (totalRead > 0)
            {
                reqBuf.resize(static_cast<size_t>(totalRead));
                size_t lineEnd = reqBuf.find("\r\n");
                std::string_view firstLine = (lineEnd != std::string::npos) ? std::string_view(reqBuf).substr(0, lineEnd) : std::string_view(reqBuf);

                // Strictly require GET method and loopback Host header (if sent)
                bool hostOk = true;
                size_t posHdr = (lineEnd != std::string::npos) ? lineEnd + 2 : reqBuf.size();
                while (posHdr < reqBuf.size())
                {
                    size_t next = reqBuf.find("\r\n", posHdr);
                    std::string_view hline = (next == std::string::npos)
                        ? std::string_view(reqBuf).substr(posHdr)
                        : std::string_view(reqBuf).substr(posHdr, next - posHdr);
                    if (hline.empty()) break;
                    size_t colon = hline.find(':');
                    if (colon != std::string_view::npos && ToLowerStr(TrimStr(hline.substr(0, colon))) == "host")
                    {
                        std::string hval = ToLowerStr(TrimStr(hline.substr(colon + 1)));
                        hostOk = (hval == expectedHost1 || hval == expectedHost2);
                        break;
                    }
                    if (next == std::string::npos) break;
                    posHdr = next + 2;
                }

                size_t sp1 = firstLine.find(' ');
                size_t sp2 = (sp1 != std::string_view::npos) ? firstLine.find(' ', sp1 + 1) : std::string_view::npos;
                if (!hostOk || sp1 == std::string_view::npos || sp2 == std::string_view::npos || firstLine.substr(0, sp1) != "GET")
                {
                    const char* bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    send(clientSock, bad, static_cast<int>(std::strlen(bad)), 0);
                }
                else
                {
                    std::string target(firstLine.substr(sp1 + 1, sp2 - sp1 - 1));
                    bool isCallbackPath = (target == "/callback" || target.rfind("/callback?", 0) == 0);
                    if (isCallbackPath)
                    {
                        size_t qPos = target.find('?');
                        std::string query = (qPos != std::string::npos) ? target.substr(qPos + 1) : "";
                        std::map<std::string, std::string> qp;
                        size_t p = 0;
                        while (p < query.size())
                        {
                            size_t amp = query.find('&', p);
                            std::string pair = (amp == std::string::npos) ? query.substr(p) : query.substr(p, amp - p);
                            size_t eq = pair.find('=');
                            if (eq != std::string::npos)
                            {
                                qp[ToLowerStr(OtpUriParser::UrlDecode(pair.substr(0, eq), true))] =
                                    OtpUriParser::UrlDecode(pair.substr(eq + 1), true);
                            }
                            if (amp == std::string::npos) break;
                            p = amp + 1;
                        }

                        std::string gotState = qp["state"];
                        if (!ConstantTimeEqual(gotState, state))
                        {
                            // Reject CSRF / rogue probe cleanly WITHOUT aborting the user's in-progress login!
                            const char* forb = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            send(clientSock, forb, static_cast<int>(std::strlen(forb)), 0);
                        }
                        else if (!qp["error"].empty())
                        {
                            receivedCallback = true;
                            oauthError = qp["error_description"].empty() ? qp["error"] : qp["error_description"];
                            SendLoopbackHtml(clientSock, false, "授权未完成", "您已取消或拒绝授权，可关闭此页面。");
                        }
                        else if (!qp["code"].empty())
                        {
                            receivedCallback = true;
                            authCode = qp["code"];
                            SendLoopbackHtml(clientSock, true, "登录授权成功", "正在安全返回 Lan2FA，您现在可以关闭此浏览器标签页。");
                        }
                        else
                        {
                            receivedCallback = true;
                            oauthError = "未收到授权码";
                            SendLoopbackHtml(clientSock, false, "授权失败", "回调参数缺少授权码，请重试。");
                        }
                    }
                    else
                    {
                        // Ignore favicon.ico or browser preconnects cleanly
                        const char* nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        send(clientSock, nf, static_cast<int>(std::strlen(nf)), 0);
                    }
                }
            }
            WipeString(reqBuf);
            closesocket(clientSock);
            if (receivedCallback) break;
        }

        WipeString(state);
        closesocket(listenSock);
        WSACleanup();

        if (!receivedCallback)
        {
            WipeString(codeVerifier);
            res.status = SyncStatus::Cancelled;
            res.errorMessage = "等待网页登录超时，请重试";
            return res;
        }

        if (authCode.empty())
        {
            WipeString(codeVerifier);
            res.status = SyncStatus::AuthFailed;
            res.errorMessage = oauthError.empty() ? "网页授权失败" : oauthError;
            return res;
        }

        // Exchange authorization code + PKCE code_verifier over HTTPS
        std::string tokenUrl = normUrl + std::string(SyncConfig::kOAuthTokenPath);
        std::ostringstream body;
        body << "{"
             << "\"grant_type\":\"authorization_code\","
             << "\"code\":" << EscapeJson(authCode) << ","
             << "\"code_verifier\":" << EscapeJson(codeVerifier) << ","
             << "\"redirect_uri\":" << EscapeJson(redirectUri) << ","
             << "\"client_id\":" << EscapeJson(cid) << ","
             << "\"device_id\":" << EscapeJson(deviceId)
             << "}";

        WipeString(codeVerifier);
        WipeString(authCode);

        std::string tokenReqBody = body.str();
        auto resp = SendHttpJson("POST", tokenUrl, tokenReqBody, {}, {}, deviceId);
        WipeString(tokenReqBody);
        if (!resp.transportOk)
        {
            WipeString(resp.body);
            res.status = SyncStatus::NetworkError;
            res.errorMessage = resp.error;
            return res;
        }

        ApiJsonReader jr{ resp.body };
        WipeString(resp.body);
        if (resp.statusCode < 200 || resp.statusCode >= 300)
        {
            res.status = (resp.statusCode == 401 || resp.statusCode == 403) ? SyncStatus::AuthFailed : SyncStatus::ServerError;
            std::string msg = jr.GetString("error_description", jr.GetString("message", jr.GetString("error")));
            res.errorMessage = msg.empty() ? ("换取登录令牌失败 (HTTP " + std::to_string(resp.statusCode) + ")") : msg;
            return res;
        }

        std::string accessToken = jr.GetString("access_token");
        if (accessToken.empty())
        {
            res.status = SyncStatus::ServerError;
            res.errorMessage = "服务端响应缺少 access_token";
            return res;
        }

        res.credentials.accessToken = std::move(accessToken);
        res.credentials.refreshToken = jr.GetString("refresh_token");
        int64_t expiresIn = jr.GetInt("expires_in", 3600);
        res.credentials.tokenExpiresAt = GetCurrentUnixTimeSeconds() + std::max<int64_t>(60, expiresIn);

        bool dummyUpdated = false;
        res.accountInfo = VerifyConnection(normUrl, SyncAuthMode::WebOAuth, res.credentials, cid, deviceId, dummyUpdated);
        if (res.accountInfo.status != SyncStatus::Ok)
        {
            // Fallback to fields returned directly in token response if /auth/verify unavailable
            res.accountInfo.email = jr.GetString("email");
            res.accountInfo.displayName = jr.GetString("display_name");
            bool lockReq = jr.GetBool("lock_required", false);
            res.accountInfo.lockMode = StringToSyncLockMode(jr.GetString("lock_mode"), lockReq);
            res.accountInfo.otherDevicesLockMode = StringToSyncLockMode(jr.GetString("other_devices_lock_mode"), false);
            res.accountInfo.lockRequired = (res.accountInfo.lockMode != SyncLockMode::None);
            res.accountInfo.hasVault = jr.GetBool("has_vault", false);
            res.accountInfo.revision = jr.GetInt("revision", 0);
            res.accountInfo.lockResetAt = std::max<int64_t>(0, jr.GetInt("lock_reset_at", 0));
            res.accountInfo.vaultKey = jr.GetString("vault_key");
            if (!res.accountInfo.vaultKey.empty())
                res.credentials.vaultKey = res.accountInfo.vaultKey;
            if (!res.accountInfo.email.empty())
                res.accountInfo.status = SyncStatus::Ok;
        }
        else
        {
            if (res.accountInfo.lockResetAt <= 0)
                res.accountInfo.lockResetAt = std::max<int64_t>(0, jr.GetInt("lock_reset_at", 0));
            if (res.credentials.vaultKey.empty())
            {
                std::string tkVk = jr.GetString("vault_key");
                if (!tkVk.empty())
                {
                    res.credentials.vaultKey = tkVk;
                    res.accountInfo.vaultKey = std::move(tkVk);
                }
            }
        }

        res.status = (res.accountInfo.status == SyncStatus::Ok) ? SyncStatus::Ok : res.accountInfo.status;
        res.errorMessage = res.accountInfo.errorMessage;
        return res;
    }

    SyncAccountInfo SyncService::VerifyConnection(
        std::string_view serverBaseUrl,
        SyncAuthMode authMode,
        SyncCredentials& inOutCred,
        std::string_view clientId,
        std::string_view deviceId,
        bool& outCredUpdated,
        bool requestVaultKey)
    {
        SyncAccountInfo info;
        std::string normUrl, urlErr;
        if (!NormalizeAndValidateServerUrl(serverBaseUrl, normUrl, urlErr))
        {
            info.status = SyncStatus::InvalidServerUrl;
            info.errorMessage = urlErr;
            return info;
        }

        std::string url = normUrl + std::string(SyncConfig::kAuthVerifyPath);
        if (requestVaultKey)
            url += "?request_vault_key=1";
        auto resp = SendAuthorizedJson("GET", url, {}, normUrl, authMode, inOutCred, clientId, deviceId, outCredUpdated);
        if (!resp.transportOk)
        {
            info.status = SyncStatus::NetworkError;
            info.errorMessage = resp.error;
            return info;
        }

        info.httpStatus = resp.statusCode;
        ApiJsonReader jr{ resp.body };
        WipeString(resp.body);
        if (resp.statusCode == 401 || resp.statusCode == 403)
        {
            if (resp.statusCode == 401)
                ClearRevokedAuthTokens(authMode, inOutCred, outCredUpdated);
            info.status = SyncStatus::AuthFailed;
            info.errorMessage = jr.GetString("message", "身份凭证无效或已过期，请重新登录");
            return info;
        }
        if (resp.statusCode < 200 || resp.statusCode >= 300)
        {
            info.status = SyncStatus::ServerError;
            info.errorMessage = jr.GetString("message", "服务器返回异常 (HTTP " + std::to_string(resp.statusCode) + ")");
            return info;
        }

        info.status = SyncStatus::Ok;
        info.email = jr.GetString("email");
        info.displayName = jr.GetString("display_name");
        bool lockReq = jr.GetBool("lock_required", false);
        info.lockMode = StringToSyncLockMode(jr.GetString("lock_mode"), lockReq);
        info.otherDevicesLockMode = StringToSyncLockMode(jr.GetString("other_devices_lock_mode"), false);
        info.lockRequired = (info.lockMode != SyncLockMode::None);
        info.hasVault = jr.GetBool("has_vault", false);
        info.revision = std::max<int64_t>(0, jr.GetInt("revision", 0));
        info.lockResetAt = std::max<int64_t>(0, jr.GetInt("lock_reset_at", 0));
        info.vaultKey = jr.GetString("vault_key");
        if (!info.vaultKey.empty() && info.vaultKey != inOutCred.vaultKey)
        {
            inOutCred.vaultKey = info.vaultKey;
            outCredUpdated = true;
        }
        return info;
    }

    SyncVaultResult SyncService::SyncVault(
        std::string_view serverBaseUrl,
        SyncAuthMode authMode,
        SyncCredentials& inOutCred,
        std::string_view clientId,
        std::string_view deviceId,
        const SyncVaultOptions& options,
        const std::vector<OtpAccount>& localAccounts,
        const std::vector<DeletedAccountTombstone>& localTombstones,
        bool& outCredUpdated)
    {
        SyncVaultResult res;

        std::string normUrl, urlErr;
        if (!NormalizeAndValidateServerUrl(serverBaseUrl, normUrl, urlErr))
        {
            res.status = SyncStatus::InvalidServerUrl;
            res.errorMessage = urlErr;
            return res;
        }

        std::string vaultUrl = normUrl + std::string(SyncConfig::kVaultPath);

        for (int attempt = 0; attempt < 3; ++attempt)
        {
            res.httpStatus = 0;
            res.remoteLockResetAt = 0;
            res.globalLockResetDetected = false;
            res.localLockAutoDisabled = false;
            res.mergedAccounts.clear();
            res.mergedTombstones.clear();

            // 1. Pull remote encrypted vault blob
            auto getResp = SendAuthorizedJson("GET", vaultUrl, {}, normUrl, authMode, inOutCred, clientId, deviceId, outCredUpdated);
            if (!getResp.transportOk)
            {
                res.status = SyncStatus::NetworkError;
                res.errorMessage = getResp.error;
                return res;
            }
            res.httpStatus = getResp.statusCode;
            if (getResp.statusCode == 401 || getResp.statusCode == 403)
            {
                if (getResp.statusCode == 401)
                    ClearRevokedAuthTokens(authMode, inOutCred, outCredUpdated);
                res.status = SyncStatus::AuthFailed;
                res.errorMessage = "登录凭证已过期，请重新登录云同步";
                return res;
            }

            std::vector<OtpAccount> remoteAccounts;
            std::vector<DeletedAccountTombstone> remoteTombstones;
            SyncLockMode remoteLockMode = SyncLockMode::None;
            SyncLockMode otherDevicesLockMode = SyncLockMode::None;
            int64_t remoteRevision = 0;
            int64_t remoteLockResetAt = 0;
            bool remoteHasData = false;
            bool globalResetTriggered = false;

            if (getResp.statusCode == 200 || getResp.statusCode == 404)
            {
                ApiJsonReader jr{ getResp.body };
                WipeString(getResp.body);
                remoteRevision = std::max<int64_t>(0, jr.GetInt("revision", 0));
                remoteLockResetAt = std::max<int64_t>(0, jr.GetInt("lock_reset_at", 0));
                res.remoteLockResetAt = remoteLockResetAt;
                bool lockReq = jr.GetBool("lock_required", false);
                remoteLockMode = StringToSyncLockMode(jr.GetString("lock_mode"), lockReq);
                otherDevicesLockMode = StringToSyncLockMode(jr.GetString("other_devices_lock_mode"), false);

                globalResetTriggered = ShouldApplyGlobalLockReset(
                    remoteLockMode,
                    remoteLockResetAt,
                    options.lastHandledResetAt,
                    options.localLockSetAt);

                // Security: block unexpected server-side downgrade below client-pinned knownRemoteLockMode
                // unless user explicitly confirmed downgrade OR a verified /forget lock_reset_at occurred.
                if (!options.allowDowngrade &&
                    !globalResetTriggered &&
                    options.knownRemoteLockMode != SyncLockMode::None &&
                    static_cast<int>(remoteLockMode) < static_cast<int>(options.knownRemoteLockMode))
                {
                    res.status = SyncStatus::SecurityDowngradeBlocked;
                    res.remoteLockMode = remoteLockMode;
                    res.otherDevicesLockMode = otherDevicesLockMode;
                    res.errorMessage = "检测到云端加密等级异常降级（可能存在服务端策略篡改），已阻止同步以保护本地密钥";
                    return res;
                }

                std::string remoteVaultKey = jr.GetString("vault_key");
                bool hadRemoteVaultKey = (remoteVaultKey.size() >= 32);
                if (hadRemoteVaultKey && remoteVaultKey != inOutCred.vaultKey)
                {
                    WipeString(inOutCred.vaultKey);
                    inOutCred.vaultKey = std::move(remoteVaultKey);
                    outCredUpdated = true;
                }
                else
                {
                    WipeString(remoteVaultKey);
                }

                if (getResp.statusCode == 200)
                {
                    std::string payloadB64 = jr.GetString("payload_b64");
                    std::string checksum = ToLowerStr(jr.GetString("checksum_sha256"));

                    if (!payloadB64.empty())
                    {
                        remoteHasData = true;
                        auto cipherBytes = OtpUriParser::Base64Decode(payloadB64);
                        if (!cipherBytes || !SecurityService::IsLanpData(cipherBytes->data(), cipherBytes->size()))
                        {
                            res.status = SyncStatus::CorruptedPayload;
                            res.errorMessage = "云端密文格式异常";
                            return res;
                        }
                        if (!checksum.empty())
                        {
                            std::string actual = ComputeSha256Hex(cipherBytes->data(), cipherBytes->size());
                            if (!ConstantTimeEqual(actual, checksum))
                            {
                                res.status = SyncStatus::CorruptedPayload;
                                res.errorMessage = "云端数据完整性校验失败";
                                return res;
                            }
                        }

                        // Resolve decryption key matching remoteLockMode:
                        // - None: server-managed per-user vault_key (passwordless encrypted sync)
                        // - AppPassword / SyncPassword: user password (overrideDecryptSecret or cached syncPassword)
                        std::string_view decryptKey;
                        if (remoteLockMode == SyncLockMode::None)
                        {
                            if (inOutCred.vaultKey.empty())
                            {
                                auto info = VerifyConnection(normUrl, authMode, inOutCred, clientId, deviceId, outCredUpdated, true);
                                if (info.status == SyncStatus::Ok && !info.vaultKey.empty())
                                    inOutCred.vaultKey = info.vaultKey;
                            }
                            if (inOutCred.vaultKey.size() < 32)
                            {
                                res.status = SyncStatus::ServerError;
                                res.errorMessage = "服务端未提供有效的免密加密密钥 (vault_key)";
                                return res;
                            }
                            decryptKey = inOutCred.vaultKey;
                        }
                        else
                        {
                            decryptKey = !options.overrideDecryptSecret.empty()
                                ? std::string_view(options.overrideDecryptSecret)
                                : std::string_view(inOutCred.syncPassword);
                            if (decryptKey.empty())
                            {
                                res.remoteLockMode = remoteLockMode;
                                res.otherDevicesLockMode = otherDevicesLockMode;
                                res.remoteLockRequired = true;
                                res.remoteHasVault = true;
                                res.status = SyncStatus::SyncPasswordRequired;
                                res.errorMessage = (remoteLockMode == SyncLockMode::AppPassword)
                                    ? "请输入应用锁密码以完成云同步验证"
                                    : "请输入同步密码以完成云同步验证";
                                return res;
                            }
                        }

                        std::string decryptedJson;
                        bool decrypted = SecurityService::DecryptLanpBackup(cipherBytes->data(), cipherBytes->size(), decryptKey, decryptedJson);
                        if (!decrypted && remoteLockMode == SyncLockMode::None && !hadRemoteVaultKey)
                        {
                            auto info = VerifyConnection(normUrl, authMode, inOutCred, clientId, deviceId, outCredUpdated, true);
                            if (info.status == SyncStatus::Ok && info.vaultKey.size() >= 32)
                            {
                                decrypted = SecurityService::DecryptLanpBackup(cipherBytes->data(), cipherBytes->size(), inOutCred.vaultKey, decryptedJson);
                            }
                        }
                        if (!decrypted)
                        {
                            res.remoteLockMode = remoteLockMode;
                            res.otherDevicesLockMode = otherDevicesLockMode;
                            res.remoteLockRequired = (remoteLockMode != SyncLockMode::None);
                            res.remoteHasVault = true;
                            if (remoteLockMode == SyncLockMode::None)
                            {
                                res.status = SyncStatus::CorruptedPayload;
                                res.errorMessage = "账户密钥无法解密云端密文";
                            }
                            else
                            {
                                res.status = SyncStatus::SyncPasswordMismatch;
                                res.errorMessage = (remoteLockMode == SyncLockMode::AppPassword)
                                    ? "应用锁密码不匹配，无法解密云端密文"
                                    : "同步密码不匹配，无法解密云端密文";
                            }
                            return res;
                        }

                        SyncLockMode bundleLockMode = SyncLockMode::None;
                        bool parsed = OtpUriParser::ParseVaultBundleJson(decryptedJson, remoteAccounts, remoteTombstones, bundleLockMode, /*allowLocalIconCache=*/false);
                        if (!decryptedJson.empty()) SecureZeroMemory(decryptedJson.data(), decryptedJson.size());
                        if (!parsed)
                        {
                            res.status = SyncStatus::CorruptedPayload;
                            res.errorMessage = "解密后的备份结构无效";
                            return res;
                        }
                        if (!options.allowDowngrade && !globalResetTriggered)
                            remoteLockMode = MaxSyncLockMode(remoteLockMode, bundleLockMode);
                    }
                }
            }
            else
            {
                ApiJsonReader jr{ getResp.body };
                res.status = SyncStatus::ServerError;
                res.errorMessage = jr.GetString("message", "拉取云端数据失败 (HTTP " + std::to_string(getResp.statusCode) + ")");
                return res;
            }

            // 2. Compute effective lock mode across this device, pinned local history, and remote/other devices.
            // If /forget global lock reset triggered, strictly force none & replace local lock state instead of re-locking.
            SyncLockMode outgoingDeviceLockMode = options.localDeviceLockMode;
            SyncLockMode effectiveLockMode = SyncLockMode::None;
            if (globalResetTriggered)
            {
                outgoingDeviceLockMode = SyncLockMode::None;
                otherDevicesLockMode = SyncLockMode::None;
                effectiveLockMode = SyncLockMode::None;
                res.globalLockResetDetected = true;
                res.localLockAutoDisabled = (options.localDeviceLockMode != SyncLockMode::None);
            }
            else
            {
                SyncLockMode deviceFloor = MaxSyncLockMode(options.localDeviceLockMode, otherDevicesLockMode);
                SyncLockMode pinnedFloor = options.allowDowngrade
                    ? deviceFloor
                    : MaxSyncLockMode(deviceFloor, options.knownRemoteLockMode);
                effectiveLockMode = options.allowDowngrade
                    ? pinnedFloor
                    : MaxSyncLockMode(pinnedFloor, remoteLockMode);
                res.globalLockResetDetected = (remoteLockMode == SyncLockMode::None &&
                                               remoteLockResetAt > 0 &&
                                               remoteLockResetAt > options.lastHandledResetAt);
                res.localLockAutoDisabled = false;
            }

            res.remoteLockMode = effectiveLockMode;
            res.otherDevicesLockMode = otherDevicesLockMode;
            res.remoteLockRequired = (effectiveLockMode != SyncLockMode::None);
            res.remoteHasVault = remoteHasData;

            // Special transition: remote vault is currently AppPassword-encrypted, and this Windows PC
            // has Windows Hello enabled (SyncPassword). Require caller to prompt user to set a dedicated
            // Sync Password before re-encrypting & upgrading the vault.
            if (remoteHasData &&
                remoteLockMode == SyncLockMode::AppPassword &&
                effectiveLockMode == SyncLockMode::SyncPassword &&
                options.overrideEncryptSecret.empty())
            {
                res.status = SyncStatus::SyncUpgradePasswordRequired;
                res.errorMessage = "已启用 Windows Hello，请设置同步密码以升级云端加密";
                return res;
            }

            // Resolve outgoing encryption key for effectiveLockMode
            std::string_view encryptKey;
            if (effectiveLockMode == SyncLockMode::None)
            {
                if (!options.overrideEncryptSecret.empty() && !globalResetTriggered)
                {
                    encryptKey = options.overrideEncryptSecret;
                }
                else
                {
                    if (inOutCred.vaultKey.empty())
                    {
                        auto info = VerifyConnection(normUrl, authMode, inOutCred, clientId, deviceId, outCredUpdated, true);
                        if (info.status == SyncStatus::Ok && !info.vaultKey.empty())
                            inOutCred.vaultKey = info.vaultKey;
                    }
                    if (inOutCred.vaultKey.size() < 32)
                    {
                        res.status = SyncStatus::ServerError;
                        res.errorMessage = "服务端未提供有效的免密加密密钥 (vault_key)";
                        return res;
                    }
                    encryptKey = inOutCred.vaultKey;
                }
            }
            else
            {
                encryptKey = !options.overrideEncryptSecret.empty()
                    ? std::string_view(options.overrideEncryptSecret)
                    : std::string_view(inOutCred.syncPassword);
                if (encryptKey.empty())
                {
                    res.status = SyncStatus::SyncPasswordRequired;
                    res.errorMessage = (effectiveLockMode == SyncLockMode::AppPassword)
                        ? "请先验证应用锁密码以加密同步"
                        : "请先设置或验证同步密码";
                    return res;
                }
            }

            // 3. Bidirectional LWW merge with deletion tombstones
            bool localChanged = false;
            bool remoteDiffers = false;
            MergeVaults(
                localAccounts, localTombstones,
                remoteAccounts, remoteTombstones,
                res.mergedAccounts, res.mergedTombstones,
                localChanged, remoteDiffers);

            bool lockStateChanged = (effectiveLockMode != remoteLockMode);
            bool needPush = options.forcePush ||
                            remoteDiffers ||
                            lockStateChanged ||
                            (!remoteHasData && (!res.mergedAccounts.empty() || effectiveLockMode != SyncLockMode::None));

            res.localChanged = localChanged;
            res.newRevision = std::max(remoteRevision, options.knownRevision);

            if (!needPush)
            {
                res.status = SyncStatus::Ok;
                res.pushedToCloud = false;
                return res;
            }

            // 4. Encrypt merged vault locally (.lanp AES-256-GCM) and push over HTTPS
            std::string plainJson = OtpUriParser::ExportVaultBundleToJson(
                res.mergedAccounts, res.mergedTombstones, effectiveLockMode);
            std::vector<uint8_t> encryptedBytes;
            bool encOk = SecurityService::EncryptLanpBackup(plainJson, encryptKey, encryptedBytes);
            if (!plainJson.empty()) SecureZeroMemory(plainJson.data(), plainJson.size());
            if (!encOk || encryptedBytes.empty())
            {
                res.status = SyncStatus::SyncPasswordRequired;
                res.errorMessage = "本地加密同步载荷失败（密码长度需至少 6 位）";
                return res;
            }

            std::string b64 = OtpUriParser::Base64Encode(encryptedBytes.data(), encryptedBytes.size());
            std::string sha = ComputeSha256Hex(encryptedBytes.data(), encryptedBytes.size());

            std::ostringstream putBody;
            putBody << "{"
                    << "\"base_revision\":" << remoteRevision << ","
                    << "\"device_id\":" << EscapeJson(deviceId) << ","
                    << "\"device_lock_mode\":" << EscapeJson(SyncLockModeToString(outgoingDeviceLockMode)) << ","
                    << "\"lock_mode\":" << EscapeJson(SyncLockModeToString(effectiveLockMode)) << ","
                    << "\"lock_enabled\":" << (effectiveLockMode != SyncLockMode::None ? "true" : "false") << ","
                    << "\"checksum_sha256\":" << EscapeJson(sha) << ","
                    << "\"payload_b64\":" << EscapeJson(b64)
                    << "}";

            auto putResp = SendAuthorizedJson("PUT", vaultUrl, putBody.str(), normUrl, authMode, inOutCred, clientId, deviceId, outCredUpdated);
            if (!putResp.transportOk)
            {
                res.status = SyncStatus::NetworkError;
                res.errorMessage = putResp.error;
                return res;
            }
            res.httpStatus = putResp.statusCode;
            if (putResp.statusCode == 409 && attempt < 2)
            {
                // Optimistic concurrency or device lock policy conflict -> auto pull, check lock_reset_at, merge & retry!
                continue;
            }
            if (putResp.statusCode == 401 || putResp.statusCode == 403)
            {
                if (putResp.statusCode == 401)
                    ClearRevokedAuthTokens(authMode, inOutCred, outCredUpdated);
                res.status = SyncStatus::AuthFailed;
                res.errorMessage = "登录凭证已失效，请重新登录";
                return res;
            }
            if (putResp.statusCode < 200 || putResp.statusCode >= 300)
            {
                ApiJsonReader jr{ putResp.body };
                res.status = SyncStatus::ServerError;
                res.errorMessage = jr.GetString("message", "上传云端密文失败 (HTTP " + std::to_string(putResp.statusCode) + ")");
                return res;
            }

            ApiJsonReader pjr{ putResp.body };
            res.newRevision = std::max<int64_t>(remoteRevision + 1, pjr.GetInt("revision", remoteRevision + 1));
            int64_t putResetAt = std::max<int64_t>(0, pjr.GetInt("lock_reset_at", 0));
            if (putResetAt > res.remoteLockResetAt)
                res.remoteLockResetAt = putResetAt;
            std::string respLockMode = pjr.GetString("lock_mode");
            if (!respLockMode.empty())
                res.remoteLockMode = StringToSyncLockMode(respLockMode, effectiveLockMode != SyncLockMode::None);
            std::string respOtherMode = pjr.GetString("other_devices_lock_mode");
            if (!respOtherMode.empty())
                res.otherDevicesLockMode = StringToSyncLockMode(respOtherMode, false);
            res.remoteLockRequired = (res.remoteLockMode != SyncLockMode::None);
            res.remoteHasVault = true;
            res.pushedToCloud = true;
            res.status = SyncStatus::Ok;
            return res;
        }

        res.status = SyncStatus::ServerError;
        res.errorMessage = "同步版本冲突，请稍后重试";
        return res;
    }

    SyncVaultResult SyncService::PushEncryptedVault(
        std::string_view serverBaseUrl,
        SyncAuthMode authMode,
        SyncCredentials& inOutCred,
        std::string_view clientId,
        std::string_view deviceId,
        SyncLockMode localDeviceLockMode,
        SyncLockMode targetLockMode,
        int64_t baseRevision,
        const std::vector<OtpAccount>& accounts,
        const std::vector<DeletedAccountTombstone>& tombstones,
        bool& outCredUpdated)
    {
        SyncVaultResult res;
        std::string_view encryptKey = (targetLockMode == SyncLockMode::None)
            ? std::string_view(inOutCred.vaultKey)
            : std::string_view(inOutCred.syncPassword);
        if (encryptKey.empty())
        {
            res.status = SyncStatus::SyncPasswordRequired;
            res.errorMessage = (targetLockMode == SyncLockMode::None) ? "缺少账户加密密钥" : "缺少加密密码";
            return res;
        }
        std::string normUrl, urlErr;
        if (!NormalizeAndValidateServerUrl(serverBaseUrl, normUrl, urlErr))
        {
            res.status = SyncStatus::InvalidServerUrl;
            res.errorMessage = urlErr;
            return res;
        }

        std::string plainJson = OtpUriParser::ExportVaultBundleToJson(accounts, tombstones, targetLockMode);
        std::vector<uint8_t> encryptedBytes;
        bool encOk = SecurityService::EncryptLanpBackup(plainJson, encryptKey, encryptedBytes);
        if (!plainJson.empty()) SecureZeroMemory(plainJson.data(), plainJson.size());
        if (!encOk || encryptedBytes.empty())
        {
            res.status = SyncStatus::SyncPasswordRequired;
            res.errorMessage = "加密失败";
            return res;
        }

        std::string b64 = OtpUriParser::Base64Encode(encryptedBytes.data(), encryptedBytes.size());
        std::string sha = ComputeSha256Hex(encryptedBytes.data(), encryptedBytes.size());

        std::ostringstream putBody;
        putBody << "{"
                << "\"base_revision\":" << baseRevision << ","
                << "\"device_id\":" << EscapeJson(deviceId) << ","
                << "\"device_lock_mode\":" << EscapeJson(SyncLockModeToString(localDeviceLockMode)) << ","
                << "\"lock_mode\":" << EscapeJson(SyncLockModeToString(targetLockMode)) << ","
                << "\"lock_enabled\":" << (targetLockMode != SyncLockMode::None ? "true" : "false") << ","
                << "\"checksum_sha256\":" << EscapeJson(sha) << ","
                << "\"payload_b64\":" << EscapeJson(b64)
                << "}";

        std::string vaultUrl = normUrl + std::string(SyncConfig::kVaultPath);
        auto putResp = SendAuthorizedJson("PUT", vaultUrl, putBody.str(), normUrl, authMode, inOutCred, clientId, deviceId, outCredUpdated);
        if (!putResp.transportOk)
        {
            res.status = SyncStatus::NetworkError;
            res.errorMessage = putResp.error;
            return res;
        }
        res.httpStatus = putResp.statusCode;
        if (putResp.statusCode == 401 || putResp.statusCode == 403)
        {
            if (putResp.statusCode == 401)
                ClearRevokedAuthTokens(authMode, inOutCred, outCredUpdated);
            res.status = SyncStatus::AuthFailed;
            res.errorMessage = "登录凭证已失效，请重新登录";
            return res;
        }
        if (putResp.statusCode < 200 || putResp.statusCode >= 300)
        {
            ApiJsonReader jr{ putResp.body };
            res.status = SyncStatus::ServerError;
            res.errorMessage = jr.GetString("message", "更新云端密文失败 (HTTP " + std::to_string(putResp.statusCode) + ")");
            return res;
        }

        ApiJsonReader pjr{ putResp.body };
        res.newRevision = std::max<int64_t>(baseRevision + 1, pjr.GetInt("revision", baseRevision + 1));
        res.remoteLockMode = targetLockMode;
        res.remoteLockRequired = (targetLockMode != SyncLockMode::None);
        res.remoteHasVault = true;
        res.pushedToCloud = true;
        res.status = SyncStatus::Ok;
        return res;
    }

    void SyncService::RevokeSession(
        std::string_view serverBaseUrl,
        SyncAuthMode authMode,
        const SyncCredentials& cred,
        std::string_view deviceId)
    {
        std::string normUrl, err;
        if (!NormalizeAndValidateServerUrl(serverBaseUrl, normUrl, err)) return;
        std::string url = normUrl + std::string(SyncConfig::kAuthRevokePath);
        std::string hName = (authMode == SyncAuthMode::ApiKey) ? "X-API-Key" : "Authorization";
        std::string hVal = (authMode == SyncAuthMode::ApiKey) ? cred.apiKey : ("Bearer " + cred.accessToken);
        if (hVal.empty() || hVal == "Bearer ") return;
        std::ostringstream body;
        body << "{\"device_id\":" << EscapeJson(deviceId) << "}";
        auto resp = SendHttpJson("POST", url, body.str(), hName, hVal, deviceId);
        WipeString(hVal);
        WipeString(resp.body);
    }
}
