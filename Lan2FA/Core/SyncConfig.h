#pragma once
#include <string_view>

namespace Lan2FA::Core::SyncConfig
{
    // =========================================================================
    // 官方云同步服务配置（蓝屏钙官方云服务 https://2fa.lanpinggai.top）
    // =========================================================================
    inline constexpr std::string_view kOfficialServerBaseUrl = "https://2fa.lanpinggai.top";
    inline constexpr std::string_view kOfficialOAuthClientId = "lan2fa-windows";
    inline constexpr std::string_view kDefaultSelfHostedClientId = "lan2fa-windows";

    // 标准 REST API & OAuth 2.0 PKCE 路径（与 PHP + MySQL 服务端协议 1:1 对齐）
    inline constexpr std::string_view kApiHealthPath = "/api/v1/health";
    inline constexpr std::string_view kOAuthAuthorizePath = "/oauth/authorize";
    inline constexpr std::string_view kOAuthTokenPath = "/api/v1/oauth/token";
    inline constexpr std::string_view kAuthVerifyPath = "/api/v1/auth/verify";
    inline constexpr std::string_view kAuthRevokePath = "/api/v1/auth/revoke";
    inline constexpr std::string_view kVaultPath = "/api/v1/vault";
    inline constexpr std::string_view kForgetPath = "/forget";
    inline constexpr std::string_view kOAuthScope = "vault:sync";

    inline bool IsOfficialServiceConfigured()
    {
        return !kOfficialServerBaseUrl.empty();
    }
}
