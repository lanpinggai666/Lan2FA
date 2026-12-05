#include "ProviderCatalog.h"
#include <algorithm>
#include <cctype>

namespace Lan2FA::Core
{
    namespace
    {
        std::string ToLowerAscii(std::string_view sv)
        {
            std::string out;
            out.reserve(sv.size());
            for (char c : sv) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
            return out;
        }
    }

    const std::vector<ProviderTemplate>& ProviderCatalog::GetAll()
    {
        // All 57 providers below are verified via 2fa.directory and official vendor docs
        // to support standard TOTP (RFC 6238), Steam Guard, or HOTP (RFC 4226).
        // Each id maps 1:1 to a visually verified official HD vector SVG at Assets/Providers/[dark/]<id>.svg.
        static const std::vector<ProviderTemplate> kCatalog = {
            // 国内主流支持标准 TOTP / 虚拟 MFA 的云服务与平台
            { "aliyun",       "阿里云",             "aliyun|alibaba|alibabacloud|阿里云|阿里巴巴", "#FF6A00", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "云服务" },
            { "tencentcloud", "腾讯云",             "tencentcloud|qcloud|腾讯云",                  "#0052D9", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "云服务" },
            { "huaweicloud",  "华为云",             "huawei|huaweicloud|华为云",                   "#CF0A2C", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "云服务" },
            { "baiducloud",   "百度智能云",          "baiducloud|bce|百度智能云|百度云",             "#2932E1", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "云服务" },
            { "feishu",       "飞书",               "feishu|lark|larksuite|飞书",                  "#3370FF", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "办公" },
            { "gitee",        "Gitee 码云",         "gitee|码云",                                  "#C71D23", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "开发" },
            { "synology",     "群晖 Synology",      "synology|群晖|dsm",                           "#0066CC", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "云服务" },

            // 国际主流账号与云平台
            { "github",       "GitHub",             "github",                                      "#24292F", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "开发" },
            { "google",       "Google",             "google|gmail|gcp|youtube",                    "#1A73E8", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "办公" },
            { "microsoft",    "Microsoft",          "microsoft|outlook|office|live|hotmail|entra", "#0078D4", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "办公" },
            { "azure",        "Microsoft Azure",    "azure|microsoftazure",                        "#0078D4", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "云服务" },
            { "cloudflare",   "Cloudflare",         "cloudflare",                                  "#F38020", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "云服务" },
            { "aws",          "AWS",                "aws|amazon|amazonwebservices",                "#FF9900", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "云服务" },
            { "oracle",       "Oracle Cloud",       "oracle|oci",                                  "#F80000", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "云服务" },
            { "digitalocean", "DigitalOcean",       "digitalocean",                                "#0080FF", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "云服务" },
            { "hetzner",      "Hetzner",            "hetzner",                                     "#D50C2D", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "云服务" },
            { "namecheap",    "Namecheap",          "namecheap",                                   "#DE3723", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "云服务" },

            // 开发与 AI 平台
            { "gitlab",       "GitLab",             "gitlab",                                      "#FC6D26", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "开发" },
            { "bitbucket",    "Bitbucket",          "bitbucket|atlassian|jira",                    "#0052CC", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "开发" },
            { "docker",       "Docker",             "docker|dockerhub",                            "#2496ED", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "开发" },
            { "npm",          "npm",                "npm|npmjs",                                   "#CB3837", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "开发" },
            { "pypi",         "PyPI",               "pypi",                                        "#3775A9", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "开发" },
            { "vercel",       "Vercel",             "vercel",                                      "#171717", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "开发" },
            { "supabase",     "Supabase",           "supabase",                                    "#3ECF8E", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "开发" },
            { "jetbrains",    "JetBrains",          "jetbrains",                                   "#000000", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "开发" },
            { "openai",       "OpenAI",             "openai|chatgpt",                              "#10A37F", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "开发" },

            // 办公与效率
            { "notion",       "Notion",             "notion",                                      "#191919", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "办公" },
            { "slack",        "Slack",              "slack",                                       "#4A154B", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "办公" },
            { "figma",        "Figma",              "figma",                                       "#F24E1E", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "办公" },
            { "zoom",         "Zoom",               "zoom",                                        "#0B5CFF", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "办公" },
            { "dropbox",      "Dropbox",            "dropbox",                                     "#0061FF", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "办公" },
            { "linkedin",     "LinkedIn",           "linkedin|领英",                                "#0A66C2", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "办公" },

            // 安全与密码管理
            { "bitwarden",    "Bitwarden",          "bitwarden|vaultwarden",                       "#175DDC", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "安全" },
            { "1password",    "1Password",          "1password",                                   "#0A2D4D", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "安全" },
            { "proton",       "Proton",             "proton|protonmail",                           "#6D4AFF", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "安全" },
            { "okta",         "Okta",               "okta",                                        "#007DC1", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "安全" },
            { "hotp_token",   "HOTP 硬件令牌",       "hotp|yubikey|硬件令牌",                       "#008272", OtpType::Hotp, OtpAlgorithm::Sha1, 6, 30, false, "安全" },

            // 社交与社区
            { "discord",      "Discord",            "discord",                                     "#5865F2", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "社交" },
            { "x",            "X (Twitter)",        "twitter|x.com|x (twitter)",                   "#0F1419", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "社交" },
            { "reddit",       "Reddit",             "reddit",                                      "#FF4500", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "社交" },
            { "facebook",     "Facebook",           "facebook|meta|instagram",                     "#0866FF", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "社交" },
            { "twitch",       "Twitch",             "twitch",                                      "#9146FF", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "社交" },

            // 金融与交易所
            { "paypal",       "PayPal",             "paypal",                                      "#003087", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "金融" },
            { "stripe",       "Stripe",             "stripe",                                      "#635BFF", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "金融" },
            { "binance",      "Binance (币安)",     "binance|币安",                                "#D4A017", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "金融" },
            { "okx",          "OKX (欧易)",         "okx|okex|欧易",                               "#121212", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "金融" },
            { "coinbase",     "Coinbase",           "coinbase",                                    "#0052FF", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "金融" },
            { "kraken",       "Kraken",             "kraken",                                      "#5741D9", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "金融" },

            // 游戏平台（全部验证支持 TOTP / Steam Guard）
            { "steam",        "Steam",              "steam|steampowered",                          "#1B2838", OtpType::Totp, OtpAlgorithm::Sha1, 5, 30, true,  "游戏" },
            { "epicgames",    "Epic Games",         "epic|epicgames",                              "#2A2A2A", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "游戏" },
            { "playstation",  "PlayStation",        "playstation|psn",                             "#003791", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "游戏" },
            { "xbox",         "Xbox",               "xbox",                                        "#107C10", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "游戏" },
            { "nintendo",     "Nintendo",           "nintendo|任天堂",                              "#E60012", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "游戏" },
            { "riotgames",    "Riot Games",         "riot|riotgames|拳头",                         "#D13639", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "游戏" },
            { "roblox",       "Roblox",             "roblox",                                      "#232527", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "游戏" },
            { "ea",           "EA",                 "ea.com|electronic arts",                      "#FF4747", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "游戏" },
            { "ubisoft",      "Ubisoft (育碧)",     "ubisoft|uplay|育碧",                          "#0070FF", OtpType::Totp, OtpAlgorithm::Sha1, 6, 30, false, "游戏" }
        };
        return kCatalog;
    }

    const ProviderTemplate* ProviderCatalog::FindById(std::string_view id)
    {
        if (id.empty()) return nullptr;
        std::string key = ToLowerAscii(id);
        for (const auto& p : GetAll())
        {
            if (key == p.id) return &p;
        }
        return nullptr;
    }

    const ProviderTemplate* ProviderCatalog::MatchByIssuer(std::string_view issuerOrName)
    {
        if (issuerOrName.empty()) return nullptr;
        std::string q = ToLowerAscii(issuerOrName);
        const auto& all = GetAll();

        for (const auto& p : all)
        {
            if (q == p.id || q == ToLowerAscii(p.displayName)) return &p;
        }

        const ProviderTemplate* best = nullptr;
        size_t bestLen = 0;
        for (const auto& p : all)
        {
            std::string_view aliases(p.aliases);
            size_t pos = 0;
            while (pos < aliases.size())
            {
                size_t bar = aliases.find('|', pos);
                std::string_view tok = (bar == std::string_view::npos) ? aliases.substr(pos) : aliases.substr(pos, bar - pos);
                if (!tok.empty())
                {
                    bool matched = (tok.size() <= 2) ? (q == tok) : (q.find(tok) != std::string::npos);
                    if (matched && tok.size() > bestLen)
                    {
                        best = &p;
                        bestLen = tok.size();
                    }
                }
                if (bar == std::string_view::npos) break;
                pos = bar + 1;
            }
        }
        return best;
    }
}
