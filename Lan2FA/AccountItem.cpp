#include "pch.h"
#include "AccountItem.h"
#if __has_include("AccountItem.g.cpp")
#include "AccountItem.g.cpp"
#endif
#include "Core/Base32.h"
#include "Core/IconService.h"
#include "Core/OtpEngine.h"
#include "Core/ProviderCatalog.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <unordered_map>

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Media;
using namespace Microsoft::UI::Xaml::Media::Imaging;
using namespace ::Lan2FA::Core;

namespace winrt::Lan2FA::implementation
{
    AccountItem::AccountItem(OtpAccount const& account, bool isDarkTheme)
        : m_isDarkTheme(isDarkTheme)
    {
        UpdateFromModel(account);
    }

    AccountItem::~AccountItem()
    {
        ClearSecrets();
    }

    void AccountItem::ClearSecrets()
    {
        if (!m_decodedSecret.empty())
        {
            SecureZeroMemory(m_decodedSecret.data(), m_decodedSecret.size());
            m_decodedSecret.clear();
            m_decodedSecret.shrink_to_fit();
        }
        m_account.ClearSecure();
        m_rawCode = L"";
        m_displayCode = L"";
        m_nextCodeHint = L"";
    }

    void AccountItem::SetDarkTheme(bool isDarkTheme)
    {
        if (m_isDarkTheme == isDarkTheme) return;
        m_isDarkTheme = isDarkTheme;
        ResolveLogoVisuals();
        RaisePropertyChanged(L"AvatarBrush");
        RaisePropertyChanged(L"LogoSource");
        RaisePropertyChanged(L"HasLogoImage");
        RaisePropertyChanged(L"HasMonogram");
    }

    SolidColorBrush AccountItem::GetCachedAvatarBrush(std::string const& hex)
    {
        static std::unordered_map<std::string, SolidColorBrush> s_cache;
        auto it = s_cache.find(hex);
        if (it != s_cache.end()) return it->second;

        unsigned int r = 0, g = 120, b = 212;
        if (hex.size() == 7 && hex[0] == '#')
            std::sscanf(hex.c_str() + 1, "%02x%02x%02x", &r, &g, &b);

        SolidColorBrush brush(Windows::UI::ColorHelper::FromArgb(
            255, static_cast<uint8_t>(r), static_cast<uint8_t>(g), static_cast<uint8_t>(b)));
        s_cache.emplace(hex, brush);
        return brush;
    }

    SolidColorBrush AccountItem::GetCachedLogoTileBrush(bool isDark)
    {
        // Theme-adapted Fluent logo tile: soft light surface in Light mode,
        // subtle translucent dark glass surface in Dark mode (no glaring white boxes!).
        static SolidColorBrush s_lightTile{ nullptr };
        static SolidColorBrush s_darkTile{ nullptr };
        if (isDark)
        {
            if (!s_darkTile) s_darkTile = SolidColorBrush(Windows::UI::ColorHelper::FromArgb(20, 255, 255, 255));
            return s_darkTile;
        }
        if (!s_lightTile) s_lightTile = SolidColorBrush(Windows::UI::ColorHelper::FromArgb(255, 246, 247, 249));
        return s_lightTile;
    }

    SolidColorBrush AccountItem::GetCachedTimerBrush(int zone)
    {
        static SolidColorBrush s_normal{ nullptr };
        static SolidColorBrush s_caution{ nullptr };
        static SolidColorBrush s_critical{ nullptr };

        if (zone == 2)
        {
            if (!s_critical) s_critical = SolidColorBrush(Windows::UI::ColorHelper::FromArgb(255, 232, 17, 35));
            return s_critical;
        }
        if (zone == 1)
        {
            if (!s_caution) s_caution = SolidColorBrush(Windows::UI::ColorHelper::FromArgb(255, 247, 168, 0));
            return s_caution;
        }
        if (!s_normal) s_normal = SolidColorBrush(Windows::UI::ColorHelper::FromArgb(255, 0, 120, 212));
        return s_normal;
    }

    SolidColorBrush AccountItem::GetCachedFavoriteBrush(bool fav)
    {
        static SolidColorBrush s_fav{ nullptr };
        static SolidColorBrush s_muted{ nullptr };
        if (fav)
        {
            if (!s_fav) s_fav = SolidColorBrush(Windows::UI::ColorHelper::FromArgb(255, 255, 185, 0));
            return s_fav;
        }
        if (!s_muted) s_muted = SolidColorBrush(Windows::UI::ColorHelper::FromArgb(170, 140, 140, 148));
        return s_muted;
    }

    ImageSource AccountItem::LoadLogoImage(std::wstring const& filePath)
    {
        if (filePath.empty()) return nullptr;
        if (GetFileAttributesW(filePath.c_str()) == INVALID_FILE_ATTRIBUTES) return nullptr;

        try
        {
            Windows::Foundation::Uri uri(filePath);
            std::wstring lower = filePath;
            std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
            if (lower.size() >= 4 && lower.compare(lower.size() - 4, 4, L".svg") == 0)
            {
                SvgImageSource svg(uri);
                svg.RasterizePixelWidth(128);
                svg.RasterizePixelHeight(128);
                return svg;
            }
            BitmapImage bmp;
            bmp.DecodePixelWidth(128);
            bmp.UriSource(uri);
            return bmp;
        }
        catch (...)
        {
            return nullptr;
        }
    }

    static hstring MakeMaskedCode(OtpAccount const& acc)
        {
            if (acc.isSteam) return L"•••••";
            if (acc.digits == 6) return L"••• •••";
            if (acc.digits == 7) return L"•••• •••";
            if (acc.digits == 8) return L"•••• ••••";
            int n = std::clamp(acc.digits, 4, 10);
            std::wstring s(static_cast<size_t>(n), L'•');
            if (n >= 6) s.insert(static_cast<size_t>(n / 2), L" ");
            return hstring(s);
        }

        hstring AccountItem::BuildMonogram(std::string const& title)
    {
        std::wstring w = Utf8ToWide(title);
        size_t pos = 0;
        while (pos < w.size() && iswspace(w[pos])) ++pos;
        if (pos >= w.size()) return L"2F";

        wchar_t first = w[pos];
        if (first >= 0x4E00 && first <= 0x9FFF)
            return hstring(std::wstring(1, first));

        std::wstring mono(1, static_cast<wchar_t>(towupper(first)));
        size_t spacePos = w.find(L' ', pos + 1);
        if (spacePos != std::wstring::npos && spacePos + 1 < w.size() && !iswspace(w[spacePos + 1]))
            mono.push_back(static_cast<wchar_t>(towupper(w[spacePos + 1])));
        else if (pos + 1 < w.size() && iswalnum(w[pos + 1]))
            mono.push_back(static_cast<wchar_t>(towupper(w[pos + 1])));
        return hstring(mono);
    }

    void AccountItem::ResolveLogoVisuals()
    {
        m_logoSource = nullptr;
        m_hasLogoImage = Visibility::Collapsed;
        m_hasMonogram = Visibility::Visible;

        // 1. Custom local or remote cached logo
        if ((m_account.iconType == "local" || m_account.iconType == "remote") && !m_account.iconValue.empty())
        {
            std::wstring fullPath = IconService::ResolveIconPath(m_account.iconValue);
            if (auto img = LoadLogoImage(fullPath))
            {
                m_logoSource = img;
                m_hasLogoImage = Visibility::Visible;
                m_hasMonogram = Visibility::Collapsed;
                m_avatarBrush = GetCachedLogoTileBrush(m_isDarkTheme);
                return;
            }
        }

        // 2. Built-in official HD vector SVG provider logo (theme-adapted for Light & Dark mode)
        const ProviderTemplate* prov = nullptr;
        if (m_account.iconType == "builtin" && !m_account.iconValue.empty())
            prov = ProviderCatalog::FindById(m_account.iconValue);
        else if (m_account.iconType.empty() || m_account.iconType == "auto")
            prov = ProviderCatalog::MatchByIssuer(m_account.DisplayTitle());

        if (prov && prov->id && prov->id[0] != '\0')
        {
            std::wstring assetPath = IconService::ResolveBuiltinLogoPath(prov->id, m_isDarkTheme);
            if (auto img = LoadLogoImage(assetPath))
            {
                m_logoSource = img;
                m_hasLogoImage = Visibility::Visible;
                m_hasMonogram = Visibility::Collapsed;
                m_avatarBrush = GetCachedLogoTileBrush(m_isDarkTheme);
                return;
            }
        }

        // 3. Fallback crisp monogram on deterministic Fluent accent color
        std::string hex = m_account.colorHex.empty() ? PickDefaultAccentHex(m_account.DisplayTitle()) : m_account.colorHex;
        m_avatarBrush = GetCachedAvatarBrush(hex);
    }

    void AccountItem::UpdateFromModel(OtpAccount const& account)
    {
        if (!m_decodedSecret.empty())
        {
            SecureZeroMemory(m_decodedSecret.data(), m_decodedSecret.size());
            m_decodedSecret.clear();
        }
        m_account.ClearSecure();
        m_account = account;
        auto decoded = Base32::Decode(account.secretBase32);
        m_decodedSecret = decoded ? std::move(*decoded) : std::vector<uint8_t>{};

        m_id = hstring(Utf8ToWide(account.id));
        m_displayTitle = hstring(Utf8ToWide(account.DisplayTitle()));
        m_displaySubtitle = hstring(Utf8ToWide(account.DisplaySubtitle()));
        m_monogram = BuildMonogram(account.DisplayTitle());
        m_groupTag = hstring(Utf8ToWide(account.group));
        m_isFavorite = account.isFavorite;

        if (account.isSteam)
            m_typeBadge = L"Steam";
        else if (account.type == OtpType::Hotp)
            m_typeBadge = hstring(L"HOTP #" + std::to_wstring(account.counter));
        else if (account.algorithm != OtpAlgorithm::Sha1 || account.period != 30 || account.digits != 6)
            m_typeBadge = hstring(Utf8ToWide(AlgorithmToString(account.algorithm)) + L" · " + std::to_wstring(account.period) + L"s");
        else
            m_typeBadge = L"";

        ResolveLogoVisuals();

        m_lastCodeStep = -1;
        m_lastHotpCounter = UINT64_MAX;
        m_lastTimerZone = -1;

        RaisePropertyChanged(L"DisplayTitle");
        RaisePropertyChanged(L"DisplaySubtitle");
        RaisePropertyChanged(L"HasSubtitle");
        RaisePropertyChanged(L"Monogram");
        RaisePropertyChanged(L"GroupTag");
        RaisePropertyChanged(L"HasGroupTag");
        RaisePropertyChanged(L"TypeBadge");
        RaisePropertyChanged(L"ShowTypeBadge");
        RaisePropertyChanged(L"AvatarBrush");
        RaisePropertyChanged(L"LogoSource");
        RaisePropertyChanged(L"HasLogoImage");
        RaisePropertyChanged(L"HasMonogram");
        RaisePropertyChanged(L"IsFavorite");
        RaisePropertyChanged(L"FavoriteGlyph");
        RaisePropertyChanged(L"FavoriteBrush");
        RaisePropertyChanged(L"IsHotp");
        RaisePropertyChanged(L"TotpVisibility");
        RaisePropertyChanged(L"HotpVisibility");
    }

    Visibility AccountItem::HasSubtitle() const
    {
        return m_displaySubtitle.empty() ? Visibility::Collapsed : Visibility::Visible;
    }

    Visibility AccountItem::HasGroupTag() const
    {
        return m_groupTag.empty() ? Visibility::Collapsed : Visibility::Visible;
    }

    Visibility AccountItem::ShowTypeBadge() const
    {
        return m_typeBadge.empty() ? Visibility::Collapsed : Visibility::Visible;
    }

    void AccountItem::IsFavorite(bool value)
    {
        if (m_isFavorite != value)
        {
            m_isFavorite = value;
            m_account.isFavorite = value;
            RaisePropertyChanged(L"IsFavorite");
            RaisePropertyChanged(L"FavoriteGlyph");
            RaisePropertyChanged(L"FavoriteBrush");
        }
    }

    hstring AccountItem::FavoriteGlyph() const
    {
        return m_isFavorite ? L"\uE735" : L"\uE734";
    }

    Brush AccountItem::FavoriteBrush() const
    {
        return GetCachedFavoriteBrush(m_isFavorite);
    }

    Visibility AccountItem::TotpVisibility() const
    {
        return IsHotp() ? Visibility::Collapsed : Visibility::Visible;
    }

    Visibility AccountItem::HotpVisibility() const
    {
        return IsHotp() ? Visibility::Visible : Visibility::Collapsed;
    }

    void AccountItem::IsRevealed(bool value)
    {
        if (!value)
        {
            m_revealUntil = {};
            m_revealedAtStep = -1;
        }
        if (m_isRevealed != value)
        {
            m_isRevealed = value;
            RaisePropertyChanged(L"IsRevealed");
            if (m_lastTickUnix > 0.0)
            {
                m_lastCodeStep = -1;
                m_lastHotpCounter = UINT64_MAX;
                Tick(m_lastTickUnix, m_hideCodesGlobally, m_showNextCode);
            }
        }
    }

    void AccountItem::RevealTemporarily(int durationMs)
    {
        m_revealUntil = std::chrono::steady_clock::now() + std::chrono::milliseconds(durationMs);
        if (m_account.type == OtpType::Totp && m_lastTickUnix > 0.0)
        {
            int period = m_account.period > 0 ? m_account.period : 30;
            m_revealedAtStep = static_cast<int64_t>(std::floor(m_lastTickUnix)) / period;
        }
        else
        {
            m_revealedAtStep = -1;
        }

        bool changed = !m_isRevealed;
        m_isRevealed = true;
        if (changed) RaisePropertyChanged(L"IsRevealed");
        if (m_lastTickUnix > 0.0)
        {
            m_lastCodeStep = -1;
            m_lastHotpCounter = UINT64_MAX;
            Tick(m_lastTickUnix, m_hideCodesGlobally, m_showNextCode);
        }
    }

    void AccountItem::MarkCopied()
    {
        m_isShowingCopied = true;
        m_copiedUntil = std::chrono::steady_clock::now() + std::chrono::milliseconds(1400);
        m_copyGlyph = L"\uE73E";
        m_copyTooltip = L"已复制";
        RaisePropertyChanged(L"CopyGlyph");
        RaisePropertyChanged(L"CopyTooltip");
    }

    void AccountItem::Tick(double unixTimeDouble, bool hideCodesGlobally, bool showNextCode)
    {
        m_lastTickUnix = unixTimeDouble;
        bool privacyChanged = (m_hideCodesGlobally != hideCodesGlobally) || (m_showNextCode != showNextCode);
        m_hideCodesGlobally = hideCodesGlobally;
        m_showNextCode = showNextCode;

        auto steadyNow = std::chrono::steady_clock::now();

        if (m_isShowingCopied && steadyNow >= m_copiedUntil)
        {
            m_isShowingCopied = false;
            m_copyGlyph = L"\uE8C8";
            m_copyTooltip = L"复制";
            RaisePropertyChanged(L"CopyGlyph");
            RaisePropertyChanged(L"CopyTooltip");
        }

        int64_t unixSec = static_cast<int64_t>(std::floor(unixTimeDouble));
        int period = m_account.period > 0 ? m_account.period : 30;
        int64_t currentStep = unixSec / period;

        // Auto re-hide temporarily revealed card after timeout OR TOTP period rollover
        if (m_isRevealed && hideCodesGlobally)
        {
            bool timedOut = (m_revealUntil.time_since_epoch().count() > 0 && steadyNow >= m_revealUntil);
            bool stepRotated = (m_account.type == OtpType::Totp && m_revealedAtStep >= 0 && currentStep != m_revealedAtStep);
            if (timedOut || stepRotated)
            {
                m_isRevealed = false;
                m_revealUntil = {};
                m_revealedAtStep = -1;
                RaisePropertyChanged(L"IsRevealed");
            }
        }

        bool masked = hideCodesGlobally && !m_isRevealed;
        bool maskChanged = (masked != m_lastMasked);
        m_lastMasked = masked;

        if (m_account.type == OtpType::Hotp)
        {
            if (m_lastHotpCounter != m_account.counter || privacyChanged || maskChanged)
            {
                m_lastHotpCounter = m_account.counter;
                std::string raw = OtpEngine::GenerateHotp(
                    m_decodedSecret.data(), m_decodedSecret.size(),
                    m_account.counter, m_account.algorithm, m_account.digits, m_account.isSteam);
                m_rawCode = hstring(Utf8ToWide(raw));
                m_displayCode = masked
                    ? MakeMaskedCode(m_account)
                    : hstring(Utf8ToWide(OtpEngine::FormatCodeForDisplay(raw, m_account.isSteam)));

                if (m_nextCodeVisibility != Visibility::Collapsed)
                {
                    m_nextCodeVisibility = Visibility::Collapsed;
                    RaisePropertyChanged(L"NextCodeVisibility");
                }
                RaisePropertyChanged(L"RawCode");
                RaisePropertyChanged(L"DisplayCode");
            }
            return;
        }

        double remaining = OtpEngine::GetRemainingSeconds(period, unixTimeDouble);
        int remSecInt = std::max(1, static_cast<int>(std::ceil(remaining)));

        constexpr double kRingCircumferenceUnits = 42.0973;
        double fraction = std::clamp(remaining / static_cast<double>(period), 0.0, 1.0);
        double newOffset = kRingCircumferenceUnits * (1.0 - fraction);
        if (std::abs(newOffset - m_ringDashOffset) >= 0.35 || currentStep != m_lastCodeStep)
        {
            m_ringDashOffset = newOffset;
            RaisePropertyChanged(L"RingDashOffset");
        }

        hstring newRemText(std::to_wstring(remSecInt));
        if (newRemText != m_remainingText)
        {
            m_remainingText = newRemText;
            RaisePropertyChanged(L"RemainingText");
        }

        int zone = (remSecInt <= 3) ? 2 : (remSecInt <= 7 ? 1 : 0);
        if (zone != m_lastTimerZone || !m_timerBrush)
        {
            m_lastTimerZone = zone;
            m_timerBrush = GetCachedTimerBrush(zone);
            RaisePropertyChanged(L"TimerBrush");
        }

        if (currentStep != m_lastCodeStep || privacyChanged || maskChanged)
        {
            m_lastCodeStep = currentStep;
            std::string raw = OtpEngine::GenerateHotp(
                m_decodedSecret.data(), m_decodedSecret.size(),
                static_cast<uint64_t>(std::max<int64_t>(0, currentStep)),
                m_account.algorithm, m_account.digits, m_account.isSteam);
            std::string nextRaw = OtpEngine::GenerateHotp(
                m_decodedSecret.data(), m_decodedSecret.size(),
                static_cast<uint64_t>(std::max<int64_t>(0, currentStep + 1)),
                m_account.algorithm, m_account.digits, m_account.isSteam);

            m_rawCode = hstring(Utf8ToWide(raw));
            if (masked)
            {
                m_displayCode = MakeMaskedCode(m_account);
                m_nextCodeHint = L"";
            }
            else
            {
                m_displayCode = hstring(Utf8ToWide(OtpEngine::FormatCodeForDisplay(raw, m_account.isSteam)));
                m_nextCodeHint = hstring(L"下一组 " + Utf8ToWide(OtpEngine::FormatCodeForDisplay(nextRaw, m_account.isSteam)));
            }
            RaisePropertyChanged(L"RawCode");
            RaisePropertyChanged(L"DisplayCode");
            RaisePropertyChanged(L"NextCodeHint");
        }

        Visibility wantNextVis = (showNextCode && !masked && remSecInt <= 5) ? Visibility::Visible : Visibility::Collapsed;
        if (wantNextVis != m_nextCodeVisibility)
        {
            m_nextCodeVisibility = wantNextVis;
            RaisePropertyChanged(L"NextCodeVisibility");
        }
    }

    event_token AccountItem::PropertyChanged(Microsoft::UI::Xaml::Data::PropertyChangedEventHandler const& handler)
    {
        return m_propertyChanged.add(handler);
    }

    void AccountItem::PropertyChanged(event_token const& token) noexcept
    {
        m_propertyChanged.remove(token);
    }

    void AccountItem::RaisePropertyChanged(hstring const& name)
    {
        m_propertyChanged(*this, Microsoft::UI::Xaml::Data::PropertyChangedEventArgs(name));
    }
}
