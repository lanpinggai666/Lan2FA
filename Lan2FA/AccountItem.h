#pragma once
#include "AccountItem.g.h"
#include "Core/OtpModels.h"
#include <chrono>
#include <vector>

namespace winrt::Lan2FA::implementation
{
    struct AccountItem : AccountItemT<AccountItem>
    {
        AccountItem() = default;
        explicit AccountItem(::Lan2FA::Core::OtpAccount const& account, bool isDarkTheme = false);
        ~AccountItem();

        void ClearSecrets();
        void UpdateFromModel(::Lan2FA::Core::OtpAccount const& account);
        void SetDarkTheme(bool isDarkTheme);
        void Tick(double unixTimeDouble, bool hideCodesGlobally, bool showNextCode);
        void MarkCopied();
        void RevealTemporarily(int durationMs = 5000);

        hstring Id() const { return m_id; }
        hstring DisplayTitle() const { return m_displayTitle; }
        hstring DisplaySubtitle() const { return m_displaySubtitle; }
        Microsoft::UI::Xaml::Visibility HasSubtitle() const;
        hstring Monogram() const { return m_monogram; }
        hstring GroupTag() const { return m_groupTag; }
        Microsoft::UI::Xaml::Visibility HasGroupTag() const;
        hstring TypeBadge() const { return m_typeBadge; }
        Microsoft::UI::Xaml::Visibility ShowTypeBadge() const;

        Microsoft::UI::Xaml::Media::Brush AvatarBrush() const { return m_avatarBrush; }
        Microsoft::UI::Xaml::Media::ImageSource LogoSource() const { return m_logoSource; }
        Microsoft::UI::Xaml::Visibility HasLogoImage() const { return m_hasLogoImage; }
        Microsoft::UI::Xaml::Visibility HasMonogram() const { return m_hasMonogram; }

        bool IsFavorite() const { return m_isFavorite; }
        void IsFavorite(bool value);
        hstring FavoriteGlyph() const;
        Microsoft::UI::Xaml::Media::Brush FavoriteBrush() const;

        bool IsHotp() const { return m_account.type == ::Lan2FA::Core::OtpType::Hotp; }
        Microsoft::UI::Xaml::Visibility TotpVisibility() const;
        Microsoft::UI::Xaml::Visibility HotpVisibility() const;

        hstring RawCode() const { return m_rawCode; }
        hstring DisplayCode() const { return m_displayCode; }
        hstring NextCodeHint() const { return m_nextCodeHint; }
        Microsoft::UI::Xaml::Visibility NextCodeVisibility() const { return m_nextCodeVisibility; }

        double RingDashOffset() const { return m_ringDashOffset; }
        hstring RemainingText() const { return m_remainingText; }
        Microsoft::UI::Xaml::Media::SolidColorBrush TimerBrush() const { return m_timerBrush; }

        hstring CopyGlyph() const { return m_copyGlyph; }
        hstring CopyTooltip() const { return m_copyTooltip; }

        bool IsRevealed() const { return m_isRevealed; }
        void IsRevealed(bool value);

        event_token PropertyChanged(Microsoft::UI::Xaml::Data::PropertyChangedEventHandler const& handler);
        void PropertyChanged(event_token const& token) noexcept;

        ::Lan2FA::Core::OtpAccount const& Model() const { return m_account; }

    private:
        void RaisePropertyChanged(hstring const& name);
        void ResolveLogoVisuals();
        static Microsoft::UI::Xaml::Media::SolidColorBrush GetCachedAvatarBrush(std::string const& hex);
        static Microsoft::UI::Xaml::Media::SolidColorBrush GetCachedLogoTileBrush(bool isDark);
        static Microsoft::UI::Xaml::Media::SolidColorBrush GetCachedTimerBrush(int zone);
        static Microsoft::UI::Xaml::Media::SolidColorBrush GetCachedFavoriteBrush(bool fav);
        static Microsoft::UI::Xaml::Media::ImageSource LoadLogoImage(std::wstring const& filePath);
        static hstring BuildMonogram(std::string const& title);

        ::Lan2FA::Core::OtpAccount m_account{};
        std::vector<uint8_t> m_decodedSecret;
        hstring m_id;
        hstring m_displayTitle;
        hstring m_displaySubtitle;
        hstring m_monogram;
        hstring m_groupTag;
        hstring m_typeBadge;

        Microsoft::UI::Xaml::Media::Brush m_avatarBrush{ nullptr };
        Microsoft::UI::Xaml::Media::ImageSource m_logoSource{ nullptr };
        Microsoft::UI::Xaml::Visibility m_hasLogoImage{ Microsoft::UI::Xaml::Visibility::Collapsed };
        Microsoft::UI::Xaml::Visibility m_hasMonogram{ Microsoft::UI::Xaml::Visibility::Visible };

        bool m_isDarkTheme{ false };
        bool m_isFavorite{ false };
        hstring m_rawCode{ L"------" };
        hstring m_displayCode{ L"--- ---" };
        hstring m_nextCodeHint;
        Microsoft::UI::Xaml::Visibility m_nextCodeVisibility{ Microsoft::UI::Xaml::Visibility::Collapsed };

        double m_ringDashOffset{ 0.0 };
        hstring m_remainingText{ L"30" };
        Microsoft::UI::Xaml::Media::SolidColorBrush m_timerBrush{ nullptr };
        int m_lastTimerZone{ -1 };

        bool m_isRevealed{ false };
        std::chrono::steady_clock::time_point m_revealUntil{};
        int64_t m_revealedAtStep{ -1 };
        bool m_lastMasked{ false };
        bool m_hideCodesGlobally{ false };
        bool m_showNextCode{ true };
        double m_lastTickUnix{ 0.0 };
        int64_t m_lastCodeStep{ -1 };
        uint64_t m_lastHotpCounter{ UINT64_MAX };

        hstring m_copyGlyph{ L"\uE8C8" };
        hstring m_copyTooltip{ L"复制" };
        std::chrono::steady_clock::time_point m_copiedUntil{};
        bool m_isShowingCopied{ false };

        event<Microsoft::UI::Xaml::Data::PropertyChangedEventHandler> m_propertyChanged;
    };
}

namespace winrt::Lan2FA::factory_implementation
{
    struct AccountItem : AccountItemT<AccountItem, implementation::AccountItem>
    {
    };
}
