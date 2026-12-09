#include "pch.h"
#include "UI/Dialogs.h"
#include "UI/FluentMotion.h"
#include "Core/Base32.h"
#include "Core/IconService.h"
#include "Core/OtpUriParser.h"
#include "Core/ProviderCatalog.h"
#include "Core/SecurityService.h"
#include "Core/SyncService.h"
#include <robuffer.h>
#include <UserConsentVerifierInterop.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>

using namespace winrt;
using namespace Microsoft::UI::Dispatching;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Media;
using namespace Microsoft::UI::Xaml::Media::Imaging;
using namespace ::Lan2FA::Core;

namespace Lan2FA::UI
{
    namespace
    {
        winrt::weak_ref<ContentDialog> g_activeDialog{ nullptr };
        DispatcherQueueTimer g_clipboardClearTimer{ nullptr };
        std::string g_clipboardExpectedSha256;

        struct ActiveDialogScope
        {
            ContentDialog dlg{ nullptr };
            explicit ActiveDialogScope(ContentDialog const& d) : dlg(d) { RegisterActiveContentDialog(dlg); }
            ~ActiveDialogScope() { UnregisterActiveContentDialog(dlg); }
        };

        int ComputeBackoffSeconds(int consecutiveFailures)
        {
            if (consecutiveFailures < 5) return 0;
            int shift = std::min(consecutiveFailures - 5, 4);
            return std::min(30, 2 << shift); // 2, 4, 8, 16, 30s
        }

        void AppendForgetPasswordControls(
            StackPanel const& panel,
            std::string const& forgetServerBaseUrl,
            bool* outCheckCloudReset,
            ContentDialog const& dialog,
            TextBlock const& errText)
        {
            if (outCheckCloudReset) *outCheckCloudReset = false;
            if (forgetServerBaseUrl.empty()) return;

            std::string testUrl, testErr;
            if (!SyncService::BuildForgetUrl(forgetServerBaseUrl, "sync", testUrl, testErr))
                return;

            StackPanel linkRow;
            linkRow.Orientation(Orientation::Vertical);
            linkRow.Spacing(2);

            HyperlinkButton forgetBtn;
            forgetBtn.Content(box_value(L"忘记密码 / 重置全平台应用锁"));
            forgetBtn.FontSize(12);
            forgetBtn.Padding({ 0, 2, 0, 2 });
            linkRow.Children().Append(forgetBtn);

            HyperlinkButton recheckBtn;
            recheckBtn.Content(box_value(L"我已完成重置，立即检查云端状态"));
            recheckBtn.FontSize(12);
            recheckBtn.Padding({ 0, 2, 0, 2 });
            recheckBtn.Visibility(errText.Visibility());
            if (outCheckCloudReset)
                linkRow.Children().Append(recheckBtn);

            forgetBtn.Click([forgetServerBaseUrl, errText, recheckBtn, hasRecheck = (outCheckCloudReset != nullptr)](
                                winrt::Windows::Foundation::IInspectable const&, RoutedEventArgs const&) {
                std::string err;
                if (!SyncService::OpenServerForgetPage(forgetServerBaseUrl, "sync", err))
                {
                    errText.Text(hstring(Utf8ToWide(err)));
                    errText.Visibility(Visibility::Visible);
                    return;
                }
                if (hasRecheck)
                    recheckBtn.Visibility(Visibility::Visible);
            });

            if (outCheckCloudReset)
            {
                recheckBtn.Click([outCheckCloudReset, dialog](winrt::Windows::Foundation::IInspectable const&, RoutedEventArgs const&) {
                    *outCheckCloudReset = true;
                    dialog.Hide();
                });
            }

            panel.Children().Append(linkRow);
        }

        winrt::Windows::UI::Color ParseHexColor(const std::string& hex)
        {
            if (hex.size() == 7 && hex[0] == '#')
            {
                unsigned int r = 0, g = 120, b = 212;
                if (std::sscanf(hex.c_str() + 1, "%02x%02x%02x", &r, &g, &b) == 3)
                    return winrt::Windows::UI::ColorHelper::FromArgb(255, static_cast<uint8_t>(r), static_cast<uint8_t>(g), static_cast<uint8_t>(b));
            }
            return winrt::Windows::UI::ColorHelper::FromArgb(255, 0, 120, 212);
        }

        hstring MakeMonogram(const std::string& title)
        {
            std::wstring w = Utf8ToWide(title);
            size_t pos = 0;
            while (pos < w.size() && iswspace(w[pos])) ++pos;
            if (pos >= w.size()) return L"2F";
            if (w[pos] >= 0x4E00 && w[pos] <= 0x9FFF) return hstring(std::wstring(1, w[pos]));
            std::wstring m(1, static_cast<wchar_t>(towupper(w[pos])));
            if (pos + 1 < w.size() && iswalnum(w[pos + 1]))
                m.push_back(static_cast<wchar_t>(towupper(w[pos + 1])));
            return hstring(m);
        }

        ImageSource LoadIconImageSource(std::wstring const& filePath)
        {
            if (filePath.empty() || GetFileAttributesW(filePath.c_str()) == INVALID_FILE_ATTRIBUTES)
                return nullptr;
            try
            {
                winrt::Windows::Foundation::Uri uri(filePath);
                std::wstring lower = filePath;
                std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
                if (lower.size() >= 4 && lower.compare(lower.size() - 4, 4, L".svg") == 0)
                {
                    SvgImageSource svg(uri);
                    svg.RasterizePixelWidth(144);
                    svg.RasterizePixelHeight(144);
                    return svg;
                }
                BitmapImage bmp;
                bmp.DecodePixelWidth(144);
                bmp.UriSource(uri);
                return bmp;
            }
            catch (...) { return nullptr; }
        }

        bool IsDarkXamlRoot(XamlRoot const& xamlRoot)
        {
            if (xamlRoot)
            {
                if (auto fe = xamlRoot.Content().try_as<FrameworkElement>())
                    return fe.ActualTheme() == ElementTheme::Dark;
            }
            return false;
        }

        SolidColorBrush MakeLogoTileBrush(bool isDark)
        {
            return isDark
                ? SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(20, 255, 255, 255))
                : SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(255, 246, 247, 249));
        }

        SolidColorBrush MakeSubtleTileStroke(bool isDark)
        {
            return isDark
                ? SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(32, 255, 255, 255))
                : SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(30, 0, 0, 0));
        }

        Style TryGetDialogStyle()
        {
            auto res = Application::Current().Resources();
            if (res.HasKey(box_value(L"DefaultContentDialogStyle")))
                return res.Lookup(box_value(L"DefaultContentDialogStyle")).try_as<Style>();
            return nullptr;
        }

        void ConfigureDialog(ContentDialog& dialog, XamlRoot const& xamlRoot)
        {
            dialog.XamlRoot(xamlRoot);
            if (auto st = TryGetDialogStyle()) dialog.Style(st);
            if (xamlRoot)
            {
                if (auto fe = xamlRoot.Content().try_as<FrameworkElement>())
                    dialog.RequestedTheme(fe.ActualTheme());
            }
        }

        // Build a crisp avatar tile showing built-in theme-adapted HD SVG logo or monogram
        Border CreateProviderBadge(const std::string& title, const std::string& fallbackHex, double size, bool isDark)
        {
            Border avatar;
            avatar.Width(size);
            avatar.Height(size);
            double r = size * 0.22;
            avatar.CornerRadius({ r, r, r, r });
            avatar.BorderThickness({ 1, 1, 1, 1 });
            avatar.BorderBrush(MakeSubtleTileStroke(isDark));

            const ProviderTemplate* prov = ProviderCatalog::MatchByIssuer(title);
            if (prov && prov->id && prov->id[0])
            {
                if (auto imgSrc = LoadIconImageSource(IconService::ResolveBuiltinLogoPath(prov->id, isDark)))
                {
                    avatar.Background(MakeLogoTileBrush(isDark));
                    Image img;
                    img.Source(imgSrc);
                    img.Stretch(Stretch::Uniform);
                    double pad = size >= 44.0 ? 5.0 : 4.0;
                    img.Margin({ pad, pad, pad, pad });
                    avatar.Child(img);
                    return avatar;
                }
            }

            std::string color = (prov && prov->brandColorHex && prov->brandColorHex[0])
                ? std::string(prov->brandColorHex)
                : (fallbackHex.empty() ? PickDefaultAccentHex(title) : fallbackHex);
            avatar.Background(SolidColorBrush(ParseHexColor(color)));

            TextBlock mono;
            mono.Text(MakeMonogram(title));
            mono.Foreground(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(255, 255, 255, 255)));
            mono.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            mono.HorizontalAlignment(HorizontalAlignment::Center);
            mono.VerticalAlignment(VerticalAlignment::Center);
            avatar.Child(mono);
            return avatar;
        }
    }

    WriteableBitmap BgraToWriteableBitmap(const BgraImage& img)
    {
        if (img.width <= 0 || img.height <= 0 || img.pixels.empty()) return nullptr;
        WriteableBitmap wb(img.width, img.height);
        auto buffer = wb.PixelBuffer();
        auto byteAccess = buffer.as<::Windows::Storage::Streams::IBufferByteAccess>();
        uint8_t* dst = nullptr;
        if (SUCCEEDED(byteAccess->Buffer(&dst)) && dst)
            std::memcpy(dst, img.pixels.data(), std::min<size_t>(img.pixels.size(), buffer.Capacity()));
        wb.Invalidate();
        return wb;
    }

    winrt::Windows::Foundation::IAsyncOperation<bool> ShowManualAccountDialogAsync(
        XamlRoot xamlRoot,
        HWND ownerHwnd,
        DispatcherQueue dispatcher,
        OtpAccount& inOutAccount,
        bool isEditing)
    {
        ContentDialog dialog;
        ConfigureDialog(dialog, xamlRoot);
        dialog.Title(box_value(isEditing ? L"编辑账户" : L"添加账户"));
        dialog.PrimaryButtonText(isEditing ? L"保存" : L"添加");
        dialog.CloseButtonText(L"取消");
        dialog.DefaultButton(ContentDialogButton::Primary);

        StackPanel root;
        root.Spacing(10);
        root.MinWidth(430);

        InfoBar errBar;
        errBar.Severity(InfoBarSeverity::Error);
        errBar.IsClosable(false);
        errBar.IsOpen(false);
        root.Children().Append(errBar);

        // Shared mutable logo state during dialog editing (cleaned up on cancel if newly created)
        struct LogoDraftState
        {
            std::string iconType;
            std::string iconValue;
            std::string iconSourceUrl;
            std::string colorHex;
            std::vector<std::string> tempCreatedFiles;
            bool downloading = false;
        };
        auto logoState = std::make_shared<LogoDraftState>();
        logoState->iconType = inOutAccount.iconType;
        logoState->iconValue = inOutAccount.iconValue;
        logoState->iconSourceUrl = inOutAccount.iconSourceUrl;
        logoState->colorHex = inOutAccount.colorHex;

        // ==================== PROVIDER + LOGO ROW ====================
        Grid providerRow;
        providerRow.ColumnSpacing(12);
        ColumnDefinition pc0, pc1;
        pc0.Width(GridLengthHelper::Auto());
        pc1.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        providerRow.ColumnDefinitions().Append(pc0);
        providerRow.ColumnDefinitions().Append(pc1);

        bool isDark = IsDarkXamlRoot(xamlRoot);

        // Live 54x54 Logo Preview Box
        Border logoPreviewBox;
        logoPreviewBox.Width(54);
        logoPreviewBox.Height(54);
        logoPreviewBox.CornerRadius({ 10, 10, 10, 10 });
        logoPreviewBox.BorderThickness({ 1, 1, 1, 1 });
        logoPreviewBox.BorderBrush(MakeSubtleTileStroke(isDark));
        logoPreviewBox.VerticalAlignment(VerticalAlignment::Bottom);
        Grid logoPreviewInner;

        Image previewImg;
        previewImg.Margin({ 5, 5, 5, 5 });
        previewImg.Stretch(Stretch::Uniform);
        previewImg.Visibility(Visibility::Collapsed);
        logoPreviewInner.Children().Append(previewImg);

        TextBlock previewMono;
        previewMono.FontSize(19);
        previewMono.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
        previewMono.Foreground(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(255, 255, 255, 255)));
        previewMono.HorizontalAlignment(HorizontalAlignment::Center);
        previewMono.VerticalAlignment(VerticalAlignment::Center);
        logoPreviewInner.Children().Append(previewMono);

        logoPreviewBox.Child(logoPreviewInner);
        Grid::SetColumn(logoPreviewBox, 0);
        providerRow.Children().Append(logoPreviewBox);

        // Editable Provider Dropdown (57 TOTP-verified providers + custom input)
        ComboBox providerCombo;
        providerCombo.Header(box_value(L"提供商"));
        providerCombo.IsEditable(true);
        providerCombo.PlaceholderText(L"选择或输入服务商");
        providerCombo.HorizontalAlignment(HorizontalAlignment::Stretch);
        providerCombo.MaxDropDownHeight(320);

        const auto& catalog = ProviderCatalog::GetAll();
        int matchedInitialIdx = -1;
        for (size_t i = 0; i < catalog.size(); ++i)
        {
            hstring name(Utf8ToWide(catalog[i].displayName));
            providerCombo.Items().Append(box_value(name));
            if (matchedInitialIdx < 0 && !inOutAccount.issuer.empty())
            {
                if (inOutAccount.issuer == catalog[i].displayName)
                    matchedInitialIdx = static_cast<int>(i);
            }
        }
        if (matchedInitialIdx >= 0)
            providerCombo.SelectedIndex(matchedInitialIdx);
        else if (!inOutAccount.issuer.empty())
            providerCombo.Text(hstring(Utf8ToWide(inOutAccount.issuer)));

        Grid::SetColumn(providerCombo, 1);
        providerRow.Children().Append(providerCombo);
        root.Children().Append(providerRow);

        // Logo source action strip (Local / Remote URL / Reset) + Template badge
        Grid logoActionsGrid;
        logoActionsGrid.ColumnSpacing(8);
        ColumnDefinition lac0, lac1;
        lac0.Width(GridLengthHelper::Auto());
        lac1.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        logoActionsGrid.ColumnDefinitions().Append(lac0);
        logoActionsGrid.ColumnDefinitions().Append(lac1);

        StackPanel logoBtnBar;
        logoBtnBar.Orientation(Orientation::Horizontal);
        logoBtnBar.Spacing(6);

        Button localLogoBtn;
        localLogoBtn.Content(box_value(L"本地 Logo"));
        localLogoBtn.Padding({ 10, 4, 10, 4 });
        localLogoBtn.FontSize(12);

        Button remoteLogoToggleBtn;
        remoteLogoToggleBtn.Content(box_value(L"远程 Logo"));
        remoteLogoToggleBtn.Padding({ 10, 4, 10, 4 });
        remoteLogoToggleBtn.FontSize(12);

        Button resetLogoBtn;
        resetLogoBtn.Content(box_value(L"重置"));
        resetLogoBtn.Padding({ 8, 4, 8, 4 });
        resetLogoBtn.FontSize(12);
        resetLogoBtn.Visibility((logoState->iconType == "local" || logoState->iconType == "remote")
            ? Visibility::Visible : Visibility::Collapsed);

        logoBtnBar.Children().Append(localLogoBtn);
        logoBtnBar.Children().Append(remoteLogoToggleBtn);
        logoBtnBar.Children().Append(resetLogoBtn);
        Grid::SetColumn(logoBtnBar, 0);
        logoActionsGrid.Children().Append(logoBtnBar);

        TextBlock templateHintText;
        templateHintText.FontSize(11);
        templateHintText.Opacity(0.68);
        templateHintText.VerticalAlignment(VerticalAlignment::Center);
        templateHintText.HorizontalAlignment(HorizontalAlignment::Right);
        templateHintText.TextTrimming(TextTrimming::CharacterEllipsis);
        Grid::SetColumn(templateHintText, 1);
        logoActionsGrid.Children().Append(templateHintText);
        root.Children().Append(logoActionsGrid);

        // Collapsible Remote Logo URL Input Row
        Grid remoteUrlRow;
        remoteUrlRow.ColumnSpacing(8);
        remoteUrlRow.Visibility(Visibility::Collapsed);
        ColumnDefinition rc0, rc1;
        rc0.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        rc1.Width(GridLengthHelper::Auto());
        remoteUrlRow.ColumnDefinitions().Append(rc0);
        remoteUrlRow.ColumnDefinitions().Append(rc1);

        TextBox remoteUrlBox;
        remoteUrlBox.PlaceholderText(L"输入图片 URL 或域名（如 github.com）");
        remoteUrlBox.Text(hstring(Utf8ToWide(logoState->iconSourceUrl)));
        Grid::SetColumn(remoteUrlBox, 0);
        remoteUrlRow.Children().Append(remoteUrlBox);

        Button fetchRemoteBtn;
        fetchRemoteBtn.Content(box_value(L"获取"));
        fetchRemoteBtn.VerticalAlignment(VerticalAlignment::Center);
        if (auto accSt = Application::Current().Resources().TryLookup(box_value(L"AccentButtonStyle")).try_as<Style>())
            fetchRemoteBtn.Style(accSt);
        Grid::SetColumn(fetchRemoteBtn, 1);
        remoteUrlRow.Children().Append(fetchRemoteBtn);
        root.Children().Append(remoteUrlRow);

        // ==================== ACCOUNT & SECRET ====================
        TextBox accountBox;
        accountBox.Header(box_value(L"账户"));
        accountBox.PlaceholderText(L"user@example.com");
        accountBox.Text(hstring(Utf8ToWide(inOutAccount.name)));
        root.Children().Append(accountBox);

        PasswordBox secretBox;
        secretBox.Header(box_value(L"密钥 *"));
        secretBox.PlaceholderText(L"Base32");
        secretBox.PasswordRevealMode(PasswordRevealMode::Peek);
        secretBox.Password(hstring(Utf8ToWide(inOutAccount.secretBase32)));
        root.Children().Append(secretBox);

        // ==================== TEMPLATE-DRIVEN OTP SETTINGS ====================
        Grid row1;
        row1.ColumnSpacing(10);
        ColumnDefinition c1, c2;
        c1.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        c2.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        row1.ColumnDefinitions().Append(c1);
        row1.ColumnDefinitions().Append(c2);

        ComboBox typeCombo;
        typeCombo.Header(box_value(L"类型"));
        typeCombo.HorizontalAlignment(HorizontalAlignment::Stretch);
        typeCombo.Items().Append(box_value(L"TOTP"));
        typeCombo.Items().Append(box_value(L"HOTP"));
        typeCombo.Items().Append(box_value(L"Steam"));
        int initialType = inOutAccount.isSteam ? 2 : (inOutAccount.type == OtpType::Hotp ? 1 : 0);
        typeCombo.SelectedIndex(initialType);
        Grid::SetColumn(typeCombo, 0);
        row1.Children().Append(typeCombo);

        ComboBox algoCombo;
        algoCombo.Header(box_value(L"算法"));
        algoCombo.HorizontalAlignment(HorizontalAlignment::Stretch);
        algoCombo.Items().Append(box_value(L"SHA-1"));
        algoCombo.Items().Append(box_value(L"SHA-256"));
        algoCombo.Items().Append(box_value(L"SHA-512"));
        algoCombo.SelectedIndex(static_cast<int>(inOutAccount.algorithm));
        Grid::SetColumn(algoCombo, 1);
        row1.Children().Append(algoCombo);
        root.Children().Append(row1);

        Grid row2;
        row2.ColumnSpacing(10);
        ColumnDefinition c3, c4;
        c3.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        c4.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        row2.ColumnDefinitions().Append(c3);
        row2.ColumnDefinitions().Append(c4);

        ComboBox digitsCombo;
        digitsCombo.Header(box_value(L"位数"));
        digitsCombo.HorizontalAlignment(HorizontalAlignment::Stretch);
        digitsCombo.Items().Append(box_value(L"6"));
        digitsCombo.Items().Append(box_value(L"7"));
        digitsCombo.Items().Append(box_value(L"8"));
        digitsCombo.SelectedIndex((inOutAccount.digits == 8) ? 2 : (inOutAccount.digits == 7 ? 1 : 0));
        digitsCombo.IsEnabled(initialType != 2);
        Grid::SetColumn(digitsCombo, 0);
        row2.Children().Append(digitsCombo);

        TextBox periodOrCounterBox;
        periodOrCounterBox.Header(box_value(initialType == 1 ? L"计数器" : L"周期 (秒)"));
        periodOrCounterBox.Text(hstring(initialType == 1
            ? std::to_wstring(inOutAccount.counter)
            : std::to_wstring(inOutAccount.period > 0 ? inOutAccount.period : 30)));
        Grid::SetColumn(periodOrCounterBox, 1);
        row2.Children().Append(periodOrCounterBox);
        root.Children().Append(row2);

        Grid row3;
        row3.ColumnSpacing(10);
        ColumnDefinition c5, c6;
        c5.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        c6.Width(GridLengthHelper::Auto());
        row3.ColumnDefinitions().Append(c5);
        row3.ColumnDefinitions().Append(c6);

        TextBox groupBox;
        groupBox.Header(box_value(L"分组"));
        groupBox.PlaceholderText(L"可选");
        groupBox.Text(hstring(Utf8ToWide(inOutAccount.group)));
        Grid::SetColumn(groupBox, 0);
        row3.Children().Append(groupBox);

        CheckBox favCheck;
        favCheck.Content(box_value(L"收藏"));
        favCheck.IsChecked(inOutAccount.isFavorite);
        favCheck.VerticalAlignment(VerticalAlignment::Bottom);
        favCheck.Margin({ 0, 0, 0, 4 });
        Grid::SetColumn(favCheck, 1);
        row3.Children().Append(favCheck);
        root.Children().Append(row3);

        // ==================== LIVE LOGO & TEMPLATE LOGIC ====================
        auto refreshLogoPreview = [=]() {
            std::string providerText = WideToUtf8(providerCombo.Text());
            std::string titleSeed = !providerText.empty() ? providerText : WideToUtf8(accountBox.Text());

            bool isCustom = (logoState->iconType == "local" || logoState->iconType == "remote") && !logoState->iconValue.empty();
            resetLogoBtn.Visibility(isCustom ? Visibility::Visible : Visibility::Collapsed);

            if (isCustom)
            {
                std::wstring fullPath = IconService::ResolveIconPath(logoState->iconValue);
                if (auto img = LoadIconImageSource(fullPath))
                {
                    previewImg.Source(img);
                    previewImg.Visibility(Visibility::Visible);
                    previewMono.Visibility(Visibility::Collapsed);
                    logoPreviewBox.Background(MakeLogoTileBrush(isDark));
                    return;
                }
            }

            const ProviderTemplate* prov = nullptr;
            if (logoState->iconType == "builtin" && !logoState->iconValue.empty())
                prov = ProviderCatalog::FindById(logoState->iconValue);
            if (!prov)
                prov = ProviderCatalog::MatchByIssuer(providerText);

            if (prov && prov->id && prov->id[0])
            {
                if (auto img = LoadIconImageSource(IconService::ResolveBuiltinLogoPath(prov->id, isDark)))
                {
                    previewImg.Source(img);
                    previewImg.Visibility(Visibility::Visible);
                    previewMono.Visibility(Visibility::Collapsed);
                    logoPreviewBox.Background(MakeLogoTileBrush(isDark));
                    return;
                }
            }

            previewImg.Visibility(Visibility::Collapsed);
            previewMono.Visibility(Visibility::Visible);
            previewMono.Text(MakeMonogram(titleSeed.empty() ? "2FA" : titleSeed));
            std::string hex = prov ? std::string(prov->brandColorHex) : PickDefaultAccentHex(titleSeed);
            logoPreviewBox.Background(SolidColorBrush(ParseHexColor(hex)));
        };

        auto suppressTypeReset = std::make_shared<bool>(false);
        typeCombo.SelectionChanged([=](auto&&, auto&&) {
            int idx = typeCombo.SelectedIndex();
            digitsCombo.IsEnabled(idx != 2);
            if (*suppressTypeReset) return;
            periodOrCounterBox.Header(box_value(idx == 1 ? L"计数器" : L"周期 (秒)"));
            periodOrCounterBox.Text(idx == 1 ? L"0" : L"30");
        });

        auto applyProviderTemplate = [=](const ProviderTemplate* prov) {
            if (!prov)
            {
                templateHintText.Text(L"");
                refreshLogoPreview();
                return;
            }

            // Apply provider's built-in logo if user hasn't picked a custom local/remote logo
            if (logoState->iconType != "local" && logoState->iconType != "remote")
            {
                logoState->iconType = "builtin";
                logoState->iconValue = prov->id;
            }
            logoState->colorHex = prov->brandColorHex;

            *suppressTypeReset = true;
            int targetTypeIdx = prov->isSteam ? 2 : (prov->defaultType == OtpType::Hotp ? 1 : 0);
            typeCombo.SelectedIndex(targetTypeIdx);
            algoCombo.SelectedIndex(static_cast<int>(prov->defaultAlgorithm));
            digitsCombo.IsEnabled(!prov->isSteam);
            if (!prov->isSteam)
                digitsCombo.SelectedIndex(prov->defaultDigits == 8 ? 2 : (prov->defaultDigits == 7 ? 1 : 0));

            if (prov->defaultType == OtpType::Hotp)
            {
                periodOrCounterBox.Header(box_value(L"计数器"));
                periodOrCounterBox.Text(L"0");
            }
            else
            {
                periodOrCounterBox.Header(box_value(L"周期 (秒)"));
                periodOrCounterBox.Text(hstring(std::to_wstring(prov->defaultPeriod)));
            }
            *suppressTypeReset = false;

            if (prov->defaultGroup && prov->defaultGroup[0] != '\0')
                groupBox.Text(hstring(Utf8ToWide(prov->defaultGroup)));

            std::wstring hint = prov->isSteam
                ? L"模板: Steam · 5位 · 30s"
                : (prov->defaultType == OtpType::Hotp
                    ? L"模板: HOTP · " + std::to_wstring(prov->defaultDigits) + L"位"
                    : L"模板: TOTP · " + std::to_wstring(prov->defaultDigits) + L"位 · " + std::to_wstring(prov->defaultPeriod) + L"s");
            templateHintText.Text(hstring(hint));
            refreshLogoPreview();
            FluentMotion::AnimatePopIn(logoPreviewBox, 0.88f, 4.0f, 180, 27.0f, 27.0f);
        };

        providerCombo.SelectionChanged([=](auto&&, auto&&) {
            int idx = providerCombo.SelectedIndex();
            const auto& all = ProviderCatalog::GetAll();
            if (idx >= 0 && static_cast<size_t>(idx) < all.size())
            {
                applyProviderTemplate(&all[static_cast<size_t>(idx)]);
            }
        });

        providerCombo.TextSubmitted([=](ComboBox const&, ComboBoxTextSubmittedEventArgs const& args) {
            std::string typed = WideToUtf8(args.Text());
            const ProviderTemplate* prov = ProviderCatalog::MatchByIssuer(typed);
            if (prov)
            {
                applyProviderTemplate(prov);
            }
            else
            {
                if (logoState->iconType == "builtin")
                {
                    logoState->iconType.clear();
                    logoState->iconValue.clear();
                }
                templateHintText.Text(L"");
                refreshLogoPreview();
            }
        });

        // Pick Local Logo Image
        localLogoBtn.Click([=](auto&&, auto&&) -> fire_and_forget {
            winrt::Windows::Storage::Pickers::FileOpenPicker picker;
            picker.as<IInitializeWithWindow>()->Initialize(ownerHwnd);
            picker.ViewMode(winrt::Windows::Storage::Pickers::PickerViewMode::Thumbnail);
            picker.SuggestedStartLocation(winrt::Windows::Storage::Pickers::PickerLocationId::PicturesLibrary);
            picker.FileTypeFilter().Append(L".png");
            picker.FileTypeFilter().Append(L".jpg");
            picker.FileTypeFilter().Append(L".jpeg");
            picker.FileTypeFilter().Append(L".webp");
            picker.FileTypeFilter().Append(L".ico");
            picker.FileTypeFilter().Append(L".bmp");
            picker.FileTypeFilter().Append(L".gif");
            picker.FileTypeFilter().Append(L".svg");

            auto file = co_await picker.PickSingleFileAsync();
            if (!file) co_return;

            std::wstring srcPath(file.Path());
            co_await resume_background();
            auto cached = IconService::ImportLocalIcon(srcPath);
            co_await wil::resume_foreground(dispatcher);

            if (cached)
            {
                logoState->iconType = "local";
                logoState->iconValue = *cached;
                logoState->iconSourceUrl.clear();
                logoState->tempCreatedFiles.push_back(*cached);
                errBar.IsOpen(false);
                refreshLogoPreview();
            }
            else
            {
                errBar.Message(L"无法读取所选 Logo 图片");
                errBar.IsOpen(true);
            }
        });

        // Toggle Remote Logo URL bar
        remoteLogoToggleBtn.Click([=](auto&&, auto&&) {
            bool show = (remoteUrlRow.Visibility() == Visibility::Collapsed);
            remoteUrlRow.Visibility(show ? Visibility::Visible : Visibility::Collapsed);
            if (show)
            {
                FluentMotion::AnimatePageEntrance(remoteUrlRow, -8.0f, 175);
                remoteUrlBox.Focus(FocusState::Programmatic);
            }
        });

        // Download Remote Logo URL / Domain Favicon
        fetchRemoteBtn.Click([=](auto&&, auto&&) -> fire_and_forget {
            if (logoState->downloading) co_return;
            std::string url = WideToUtf8(remoteUrlBox.Text());
            if (url.empty())
            {
                errBar.Message(L"请输入图片 URL 或域名");
                errBar.IsOpen(true);
                co_return;
            }

            logoState->downloading = true;
            fetchRemoteBtn.IsEnabled(false);
            fetchRemoteBtn.Content(box_value(L"获取中..."));
            errBar.IsOpen(false);

            co_await resume_background();
            auto cached = IconService::DownloadRemoteIcon(url);
            co_await wil::resume_foreground(dispatcher);

            logoState->downloading = false;
            fetchRemoteBtn.IsEnabled(true);
            fetchRemoteBtn.Content(box_value(L"获取"));

            if (cached)
            {
                logoState->iconType = "remote";
                logoState->iconValue = *cached;
                logoState->iconSourceUrl = url;
                logoState->tempCreatedFiles.push_back(*cached);
                remoteUrlRow.Visibility(Visibility::Collapsed);
                refreshLogoPreview();
            }
            else
            {
                errBar.Message(L"远程 Logo 获取失败，请检查链接或网络");
                errBar.IsOpen(true);
            }
        });

        // Reset Custom Logo back to built-in provider vector / monogram
        resetLogoBtn.Click([=](auto&&, auto&&) {
            logoState->iconType.clear();
            logoState->iconValue.clear();
            logoState->iconSourceUrl.clear();
            remoteUrlRow.Visibility(Visibility::Collapsed);
            if (const auto* prov = ProviderCatalog::MatchByIssuer(WideToUtf8(providerCombo.Text())))
            {
                logoState->iconType = "builtin";
                logoState->iconValue = prov->id;
            }
            refreshLogoPreview();
        });

        refreshLogoPreview();

        ScrollViewer sv;
        sv.Content(root);
        sv.MaxHeight(540);
        dialog.Content(sv);

        bool validated = false;
        std::string oldCustomFile = (inOutAccount.iconType == "local" || inOutAccount.iconType == "remote")
            ? inOutAccount.iconValue : "";

        dialog.PrimaryButtonClick([&](ContentDialog const&, ContentDialogButtonClickEventArgs const& args) {
            std::string rawSecret = WideToUtf8(secretBox.Password());
            if (!Base32::IsValid(rawSecret))
            {
                if (!rawSecret.empty()) SecureZeroMemory(rawSecret.data(), rawSecret.size());
                errBar.Message(L"密钥格式无效");
                errBar.IsOpen(true);
                args.Cancel(true);
                return;
            }

            std::string issuer = WideToUtf8(providerCombo.Text());
            std::string name = WideToUtf8(accountBox.Text());
            if (issuer.empty() && name.empty())
            {
                SecureZeroMemory(rawSecret.data(), rawSecret.size());
                errBar.Message(L"请填写提供商或账户");
                errBar.IsOpen(true);
                args.Cancel(true);
                return;
            }

            if (inOutAccount.id.empty()) inOutAccount.id = GenerateUuidV4();
            inOutAccount.issuer = issuer;
            inOutAccount.name = name;
            inOutAccount.secretBase32 = Base32::Normalize(rawSecret);
            SecureZeroMemory(rawSecret.data(), rawSecret.size());

            int tIdx = typeCombo.SelectedIndex();
            inOutAccount.isSteam = (tIdx == 2);
            inOutAccount.type = (tIdx == 1) ? OtpType::Hotp : OtpType::Totp;
            inOutAccount.algorithm = static_cast<OtpAlgorithm>(std::clamp(algoCombo.SelectedIndex(), 0, 2));

            if (inOutAccount.isSteam)
                inOutAccount.digits = 5;
            else
                inOutAccount.digits = (digitsCombo.SelectedIndex() == 2) ? 8 : (digitsCombo.SelectedIndex() == 1 ? 7 : 6);

            std::string numStr = WideToUtf8(periodOrCounterBox.Text());
            if (inOutAccount.type == OtpType::Hotp)
            {
                try { inOutAccount.counter = std::stoull(numStr); } catch (...) { inOutAccount.counter = 0; }
                inOutAccount.period = 30;
            }
            else
            {
                try { int p = std::stoi(numStr); inOutAccount.period = (p >= 5 && p <= 3600) ? p : 30; }
                catch (...) { inOutAccount.period = 30; }
            }

            inOutAccount.group = WideToUtf8(groupBox.Text());
            inOutAccount.isFavorite = favCheck.IsChecked().GetBoolean();

            // Persist chosen logo
            inOutAccount.iconType = logoState->iconType;
            inOutAccount.iconValue = logoState->iconValue;
            inOutAccount.iconSourceUrl = logoState->iconSourceUrl;
            if (inOutAccount.iconType.empty())
            {
                if (const auto* prov = ProviderCatalog::MatchByIssuer(inOutAccount.DisplayTitle()))
                {
                    inOutAccount.iconType = "builtin";
                    inOutAccount.iconValue = prov->id;
                }
            }
            inOutAccount.colorHex = PickDefaultAccentHex(inOutAccount.DisplayTitle());
            if (inOutAccount.createdAt == 0) inOutAccount.createdAt = GetCurrentUnixTimeSeconds();
            validated = true;
        });

        ActiveDialogScope activeScope(dialog);
        auto result = co_await dialog.ShowAsync();
        secretBox.Password(L"");
        bool accepted = (result == ContentDialogResult::Primary && validated);

        // Clean up unused temporary cached icon files
        for (const auto& tmpFile : logoState->tempCreatedFiles)
        {
            if (!accepted || tmpFile != inOutAccount.iconValue)
                IconService::DeleteCachedIcon(tmpFile);
        }
        if (accepted && !oldCustomFile.empty() && oldCustomFile != inOutAccount.iconValue)
        {
            IconService::DeleteCachedIcon(oldCustomFile);
        }

        co_return accepted;
    }

    winrt::Windows::Foundation::IAsyncOperation<bool> ShowImportPreviewDialogAsync(
        XamlRoot xamlRoot,
        std::vector<OtpAccount> candidates,
        std::unordered_set<std::string> existingDedupKeys,
        hstring /*sourceDescription*/,
        std::vector<OtpAccount>& outSelected)
    {
        outSelected.clear();
        if (candidates.empty()) co_return false;

        std::vector<OtpAccount> uniqueCandidates;
        std::unordered_set<std::string> batchSeen;
        for (auto& c : candidates)
        {
            if (batchSeen.insert(c.DedupKey()).second)
                uniqueCandidates.push_back(std::move(c));
        }

        ContentDialog dialog;
        ConfigureDialog(dialog, xamlRoot);
        dialog.Title(box_value(hstring(L"发现 " + std::to_wstring(uniqueCandidates.size()) + L" 个账户")));
        dialog.CloseButtonText(L"取消");
        dialog.DefaultButton(ContentDialogButton::Primary);

        StackPanel root;
        root.Spacing(10);
        root.MinWidth(430);

        size_t newCount = 0;
        std::vector<bool> isDup(uniqueCandidates.size(), false);
        for (size_t i = 0; i < uniqueCandidates.size(); ++i)
        {
            isDup[i] = existingDedupKeys.count(uniqueCandidates[i].DedupKey()) > 0;
            if (!isDup[i]) ++newCount;
        }

        CheckBox selectAllBox;
        selectAllBox.Content(box_value(L"全选"));
        selectAllBox.IsChecked(newCount == uniqueCandidates.size());
        root.Children().Append(selectAllBox);

        StackPanel listPanel;
        listPanel.Spacing(6);

        std::vector<CheckBox> rowChecks;
        rowChecks.reserve(uniqueCandidates.size());

        auto updatePrimaryText = [&]() {
            size_t count = 0;
            for (auto const& cb : rowChecks)
                if (cb.IsChecked() && cb.IsChecked().GetBoolean()) ++count;
            dialog.PrimaryButtonText(hstring(L"导入 (" + std::to_wstring(count) + L")"));
            dialog.IsPrimaryButtonEnabled(count > 0);
        };

        bool isDark = IsDarkXamlRoot(xamlRoot);
        SolidColorBrush cardBg(isDark
            ? winrt::Windows::UI::ColorHelper::FromArgb(14, 255, 255, 255)
            : winrt::Windows::UI::ColorHelper::FromArgb(179, 255, 255, 255));
        SolidColorBrush cardStroke(isDark
            ? winrt::Windows::UI::ColorHelper::FromArgb(26, 255, 255, 255)
            : winrt::Windows::UI::ColorHelper::FromArgb(18, 0, 0, 0));

        for (size_t i = 0; i < uniqueCandidates.size(); ++i)
        {
            const auto& acc = uniqueCandidates[i];

            Border card;
            card.CornerRadius({ 8, 8, 8, 8 });
            card.BorderThickness({ 1, 1, 1, 1 });
            card.Padding({ 10, 8, 10, 8 });
            if (cardBg) card.Background(cardBg);
            if (cardStroke) card.BorderBrush(cardStroke);

            Grid g;
            g.ColumnSpacing(10);
            ColumnDefinition col0, col1, col2, col3;
            col0.Width(GridLengthHelper::Auto());
            col1.Width(GridLengthHelper::Auto());
            col2.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
            col3.Width(GridLengthHelper::Auto());
            g.ColumnDefinitions().Append(col0);
            g.ColumnDefinitions().Append(col1);
            g.ColumnDefinitions().Append(col2);
            g.ColumnDefinitions().Append(col3);

            CheckBox cb;
            cb.MinWidth(0);
            cb.IsChecked(!isDup[i]);
            cb.VerticalAlignment(VerticalAlignment::Center);
            cb.Checked([&](auto&&, auto&&) { updatePrimaryText(); });
            cb.Unchecked([&](auto&&, auto&&) { updatePrimaryText(); });
            Grid::SetColumn(cb, 0);
            g.Children().Append(cb);
            rowChecks.push_back(cb);

            Border avatar = CreateProviderBadge(acc.DisplayTitle(), acc.colorHex, 34, IsDarkXamlRoot(xamlRoot));
            Grid::SetColumn(avatar, 1);
            g.Children().Append(avatar);

            StackPanel info;
            info.VerticalAlignment(VerticalAlignment::Center);
            TextBlock titleTb;
            titleTb.Text(hstring(Utf8ToWide(acc.DisplayTitle())));
            titleTb.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            titleTb.TextTrimming(TextTrimming::CharacterEllipsis);
            info.Children().Append(titleTb);

            if (!acc.DisplaySubtitle().empty())
            {
                TextBlock subTb;
                subTb.Text(hstring(Utf8ToWide(acc.DisplaySubtitle())));
                subTb.FontSize(12);
                subTb.Opacity(0.72);
                subTb.TextTrimming(TextTrimming::CharacterEllipsis);
                info.Children().Append(subTb);
            }
            Grid::SetColumn(info, 2);
            g.Children().Append(info);

            if (isDup[i])
            {
                Border dupBadge;
                dupBadge.CornerRadius({ 4, 4, 4, 4 });
                dupBadge.Padding({ 7, 2, 7, 2 });
                dupBadge.VerticalAlignment(VerticalAlignment::Center);
                dupBadge.Background(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(45, 247, 168, 0)));
                TextBlock dupTxt;
                dupTxt.Text(L"重复");
                dupTxt.FontSize(11);
                dupTxt.Foreground(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(255, 210, 140, 0)));
                dupBadge.Child(dupTxt);
                Grid::SetColumn(dupBadge, 3);
                g.Children().Append(dupBadge);
            }

            card.Child(g);
            listPanel.Children().Append(card);
        }

        selectAllBox.Click([&](auto&&, auto&&) {
            bool target = selectAllBox.IsChecked() && selectAllBox.IsChecked().GetBoolean();
            for (auto const& cb : rowChecks) cb.IsChecked(target);
            updatePrimaryText();
        });

        updatePrimaryText();

        ScrollViewer sv;
        sv.Content(listPanel);
        sv.MaxHeight(350);
        sv.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);
        root.Children().Append(sv);

        dialog.Content(root);
        ActiveDialogScope activeScope(dialog);
        auto resDlg = co_await dialog.ShowAsync();
        if (resDlg == ContentDialogResult::Primary)
        {
            for (size_t i = 0; i < uniqueCandidates.size(); ++i)
            {
                if (rowChecks[i].IsChecked() && rowChecks[i].IsChecked().GetBoolean())
                    outSelected.push_back(uniqueCandidates[i]);
            }
            co_return !outSelected.empty();
        }
        co_return false;
    }

    void RegisterActiveContentDialog(ContentDialog const& dialog)
    {
        g_activeDialog = dialog;
    }

    void UnregisterActiveContentDialog(ContentDialog const& dialog)
    {
        if (auto cur = g_activeDialog.get(); cur == dialog)
            g_activeDialog = nullptr;
    }

    void DismissActiveContentDialog()
    {
        if (auto cur = g_activeDialog.get())
        {
            g_activeDialog = nullptr;
            try { cur.Hide(); } catch (...) {}
        }
    }

    void CopySensitiveTextToClipboard(
        std::wstring_view text,
        DispatcherQueue const& dispatcher,
        int autoClearSeconds)
    {
        using namespace winrt::Windows::ApplicationModel::DataTransfer;
        std::string utf8 = WideToUtf8(text);
        std::string expectedHash = SyncService::ComputeSha256Hex(
            reinterpret_cast<const uint8_t*>(utf8.data()), utf8.size());
        if (!utf8.empty()) SecureZeroMemory(utf8.data(), utf8.size());

        DataPackage dp;
        dp.SetText(hstring(text));

        ClipboardContentOptions opts;
        opts.IsAllowedInHistory(false);
        opts.IsRoamable(false);
        try
        {
            Clipboard::SetContentWithOptions(dp, opts);
        }
        catch (...)
        {
            Clipboard::SetContent(dp);
        }

        if (dispatcher && autoClearSeconds > 0 && !expectedHash.empty())
        {
            g_clipboardExpectedSha256 = expectedHash;
            if (g_clipboardClearTimer)
            {
                g_clipboardClearTimer.Stop();
            }
            g_clipboardClearTimer = dispatcher.CreateTimer();
            g_clipboardClearTimer.Interval(std::chrono::seconds(autoClearSeconds));
            g_clipboardClearTimer.IsRepeating(false);
            g_clipboardClearTimer.Tick([expectedHash](DispatcherQueueTimer const&, winrt::Windows::Foundation::IInspectable const&) -> fire_and_forget {
                if (g_clipboardExpectedSha256 != expectedHash) co_return;
                try
                {
                    auto content = Clipboard::GetContent();
                    if (content && content.Contains(StandardDataFormats::Text()))
                    {
                        auto curText = co_await content.GetTextAsync();
                        std::string curUtf8 = WideToUtf8(curText);
                        std::string curHash = SyncService::ComputeSha256Hex(
                            reinterpret_cast<const uint8_t*>(curUtf8.data()), curUtf8.size());
                        if (!curUtf8.empty()) SecureZeroMemory(curUtf8.data(), curUtf8.size());
                        if (curHash == expectedHash && g_clipboardExpectedSha256 == expectedHash)
                        {
                            Clipboard::Clear();
                            g_clipboardExpectedSha256.clear();
                        }
                    }
                }
                catch (...) {}
            });
            g_clipboardClearTimer.Start();
        }
    }

    winrt::Windows::Foundation::IAsyncAction ShowAccountQrDialogAsync(
        XamlRoot xamlRoot,
        DispatcherQueue dispatcher,
        OtpAccount const& account)
    {
        std::string uri = OtpUriParser::BuildOtpAuthUri(account);
        auto img = QrService::RenderQrToBgra32(QrService::GenerateQrMatrix(uri), 260, 4);
        auto wb = BgraToWriteableBitmap(img);

        ContentDialog dialog;
        ConfigureDialog(dialog, xamlRoot);
        dialog.Title(box_value(hstring(Utf8ToWide(account.DisplayTitle()))));
        dialog.PrimaryButtonText(L"复制链接");
        dialog.CloseButtonText(L"关闭");
        dialog.DefaultButton(ContentDialogButton::Close);

        StackPanel panel;
        panel.Spacing(10);
        panel.HorizontalAlignment(HorizontalAlignment::Center);

        Border qrFrame;
        qrFrame.Background(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(255, 255, 255, 255)));
        qrFrame.CornerRadius({ 10, 10, 10, 10 });
        qrFrame.Padding({ 12, 12, 12, 12 });
        qrFrame.HorizontalAlignment(HorizontalAlignment::Center);

        Image qrImg;
        qrImg.Width(232);
        qrImg.Height(232);
        qrImg.Source(wb);
        qrImg.Stretch(Stretch::Uniform);
        qrFrame.Child(qrImg);
        panel.Children().Append(qrFrame);

        if (!account.DisplaySubtitle().empty())
        {
            TextBlock sub;
            sub.Text(hstring(Utf8ToWide(account.DisplaySubtitle())));
            sub.HorizontalAlignment(HorizontalAlignment::Center);
            sub.Opacity(0.75);
            sub.FontSize(12);
            panel.Children().Append(sub);
        }

        dialog.Content(panel);

        ActiveDialogScope activeScope(dialog);
        auto res = co_await dialog.ShowAsync();
        if (res == ContentDialogResult::Primary)
        {
            std::wstring wUri = Utf8ToWide(uri);
            CopySensitiveTextToClipboard(wUri, dispatcher, 30);
            if (!wUri.empty()) SecureZeroMemory(wUri.data(), wUri.size() * sizeof(wchar_t));
        }
        if (!uri.empty()) SecureZeroMemory(uri.data(), uri.size());
    }

    winrt::Windows::Foundation::IAsyncOperation<bool> ShowConfirmDeleteDialogAsync(
        XamlRoot xamlRoot,
        OtpAccount const& account)
    {
        ContentDialog dialog;
        ConfigureDialog(dialog, xamlRoot);
        dialog.Title(box_value(L"删除账户"));
        dialog.Content(box_value(hstring(L"确定删除「" + Utf8ToWide(account.DisplayTitle()) + L"」？不可撤销。")));
        dialog.PrimaryButtonText(L"删除");
        dialog.CloseButtonText(L"取消");
        dialog.DefaultButton(ContentDialogButton::Close);

        ActiveDialogScope activeScope(dialog);
        auto res = co_await dialog.ShowAsync();
        co_return (res == ContentDialogResult::Primary);
    }

    winrt::Windows::Foundation::IAsyncOperation<bool> ShowConfirmCloudDowngradeDialogAsync(
        XamlRoot xamlRoot)
    {
        ContentDialog dialog;
        ConfigureDialog(dialog, xamlRoot);
        dialog.Title(box_value(L"确认降级云同步加密方式"));
        dialog.Content(box_value(
            L"关闭应用锁后，云端密文将从「零知识密码端到端加密」切换为「服务端托管密钥加密（免密同步）」。\n\n"
            L"在此模式下，同步服务器将持有用于加解密云端数据的 vault_key。确定继续降级吗？"));
        dialog.PrimaryButtonText(L"确认降级");
        dialog.CloseButtonText(L"保持密码加密");
        dialog.DefaultButton(ContentDialogButton::Close);

        ActiveDialogScope activeScope(dialog);
        auto res = co_await dialog.ShowAsync();
        co_return (res == ContentDialogResult::Primary);
    }

    // ==================== SECURITY (WINDOWS HELLO & APP PASSWORD) ====================

    winrt::Windows::Foundation::IAsyncOperation<bool> CheckWindowsHelloAvailableAsync()
    {
        try
        {
            using winrt::Windows::Security::Credentials::UI::UserConsentVerifier;
            using winrt::Windows::Security::Credentials::UI::UserConsentVerifierAvailability;
            auto avail = co_await UserConsentVerifier::CheckAvailabilityAsync();
            co_return avail == UserConsentVerifierAvailability::Available;
        }
        catch (...)
        {
            co_return false;
        }
    }

    winrt::Windows::Foundation::IAsyncOperation<bool> RequestWindowsHelloAsync(
        HWND ownerHwnd,
        hstring message)
    {
        try
        {
            using winrt::Windows::Security::Credentials::UI::UserConsentVerifier;
            using winrt::Windows::Security::Credentials::UI::UserConsentVerificationResult;

            if (ownerHwnd)
            {
                auto interop = winrt::get_activation_factory<UserConsentVerifier, ::IUserConsentVerifierInterop>();
                winrt::Windows::Foundation::IAsyncOperation<UserConsentVerificationResult> op{ nullptr };
                winrt::check_hresult(interop->RequestVerificationForWindowAsync(
                    ownerHwnd,
                    static_cast<HSTRING>(winrt::get_abi(message)),
                    winrt::guid_of<winrt::Windows::Foundation::IAsyncOperation<UserConsentVerificationResult>>(),
                    winrt::put_abi(op)));
                auto result = co_await op;
                co_return result == UserConsentVerificationResult::Verified;
            }

            auto result = co_await UserConsentVerifier::RequestVerificationAsync(message);
            co_return result == UserConsentVerificationResult::Verified;
        }
        catch (...)
        {
            co_return false;
        }
    }

    winrt::Windows::Foundation::IAsyncOperation<int> ShowChooseLockMethodDialogAsync(
        XamlRoot xamlRoot,
        bool helloAvailable)
    {
        if (!helloAvailable)
            co_return 2; // Direct fallback to App Password

        ContentDialog dialog;
        ConfigureDialog(dialog, xamlRoot);
        dialog.Title(box_value(L"开启应用锁"));
        dialog.Content(box_value(L"选择解锁方式（稍后可在设置中同时启用两种方式）。"));
        dialog.PrimaryButtonText(L"Windows Hello");
        dialog.SecondaryButtonText(L"应用密码");
        dialog.CloseButtonText(L"取消");
        dialog.DefaultButton(ContentDialogButton::Primary);

        ActiveDialogScope activeScope(dialog);
        auto res = co_await dialog.ShowAsync();
        if (res == ContentDialogResult::Primary) co_return 1;
        if (res == ContentDialogResult::Secondary) co_return 2;
        co_return 0;
    }

    winrt::Windows::Foundation::IAsyncOperation<bool> ShowSetPasswordDialogAsync(
        XamlRoot xamlRoot,
        DispatcherQueue dispatcher,
        bool requireCurrentPassword,
        std::string currentSaltHex,
        std::string currentHashHex,
        uint32_t currentKdfIterations,
        std::string& outNewSaltHex,
        std::string& outNewHashHex,
        uint32_t& outNewKdfIterations,
        std::string* outRawNewPassword,
        std::string* outRawCurrentPassword,
        std::string forgetServerBaseUrl,
        bool* outCheckCloudReset)
    {
        if (outCheckCloudReset) *outCheckCloudReset = false;
        if (outRawNewPassword) outRawNewPassword->clear();
        if (outRawCurrentPassword) outRawCurrentPassword->clear();
        outNewKdfIterations = SecurityService::kPbkdf2Iterations;

        ContentDialog dialog;
        ConfigureDialog(dialog, xamlRoot);
        dialog.Title(box_value(requireCurrentPassword ? L"修改应用密码" : L"设置应用密码"));
        dialog.PrimaryButtonText(L"保存");
        dialog.CloseButtonText(L"取消");
        dialog.DefaultButton(ContentDialogButton::Primary);

        StackPanel panel;
        panel.Spacing(10);
        panel.MinWidth(340);

        PasswordBox currentBox;
        if (requireCurrentPassword)
        {
            currentBox.Header(box_value(L"当前密码"));
            currentBox.PlaceholderText(L"输入当前应用密码");
            panel.Children().Append(currentBox);
        }

        PasswordBox newBox;
        newBox.Header(box_value(requireCurrentPassword ? L"新密码" : L"密码"));
        newBox.PlaceholderText(L"至少 6 位字符");
        panel.Children().Append(newBox);

        PasswordBox confirmBox;
        confirmBox.Header(box_value(L"确认密码"));
        confirmBox.PlaceholderText(L"再次输入密码");
        panel.Children().Append(confirmBox);

        TextBlock errText;
        errText.FontSize(12);
        errText.Foreground(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(255, 224, 52, 60)));
        errText.Visibility(Visibility::Collapsed);
        errText.TextWrapping(TextWrapping::Wrap);
        panel.Children().Append(errText);

        if (requireCurrentPassword)
            AppendForgetPasswordControls(panel, forgetServerBaseUrl, outCheckCloudReset, dialog, errText);

        dialog.Content(panel);

        struct SetPwState
        {
            bool validated = false;
            bool busy = false;
            int failCount = 0;
            std::chrono::steady_clock::time_point lockoutUntil{};
            std::string salt;
            std::string hash;
            std::string rawNewPw;
            std::string rawCurPw;
            ~SetPwState()
            {
                if (!rawNewPw.empty()) SecureZeroMemory(rawNewPw.data(), rawNewPw.size());
                if (!rawCurPw.empty()) SecureZeroMemory(rawCurPw.data(), rawCurPw.size());
            }
        };
        auto st = std::make_shared<SetPwState>();

        dialog.PrimaryButtonClick([st, dispatcher, requireCurrentPassword, currentSaltHex, currentHashHex, currentKdfIterations,
                                   wantRawNew = (outRawNewPassword != nullptr), wantRawCur = (outRawCurrentPassword != nullptr),
                                   currentBox, newBox, confirmBox, errText, dialog](
                                      ContentDialog const&, ContentDialogButtonClickEventArgs const& args) -> fire_and_forget {
            if (st->busy)
            {
                args.Cancel(true);
                co_return;
            }

            auto now = std::chrono::steady_clock::now();
            if (requireCurrentPassword && now < st->lockoutUntil)
            {
                auto rem = std::chrono::duration_cast<std::chrono::seconds>(st->lockoutUntil - now).count() + 1;
                errText.Text(hstring(L"密码错误次数过多，请 " + std::to_wstring(rem) + L" 秒后重试"));
                errText.Visibility(Visibility::Visible);
                args.Cancel(true);
                co_return;
            }

            std::string curPw = requireCurrentPassword ? WideToUtf8(currentBox.Password()) : std::string{};
            std::string pw = WideToUtf8(newBox.Password());
            std::string confirm = WideToUtf8(confirmBox.Password());

            if (pw.size() < static_cast<size_t>(SecurityService::kMinPasswordLength))
            {
                if (!curPw.empty()) SecureZeroMemory(curPw.data(), curPw.size());
                if (!pw.empty()) SecureZeroMemory(pw.data(), pw.size());
                if (!confirm.empty()) SecureZeroMemory(confirm.data(), confirm.size());
                errText.Text(L"密码长度至少为 6 位");
                errText.Visibility(Visibility::Visible);
                newBox.Focus(FocusState::Programmatic);
                args.Cancel(true);
                co_return;
            }

            if (pw != confirm)
            {
                if (!curPw.empty()) SecureZeroMemory(curPw.data(), curPw.size());
                SecureZeroMemory(pw.data(), pw.size());
                SecureZeroMemory(confirm.data(), confirm.size());
                errText.Text(L"两次输入的密码不一致");
                errText.Visibility(Visibility::Visible);
                confirmBox.Password(L"");
                confirmBox.Focus(FocusState::Programmatic);
                args.Cancel(true);
                co_return;
            }
            SecureZeroMemory(confirm.data(), confirm.size());

            auto deferral = args.GetDeferral();
            st->busy = true;
            dialog.IsPrimaryButtonEnabled(false);
            errText.Visibility(Visibility::Collapsed);

            co_await resume_background();
            bool curOk = true;
            if (requireCurrentPassword)
                curOk = SecurityService::VerifyPassword(curPw, currentSaltHex, currentHashHex, currentKdfIterations);

            std::string newSalt, newHash;
            bool hashed = curOk && SecurityService::HashPassword(pw, newSalt, newHash, SecurityService::kPbkdf2Iterations);
            co_await wil::resume_foreground(dispatcher);

            st->busy = false;
            dialog.IsPrimaryButtonEnabled(true);

            if (!curOk)
            {
                if (!curPw.empty()) SecureZeroMemory(curPw.data(), curPw.size());
                SecureZeroMemory(pw.data(), pw.size());
                st->failCount++;
                int backoff = ComputeBackoffSeconds(st->failCount);
                if (backoff > 0)
                    st->lockoutUntil = std::chrono::steady_clock::now() + std::chrono::seconds(backoff);
                errText.Text(backoff > 0
                    ? hstring(L"当前密码错误，请 " + std::to_wstring(backoff) + L" 秒后重试")
                    : L"当前密码错误");
                errText.Visibility(Visibility::Visible);
                currentBox.Password(L"");
                currentBox.Focus(FocusState::Programmatic);
                args.Cancel(true);
                deferral.Complete();
                co_return;
            }

            if (!hashed)
            {
                if (!curPw.empty()) SecureZeroMemory(curPw.data(), curPw.size());
                SecureZeroMemory(pw.data(), pw.size());
                errText.Text(L"密码加密失败，请重试");
                errText.Visibility(Visibility::Visible);
                args.Cancel(true);
                deferral.Complete();
                co_return;
            }

            st->salt = std::move(newSalt);
            st->hash = std::move(newHash);
            if (wantRawNew) st->rawNewPw = std::move(pw);
            else SecureZeroMemory(pw.data(), pw.size());
            if (wantRawCur) st->rawCurPw = std::move(curPw);
            else if (!curPw.empty()) SecureZeroMemory(curPw.data(), curPw.size());
            st->validated = true;
            deferral.Complete();
        });

        ActiveDialogScope activeScope(dialog);
        auto res = co_await dialog.ShowAsync();
        if (requireCurrentPassword) currentBox.Password(L"");
        newBox.Password(L"");
        confirmBox.Password(L"");

        bool ok = (res == ContentDialogResult::Primary && st->validated);
        if (ok)
        {
            outNewSaltHex = std::move(st->salt);
            outNewHashHex = std::move(st->hash);
            outNewKdfIterations = SecurityService::kPbkdf2Iterations;
            if (outRawNewPassword) *outRawNewPassword = std::move(st->rawNewPw);
            if (outRawCurrentPassword) *outRawCurrentPassword = std::move(st->rawCurPw);
        }
        co_return ok;
    }

    winrt::Windows::Foundation::IAsyncOperation<bool> ShowVerifyIdentityDialogAsync(
        XamlRoot xamlRoot,
        HWND ownerHwnd,
        DispatcherQueue dispatcher,
        AppSettings const& settings,
        hstring reason,
        std::string* outVerifiedAppPassword,
        bool forceAppPassword,
        std::string forgetServerBaseUrl,
        bool* outCheckCloudReset)
    {
        if (outCheckCloudReset) *outCheckCloudReset = false;
        if (outVerifiedAppPassword) outVerifiedAppPassword->clear();
        if (!settings.IsSecurityActive() && !forceAppPassword)
            co_return true;

        if (!forceAppPassword && settings.useWindowsHello)
        {
            bool ok = co_await RequestWindowsHelloAsync(ownerHwnd, reason);
            if (ok) co_return true;
            if (!settings.HasAppPassword()) co_return false;
        }

        if (!settings.HasAppPassword())
            co_return false;

        ContentDialog dialog;
        ConfigureDialog(dialog, xamlRoot);
        dialog.Title(box_value(L"验证身份"));
        dialog.PrimaryButtonText(L"验证");
        dialog.CloseButtonText(L"取消");
        dialog.DefaultButton(ContentDialogButton::Primary);

        StackPanel panel;
        panel.Spacing(10);
        panel.MinWidth(320);

        if (!reason.empty())
        {
            TextBlock desc;
            desc.Text(reason);
            desc.Opacity(0.78);
            desc.TextWrapping(TextWrapping::Wrap);
            panel.Children().Append(desc);
        }

        PasswordBox pwBox;
        pwBox.PlaceholderText(L"输入应用密码");
        panel.Children().Append(pwBox);

        TextBlock errText;
        errText.FontSize(12);
        errText.Foreground(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(255, 224, 52, 60)));
        errText.Visibility(Visibility::Collapsed);
        panel.Children().Append(errText);

        AppendForgetPasswordControls(panel, forgetServerBaseUrl, outCheckCloudReset, dialog, errText);

        dialog.Content(panel);

        struct VerifyState
        {
            bool verified = false;
            bool busy = false;
            int failCount = 0;
            std::chrono::steady_clock::time_point lockoutUntil{};
            std::string rawPw;
            ~VerifyState()
            {
                if (!rawPw.empty()) SecureZeroMemory(rawPw.data(), rawPw.size());
            }
        };
        auto st = std::make_shared<VerifyState>();
        std::string saltCopy = settings.passwordSaltHex;
        std::string hashCopy = settings.passwordHashHex;
        uint32_t kdfIter = settings.passwordKdfIterations;

        dialog.PrimaryButtonClick([st, dispatcher, saltCopy, hashCopy, kdfIter, wantRaw = (outVerifiedAppPassword != nullptr),
                                   pwBox, errText, dialog](
                                      ContentDialog const&, ContentDialogButtonClickEventArgs const& args) -> fire_and_forget {
            if (st->busy)
            {
                args.Cancel(true);
                co_return;
            }

            auto now = std::chrono::steady_clock::now();
            if (now < st->lockoutUntil)
            {
                auto rem = std::chrono::duration_cast<std::chrono::seconds>(st->lockoutUntil - now).count() + 1;
                errText.Text(hstring(L"尝试次数过多，请 " + std::to_wstring(rem) + L" 秒后重试"));
                errText.Visibility(Visibility::Visible);
                args.Cancel(true);
                co_return;
            }

            std::string pw = WideToUtf8(pwBox.Password());
            if (pw.empty())
            {
                errText.Text(L"请输入应用密码");
                errText.Visibility(Visibility::Visible);
                pwBox.Focus(FocusState::Programmatic);
                args.Cancel(true);
                co_return;
            }

            auto deferral = args.GetDeferral();
            st->busy = true;
            dialog.IsPrimaryButtonEnabled(false);
            errText.Visibility(Visibility::Collapsed);

            co_await resume_background();
            bool ok = SecurityService::VerifyPassword(pw, saltCopy, hashCopy, kdfIter);
            co_await wil::resume_foreground(dispatcher);

            st->busy = false;
            dialog.IsPrimaryButtonEnabled(true);

            if (!ok)
            {
                SecureZeroMemory(pw.data(), pw.size());
                st->failCount++;
                int backoff = ComputeBackoffSeconds(st->failCount);
                if (backoff > 0)
                    st->lockoutUntil = std::chrono::steady_clock::now() + std::chrono::seconds(backoff);
                errText.Text(backoff > 0
                    ? hstring(L"密码错误，请 " + std::to_wstring(backoff) + L" 秒后重试")
                    : L"密码错误");
                errText.Visibility(Visibility::Visible);
                pwBox.Password(L"");
                pwBox.Focus(FocusState::Programmatic);
                args.Cancel(true);
                deferral.Complete();
                co_return;
            }

            if (wantRaw) st->rawPw = std::move(pw);
            else SecureZeroMemory(pw.data(), pw.size());
            st->verified = true;
            deferral.Complete();
        });

        ActiveDialogScope activeScope(dialog);
        auto res = co_await dialog.ShowAsync();
        pwBox.Password(L"");

        bool ok = (res == ContentDialogResult::Primary && st->verified);
        if (ok && outVerifiedAppPassword)
            *outVerifiedAppPassword = std::move(st->rawPw);
        co_return ok;
    }

    winrt::Windows::Foundation::IAsyncOperation<bool> ShowExportPasswordDialogAsync(
        XamlRoot xamlRoot,
        std::string& outPassword)
    {
        outPassword.clear();

        ContentDialog dialog;
        ConfigureDialog(dialog, xamlRoot);
        dialog.Title(box_value(L"导出加密备份 (.lanp)"));
        dialog.PrimaryButtonText(L"加密并保存");
        dialog.CloseButtonText(L"取消");
        dialog.DefaultButton(ContentDialogButton::Primary);

        StackPanel panel;
        panel.Spacing(10);
        panel.MinWidth(350);

        TextBlock desc;
        desc.Text(L"导入时需要输入密码");
        desc.Opacity(0.76);
        desc.FontSize(12);
        desc.TextWrapping(TextWrapping::Wrap);
        panel.Children().Append(desc);

        PasswordBox pwBox;
        pwBox.Header(box_value(L"密码"));
        pwBox.PlaceholderText(L"至少 6 位字符");
        panel.Children().Append(pwBox);

        PasswordBox confirmBox;
        confirmBox.Header(box_value(L"确认密码"));
        confirmBox.PlaceholderText(L"再次输入密码");
        panel.Children().Append(confirmBox);

        TextBlock errText;
        errText.FontSize(12);
        errText.Foreground(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(255, 224, 52, 60)));
        errText.Visibility(Visibility::Collapsed);
        errText.TextWrapping(TextWrapping::Wrap);
        panel.Children().Append(errText);

        dialog.Content(panel);

        bool accepted = false;
        dialog.PrimaryButtonClick([&](ContentDialog const&, ContentDialogButtonClickEventArgs const& args) {
            std::string pw = WideToUtf8(pwBox.Password());
            std::string confirm = WideToUtf8(confirmBox.Password());

            if (pw.size() < static_cast<size_t>(SecurityService::kMinPasswordLength))
            {
                if (!pw.empty()) SecureZeroMemory(pw.data(), pw.size());
                if (!confirm.empty()) SecureZeroMemory(confirm.data(), confirm.size());
                errText.Text(L"密码长度至少为 6 位");
                errText.Visibility(Visibility::Visible);
                pwBox.Focus(FocusState::Programmatic);
                args.Cancel(true);
                return;
            }

            if (pw != confirm)
            {
                SecureZeroMemory(pw.data(), pw.size());
                SecureZeroMemory(confirm.data(), confirm.size());
                errText.Text(L"两次输入的密码不一致");
                errText.Visibility(Visibility::Visible);
                confirmBox.Password(L"");
                confirmBox.Focus(FocusState::Programmatic);
                args.Cancel(true);
                return;
            }

            SecureZeroMemory(confirm.data(), confirm.size());
            outPassword = std::move(pw);
            accepted = true;
        });

        ActiveDialogScope activeScope(dialog);
        auto res = co_await dialog.ShowAsync();
        pwBox.Password(L"");
        confirmBox.Password(L"");
        if (res != ContentDialogResult::Primary || !accepted)
        {
            if (!outPassword.empty())
            {
                SecureZeroMemory(outPassword.data(), outPassword.size());
                outPassword.clear();
            }
            co_return false;
        }
        co_return true;
    }

    winrt::Windows::Foundation::IAsyncOperation<bool> ShowDecryptLanpDialogAsync(
        XamlRoot xamlRoot,
        DispatcherQueue dispatcher,
        hstring fileName,
        std::vector<uint8_t> encryptedBytes,
        std::string& outPlaintextJson)
    {
        outPlaintextJson.clear();

        ContentDialog dialog;
        ConfigureDialog(dialog, xamlRoot);
        dialog.Title(box_value(L"输入密码"));
        dialog.PrimaryButtonText(L"导入");
        dialog.CloseButtonText(L"取消");
        dialog.DefaultButton(ContentDialogButton::Primary);

        StackPanel panel;
        panel.Spacing(10);
        panel.MinWidth(340);

        TextBlock desc;
        desc.Text(hstring(L"请输入导出「" + std::wstring(fileName) + L"」时设置的密码。"));
        desc.Opacity(0.78);
        desc.FontSize(12);
        desc.TextWrapping(TextWrapping::Wrap);
        panel.Children().Append(desc);

        PasswordBox pwBox;
        pwBox.PlaceholderText(L"输入备份密码");
        panel.Children().Append(pwBox);

        TextBlock errText;
        errText.FontSize(12);
        errText.Foreground(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(255, 224, 52, 60)));
        errText.Visibility(Visibility::Collapsed);
        errText.TextWrapping(TextWrapping::Wrap);
        panel.Children().Append(errText);

        dialog.Content(panel);

        struct DecryptState
        {
            bool decrypted = false;
            bool busy = false;
            std::vector<uint8_t> cipher;
            std::string plainJson;
            ~DecryptState()
            {
                if (!plainJson.empty()) SecureZeroMemory(plainJson.data(), plainJson.size());
            }
        };
        auto st = std::make_shared<DecryptState>();
        st->cipher = std::move(encryptedBytes);

        dialog.PrimaryButtonClick([st, dispatcher, pwBox, errText, dialog](
                                      ContentDialog const&, ContentDialogButtonClickEventArgs const& args) -> fire_and_forget {
            if (st->busy)
            {
                args.Cancel(true);
                co_return;
            }
            std::string pw = WideToUtf8(pwBox.Password());
            if (pw.empty())
            {
                errText.Text(L"请输入密码");
                errText.Visibility(Visibility::Visible);
                pwBox.Focus(FocusState::Programmatic);
                args.Cancel(true);
                co_return;
            }

            auto deferral = args.GetDeferral();
            st->busy = true;
            dialog.IsPrimaryButtonEnabled(false);
            errText.Visibility(Visibility::Collapsed);

            std::string plain;
            co_await resume_background();
            bool ok = SecurityService::DecryptLanpBackup(st->cipher.data(), st->cipher.size(), pw, plain);
            SecureZeroMemory(pw.data(), pw.size());
            co_await wil::resume_foreground(dispatcher);

            st->busy = false;
            dialog.IsPrimaryButtonEnabled(true);

            if (!ok)
            {
                if (!plain.empty()) SecureZeroMemory(plain.data(), plain.size());
                errText.Text(L"密码错误或文件已损坏");
                errText.Visibility(Visibility::Visible);
                pwBox.Password(L"");
                pwBox.Focus(FocusState::Programmatic);
                args.Cancel(true);
                deferral.Complete();
                co_return;
            }

            st->plainJson = std::move(plain);
            st->decrypted = true;
            deferral.Complete();
        });

        ActiveDialogScope activeScope(dialog);
        auto res = co_await dialog.ShowAsync();
        pwBox.Password(L"");
        if (res != ContentDialogResult::Primary || !st->decrypted)
            co_return false;

        outPlaintextJson = std::move(st->plainJson);
        co_return true;
    }

    winrt::Windows::Foundation::IAsyncOperation<bool> ShowSyncPasswordDialogAsync(
        XamlRoot xamlRoot,
        DispatcherQueue dispatcher,
        bool isCreatingNew,
        hstring title,
        hstring subtitle,
        hstring initialError,
        std::string& outPassword,
        hstring fieldLabel,
        std::string verifyLocalSaltHex,
        std::string verifyLocalHashHex,
        uint32_t verifyLocalKdfIterations,
        std::string forgetServerBaseUrl,
        bool* outCheckCloudReset)
    {
        if (outCheckCloudReset) *outCheckCloudReset = false;
        outPassword.clear();

        std::wstring labelW = fieldLabel.empty()
            ? L"同步密码"
            : std::wstring(fieldLabel);

        ContentDialog dialog;
        ConfigureDialog(dialog, xamlRoot);
        dialog.Title(box_value(title));
        dialog.PrimaryButtonText(isCreatingNew ? L"保存并同步" : L"验证并同步");
        dialog.CloseButtonText(L"取消");
        dialog.DefaultButton(ContentDialogButton::Primary);

        StackPanel panel;
        panel.Spacing(10);
        panel.MinWidth(360);

        if (!subtitle.empty())
        {
            TextBlock desc;
            desc.Text(subtitle);
            desc.Opacity(0.78);
            desc.FontSize(12);
            desc.TextWrapping(TextWrapping::Wrap);
            panel.Children().Append(desc);
        }

        PasswordBox pwBox;
        pwBox.Header(box_value(hstring(isCreatingNew ? labelW : (L"输入" + labelW))));
        pwBox.PlaceholderText(hstring(isCreatingNew ? L"至少 6 位字符" : (L"输入" + labelW)));
        panel.Children().Append(pwBox);

        PasswordBox confirmBox;
        if (isCreatingNew)
        {
            confirmBox.Header(box_value(hstring(L"确认" + labelW)));
            confirmBox.PlaceholderText(hstring(L"再次输入" + labelW));
            panel.Children().Append(confirmBox);
        }

        TextBlock errText;
        errText.FontSize(12);
        errText.Foreground(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(255, 224, 52, 60)));
        errText.TextWrapping(TextWrapping::Wrap);
        if (!initialError.empty())
        {
            errText.Text(initialError);
            errText.Visibility(Visibility::Visible);
        }
        else
        {
            errText.Visibility(Visibility::Collapsed);
        }
        panel.Children().Append(errText);

        if (!isCreatingNew)
            AppendForgetPasswordControls(panel, forgetServerBaseUrl, outCheckCloudReset, dialog, errText);

        dialog.Content(panel);

        struct SyncPwState
        {
            bool accepted = false;
            bool busy = false;
            int failCount = 0;
            std::chrono::steady_clock::time_point lockoutUntil{};
            std::string pw;
            ~SyncPwState()
            {
                if (!pw.empty()) SecureZeroMemory(pw.data(), pw.size());
            }
        };
        auto st = std::make_shared<SyncPwState>();
        bool checkLocalHash = (!isCreatingNew && !verifyLocalSaltHex.empty() && !verifyLocalHashHex.empty());

        dialog.PrimaryButtonClick([st, dispatcher, isCreatingNew, checkLocalHash, labelW,
                                   verifyLocalSaltHex, verifyLocalHashHex, verifyLocalKdfIterations,
                                   pwBox, confirmBox, errText, dialog](
                                      ContentDialog const&, ContentDialogButtonClickEventArgs const& args) -> fire_and_forget {
            if (st->busy)
            {
                args.Cancel(true);
                co_return;
            }

            auto now = std::chrono::steady_clock::now();
            if (checkLocalHash && now < st->lockoutUntil)
            {
                auto rem = std::chrono::duration_cast<std::chrono::seconds>(st->lockoutUntil - now).count() + 1;
                errText.Text(hstring(L"尝试次数过多，请 " + std::to_wstring(rem) + L" 秒后重试"));
                errText.Visibility(Visibility::Visible);
                args.Cancel(true);
                co_return;
            }

            std::string pw = WideToUtf8(pwBox.Password());
            if (isCreatingNew && pw.size() < static_cast<size_t>(SecurityService::kMinPasswordLength))
            {
                if (!pw.empty()) SecureZeroMemory(pw.data(), pw.size());
                errText.Text(hstring(labelW + L"长度至少为 6 位"));
                errText.Visibility(Visibility::Visible);
                pwBox.Focus(FocusState::Programmatic);
                args.Cancel(true);
                co_return;
            }
            if (!isCreatingNew && pw.empty())
            {
                errText.Text(hstring(L"请输入" + labelW));
                errText.Visibility(Visibility::Visible);
                pwBox.Focus(FocusState::Programmatic);
                args.Cancel(true);
                co_return;
            }

            if (isCreatingNew)
            {
                std::string confirm = WideToUtf8(confirmBox.Password());
                if (pw != confirm)
                {
                    SecureZeroMemory(pw.data(), pw.size());
                    if (!confirm.empty()) SecureZeroMemory(confirm.data(), confirm.size());
                    errText.Text(hstring(L"两次输入的" + labelW + L"不一致"));
                    errText.Visibility(Visibility::Visible);
                    confirmBox.Password(L"");
                    confirmBox.Focus(FocusState::Programmatic);
                    args.Cancel(true);
                    co_return;
                }
                if (!confirm.empty()) SecureZeroMemory(confirm.data(), confirm.size());
            }

            if (checkLocalHash)
            {
                auto deferral = args.GetDeferral();
                st->busy = true;
                dialog.IsPrimaryButtonEnabled(false);
                errText.Visibility(Visibility::Collapsed);

                co_await resume_background();
                bool ok = SecurityService::VerifyPassword(pw, verifyLocalSaltHex, verifyLocalHashHex, verifyLocalKdfIterations);
                co_await wil::resume_foreground(dispatcher);

                st->busy = false;
                dialog.IsPrimaryButtonEnabled(true);

                if (!ok)
                {
                    SecureZeroMemory(pw.data(), pw.size());
                    st->failCount++;
                    int backoff = ComputeBackoffSeconds(st->failCount);
                    if (backoff > 0)
                        st->lockoutUntil = std::chrono::steady_clock::now() + std::chrono::seconds(backoff);
                    errText.Text(backoff > 0
                        ? hstring(labelW + L"错误，请 " + std::to_wstring(backoff) + L" 秒后重试")
                        : hstring(labelW + L"错误，请重新输入"));
                    errText.Visibility(Visibility::Visible);
                    pwBox.Password(L"");
                    pwBox.Focus(FocusState::Programmatic);
                    args.Cancel(true);
                    deferral.Complete();
                    co_return;
                }

                st->pw = std::move(pw);
                st->accepted = true;
                deferral.Complete();
                co_return;
            }

            st->pw = std::move(pw);
            st->accepted = true;
        });

        ActiveDialogScope activeScope(dialog);
        auto res = co_await dialog.ShowAsync();
        pwBox.Password(L"");
        if (isCreatingNew) confirmBox.Password(L"");
        if (res != ContentDialogResult::Primary || !st->accepted)
            co_return false;

        outPassword = std::move(st->pw);
        co_return true;
    }

    winrt::Windows::Foundation::IAsyncOperation<int> ShowUpdateAvailableDialogAsync(
        XamlRoot xamlRoot,
        hstring title,
        hstring subtitle,
        hstring releaseNotes,
        hstring primaryButtonText,
        hstring secondaryButtonText)
    {
        ContentDialog dialog;
        ConfigureDialog(dialog, xamlRoot);
        dialog.Title(box_value(title));
        if (!primaryButtonText.empty())
            dialog.PrimaryButtonText(primaryButtonText);
        if (!secondaryButtonText.empty())
            dialog.SecondaryButtonText(secondaryButtonText);
        dialog.CloseButtonText(L"稍后");
        dialog.DefaultButton(primaryButtonText.empty() ? ContentDialogButton::Secondary : ContentDialogButton::Primary);

        StackPanel panel;
        panel.Spacing(10);
        panel.MinWidth(380);
        panel.MaxWidth(460);

        if (!subtitle.empty())
        {
            TextBlock sub;
            sub.Text(subtitle);
            sub.Opacity(0.82);
            sub.TextWrapping(TextWrapping::Wrap);
            panel.Children().Append(sub);
        }

        if (!releaseNotes.empty())
        {
            ScrollViewer sv;
            sv.MaxHeight(220);
            sv.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);

            Border box;
            box.CornerRadius({ 8, 8, 8, 8 });
            box.Padding({ 12, 10, 12, 10 });
            box.Background(SolidColorBrush(
                dialog.RequestedTheme() == ElementTheme::Dark
                    ? winrt::Windows::UI::ColorHelper::FromArgb(24, 255, 255, 255)
                    : winrt::Windows::UI::ColorHelper::FromArgb(14, 0, 0, 0)));

            TextBlock notes;
            notes.Text(releaseNotes);
            notes.FontSize(12);
            notes.Opacity(0.88);
            notes.TextWrapping(TextWrapping::Wrap);
            notes.IsTextSelectionEnabled(true);
            box.Child(notes);
            sv.Content(box);
            panel.Children().Append(sv);
        }

        dialog.Content(panel);

        auto res = co_await dialog.ShowAsync();
        if (res == ContentDialogResult::Primary) co_return 1;
        if (res == ContentDialogResult::Secondary) co_return 2;
        co_return 0;
    }
}
