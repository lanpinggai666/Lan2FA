#include "pch.h"
#include "MainWindow.xaml.h"
#if __has_include("MainWindow.g.cpp")
#include "MainWindow.g.cpp"
#endif

#include "Core/AppVersion.h"
#include "Core/Base32.h"
#include "Core/IconService.h"
#include "Core/OtpEngine.h"
#include "Core/OtpUriParser.h"
#include "Core/QrService.h"
#include "Core/ScreenCaptureService.h"
#include "Core/SecurityService.h"
#include "Core/SyncConfig.h"
#include "Core/SyncService.h"
#include "Core/UpdateService.h"
#include "UI/CameraScanner.h"
#include "UI/Dialogs.h"
#include "UI/FluentMotion.h"

#include <winrt/Windows.Services.Store.h>
#include <dwmapi.h>
#include <malloc.h>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <unordered_set>

using namespace winrt;
using namespace Microsoft::UI;
using namespace Microsoft::UI::Composition::SystemBackdrops;
using namespace Microsoft::UI::Dispatching;
using namespace Microsoft::UI::Input;
using namespace Microsoft::UI::Windowing;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Input;
using namespace Microsoft::UI::Xaml::Media;
using namespace Windows::ApplicationModel::DataTransfer;
using namespace Windows::Graphics::Imaging;
using namespace Windows::Storage;
using namespace Windows::Storage::Pickers;
using namespace Windows::System;
using namespace ::Lan2FA::Core;

namespace winrt::Lan2FA::implementation
{
    namespace
    {
        std::string ToLowerUtf8(std::string_view s)
        {
            std::string out;
            out.reserve(s.size());
            for (char c : s) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
            return out;
        }

        std::string GetTagId(IInspectable const& sender)
        {
            if (auto fe = sender.try_as<FrameworkElement>())
            {
                if (auto tag = fe.Tag())
                {
                    if (auto hs = tag.try_as<hstring>())
                        return WideToUtf8(*hs);
                }
            }
            return {};
        }

        bool HasImageExtension(std::wstring const& path)
        {
            size_t dot = path.rfind(L'.');
            if (dot == std::wstring::npos) return false;
            std::wstring ext = path.substr(dot);
            std::transform(ext.begin(), ext.end(), ext.begin(), ::towlower);
            return ext == L".png" || ext == L".jpg" || ext == L".jpeg" ||
                   ext == L".bmp" || ext == L".webp" || ext == L".gif" || ext == L".tif" || ext == L".tiff";
        }

        bool HasLanpExtension(std::wstring const& path)
        {
            size_t dot = path.rfind(L'.');
            if (dot == std::wstring::npos) return false;
            std::wstring ext = path.substr(dot);
            std::transform(ext.begin(), ext.end(), ext.begin(), ::towlower);
            return ext == L".lanp";
        }

        bool IsCtrlDown()
        {
            auto state = InputKeyboardSource::GetKeyStateForCurrentThread(VirtualKey::Control);
            return (state & Windows::UI::Core::CoreVirtualKeyStates::Down) == Windows::UI::Core::CoreVirtualKeyStates::Down;
        }

        bool IsShiftDown()
        {
            auto state = InputKeyboardSource::GetKeyStateForCurrentThread(VirtualKey::Shift);
            return (state & Windows::UI::Core::CoreVirtualKeyStates::Down) == Windows::UI::Core::CoreVirtualKeyStates::Down;
        }
    }

    MainWindow::MainWindow()
    {
        InitializeComponent();

        m_settings = m_vault.LoadSettings();
        if (m_settings.syncDeviceId.empty())
        {
            m_settings.syncDeviceId = GenerateUuidV4();
            m_vault.SaveSettings(m_settings);
        }
        bool startLocked = m_settings.IsSecurityActive() ||
                           (m_vault.InspectVaultProtection() != VaultProtection::None);
        if (!startLocked)
        {
            m_vault.LoadVaultData(m_accounts, m_tombstones);
            m_vault.LoadSyncCredentials(m_syncCred);
        }

        Closed([this](IInspectable const&, WindowEventArgs const&) {
            WipeLoadedAccounts();
        });

        ConfigureFluentWindow();
        SyncSettingsControls();
        ApplyThemeSetting();
        ApplyBackdropSetting();
        ToolTipService::SetToolTip(VaultPathText(), box_value(hstring(m_vault.GetVaultPath())));

        RootGrid().ActualThemeChanged([this](FrameworkElement const&, IInspectable const&) {
            UpdateTitleBarColors();
            UpdateItemThemes();
        });

        // Track user interactions for optional idle auto-lock
        RootGrid().AddHandler(
            UIElement::PointerPressedEvent(),
            box_value(PointerEventHandler([this](IInspectable const&, PointerRoutedEventArgs const&) {
                RecordUserActivity();
            })),
            true);
        RootGrid().AddHandler(
            UIElement::KeyDownEvent(),
            box_value(KeyEventHandler([this](IInspectable const&, KeyRoutedEventArgs const&) {
                RecordUserActivity();
            })),
            true);

        // Adaptive power/CPU management: pause timer when minimized, slow down when unfocused
        Activated([this](IInspectable const&, WindowActivatedEventArgs const& args) {
            m_windowActive = (args.WindowActivationState() != WindowActivationState::Deactivated);
            if (m_windowActive && !m_isLocked)
            {
                RecordUserActivity();
                TickVisibleAccounts();
            }
            else if (!m_windowActive && m_settings.hideCodes)
            {
                HideAllRevealedCodes();
            }
            UpdateTimerState();
        });

        if (auto appWin = AppWindow())
        {
            appWin.Changed([this](Microsoft::UI::Windowing::AppWindow const& sender, AppWindowChangedEventArgs const& args) {
                if (args.DidPresenterChange() || args.DidVisibilityChange())
                {
                    bool minNow = !sender.IsVisible();
                    if (auto presenter = sender.Presenter().try_as<OverlappedPresenter>())
                    {
                        if (presenter.State() == OverlappedPresenterState::Minimized) minNow = true;
                    }
                    if (minNow != m_windowMinimized)
                    {
                        m_windowMinimized = minNow;
                        if (m_windowMinimized)
                        {
                            if (m_settings.hideCodes) HideAllRevealedCodes();
                            if (m_settings.IsSecurityActive() && m_settings.autoLockMinutes == -1 &&
                                !m_isLocked && !m_captureBusy && !m_securityBusy)
                            {
                                ::Lan2FA::UI::DismissActiveContentDialog();
                                LockApp(false);
                            }
                        }
                        else if (!m_isLocked)
                        {
                            RecordUserActivity();
                            TickVisibleAccounts();
                        }
                        UpdateTimerState();
                    }
                }
            });
        }

        m_tickTimer = DispatcherQueue().CreateTimer();
        m_tickTimer.Interval(std::chrono::milliseconds(300));
        m_tickTimer.Tick([this](Microsoft::UI::Dispatching::DispatcherQueueTimer const&, IInspectable const&) {
            TickVisibleAccounts();
        });

        m_infoDismissTimer = DispatcherQueue().CreateTimer();
        m_infoDismissTimer.Interval(std::chrono::milliseconds(3200));
        m_infoDismissTimer.IsRepeating(false);
        m_infoDismissTimer.Tick([this](Microsoft::UI::Dispatching::DispatcherQueueTimer const&, IInspectable const&) {
            StatusInfoBar().IsOpen(false);
        });

        m_idleLockTimer = DispatcherQueue().CreateTimer();
        m_idleLockTimer.Interval(std::chrono::seconds(10));
        m_idleLockTimer.Tick([this](Microsoft::UI::Dispatching::DispatcherQueueTimer const&, IInspectable const&) {
            if (m_isLocked || m_captureBusy || m_securityBusy || !m_settings.IsSecurityActive() || m_settings.autoLockMinutes <= 0)
                return;
            auto elapsedSec = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - m_lastActivityTime).count();
            if (elapsedSec >= static_cast<int64_t>(m_settings.autoLockMinutes) * 60)
            {
                ::Lan2FA::UI::DismissActiveContentDialog();
                LockApp(false);
            }
        });

        RootGrid().Loaded([this](IInspectable const&, RoutedEventArgs const&) {
            m_isLoaded = true;
            if (m_isLocked)
            {
                ::Lan2FA::UI::FluentMotion::AnimatePopIn(LockCardBorder(), 0.95f, 12.0f, 230);
                if (m_pendingInitialHelloPrompt && m_settings.useWindowsHello)
                {
                    m_pendingInitialHelloPrompt = false;
                    TryUnlockWithWindowsHelloAsync();
                }
                else if (m_settings.HasAppPassword())
                {
                    LockPasswordBox().Focus(FocusState::Programmatic);
                }
                else if (m_settings.useWindowsHello)
                {
                    LockHelloButton().Focus(FocusState::Programmatic);
                }
                if (m_settings.syncEnabled)
                {
                    ProbeAndHandleGlobalResetWhileLockedAsync(false, true);
                }
            }
            else
            {
                NavView().Focus(FocusState::Programmatic);
                if (!m_startupUpdateChecked)
                {
                    m_startupUpdateChecked = true;
                    CheckForUpdatesAsync(true);
                }
                if (m_settings.syncEnabled && m_syncCred.HasAuthMaterial())
                {
                    CheckAndApplyCloudLockResetAsync(true);
                }
            }
        });

        if (startLocked)
        {
            LockApp(true);
        }
        else
        {
            RefreshFilteredAccounts();
            UpdateIdleLockTimer();
        }
    }

    MainWindow::~MainWindow()
    {
        WipeLoadedAccounts();
    }

    HWND MainWindow::GetHwnd() const
    {
        HWND hwnd = nullptr;
        auto windowNative = this->try_as<::IWindowNative>();
        if (windowNative) windowNative->get_WindowHandle(&hwnd);
        return hwnd;
    }

    void MainWindow::ConfigureFluentWindow()
    {
        Title(L"Lan2FA");
        ExtendsContentIntoTitleBar(true);
        SetTitleBar(AppTitleBar());

        if (auto appWin = AppWindow())
        {
            wchar_t exeBuf[MAX_PATH]{};
            DWORD exeLen = GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
            if (exeLen > 0 && exeLen < MAX_PATH)
            {
                std::wstring dir(exeBuf, exeLen);
                size_t slash = dir.find_last_of(L"\\/");
                if (slash != std::wstring::npos)
                {
                    std::wstring icoPath = dir.substr(0, slash + 1) + L"Assets\\app.ico";
                    if (GetFileAttributesW(icoPath.c_str()) != INVALID_FILE_ATTRIBUTES)
                        appWin.SetIcon(hstring(icoPath));
                }
            }

            HWND hwnd = GetHwnd();
            UINT dpi = hwnd ? GetDpiForWindow(hwnd) : GetDpiForSystem();
            double scale = static_cast<double>(dpi > 0 ? dpi : 96) / 96.0;
            int desiredW = static_cast<int>(std::round(1120.0 * scale));
            int desiredH = static_cast<int>(std::round(720.0 * scale));

            if (auto display = DisplayArea::GetFromWindowId(appWin.Id(), DisplayAreaFallback::Primary))
            {
                auto wa = display.WorkArea();
                int targetW = std::min(desiredW, static_cast<int>(wa.Width * 0.88));
                int targetH = std::min(desiredH, static_cast<int>(wa.Height * 0.88));
                appWin.Resize({ targetW, targetH });
                int x = wa.X + (wa.Width - targetW) / 2;
                int y = wa.Y + (wa.Height - targetH) / 2;
                appWin.Move({ std::max(wa.X, x), std::max(wa.Y, y) });
            }
            else
            {
                appWin.Resize({ desiredW, desiredH });
            }

            if (AppWindowTitleBar::IsCustomizationSupported())
            {
                auto tb = appWin.TitleBar();
                tb.ExtendsContentIntoTitleBar(true);
                tb.PreferredHeightOption(TitleBarHeightOption::Tall);
                UpdateTitleBarColors();
            }
        }
    }

    void MainWindow::UpdateTitleBarColors()
    {
        auto appWin = AppWindow();
        if (!appWin || !AppWindowTitleBar::IsCustomizationSupported()) return;

        auto tb = appWin.TitleBar();
        bool dark = (RootGrid().ActualTheme() == ElementTheme::Dark);

        if (HWND hwnd = GetHwnd())
        {
            BOOL useDark = dark ? TRUE : FALSE;
            DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &useDark, sizeof(useDark));
        }

        tb.ButtonBackgroundColor(Colors::Transparent());
        tb.ButtonInactiveBackgroundColor(Colors::Transparent());

        if (dark)
        {
            tb.ButtonForegroundColor(Windows::UI::ColorHelper::FromArgb(255, 240, 240, 240));
            tb.ButtonHoverForegroundColor(Colors::White());
            tb.ButtonHoverBackgroundColor(Windows::UI::ColorHelper::FromArgb(28, 255, 255, 255));
            tb.ButtonPressedBackgroundColor(Windows::UI::ColorHelper::FromArgb(18, 255, 255, 255));
            tb.ButtonInactiveForegroundColor(Windows::UI::ColorHelper::FromArgb(140, 220, 220, 220));
        }
        else
        {
            tb.ButtonForegroundColor(Windows::UI::ColorHelper::FromArgb(255, 28, 28, 28));
            tb.ButtonHoverForegroundColor(Colors::Black());
            tb.ButtonHoverBackgroundColor(Windows::UI::ColorHelper::FromArgb(18, 0, 0, 0));
            tb.ButtonPressedBackgroundColor(Windows::UI::ColorHelper::FromArgb(12, 0, 0, 0));
            tb.ButtonInactiveForegroundColor(Windows::UI::ColorHelper::FromArgb(120, 40, 40, 40));
        }
    }

    bool MainWindow::IsDarkThemeActive()
    {
        return RootGrid().ActualTheme() == ElementTheme::Dark;
    }

    void MainWindow::UpdateItemThemes()
    {
        bool dark = IsDarkThemeActive();
        for (auto& [id, item] : m_itemPool)
            item->SetDarkTheme(dark);
    }

    void MainWindow::ApplyThemeSetting()
    {
        ElementTheme target = ElementTheme::Default;
        if (m_settings.theme == 1) target = ElementTheme::Light;
        else if (m_settings.theme == 2) target = ElementTheme::Dark;
        RootGrid().RequestedTheme(target);
        UpdateTitleBarColors();
        UpdateItemThemes();
    }

    void MainWindow::ApplyBackdropSetting()
    {
        try
        {
            if (m_settings.backdrop == 2)
            {
                SystemBackdrop(DesktopAcrylicBackdrop());
            }
            else
            {
                MicaBackdrop mica;
                mica.Kind(m_settings.backdrop == 1 ? MicaKind::BaseAlt : MicaKind::Base);
                SystemBackdrop(mica);
            }
        }
        catch (...) {}
    }

    void MainWindow::SyncQuickPrivacyToggle()
    {
        PrivacyQuickToggle().IsChecked(m_settings.hideCodes);
        PrivacyQuickIcon().Glyph(m_settings.hideCodes ? L"\uED1A" : L"\uE7B3");
        ToolTipService::SetToolTip(PrivacyQuickToggle(), box_value(m_settings.hideCodes ? L"显示验证码" : L"隐藏验证码"));
    }

    void MainWindow::SetDragOverlayVisible(bool visible)
    {
        bool wasVisible = (DragOverlay().Visibility() == Visibility::Visible);
        if (visible == wasVisible) return;

        if (visible)
        {
            DragOverlay().Visibility(Visibility::Visible);
            if (m_isLoaded)
            {
                ::Lan2FA::UI::FluentMotion::AnimateOpacity(DragOverlay(), 0.0f, 1.0f, 140);
                ::Lan2FA::UI::FluentMotion::AnimatePopIn(DragOverlayCard(), 0.94f, 8.0f, 180, 96.0f, 54.0f);
            }
        }
        else
        {
            ::Lan2FA::UI::FluentMotion::ResetVisual(DragOverlay());
            ::Lan2FA::UI::FluentMotion::ResetVisual(DragOverlayCard());
            DragOverlay().Visibility(Visibility::Collapsed);
        }
    }

    void MainWindow::SyncSettingsControls()
    {
        SyncQuickPrivacyToggle();
        m_loadingSettings = true;
        ThemeCombo().SelectedIndex(std::clamp(m_settings.theme, 0, 2));
        BackdropCombo().SelectedIndex(std::clamp(m_settings.backdrop, 0, 2));
        HideCodesToggle().IsOn(m_settings.hideCodes);
        HideOnCaptureToggle().IsOn(m_settings.hideWindowOnCapture);
        ShowNextCodeToggle().IsOn(m_settings.showNextCode);
        CopyNoSpaceToggle().IsOn(m_settings.copyWithoutSpaces);
        m_loadingSettings = false;
        SyncSecurityControls();
        SyncCloudControls();
        SyncUpdateControls();
    }

    void MainWindow::SyncSecurityControls()
    {
        m_loadingSettings = true;
        bool active = m_settings.IsSecurityActive();
        bool hasPw = m_settings.HasAppPassword();

        LockEnabledToggle().IsOn(active);
        WindowsHelloToggle().IsOn(m_settings.useWindowsHello);
        AppPasswordStatusText().Text(hasPw ? L"已设置（本地 PBKDF2-SHA256 加密校验）" : L"未设置（可独立解锁或作为备用密码）");
        SetPasswordButton().Content(box_value(hasPw ? L"修改密码" : L"设置密码"));
        RemovePasswordButton().Visibility(hasPw ? Visibility::Visible : Visibility::Collapsed);

        int autoIdx = 0;
        switch (m_settings.autoLockMinutes)
        {
        case -1: autoIdx = 1; break;
        case 1:  autoIdx = 2; break;
        case 5:  autoIdx = 3; break;
        case 15: autoIdx = 4; break;
        default: autoIdx = 0; break;
        }
        AutoLockCombo().SelectedIndex(autoIdx);
        AutoLockCombo().IsEnabled(active);
        LockNowButton().Visibility(active ? Visibility::Visible : Visibility::Collapsed);
        m_loadingSettings = false;

        UpdateIdleLockTimer();
    }

    void MainWindow::UpdateTimerState()
    {
        if (!m_tickTimer) return;

        bool vaultVisible = (m_currentNav == "all" || m_currentNav == "favorites");
        bool hasVisibleAccounts = (m_displayedAccounts.Size() > 0);
        bool needTimer = !m_isLocked && !m_windowMinimized && vaultVisible && hasVisibleAccounts;

        if (!needTimer)
        {
            if (m_tickTimer.IsRunning()) m_tickTimer.Stop();
            return;
        }

        // 500ms when active & focused (~60 smooth steps per 30s); 1000ms when window is inactive
        auto desired = m_windowActive ? std::chrono::milliseconds(500) : std::chrono::milliseconds(1000);
        if (m_tickTimer.Interval() != desired) m_tickTimer.Interval(desired);
        if (!m_tickTimer.IsRunning()) m_tickTimer.Start();
    }

    void MainWindow::UpdateIdleLockTimer()
    {
        if (!m_idleLockTimer) return;
        bool needIdle = !m_isLocked && m_settings.IsSecurityActive() && m_settings.autoLockMinutes > 0;
        if (needIdle)
        {
            if (!m_idleLockTimer.IsRunning()) m_idleLockTimer.Start();
        }
        else
        {
            if (m_idleLockTimer.IsRunning()) m_idleLockTimer.Stop();
        }
    }

    void MainWindow::RecordUserActivity()
    {
        m_lastActivityTime = std::chrono::steady_clock::now();
    }

    void MainWindow::WipeLoadedAccounts()
    {
        if (!m_sessionVaultPassword.empty())
        {
            SecureZeroMemory(m_sessionVaultPassword.data(), m_sessionVaultPassword.size());
            m_sessionVaultPassword.clear();
        }
        for (auto& acc : m_accounts)
            acc.ClearSecure();
        m_accounts.clear();
        m_tombstones.clear();
        m_syncCred.ClearSecure();
        for (auto& [id, item] : m_itemPool)
        {
            if (item) item->ClearSecrets();
        }
        m_displayedAccounts.Clear();
        m_itemPool.clear();
    }

    void MainWindow::LockApp(bool autoPromptHello)
    {
        VaultProtection vaultProt = m_vault.InspectVaultProtection();
        if (!m_settings.IsSecurityActive() && vaultProt == VaultProtection::None) return;
        m_isLocked = true;
        m_unlockBusy = false;
        m_pendingInitialHelloPrompt = autoPromptHello;

        ::Lan2FA::UI::DismissActiveContentDialog();
        WipeLoadedAccounts();
        UpdateTimerState();
        UpdateIdleLockTimer();

        StatusInfoBar().IsOpen(false);
        SetDragOverlayVisible(false);
        NavView().Visibility(Visibility::Collapsed);
        SearchBox().Visibility(Visibility::Collapsed);
        LockScreenOverlay().Visibility(Visibility::Visible);

        bool vaultRequiresPassword = (vaultProt == VaultProtection::PasswordOnly);
        bool hasHello = m_settings.useWindowsHello && !vaultRequiresPassword;
        bool hasPw = m_settings.HasAppPassword() || vaultRequiresPassword;
        LockHelloButton().Visibility(hasHello ? Visibility::Visible : Visibility::Collapsed);
        LockPasswordPanel().Visibility(hasPw ? Visibility::Visible : Visibility::Collapsed);
        LockPasswordBox().Password(L"");
        LockErrorText().Text(L"");
        LockErrorText().Visibility(Visibility::Collapsed);

        std::string forgetBaseUrl = ResolveActiveSyncServerUrl();
        bool syncBound = m_settings.syncEnabled || !m_settings.syncAccountEmail.empty();
        LockResetPanel().Visibility(!forgetBaseUrl.empty() ? Visibility::Visible : Visibility::Collapsed);
        LockForgetLinkButton().Visibility(!forgetBaseUrl.empty() ? Visibility::Visible : Visibility::Collapsed);
        LockCheckResetButton().Visibility((syncBound && !forgetBaseUrl.empty()) ? Visibility::Visible : Visibility::Collapsed);
        LockCheckResetButton().IsEnabled(true);

        if (hasPw)
        {
            LockPasswordButton().Content(box_value(hasHello ? L"使用密码解锁" : L"解锁"));
            auto res = Application::Current().Resources();
            if (!hasHello)
            {
                if (auto accent = res.TryLookup(box_value(L"AccentButtonStyle")).try_as<Style>())
                    LockPasswordButton().Style(accent);
            }
            else
            {
                LockPasswordButton().Style(nullptr);
            }
        }

        if (!autoPromptHello)
        {
            if (hasPw) LockPasswordBox().Focus(FocusState::Programmatic);
            else if (hasHello) LockHelloButton().Focus(FocusState::Programmatic);
        }

        if (m_isLoaded)
        {
            ::Lan2FA::UI::FluentMotion::AnimatePopIn(LockCardBorder(), 0.95f, 14.0f, 240);
        }
    }

    void MainWindow::UnlockApp(std::string verifiedAppPassword)
    {
        m_isLocked = false;
        m_unlockBusy = false;
        m_pendingInitialHelloPrompt = false;
        m_failedUnlockCount = 0;
        m_unlockLockoutUntil = {};
        RecordUserActivity();

        if (!m_sessionVaultPassword.empty())
            SecureZeroMemory(m_sessionVaultPassword.data(), m_sessionVaultPassword.size());
        m_sessionVaultPassword = std::move(verifiedAppPassword);

        LockPasswordBox().Password(L"");
        LockErrorText().Text(L"");
        LockErrorText().Visibility(Visibility::Collapsed);
        ::Lan2FA::UI::FluentMotion::ResetVisual(LockCardBorder());
        LockScreenOverlay().Visibility(Visibility::Collapsed);
        NavView().Visibility(Visibility::Visible);
        SearchBox().Visibility(Visibility::Visible);

        m_vault.LoadVaultData(m_accounts, m_tombstones, m_sessionVaultPassword);
        m_vault.LoadSyncCredentials(m_syncCred, m_sessionVaultPassword);

        // In AppPassword cloud sync mode, keep the verified password in RAM for the unlocked session only
        if (!m_sessionVaultPassword.empty() &&
            m_settings.EffectiveSyncLockMode() == SyncLockMode::AppPassword &&
            !m_syncCred.HasSyncPassword())
        {
            m_syncCred.syncPassword = m_sessionVaultPassword;
        }

        // Transparently upgrade legacy v1 vault/sync_cred to v2 protection-bound format once unlocked
        VaultProtection desiredProt = DetermineVaultProtection(m_settings);
        VaultProtection currentProt = m_vault.InspectVaultProtection();
        if (desiredProt != currentProt &&
            (desiredProt != VaultProtection::PasswordOnly || !m_sessionVaultPassword.empty()))
        {
            SaveVault();
            if (m_syncCred.HasAuthMaterial()) SaveSyncCreds();
        }

        SyncCloudControls();
        RefreshFilteredAccounts();
        UpdateIdleLockTimer();

        if (m_settings.syncEnabled && m_syncCred.HasAuthMaterial())
        {
            CheckAndApplyCloudLockResetAsync(true);
        }

        if (m_isLoaded)
        {
            ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(NavView(), 16.0f, 240);
            ::Lan2FA::UI::FluentMotion::AnimateOpacity(SearchBox(), 0.0f, 1.0f, 180);
        }
        NavView().Focus(FocusState::Programmatic);
    }

    fire_and_forget MainWindow::TryUnlockWithWindowsHelloAsync()
    {
        if (!m_isLocked || m_unlockBusy || !m_settings.useWindowsHello) co_return;
        m_unlockBusy = true;
        auto lifetime = get_strong();
        LockHelloButton().IsEnabled(false);
        LockErrorText().Visibility(Visibility::Collapsed);

        bool verified = co_await ::Lan2FA::UI::RequestWindowsHelloAsync(GetHwnd(), L"解锁 Lan2FA 验证码");

        m_unlockBusy = false;
        LockHelloButton().IsEnabled(true);

        if (!m_isLocked) co_return;

        if (verified)
        {
            UnlockApp();
        }
        else
        {
            LockErrorText().Text(m_settings.HasAppPassword() ? L"未通过 Windows Hello 验证，可重试或输入密码" : L"Windows Hello 验证未完成，请重试");
            LockErrorText().Visibility(Visibility::Visible);
            if (m_settings.HasAppPassword())
                LockPasswordBox().Focus(FocusState::Programmatic);
        }
    }

    fire_and_forget MainWindow::TryUnlockWithPasswordAsync()
    {
        VaultProtection vaultProt = m_vault.InspectVaultProtection();
        bool vaultRequiresPassword = (vaultProt == VaultProtection::PasswordOnly);
        if (!m_isLocked || m_unlockBusy || (!m_settings.HasAppPassword() && !vaultRequiresPassword)) co_return;

        auto now = std::chrono::steady_clock::now();
        if (now < m_unlockLockoutUntil)
        {
            auto rem = std::chrono::duration_cast<std::chrono::seconds>(m_unlockLockoutUntil - now).count() + 1;
            LockErrorText().Text(hstring(L"密码错误次数过多，请 " + std::to_wstring(rem) + L" 秒后重试"));
            LockErrorText().Visibility(Visibility::Visible);
            co_return;
        }

        std::string pw = WideToUtf8(LockPasswordBox().Password());
        if (pw.empty())
        {
            LockErrorText().Text(L"请输入应用密码");
            LockErrorText().Visibility(Visibility::Visible);
            LockPasswordBox().Focus(FocusState::Programmatic);
            co_return;
        }

        m_unlockBusy = true;
        auto lifetime = get_strong();
        auto uiDispatcher = DispatcherQueue();
        LockPasswordButton().IsEnabled(false);
        LockErrorText().Visibility(Visibility::Collapsed);

        std::string salt = m_settings.passwordSaltHex;
        std::string hash = m_settings.passwordHashHex;
        uint32_t kdfIter = m_settings.passwordKdfIterations;
        bool hasHash = m_settings.HasAppPassword();
        VaultStorage vaultCopy(m_vault.GetStorageDir());

        std::string restoredSalt, restoredHash;
        bool needRestorePolicy = false;

        co_await resume_background();
        bool ok = false;
        if (hasHash)
        {
            ok = SecurityService::VerifyPassword(pw, salt, hash, kdfIter);
        }
        else if (vaultRequiresPassword)
        {
            // Recovery path when settings.json/security.dat were deleted: authenticate directly against v2 encrypted vault!
            std::vector<OtpAccount> probeAccs;
            std::vector<DeletedAccountTombstone> probeTombs;
            ok = vaultCopy.LoadVaultData(probeAccs, probeTombs, pw);
            for (auto& a : probeAccs) a.ClearSecure();
            if (ok && SecurityService::HashPassword(pw, restoredSalt, restoredHash, SecurityService::kPbkdf2Iterations))
                needRestorePolicy = true;
        }

        // Cross-verify against encrypted v2 PasswordOnly vault if present
        if (ok && vaultRequiresPassword && hasHash)
        {
            std::vector<OtpAccount> probeAccs;
            std::vector<DeletedAccountTombstone> probeTombs;
            ok = vaultCopy.LoadVaultData(probeAccs, probeTombs, pw);
            for (auto& a : probeAccs) a.ClearSecure();
        }
        co_await wil::resume_foreground(uiDispatcher);

        m_unlockBusy = false;
        LockPasswordButton().IsEnabled(true);

        if (!m_isLocked)
        {
            SecureZeroMemory(pw.data(), pw.size());
            co_return;
        }

        if (ok)
        {
            if (needRestorePolicy)
            {
                m_settings.lockEnabled = true;
                m_settings.useWindowsHello = false;
                m_settings.passwordSaltHex = std::move(restoredSalt);
                m_settings.passwordHashHex = std::move(restoredHash);
                m_settings.passwordKdfIterations = SecurityService::kPbkdf2Iterations;
                m_vault.SaveSettings(m_settings);
            }
            UnlockApp(std::move(pw));
        }
        else
        {
            SecureZeroMemory(pw.data(), pw.size());
            m_failedUnlockCount++;
            int backoff = 0;
            if (m_failedUnlockCount >= 5)
            {
                int shift = std::min(m_failedUnlockCount - 5, 4);
                backoff = std::min(30, 2 << shift);
                m_unlockLockoutUntil = std::chrono::steady_clock::now() + std::chrono::seconds(backoff);
            }
            LockPasswordBox().Password(L"");
            LockErrorText().Text(backoff > 0
                ? hstring(L"密码错误，请 " + std::to_wstring(backoff) + L" 秒后重试")
                : L"密码错误");
            LockErrorText().Visibility(Visibility::Visible);
            LockPasswordBox().Focus(FocusState::Programmatic);
        }
    }

    void MainWindow::SaveVault()
    {
        VaultProtection prot = DetermineVaultProtection(m_settings);
        if (prot == VaultProtection::PasswordOnly && m_sessionVaultPassword.empty())
        {
            // Safety guard: never downgrade a PasswordOnly vault silently if session password unavailable
            return;
        }
        m_vault.SaveVaultData(m_accounts, m_tombstones, prot, m_sessionVaultPassword);
    }

    void MainWindow::SaveSyncCreds()
    {
        VaultProtection prot = DetermineVaultProtection(m_settings);
        m_vault.SaveSyncCredentials(m_syncCred, prot, m_sessionVaultPassword);
    }

    void MainWindow::ShowInfo(hstring const& title, hstring const& message, InfoBarSeverity severity)
    {
        bool wasOpen = StatusInfoBar().IsOpen();
        StatusInfoBar().Title(title);
        StatusInfoBar().Message(message);
        StatusInfoBar().Severity(severity);
        StatusInfoBar().IsOpen(true);
        if (!wasOpen && m_isLoaded)
            ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(StatusInfoBar(), -8.0f, 175);
        m_infoDismissTimer.Stop();
        m_infoDismissTimer.Start();
    }

    OtpAccount* MainWindow::FindAccountById(std::string const& id)
    {
        for (auto& acc : m_accounts)
        {
            if (acc.id == id) return &acc;
        }
        return nullptr;
    }

    com_ptr<implementation::AccountItem> MainWindow::FindItemById(std::string const& id)
    {
        auto it = m_itemPool.find(id);
        return it != m_itemPool.end() ? it->second : nullptr;
    }

    void MainWindow::RefreshFilteredAccounts()
    {
        double now = GetCurrentUnixTimeDouble();

        if (m_accounts.empty())
        {
            AllCountBadge().Visibility(Visibility::Collapsed);
        }
        else
        {
            AllCountBadge().Value(static_cast<int>(m_accounts.size()));
            AllCountBadge().Visibility(Visibility::Visible);
        }

        std::unordered_set<std::string> liveIds;
        liveIds.reserve(m_accounts.size());
        for (auto const& acc : m_accounts) liveIds.insert(acc.id);
        for (auto it = m_itemPool.begin(); it != m_itemPool.end(); )
        {
            if (!liveIds.count(it->first)) it = m_itemPool.erase(it);
            else ++it;
        }

        std::vector<const OtpAccount*> filtered;
        filtered.reserve(m_accounts.size());
        std::string q = ToLowerUtf8(m_searchQuery);

        for (auto const& acc : m_accounts)
        {
            if (m_currentNav == "favorites" && !acc.isFavorite) continue;
            if (!q.empty())
            {
                std::string hay = ToLowerUtf8(acc.issuer + " " + acc.name + " " + acc.group);
                if (hay.find(q) == std::string::npos) continue;
            }
            filtered.push_back(&acc);
        }

        std::stable_sort(filtered.begin(), filtered.end(), [](const OtpAccount* a, const OtpAccount* b) {
            if (a->isFavorite != b->isFavorite) return a->isFavorite > b->isFavorite;
            return ToLowerUtf8(a->DisplayTitle()) < ToLowerUtf8(b->DisplayTitle());
        });

        bool darkNow = IsDarkThemeActive();
        m_displayedAccounts.Clear();
        for (const OtpAccount* acc : filtered)
        {
            auto it = m_itemPool.find(acc->id);
            com_ptr<implementation::AccountItem> item;
            if (it == m_itemPool.end())
            {
                item = make_self<implementation::AccountItem>(*acc, darkNow);
                m_itemPool[acc->id] = item;
            }
            else
            {
                item = it->second;
                item->SetDarkTheme(darkNow);
            }
            item->Tick(now, m_settings.hideCodes, m_settings.showNextCode);
            m_displayedAccounts.Append(item.as<Lan2FA::AccountItem>());
        }

        VaultPageTitle().Text(m_currentNav == "favorites" ? L"已收藏" : L"全部验证码");

        bool wasEmpty = (EmptyStatePanel().Visibility() == Visibility::Visible);
        bool isEmpty = filtered.empty();
        EmptyStatePanel().Visibility(isEmpty ? Visibility::Visible : Visibility::Collapsed);
        AccountsScrollViewer().Visibility(isEmpty ? Visibility::Collapsed : Visibility::Visible);
        if (m_isLoaded && isEmpty != wasEmpty && VaultView().Visibility() == Visibility::Visible)
        {
            if (isEmpty)
                ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(EmptyStatePanel(), 10.0f, 180);
            else
                ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(AccountsScrollViewer(), 10.0f, 180);
        }

        if (isEmpty)
        {
            if (!m_searchQuery.empty())
            {
                EmptyStateTitle().Text(L"无匹配结果");
                EmptyActionsPanel().Visibility(Visibility::Collapsed);
                FavoriteEmptyButton().Visibility(Visibility::Collapsed);
            }
            else if (m_currentNav == "favorites")
            {
                EmptyStateTitle().Text(L"暂无收藏");
                EmptyActionsPanel().Visibility(Visibility::Collapsed);
                FavoriteEmptyButton().Visibility(Visibility::Visible);
            }
            else
            {
                EmptyStateTitle().Text(L"暂无验证码");
                EmptyActionsPanel().Visibility(Visibility::Visible);
                FavoriteEmptyButton().Visibility(Visibility::Collapsed);
            }
        }

        UpdateTimerState();
    }

    void MainWindow::TickVisibleAccounts()
    {
        if (m_isLocked) return;
        uint32_t count = m_displayedAccounts.Size();
        if (count == 0) return;
        double now = GetCurrentUnixTimeDouble();
        for (uint32_t i = 0; i < count; ++i)
        {
            auto item = get_self<implementation::AccountItem>(m_displayedAccounts.GetAt(i));
            item->Tick(now, m_settings.hideCodes, m_settings.showNextCode);
        }
    }

    // ==================== NAVIGATION & SEARCH ====================

    void MainWindow::NavView_SelectionChanged(NavigationView const&, NavigationViewSelectionChangedEventArgs const& args)
    {
        auto navOrder = [](std::string const& tag) -> int {
            if (tag == "all") return 0;
            if (tag == "favorites") return 1;
            if (tag == "import") return 2;
            if (tag == "sync") return 3;
            if (tag == "settings") return 4;
            return 0;
        };

        std::string prevNav = m_currentNav;
        std::string nextNav;

        if (args.IsSettingsSelected())
        {
            nextNav = "settings";
        }
        else if (auto item = args.SelectedItemContainer())
        {
            std::string tag = GetTagId(item);
            nextNav = tag.empty() ? "all" : tag;
        }
        else
        {
            return;
        }

        m_currentNav = nextNav;
        bool animate = m_isLoaded && (prevNav != nextNav);
        float slideY = (navOrder(nextNav) >= navOrder(prevNav)) ? 20.0f : -16.0f;

        if (nextNav == "settings")
        {
            if (m_settings.hideCodes) HideAllRevealedCodes();
            ::Lan2FA::UI::FluentMotion::ResetVisual(VaultView());
            ::Lan2FA::UI::FluentMotion::ResetVisual(ImportHubView());
            ::Lan2FA::UI::FluentMotion::ResetVisual(SyncView());
            VaultView().Visibility(Visibility::Collapsed);
            ImportHubView().Visibility(Visibility::Collapsed);
            SyncView().Visibility(Visibility::Collapsed);
            SettingsView().Visibility(Visibility::Visible);
            if (animate)
                ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(SettingsView(), slideY, 235);
            UpdateTimerState();
            return;
        }

        if (nextNav == "sync")
        {
            if (m_settings.hideCodes) HideAllRevealedCodes();
            ::Lan2FA::UI::FluentMotion::ResetVisual(VaultView());
            ::Lan2FA::UI::FluentMotion::ResetVisual(ImportHubView());
            ::Lan2FA::UI::FluentMotion::ResetVisual(SettingsView());
            VaultView().Visibility(Visibility::Collapsed);
            ImportHubView().Visibility(Visibility::Collapsed);
            SettingsView().Visibility(Visibility::Collapsed);
            SyncView().Visibility(Visibility::Visible);
            if (animate)
                ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(SyncView(), slideY, 235);
            UpdateTimerState();
            return;
        }

        if (nextNav == "import")
        {
            if (m_settings.hideCodes) HideAllRevealedCodes();
            ::Lan2FA::UI::FluentMotion::ResetVisual(VaultView());
            ::Lan2FA::UI::FluentMotion::ResetVisual(SyncView());
            ::Lan2FA::UI::FluentMotion::ResetVisual(SettingsView());
            VaultView().Visibility(Visibility::Collapsed);
            SyncView().Visibility(Visibility::Collapsed);
            SettingsView().Visibility(Visibility::Collapsed);
            ImportHubView().Visibility(Visibility::Visible);
            if (animate)
                ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(ImportHubView(), slideY, 235);
            UpdateTimerState();
            return;
        }

        bool stayedInVault = (VaultView().Visibility() == Visibility::Visible);
        ::Lan2FA::UI::FluentMotion::ResetVisual(ImportHubView());
        ::Lan2FA::UI::FluentMotion::ResetVisual(SyncView());
        ::Lan2FA::UI::FluentMotion::ResetVisual(SettingsView());
        ImportHubView().Visibility(Visibility::Collapsed);
        SyncView().Visibility(Visibility::Collapsed);
        SettingsView().Visibility(Visibility::Collapsed);
        VaultView().Visibility(Visibility::Visible);
        RefreshFilteredAccounts();

        if (animate)
        {
            if (stayedInVault)
            {
                // Keep Vault toolbar rock-steady while title & content glide smoothly between 全部验证码 <-> 已收藏
                ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(VaultPageTitle(), slideY * 0.45f, 180);
                if (EmptyStatePanel().Visibility() == Visibility::Visible)
                    ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(EmptyStatePanel(), slideY, 215);
                else
                    ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(AccountsScrollViewer(), slideY, 215);
            }
            else
            {
                ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(VaultView(), slideY, 235);
            }
        }
    }

    void MainWindow::SearchBox_TextChanged(AutoSuggestBox const& sender, AutoSuggestBoxTextChangedEventArgs const&)
    {
        m_searchQuery = WideToUtf8(sender.Text());
        if (m_currentNav != "all" && m_currentNav != "favorites" && !m_searchQuery.empty())
            NavView().SelectedItem(NavAllItem());
        RefreshFilteredAccounts();
    }

    void MainWindow::GoToImportHub_Click(IInspectable const&, RoutedEventArgs const&)
    {
        NavView().SelectedItem(NavImportItem());
    }

    void MainWindow::FavoriteEmptyButton_Click(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_accounts.empty())
            NavView().SelectedItem(NavImportItem());
        else
            NavView().SelectedItem(NavAllItem());
    }

    // ==================== KEYBOARD & DRAG-DROP ====================

    void MainWindow::RootGrid_KeyDown(IInspectable const&, KeyRoutedEventArgs const& e)
    {
        if (m_isLocked) return;
        if (!IsCtrlDown()) return;

        auto focused = FocusManager::GetFocusedElement(RootGrid().XamlRoot());
        bool isTypingInTextInput = focused && (focused.try_as<TextBox>() != nullptr || focused.try_as<PasswordBox>() != nullptr);

        if (e.Key() == VirtualKey::F)
        {
            SearchBox().Focus(FocusState::Programmatic);
            e.Handled(true);
        }
        else if (e.Key() == VirtualKey::L && m_settings.IsSecurityActive() && !m_dialogOpen && !m_captureBusy)
        {
            LockApp(false);
            e.Handled(true);
        }
        else if (e.Key() == VirtualKey::V && !isTypingInTextInput)
        {
            ClipboardImport_Click(nullptr, nullptr);
            e.Handled(true);
        }
        else if (e.Key() == VirtualKey::S && IsShiftDown())
        {
            RunScreenCaptureAsync(false);
            e.Handled(true);
        }
        else if (e.Key() == VirtualKey::A && IsShiftDown())
        {
            RunScreenCaptureAsync(true);
            e.Handled(true);
        }
        else if (e.Key() == VirtualKey::N)
        {
            ManualAdd_Click(nullptr, nullptr);
            e.Handled(true);
        }
    }

    void MainWindow::RootGrid_DragOver(IInspectable const&, DragEventArgs const& e)
    {
        if (m_isLocked) return;
        if (e.DataView().Contains(StandardDataFormats::StorageItems()) ||
            e.DataView().Contains(StandardDataFormats::Text()))
        {
            e.AcceptedOperation(DataPackageOperation::Copy);
            SetDragOverlayVisible(true);
        }
    }

    void MainWindow::RootGrid_DragLeave(IInspectable const&, DragEventArgs const&)
    {
        SetDragOverlayVisible(false);
    }

    fire_and_forget MainWindow::RootGrid_Drop(IInspectable const&, DragEventArgs const& e)
    {
        if (m_isLocked) co_return;
        auto lifetime = get_strong();
        SetDragOverlayVisible(false);

        auto view = e.DataView();
        if (view.Contains(StandardDataFormats::StorageItems()))
        {
            auto items = co_await view.GetStorageItemsAsync();
            std::vector<std::wstring> imagePaths;
            std::vector<StorageFile> backupFiles;

            for (auto const& item : items)
            {
                auto file = item.try_as<StorageFile>();
                if (!file) continue;
                std::wstring path(file.Path());
                if (HasImageExtension(path))
                    imagePaths.push_back(path);
                else
                    backupFiles.push_back(file);
            }

            if (!imagePaths.empty()) co_await ImportImagePathsAsync(std::move(imagePaths), L"拖放图片");
            for (auto const& bf : backupFiles)
                co_await ImportBackupFileAsync(bf);
            if (imagePaths.empty() && backupFiles.empty())
                ShowInfo(L"未识别到验证码", L"", InfoBarSeverity::Warning);
        }
        else if (view.Contains(StandardDataFormats::Text()))
        {
            auto text = co_await view.GetTextAsync();
            auto parsed = OtpUriParser::ParseAnyText(WideToUtf8(text));
            if (!parsed.empty()) co_await PresentImportCandidatesAsync(std::move(parsed), L"拖放文本");
        }
    }

    // ==================== CAPTURE & IMPORT ====================

    void MainWindow::SnipSplitButton_Click(SplitButton const&, SplitButtonClickEventArgs const&) { RunScreenCaptureAsync(false); }
    void MainWindow::SnipRegion_Click(IInspectable const&, RoutedEventArgs const&) { RunScreenCaptureAsync(false); }
    void MainWindow::FullScreenScan_Click(IInspectable const&, RoutedEventArgs const&) { RunScreenCaptureAsync(true); }

    fire_and_forget MainWindow::RunScreenCaptureAsync(bool fullScreenImmediate)
    {
        if (m_captureBusy || m_dialogOpen) co_return;
        m_captureBusy = true;
        auto lifetime = get_strong();
        HWND hwnd = GetHwnd();
        bool hideWindow = m_settings.hideWindowOnCapture;
        auto uiDispatcher = DispatcherQueue();

        co_await resume_background();

        ScreenCaptureResult cap = fullScreenImmediate
            ? ScreenCaptureService::CaptureFullScreen(hwnd, hideWindow)
            : ScreenCaptureService::CaptureInteractiveRegion(hwnd, hideWindow);

        std::vector<OtpAccount> found;
        size_t totalQrPayloads = 0;

        if (cap.succeeded && !cap.image.pixels.empty())
        {
            auto payloads = QrService::DecodeBgra32(
                cap.image.pixels.data(), cap.image.width, cap.image.height,
                cap.image.width * 4, cap.isFullScreen);
            // Release large captured bitmap memory immediately after decode
            cap.image = {};
            _heapmin();
            totalQrPayloads = payloads.size();
            for (const auto& payload : payloads)
            {
                auto parsed = OtpUriParser::ParseAnyText(payload);
                for (auto& a : parsed) found.push_back(std::move(a));
            }
        }

        co_await wil::resume_foreground(uiDispatcher);
        m_captureBusy = false;

        if (cap.cancelled) co_return;
        if (!cap.succeeded) { ShowInfo(L"截屏失败", L"", InfoBarSeverity::Error); co_return; }
        if (found.empty())
        {
            ShowInfo(totalQrPayloads > 0 ? L"非 2FA 二维码" : L"未检测到二维码", L"", InfoBarSeverity::Warning);
            co_return;
        }

        co_await PresentImportCandidatesAsync(std::move(found), cap.isFullScreen ? L"全屏识别" : L"截屏识别");
    }

    fire_and_forget MainWindow::CameraScan_Click(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_dialogOpen) co_return;
        m_dialogOpen = true;
        auto lifetime = get_strong();

        ::Lan2FA::UI::CameraScanOutcome outcome;
        bool ok = co_await ::Lan2FA::UI::ShowCameraScanDialogAsync(RootGrid().XamlRoot(), DispatcherQueue(), outcome);
        m_dialogOpen = false;

        if (ok && !outcome.accounts.empty())
            co_await PresentImportCandidatesAsync(std::move(outcome.accounts), L"摄像头扫码");
        else if (outcome.fallbackToSnip)
            RunScreenCaptureAsync(false);
        else if (outcome.fallbackToFile)
            PickImagesImport_Click(nullptr, nullptr);
    }

    fire_and_forget MainWindow::PickImagesImport_Click(IInspectable const&, RoutedEventArgs const&)
    {
        auto lifetime = get_strong();
        FileOpenPicker picker;
        picker.as<IInitializeWithWindow>()->Initialize(GetHwnd());
        picker.ViewMode(PickerViewMode::Thumbnail);
        picker.SuggestedStartLocation(PickerLocationId::PicturesLibrary);
        picker.FileTypeFilter().Append(L".png");
        picker.FileTypeFilter().Append(L".jpg");
        picker.FileTypeFilter().Append(L".jpeg");
        picker.FileTypeFilter().Append(L".bmp");
        picker.FileTypeFilter().Append(L".webp");
        picker.FileTypeFilter().Append(L".gif");

        auto files = co_await picker.PickMultipleFilesAsync();
        if (!files || files.Size() == 0) co_return;

        std::vector<std::wstring> paths;
        paths.reserve(files.Size());
        for (auto const& f : files) paths.push_back(std::wstring(f.Path()));

        co_await ImportImagePathsAsync(std::move(paths), L"图片导入");
    }

    Windows::Foundation::IAsyncAction MainWindow::ImportImagePathsAsync(
        std::vector<std::wstring> paths,
        hstring sourceDesc)
    {
        auto lifetime = get_strong();
        auto uiDispatcher = DispatcherQueue();

        co_await resume_background();

        std::vector<OtpAccount> allFound;
        size_t qrHitCount = 0;
        for (const auto& path : paths)
        {
            auto payloads = QrService::DecodeImageFile(path);
            qrHitCount += payloads.size();
            for (const auto& payload : payloads)
            {
                auto parsed = OtpUriParser::ParseAnyText(payload);
                for (auto& a : parsed) allFound.push_back(std::move(a));
            }
        }
        _heapmin();

        co_await wil::resume_foreground(uiDispatcher);

        if (allFound.empty())
        {
            ShowInfo(qrHitCount > 0 ? L"非 2FA 二维码" : L"未识别到二维码", L"", InfoBarSeverity::Warning);
            co_return;
        }

        co_await PresentImportCandidatesAsync(std::move(allFound), sourceDesc);
    }

    fire_and_forget MainWindow::PickBackupFileImport_Click(IInspectable const&, RoutedEventArgs const&)
    {
        auto lifetime = get_strong();
        FileOpenPicker picker;
        picker.as<IInitializeWithWindow>()->Initialize(GetHwnd());
        picker.SuggestedStartLocation(PickerLocationId::DocumentsLibrary);
        picker.FileTypeFilter().Append(L".lanp");
        picker.FileTypeFilter().Append(L".json");
        picker.FileTypeFilter().Append(L".txt");
        picker.FileTypeFilter().Append(L".uri");

        auto file = co_await picker.PickSingleFileAsync();
        if (!file) co_return;

        co_await ImportBackupFileAsync(file);
    }

    Windows::Foundation::IAsyncAction MainWindow::ImportBackupFileAsync(StorageFile file)
    {
        if (!file) co_return;
        auto lifetime = get_strong();

        try
        {
            // Guard against OOM from huge dropped or selected files (32 MB max)
            auto props = co_await file.GetBasicPropertiesAsync();
            if (props.Size() > 32ULL * 1024ULL * 1024ULL)
            {
                ShowInfo(L"文件过大", L"备份文件不能超过 32 MB", InfoBarSeverity::Error);
                co_return;
            }

            auto buf = co_await FileIO::ReadBufferAsync(file);
            std::vector<uint8_t> rawBytes(buf.Length());
            if (!rawBytes.empty())
            {
                auto reader = Windows::Storage::Streams::DataReader::FromBuffer(buf);
                reader.ReadBytes(rawBytes);
            }

            std::wstring pathStr(file.Path());
            bool isLanpMagic = SecurityService::IsLanpData(rawBytes.data(), rawBytes.size());
            bool isLanpExt = HasLanpExtension(pathStr);

            if (isLanpMagic)
            {
                if (m_dialogOpen) co_return;
                m_dialogOpen = true;
                std::string decryptedJson;
                bool ok = co_await ::Lan2FA::UI::ShowDecryptLanpDialogAsync(
                    RootGrid().XamlRoot(), DispatcherQueue(), file.Name(), std::move(rawBytes), decryptedJson);
                m_dialogOpen = false;
                if (!ok) co_return;

                auto accounts = OtpUriParser::ParseAnyText(decryptedJson);
                if (!decryptedJson.empty()) SecureZeroMemory(decryptedJson.data(), decryptedJson.size());
                if (accounts.empty())
                {
                    ShowInfo(L"备份中无有效账户", L"", InfoBarSeverity::Warning);
                    co_return;
                }
                co_await PresentImportCandidatesAsync(std::move(accounts), file.Name());
                co_return;
            }

            if (isLanpExt)
            {
                ShowInfo(L"无效的 .lanp 加密备份文件", L"", InfoBarSeverity::Error);
                co_return;
            }

            std::string utf8Text(reinterpret_cast<const char*>(rawBytes.data()), rawBytes.size());
            auto accounts = OtpUriParser::ParseAnyText(utf8Text);
            if (!utf8Text.empty()) SecureZeroMemory(utf8Text.data(), utf8Text.size());
            if (accounts.empty())
            {
                ShowInfo(L"未解析到账户", L"", InfoBarSeverity::Warning);
                co_return;
            }
            co_await PresentImportCandidatesAsync(std::move(accounts), file.Name());
        }
        catch (...)
        {
            ShowInfo(L"读取失败", L"", InfoBarSeverity::Error);
        }
    }

    fire_and_forget MainWindow::ClipboardImport_Click(IInspectable const&, RoutedEventArgs const&)
    {
        auto lifetime = get_strong();
        auto uiDispatcher = DispatcherQueue();

        try
        {
            auto content = Clipboard::GetContent();
            if (!content) { ShowInfo(L"剪贴板为空", L"", InfoBarSeverity::Informational); co_return; }

            if (content.Contains(StandardDataFormats::Bitmap()))
            {
                auto streamRef = co_await content.GetBitmapAsync();
                auto stream = co_await streamRef.OpenReadAsync();
                auto decoder = co_await BitmapDecoder::CreateAsync(stream);
                auto pixelData = co_await decoder.GetPixelDataAsync(
                    BitmapPixelFormat::Bgra8, BitmapAlphaMode::Premultiplied,
                    BitmapTransform(), ExifOrientationMode::RespectExifOrientation,
                    ColorManagementMode::DoNotColorManage);

                auto bytes = pixelData.DetachPixelData();
                uint32_t uw = decoder.OrientedPixelWidth();
                uint32_t uh = decoder.OrientedPixelHeight();
                if (uw == 0 || uh == 0 || uw > 8192 || uh > 8192 ||
                    static_cast<uint64_t>(uw) * static_cast<uint64_t>(uh) > 33554432ULL ||
                    bytes.size() < static_cast<size_t>(uw) * static_cast<size_t>(uh) * 4)
                {
                    ShowInfo(L"剪贴板图片尺寸异常", L"", InfoBarSeverity::Warning);
                    co_return;
                }
                int w = static_cast<int>(uw);
                int h = static_cast<int>(uh);

                std::vector<uint8_t> raw(bytes.begin(), bytes.end());
                co_await resume_background();
                auto payloads = QrService::DecodeBgra32(raw.data(), w, h, w * 4, true);
                raw.clear();
                raw.shrink_to_fit();
                std::vector<OtpAccount> found;
                for (const auto& p : payloads)
                {
                    auto parsed = OtpUriParser::ParseAnyText(p);
                    for (auto& a : parsed) found.push_back(std::move(a));
                }
                co_await wil::resume_foreground(uiDispatcher);

                if (!found.empty()) { co_await PresentImportCandidatesAsync(std::move(found), L"剪贴板图片"); co_return; }
                ShowInfo(L"未识别到二维码", L"", InfoBarSeverity::Warning);
                co_return;
            }

            if (content.Contains(StandardDataFormats::StorageItems()))
            {
                auto items = co_await content.GetStorageItemsAsync();
                std::vector<std::wstring> imgPaths;
                for (auto const& item : items)
                {
                    if (auto f = item.try_as<StorageFile>())
                    {
                        std::wstring p(f.Path());
                        if (HasImageExtension(p)) imgPaths.push_back(p);
                    }
                }
                if (!imgPaths.empty()) { co_await ImportImagePathsAsync(std::move(imgPaths), L"剪贴板图片"); co_return; }
            }

            if (content.Contains(StandardDataFormats::Text()))
            {
                auto text = co_await content.GetTextAsync();
                auto found = OtpUriParser::ParseAnyText(WideToUtf8(text));
                if (!found.empty()) { co_await PresentImportCandidatesAsync(std::move(found), L"剪贴板文本"); co_return; }
            }

            ShowInfo(L"剪贴板无有效内容", L"", InfoBarSeverity::Informational);
        }
        catch (...)
        {
            ShowInfo(L"读取剪贴板失败", L"", InfoBarSeverity::Warning);
        }
    }

    void MainWindow::ClearBatchText_Click(IInspectable const&, RoutedEventArgs const&)
    {
        BatchImportTextBox().Text(L"");
    }

    fire_and_forget MainWindow::ParseBatchText_Click(IInspectable const&, RoutedEventArgs const&)
    {
        auto lifetime = get_strong();
        auto found = OtpUriParser::ParseAnyText(WideToUtf8(BatchImportTextBox().Text()));
        if (found.empty())
        {
            ShowInfo(L"未识别到有效链接", L"", InfoBarSeverity::Warning);
            co_return;
        }
        co_await PresentImportCandidatesAsync(std::move(found), L"文本导入");
    }

    Windows::Foundation::IAsyncAction MainWindow::PresentImportCandidatesAsync(
        std::vector<OtpAccount> candidates,
        hstring sourceDesc)
    {
        if (m_dialogOpen || candidates.empty()) co_return;
        m_dialogOpen = true;
        auto lifetime = get_strong();

        std::unordered_set<std::string> existingKeys;
        existingKeys.reserve(m_accounts.size());
        for (auto const& acc : m_accounts) existingKeys.insert(acc.DedupKey());

        std::vector<OtpAccount> selected;
        bool confirmed = co_await ::Lan2FA::UI::ShowImportPreviewDialogAsync(
            RootGrid().XamlRoot(), std::move(candidates), std::move(existingKeys), sourceDesc, selected);
        m_dialogOpen = false;

        if (confirmed && !selected.empty())
        {
            size_t added = selected.size();
            int64_t nowTs = GetCurrentUnixTimeSeconds();
            for (auto& acc : selected)
            {
                if (acc.id.empty()) acc.id = GenerateUuidV4();
                if (acc.createdAt == 0) acc.createdAt = nowTs;
                acc.updatedAt = nowTs;
                m_accounts.push_back(std::move(acc));
            }
            SaveVault();
            TriggerAutoSyncIfConnected();

            if (m_currentNav == "import")
                NavView().SelectedItem(NavAllItem());
            else
                RefreshFilteredAccounts();

            BatchImportTextBox().Text(L"");
            ShowInfo(L"导入成功", hstring(L"已添加 " + std::to_wstring(added) + L" 个账户"), InfoBarSeverity::Success);
        }
    }

    fire_and_forget MainWindow::ManualAdd_Click(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_dialogOpen) co_return;
        m_dialogOpen = true;
        auto lifetime = get_strong();

        OtpAccount acc;
        bool ok = co_await ::Lan2FA::UI::ShowManualAccountDialogAsync(RootGrid().XamlRoot(), GetHwnd(), DispatcherQueue(), acc, false);
        m_dialogOpen = false;

        if (ok)
        {
            int64_t nowTs = GetCurrentUnixTimeSeconds();
            if (acc.createdAt == 0) acc.createdAt = nowTs;
            acc.updatedAt = nowTs;
            m_accounts.push_back(acc);
            SaveVault();
            TriggerAutoSyncIfConnected();
            if (m_currentNav == "import" || m_currentNav == "sync" || m_currentNav == "settings")
                NavView().SelectedItem(NavAllItem());
            else
                RefreshFilteredAccounts();

            ShowInfo(L"已添加", hstring(Utf8ToWide(acc.DisplayTitle())), InfoBarSeverity::Success);
        }
    }

    // ==================== CARD ACTIONS ====================

    void MainWindow::AccountCard_PointerEntered(IInspectable const& sender, PointerRoutedEventArgs const&)
    {
        if (auto border = sender.try_as<Border>())
        {
            static SolidColorBrush s_darkHover{ nullptr };
            static SolidColorBrush s_lightHover{ nullptr };
            if (border.ActualTheme() == ElementTheme::Dark)
            {
                if (!s_darkHover)
                    s_darkHover = SolidColorBrush(Windows::UI::ColorHelper::FromArgb(24, 255, 255, 255));
                border.Background(s_darkHover);
            }
            else
            {
                if (!s_lightHover)
                    s_lightHover = SolidColorBrush(Windows::UI::ColorHelper::FromArgb(230, 255, 255, 255));
                border.Background(s_lightHover);
            }
            ::Lan2FA::UI::FluentMotion::AnimateHoverLift(border, true);
        }
    }

    void MainWindow::AccountCard_PointerExited(IInspectable const& sender, PointerRoutedEventArgs const&)
    {
        if (auto border = sender.try_as<Border>())
        {
            // Restore the Style's live {ThemeResource CardBackgroundFillColorDefaultBrush}
            border.ClearValue(Border::BackgroundProperty());
            ::Lan2FA::UI::FluentMotion::AnimateHoverLift(border, false);
        }
    }

    void MainWindow::ToggleFavorite_Click(IInspectable const& sender, RoutedEventArgs const&)
    {
        std::string id = GetTagId(sender);
        if (auto* acc = FindAccountById(id))
        {
            acc->isFavorite = !acc->isFavorite;
            acc->updatedAt = GetCurrentUnixTimeSeconds();
            if (auto item = FindItemById(id)) item->IsFavorite(acc->isFavorite);
            SaveVault();
            RefreshFilteredAccounts();
            TriggerAutoSyncIfConnected();
        }
    }

    void MainWindow::HideAllRevealedCodes()
    {
        for (auto& [id, item] : m_itemPool)
            item->IsRevealed(false);
    }

    void MainWindow::CopyAccountCode(std::string const& id, bool nextCode, bool revealIfHidden)
    {
        auto* acc = FindAccountById(id);
        if (!acc) return;

        int64_t now = GetCurrentUnixTimeSeconds();
        std::string raw = nextCode ? OtpEngine::GenerateNextCode(*acc, now) : OtpEngine::GenerateCode(*acc, now);
        std::string formatted = OtpEngine::FormatCodeForDisplay(raw, acc->isSteam);
        std::string toCopy = m_settings.copyWithoutSpaces ? raw : formatted;

        std::wstring wCopy = Utf8ToWide(toCopy);
        ::Lan2FA::UI::CopySensitiveTextToClipboard(wCopy, DispatcherQueue(), 30);
        if (!wCopy.empty()) SecureZeroMemory(wCopy.data(), wCopy.size() * sizeof(wchar_t));
        if (!raw.empty()) SecureZeroMemory(raw.data(), raw.size());
        if (!toCopy.empty()) SecureZeroMemory(toCopy.data(), toCopy.size());

        if (auto item = FindItemById(id))
        {
            if (m_settings.hideCodes && revealIfHidden)
            {
                HideAllRevealedCodes();
                item->RevealTemporarily(5000);
            }
            item->MarkCopied();
        }

        // Never leak plaintext digits in the top InfoBar banner while privacy hiding is enabled!
        hstring infoMsg = m_settings.hideCodes
            ? hstring(Utf8ToWide(acc->DisplayTitle()))
            : hstring(Utf8ToWide(acc->DisplayTitle()) + L" · " + Utf8ToWide(formatted));

        ShowInfo(
            nextCode ? L"已复制下一组" : L"已复制",
            infoMsg,
            InfoBarSeverity::Success);
    }

    void MainWindow::CodeArea_Click(IInspectable const& sender, RoutedEventArgs const&)
    {
        std::string id = GetTagId(sender);
        if (m_settings.hideCodes)
        {
            if (auto item = FindItemById(id))
            {
                if (item->IsRevealed())
                {
                    item->IsRevealed(false);
                    return;
                }
            }
            CopyAccountCode(id, false, true);
            return;
        }
        CopyAccountCode(id, false, false);
    }

    void MainWindow::CopyCode_Click(IInspectable const& sender, RoutedEventArgs const&) { CopyAccountCode(GetTagId(sender), false, false); }
    void MainWindow::CopyNextCode_Click(IInspectable const& sender, RoutedEventArgs const&) { CopyAccountCode(GetTagId(sender), true, false); }

    void MainWindow::IncrementHotp_Click(IInspectable const& sender, RoutedEventArgs const&)
    {
        std::string id = GetTagId(sender);
        if (auto* acc = FindAccountById(id))
        {
            if (acc->type == OtpType::Hotp)
            {
                acc->counter += 1;
                acc->updatedAt = GetCurrentUnixTimeSeconds();
                SaveVault();
                TriggerAutoSyncIfConnected();
                if (auto item = FindItemById(id))
                {
                    item->UpdateFromModel(*acc);
                    item->Tick(GetCurrentUnixTimeDouble(), m_settings.hideCodes, m_settings.showNextCode);
                }
            }
        }
    }

    fire_and_forget MainWindow::ShowAccountQr_Click(IInspectable const& sender, RoutedEventArgs const&)
    {
        if (m_dialogOpen) co_return;
        std::string id = GetTagId(sender);
        auto* acc = FindAccountById(id);
        if (!acc) co_return;

        m_dialogOpen = true;
        auto lifetime = get_strong();
        if (m_settings.IsSecurityActive())
        {
            bool verified = co_await ::Lan2FA::UI::ShowVerifyIdentityDialogAsync(
                RootGrid().XamlRoot(), GetHwnd(), DispatcherQueue(), m_settings, L"验证身份以查看账户密钥二维码");
            if (!verified || m_isLocked)
            {
                m_dialogOpen = false;
                co_return;
            }
            acc = FindAccountById(id);
            if (!acc)
            {
                m_dialogOpen = false;
                co_return;
            }
        }
        OtpAccount copy = *acc;
        co_await ::Lan2FA::UI::ShowAccountQrDialogAsync(RootGrid().XamlRoot(), DispatcherQueue(), copy);
        copy.ClearSecure();
        m_dialogOpen = false;
    }

    fire_and_forget MainWindow::EditAccount_Click(IInspectable const& sender, RoutedEventArgs const&)
    {
        if (m_dialogOpen) co_return;
        std::string id = GetTagId(sender);
        auto* acc = FindAccountById(id);
        if (!acc) co_return;

        m_dialogOpen = true;
        auto lifetime = get_strong();
        if (m_settings.IsSecurityActive())
        {
            bool verified = co_await ::Lan2FA::UI::ShowVerifyIdentityDialogAsync(
                RootGrid().XamlRoot(), GetHwnd(), DispatcherQueue(), m_settings, L"验证身份以编辑账户与密钥");
            if (!verified || m_isLocked)
            {
                m_dialogOpen = false;
                co_return;
            }
            acc = FindAccountById(id);
            if (!acc)
            {
                m_dialogOpen = false;
                co_return;
            }
        }
        OtpAccount edited = *acc;
        bool saved = co_await ::Lan2FA::UI::ShowManualAccountDialogAsync(RootGrid().XamlRoot(), GetHwnd(), DispatcherQueue(), edited, true);
        m_dialogOpen = false;

        if (saved)
        {
            if (auto* target = FindAccountById(id))
            {
                bool orderMayChange = (target->isFavorite != edited.isFavorite) || (target->DisplayTitle() != edited.DisplayTitle());
                edited.updatedAt = GetCurrentUnixTimeSeconds();
                *target = edited;
                if (auto item = FindItemById(id))
                {
                    item->UpdateFromModel(*target);
                    item->Tick(GetCurrentUnixTimeDouble(), m_settings.hideCodes, m_settings.showNextCode);
                }
                SaveVault();
                if (orderMayChange) RefreshFilteredAccounts();
                ShowInfo(L"已保存", hstring(Utf8ToWide(edited.DisplayTitle())), InfoBarSeverity::Success);
                TriggerAutoSyncIfConnected();
            }
        }
    }

    fire_and_forget MainWindow::DeleteAccount_Click(IInspectable const& sender, RoutedEventArgs const&)
    {
        if (m_dialogOpen) co_return;
        std::string id = GetTagId(sender);
        auto* acc = FindAccountById(id);
        if (!acc) co_return;
        OtpAccount snapshot = *acc;

        m_dialogOpen = true;
        auto lifetime = get_strong();
        bool confirmed = co_await ::Lan2FA::UI::ShowConfirmDeleteDialogAsync(RootGrid().XamlRoot(), snapshot);
        m_dialogOpen = false;

        if (confirmed)
        {
            if ((snapshot.iconType == "local" || snapshot.iconType == "remote") && !snapshot.iconValue.empty())
            {
                IconService::DeleteCachedIcon(snapshot.iconValue);
            }
            m_accounts.erase(
                std::remove_if(m_accounts.begin(), m_accounts.end(), [&](OtpAccount const& a) { return a.id == id; }),
                m_accounts.end());
            m_tombstones.push_back({ id, GetCurrentUnixTimeSeconds() });
            SaveVault();
            RefreshFilteredAccounts();
            ShowInfo(L"已删除", hstring(Utf8ToWide(snapshot.DisplayTitle())), InfoBarSeverity::Informational);
            TriggerAutoSyncIfConnected();
        }
    }

    // ==================== PRIVACY & SETTINGS & EXPORT ====================

    void MainWindow::PrivacyQuickToggle_Click(IInspectable const&, RoutedEventArgs const&)
    {
        m_settings.hideCodes = PrivacyQuickToggle().IsChecked() && PrivacyQuickToggle().IsChecked().GetBoolean();
        if (m_settings.hideCodes) StatusInfoBar().IsOpen(false);
        HideAllRevealedCodes();
        SyncSettingsControls();
        m_vault.SaveSettings(m_settings);
        TickVisibleAccounts();
        if (m_isLoaded && AccountsScrollViewer().Visibility() == Visibility::Visible)
            ::Lan2FA::UI::FluentMotion::AnimateOpacity(AccountsScrollViewer(), 0.55f, 1.0f, 150);
    }

    void MainWindow::ThemeCombo_SelectionChanged(IInspectable const&, SelectionChangedEventArgs const&)
    {
        if (m_loadingSettings) return;
        m_settings.theme = std::clamp(ThemeCombo().SelectedIndex(), 0, 2);
        ApplyThemeSetting();
        if (m_isLoaded)
            ::Lan2FA::UI::FluentMotion::AnimateOpacity(SettingsView(), 0.72f, 1.0f, 180);
        m_vault.SaveSettings(m_settings);
    }

    void MainWindow::BackdropCombo_SelectionChanged(IInspectable const&, SelectionChangedEventArgs const&)
    {
        if (m_loadingSettings) return;
        m_settings.backdrop = std::clamp(BackdropCombo().SelectedIndex(), 0, 2);
        ApplyBackdropSetting();
        m_vault.SaveSettings(m_settings);
    }

    void MainWindow::SettingsToggle_Toggled(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_loadingSettings) return;
        m_settings.hideCodes = HideCodesToggle().IsOn();
        m_settings.hideWindowOnCapture = HideOnCaptureToggle().IsOn();
        m_settings.showNextCode = ShowNextCodeToggle().IsOn();
        m_settings.copyWithoutSpaces = CopyNoSpaceToggle().IsOn();
        if (m_settings.hideCodes) StatusInfoBar().IsOpen(false);
        HideAllRevealedCodes();
        SyncQuickPrivacyToggle();
        m_vault.SaveSettings(m_settings);
        TickVisibleAccounts();
    }

    // ==================== SECURITY SETTINGS & LOCK ACTIONS ====================

    void MainWindow::LockNowButton_Click(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_settings.IsSecurityActive() && !m_dialogOpen && !m_captureBusy)
            LockApp(false);
    }

    void MainWindow::LockHelloUnlock_Click(IInspectable const&, RoutedEventArgs const&)
    {
        TryUnlockWithWindowsHelloAsync();
    }

    void MainWindow::LockPasswordUnlock_Click(IInspectable const&, RoutedEventArgs const&)
    {
        TryUnlockWithPasswordAsync();
    }

    void MainWindow::LockPasswordBox_KeyDown(IInspectable const&, KeyRoutedEventArgs const& e)
    {
        if (e.Key() == VirtualKey::Enter)
        {
            e.Handled(true);
            TryUnlockWithPasswordAsync();
        }
    }

    void MainWindow::LockForget_Click(IInspectable const&, RoutedEventArgs const&)
    {
        std::string serverUrl = ResolveActiveSyncServerUrl();
        if (serverUrl.empty())
        {
            LockErrorText().Text(L"尚未配置有效的云同步服务器地址");
            LockErrorText().Visibility(Visibility::Visible);
            return;
        }
        std::string err;
        if (!SyncService::OpenServerForgetPage(serverUrl, "sync", err))
        {
            LockErrorText().Text(hstring(Utf8ToWide(err)));
            LockErrorText().Visibility(Visibility::Visible);
            return;
        }
        if (m_settings.syncEnabled || !m_settings.syncAccountEmail.empty())
        {
            LockCheckResetButton().Visibility(Visibility::Visible);
            LockErrorText().Text(L"已在浏览器打开重置页；完成全平台关闭应用锁后，请点击下方「检查并解锁」");
            LockErrorText().Visibility(Visibility::Visible);
        }
        else
        {
            LockErrorText().Text(L"当前设备未绑定云同步账号，网页重置仅适用于已开启云同步的账号");
            LockErrorText().Visibility(Visibility::Visible);
        }
    }

    fire_and_forget MainWindow::LockCheckReset_Click(IInspectable const&, RoutedEventArgs const&)
    {
        if (!m_isLocked || m_unlockBusy) co_return;
        auto lifetime = get_strong();
        LockCheckResetButton().IsEnabled(false);
        LockErrorText().Visibility(Visibility::Collapsed);

        bool unlocked = co_await ProbeAndHandleGlobalResetWhileLockedAsync(true, false);

        if (!unlocked && m_isLocked)
        {
            LockCheckResetButton().IsEnabled(true);
        }
    }

    fire_and_forget MainWindow::LockEnabledToggle_Toggled(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_loadingSettings || m_securityBusy) co_return;
        bool wantOn = LockEnabledToggle().IsOn();
        if (wantOn == m_settings.IsSecurityActive()) co_return;

        m_securityBusy = true;
        m_dialogOpen = true;
        auto lifetime = get_strong();

        bool lockStateChanged = false;
        bool turnedOff = false;
        bool checkCloudReset = false;
        std::string newAppPw;
        std::string forgetUrl = (m_settings.syncEnabled || !m_settings.syncAccountEmail.empty())
            ? ResolveActiveSyncServerUrl()
            : std::string{};

        if (wantOn)
        {
            if (m_settings.useWindowsHello || m_settings.HasAppPassword())
            {
                bool proceed = true;
                // When enabling PasswordOnly protection, verify app password if not cached in session
                // so we can immediately encrypt vault.dat v2 with the user's password!
                if (!m_settings.useWindowsHello && m_settings.HasAppPassword() && m_sessionVaultPassword.empty())
                {
                    std::string verifiedPw;
                    proceed = co_await ::Lan2FA::UI::ShowVerifyIdentityDialogAsync(
                        RootGrid().XamlRoot(), GetHwnd(), DispatcherQueue(), m_settings,
                        L"验证应用密码以加密本地密钥库", &verifiedPw, /*forceAppPassword=*/true,
                        forgetUrl, &checkCloudReset);
                    if (proceed && !verifiedPw.empty())
                    {
                        m_sessionVaultPassword = verifiedPw;
                        newAppPw = std::move(verifiedPw);
                    }
                    else if (!verifiedPw.empty())
                    {
                        SecureZeroMemory(verifiedPw.data(), verifiedPw.size());
                    }
                }
                if (proceed)
                {
                    m_settings.lockEnabled = true;
                    m_settings.localLockSetAt = GetCurrentUnixTimeSeconds();
                    m_vault.SaveSettings(m_settings);
                    SaveVault();
                    if (m_syncCred.HasAuthMaterial()) SaveSyncCreds();
                    lockStateChanged = true;
                    ShowInfo(L"已开启应用锁", L"", InfoBarSeverity::Success);
                }
            }
            else
            {
                bool helloAvail = co_await ::Lan2FA::UI::CheckWindowsHelloAvailableAsync();
                int choice = co_await ::Lan2FA::UI::ShowChooseLockMethodDialogAsync(RootGrid().XamlRoot(), helloAvail);
                if (choice == 1)
                {
                    bool verified = co_await ::Lan2FA::UI::RequestWindowsHelloAsync(GetHwnd(), L"验证身份以开启 Lan2FA 应用锁");
                    if (verified)
                    {
                        m_settings.useWindowsHello = true;
                        m_settings.lockEnabled = true;
                        m_settings.localLockSetAt = GetCurrentUnixTimeSeconds();
                        m_vault.SaveSettings(m_settings);
                        SaveVault();
                        if (m_syncCred.HasAuthMaterial()) SaveSyncCreds();
                        lockStateChanged = true;
                        ShowInfo(L"已开启应用锁", L"Windows Hello 已启用", InfoBarSeverity::Success);
                    }
                }
                else if (choice == 2)
                {
                    std::string salt, hash;
                    uint32_t newKdfIter = SecurityService::kPbkdf2Iterations;
                    bool ok = co_await ::Lan2FA::UI::ShowSetPasswordDialogAsync(
                        RootGrid().XamlRoot(), DispatcherQueue(), false, {}, {}, m_settings.passwordKdfIterations,
                        salt, hash, newKdfIter, &newAppPw);
                    if (ok)
                    {
                        m_settings.passwordSaltHex = std::move(salt);
                        m_settings.passwordHashHex = std::move(hash);
                        m_settings.passwordKdfIterations = newKdfIter;
                        m_settings.lockEnabled = true;
                        m_settings.localLockSetAt = GetCurrentUnixTimeSeconds();
                        if (!m_sessionVaultPassword.empty())
                            SecureZeroMemory(m_sessionVaultPassword.data(), m_sessionVaultPassword.size());
                        m_sessionVaultPassword = newAppPw;
                        m_vault.SaveSettings(m_settings);
                        SaveVault();
                        if (m_syncCred.HasAuthMaterial()) SaveSyncCreds();
                        lockStateChanged = true;
                        ShowInfo(L"已开启应用锁", L"应用密码已设置", InfoBarSeverity::Success);
                    }
                }
            }
        }
        else
        {
            bool verified = co_await ::Lan2FA::UI::ShowVerifyIdentityDialogAsync(
                RootGrid().XamlRoot(), GetHwnd(), DispatcherQueue(), m_settings, L"验证身份以关闭应用锁",
                nullptr, false, forgetUrl, &checkCloudReset);
            if (verified)
            {
                m_settings.lockEnabled = false;
                m_settings.localLockSetAt = 0;
                if (!m_sessionVaultPassword.empty())
                {
                    SecureZeroMemory(m_sessionVaultPassword.data(), m_sessionVaultPassword.size());
                    m_sessionVaultPassword.clear();
                }
                m_vault.SaveSettings(m_settings);
                SaveVault();
                if (m_syncCred.HasAuthMaterial()) SaveSyncCreds();
                lockStateChanged = true;
                turnedOff = true;
                ShowInfo(L"已关闭应用锁", L"", InfoBarSeverity::Informational);
            }
        }

        m_dialogOpen = false;
        m_securityBusy = false;
        SyncSecurityControls();
        SyncCloudControls();

        if (lockStateChanged)
            co_await ReconcileCloudSyncLockStateAsync(std::move(newAppPw), {}, turnedOff);
        else
        {
            if (!newAppPw.empty())
                SecureZeroMemory(newAppPw.data(), newAppPw.size());
            if (checkCloudReset)
                co_await CheckAndApplyCloudLockResetAsync(false);
        }
    }

    fire_and_forget MainWindow::WindowsHelloToggle_Toggled(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_loadingSettings || m_securityBusy) co_return;
        bool wantOn = WindowsHelloToggle().IsOn();
        if (wantOn == m_settings.useWindowsHello) co_return;

        m_securityBusy = true;
        m_dialogOpen = true;
        auto lifetime = get_strong();

        bool lockStateChanged = false;
        bool turnedOff = false;
        bool checkCloudReset = false;
        std::string verifiedAppPw;
        std::string forgetUrl = (m_settings.syncEnabled || !m_settings.syncAccountEmail.empty())
            ? ResolveActiveSyncServerUrl()
            : std::string{};

        if (wantOn)
        {
            bool avail = co_await ::Lan2FA::UI::CheckWindowsHelloAvailableAsync();
            if (!avail)
            {
                ShowInfo(L"Windows Hello 不可用", L"请先在系统设置中配置 PIN 或生物识别，或使用应用密码", InfoBarSeverity::Warning);
            }
            else
            {
                bool verified = co_await ::Lan2FA::UI::RequestWindowsHelloAsync(GetHwnd(), L"验证身份以启用 Lan2FA Windows Hello 保护");
                if (verified)
                {
                    m_settings.useWindowsHello = true;
                    m_settings.lockEnabled = true;
                    m_settings.localLockSetAt = GetCurrentUnixTimeSeconds();
                    m_vault.SaveSettings(m_settings);
                    SaveVault();
                    if (m_syncCred.HasAuthMaterial()) SaveSyncCreds();
                    lockStateChanged = true;
                    ShowInfo(L"已启用 Windows Hello", L"", InfoBarSeverity::Success);
                }
            }
        }
        else
        {
            bool allowed = true;
            if (m_settings.IsSecurityActive())
            {
                // If an App Password remains active, verify it so we can immediately re-encrypt vault.dat v2 in PasswordOnly mode
                bool willBecomePwdOnly = m_settings.HasAppPassword();
                allowed = co_await ::Lan2FA::UI::ShowVerifyIdentityDialogAsync(
                    RootGrid().XamlRoot(), GetHwnd(), DispatcherQueue(), m_settings,
                    L"验证身份以关闭 Windows Hello", &verifiedAppPw, /*forceAppPassword=*/willBecomePwdOnly,
                    forgetUrl, &checkCloudReset);
            }
            if (allowed)
            {
                m_settings.useWindowsHello = false;
                if (!m_settings.HasAppPassword())
                {
                    m_settings.lockEnabled = false;
                    m_settings.localLockSetAt = 0;
                    if (!m_sessionVaultPassword.empty())
                    {
                        SecureZeroMemory(m_sessionVaultPassword.data(), m_sessionVaultPassword.size());
                        m_sessionVaultPassword.clear();
                    }
                }
                else if (!verifiedAppPw.empty())
                {
                    if (!m_sessionVaultPassword.empty())
                        SecureZeroMemory(m_sessionVaultPassword.data(), m_sessionVaultPassword.size());
                    m_sessionVaultPassword = verifiedAppPw;
                }
                m_vault.SaveSettings(m_settings);
                SaveVault();
                if (m_syncCred.HasAuthMaterial()) SaveSyncCreds();
                lockStateChanged = true;
                turnedOff = true;
                ShowInfo(L"已关闭 Windows Hello", L"", InfoBarSeverity::Informational);
            }
        }

        m_dialogOpen = false;
        m_securityBusy = false;
        SyncSecurityControls();
        SyncCloudControls();

        if (lockStateChanged)
            co_await ReconcileCloudSyncLockStateAsync(std::move(verifiedAppPw), {}, turnedOff);
        else
        {
            if (!verifiedAppPw.empty())
                SecureZeroMemory(verifiedAppPw.data(), verifiedAppPw.size());
            if (checkCloudReset)
                co_await CheckAndApplyCloudLockResetAsync(false);
        }
    }

    fire_and_forget MainWindow::SetPassword_Click(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_securityBusy || m_dialogOpen) co_return;
        m_securityBusy = true;
        m_dialogOpen = true;
        auto lifetime = get_strong();

        bool hasExisting = m_settings.HasAppPassword();
        bool allowed = true;
        bool checkCloudReset = false;
        std::string forgetUrl = (m_settings.syncEnabled || !m_settings.syncAccountEmail.empty())
            ? ResolveActiveSyncServerUrl()
            : std::string{};

        // Security: if Windows Hello lock is already active without a backup password, verify identity before adding one!
        if (!hasExisting && m_settings.IsSecurityActive())
        {
            allowed = co_await ::Lan2FA::UI::ShowVerifyIdentityDialogAsync(
                RootGrid().XamlRoot(), GetHwnd(), DispatcherQueue(), m_settings, L"验证身份以添加应用密码",
                nullptr, false, forgetUrl, &checkCloudReset);
        }

        std::string newSalt, newHash, newAppPw, prevAppPw;
        uint32_t newKdfIter = SecurityService::kPbkdf2Iterations;
        bool ok = false;
        if (allowed)
        {
            ok = co_await ::Lan2FA::UI::ShowSetPasswordDialogAsync(
                RootGrid().XamlRoot(),
                DispatcherQueue(),
                hasExisting,
                m_settings.passwordSaltHex,
                m_settings.passwordHashHex,
                m_settings.passwordKdfIterations,
                newSalt,
                newHash,
                newKdfIter,
                &newAppPw,
                &prevAppPw,
                forgetUrl,
                &checkCloudReset);
        }

        if (ok)
        {
            m_settings.passwordSaltHex = std::move(newSalt);
            m_settings.passwordHashHex = std::move(newHash);
            m_settings.passwordKdfIterations = newKdfIter;
            m_settings.lockEnabled = true;
            m_settings.localLockSetAt = GetCurrentUnixTimeSeconds();
            if (!m_sessionVaultPassword.empty())
                SecureZeroMemory(m_sessionVaultPassword.data(), m_sessionVaultPassword.size());
            m_sessionVaultPassword = newAppPw;
            m_vault.SaveSettings(m_settings);
            SaveVault();
            if (m_syncCred.HasAuthMaterial()) SaveSyncCreds();
            ShowInfo(hasExisting ? L"密码已更新" : L"已设置应用密码", L"", InfoBarSeverity::Success);
        }

        m_dialogOpen = false;
        m_securityBusy = false;
        SyncSecurityControls();
        SyncCloudControls();

        if (ok)
        {
            co_await ReconcileCloudSyncLockStateAsync(std::move(newAppPw), std::move(prevAppPw), false);
        }
        else
        {
            if (!newAppPw.empty()) SecureZeroMemory(newAppPw.data(), newAppPw.size());
            if (!prevAppPw.empty()) SecureZeroMemory(prevAppPw.data(), prevAppPw.size());
            if (checkCloudReset)
                co_await CheckAndApplyCloudLockResetAsync(false);
        }
    }

    fire_and_forget MainWindow::RemovePassword_Click(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_securityBusy || m_dialogOpen || !m_settings.HasAppPassword()) co_return;
        m_securityBusy = true;
        m_dialogOpen = true;
        auto lifetime = get_strong();

        bool checkCloudReset = false;
        std::string forgetUrl = (m_settings.syncEnabled || !m_settings.syncAccountEmail.empty())
            ? ResolveActiveSyncServerUrl()
            : std::string{};

        bool verified = co_await ::Lan2FA::UI::ShowVerifyIdentityDialogAsync(
            RootGrid().XamlRoot(), GetHwnd(), DispatcherQueue(), m_settings, L"验证身份以移除应用密码",
            nullptr, false, forgetUrl, &checkCloudReset);

        if (verified)
        {
            m_settings.passwordSaltHex.clear();
            m_settings.passwordHashHex.clear();
            if (!m_sessionVaultPassword.empty())
            {
                SecureZeroMemory(m_sessionVaultPassword.data(), m_sessionVaultPassword.size());
                m_sessionVaultPassword.clear();
            }
            if (!m_settings.useWindowsHello)
            {
                m_settings.lockEnabled = false;
                m_settings.localLockSetAt = 0;
            }
            m_vault.SaveSettings(m_settings);
            SaveVault();
            if (m_syncCred.HasAuthMaterial()) SaveSyncCreds();
            ShowInfo(L"已移除应用密码", L"", InfoBarSeverity::Informational);
        }

        m_dialogOpen = false;
        m_securityBusy = false;
        SyncSecurityControls();
        SyncCloudControls();

        if (verified && !m_settings.useWindowsHello)
            co_await ReconcileCloudSyncLockStateAsync({}, {}, true);
        else if (!verified && checkCloudReset)
            co_await CheckAndApplyCloudLockResetAsync(false);
    }

    void MainWindow::AutoLockCombo_SelectionChanged(IInspectable const&, SelectionChangedEventArgs const&)
    {
        if (m_loadingSettings) return;
        int idx = AutoLockCombo().SelectedIndex();
        static constexpr int kValues[] = { 0, -1, 1, 5, 15 };
        m_settings.autoLockMinutes = (idx >= 0 && idx < 5) ? kValues[idx] : 0;
        m_vault.SaveSettings(m_settings);
        RecordUserActivity();
        UpdateIdleLockTimer();
    }

    fire_and_forget MainWindow::ExportLanp_Click(IInspectable const&, RoutedEventArgs const&)
    {
        co_await ExportLanpBackupAsync();
    }

    Windows::Foundation::IAsyncAction MainWindow::ExportLanpBackupAsync()
    {
        auto lifetime = get_strong();
        if (m_accounts.empty())
        {
            ShowInfo(L"无可导出账户", L"", InfoBarSeverity::Informational);
            co_return;
        }

        if (m_dialogOpen) co_return;
        if (m_settings.IsSecurityActive())
        {
            m_dialogOpen = true;
            bool verified = co_await ::Lan2FA::UI::ShowVerifyIdentityDialogAsync(
                RootGrid().XamlRoot(), GetHwnd(), DispatcherQueue(), m_settings, L"验证身份以导出加密备份");
            m_dialogOpen = false;
            if (!verified) co_return;
        }

        m_dialogOpen = true;
        std::string exportPassword;
        bool pwOk = co_await ::Lan2FA::UI::ShowExportPasswordDialogAsync(RootGrid().XamlRoot(), exportPassword);
        m_dialogOpen = false;
        if (!pwOk || exportPassword.empty()) co_return;

        FileSavePicker picker;
        picker.as<IInitializeWithWindow>()->Initialize(GetHwnd());
        picker.SuggestedStartLocation(PickerLocationId::DocumentsLibrary);
        picker.FileTypeChoices().Insert(L"Lan2FA 加密备份 (.lanp)", single_threaded_vector<hstring>({ L".lanp" }));
        picker.SuggestedFileName(L"lan2fa_backup");

        auto file = co_await picker.PickSaveFileAsync();
        if (!file)
        {
            SecureZeroMemory(exportPassword.data(), exportPassword.size());
            co_return;
        }

        std::string payload = OtpUriParser::ExportAccountsToJson(m_accounts);
        auto uiDispatcher = DispatcherQueue();
        std::vector<uint8_t> encryptedBytes;

        co_await resume_background();
        bool encrypted = SecurityService::EncryptLanpBackup(payload, exportPassword, encryptedBytes);
        if (!payload.empty()) SecureZeroMemory(payload.data(), payload.size());
        SecureZeroMemory(exportPassword.data(), exportPassword.size());
        co_await wil::resume_foreground(uiDispatcher);

        if (!encrypted || encryptedBytes.empty())
        {
            ShowInfo(L"加密失败", L"", InfoBarSeverity::Error);
            co_return;
        }

        try
        {
            co_await FileIO::WriteBytesAsync(file, encryptedBytes);
            ShowInfo(L"已加密导出", file.Name(), InfoBarSeverity::Success);
        }
        catch (...)
        {
            ShowInfo(L"导出失败", L"", InfoBarSeverity::Error);
        }
    }

    // ==================== CLOUD SYNC (E2EE + OAUTH 2.0 PKCE / API KEY) ====================

    static std::wstring FormatLocalSyncTime(int64_t unixSec)
    {
        if (unixSec <= 0) return L"";
        time_t t = static_cast<time_t>(unixSec);
        struct tm localTm{};
        if (localtime_s(&localTm, &t) != 0) return L"";
        wchar_t buf[32]{};
        std::swprintf(buf, std::size(buf), L"%02d-%02d %02d:%02d",
            localTm.tm_mon + 1, localTm.tm_mday, localTm.tm_hour, localTm.tm_min);
        return std::wstring(buf);
    }

    void MainWindow::SyncCloudControls()
    {
        m_loadingSettings = true;

        bool connected = m_settings.syncEnabled && m_syncCred.HasAuthMaterial();
        bool selfHosted = (m_settings.syncProviderMode == static_cast<int>(SyncProviderMode::SelfHosted));
        bool apiKeyMode = selfHosted && (m_settings.syncAuthMode == static_cast<int>(SyncAuthMode::ApiKey));
        SyncLockMode effMode = m_settings.EffectiveSyncLockMode();
        SyncLockMode localMode = m_settings.LocalSyncLockMode();

        SyncProviderCombo().SelectedIndex(selfHosted ? 1 : 0);
        SyncProviderCombo().IsEnabled(!connected && !m_syncBusy);

        SyncAuthModeCombo().SelectedIndex(apiKeyMode ? 1 : 0);
        SyncAuthModeCombo().IsEnabled(!connected && !m_syncBusy);

        SyncServerUrlBox().Text(hstring(Utf8ToWide(m_settings.syncServerUrl)));
        SyncServerUrlBox().IsEnabled(!connected && !m_syncBusy);

        SyncClientIdBox().Text(hstring(Utf8ToWide(m_settings.syncOAuthClientId)));
        SyncClientIdBox().IsEnabled(!connected && !m_syncBusy);
        SyncClientIdBox().Visibility(apiKeyMode ? Visibility::Collapsed : Visibility::Visible);

        SyncApiKeyBox().IsEnabled(!connected && !m_syncBusy);
        SyncApiKeyBox().Visibility(apiKeyMode ? Visibility::Visible : Visibility::Collapsed);

        SyncSelfHostCard().Visibility(selfHosted ? Visibility::Visible : Visibility::Collapsed);
        SyncAutoCard().Visibility(connected ? Visibility::Visible : Visibility::Collapsed);
        // Only show dedicated Sync Password management when Windows Hello is enabled on any device
        SyncPasswordCard().Visibility((connected && effMode == SyncLockMode::SyncPassword) ? Visibility::Visible : Visibility::Collapsed);
        SyncAutoToggle().IsOn(m_settings.syncAutoEnabled);

        if (selfHosted)
        {
            SyncProviderHintText().Text(L"自建云同步服务");
        }
        else if (SyncConfig::IsOfficialServiceConfigured())
        {
            SyncProviderHintText().Text(L"蓝屏钙提供的服务");
        }
        else
        {
            SyncProviderHintText().Text(L"预留官方云服务接口（部署网站并填入地址后可用）");
        }

        if (connected)
        {
            std::wstring label = m_settings.syncAccountEmail.empty()
                ? (selfHosted ? Utf8ToWide(m_settings.syncServerUrl) : L"已连接云同步")
                : Utf8ToWide(m_settings.syncAccountEmail);
            std::wstring timeStr = FormatLocalSyncTime(m_settings.syncLastTime);
            std::wstring sub = L"已连接 · " + label;
            if (!timeStr.empty()) sub += L" · 上次同步 " + timeStr;
            if (effMode == SyncLockMode::SyncPassword)
            {
                sub += L"";
                SyncStatusTitle().Text(L"云同步已启用");
            }
            else if (effMode == SyncLockMode::AppPassword)
            {
                sub += L" ";
                SyncStatusTitle().Text(L"云同步已启用");
            }
            else
            {
                sub += L" ";
                SyncStatusTitle().Text(L"云同步已启用");
            }

            SyncStatusSubtitle().Text(hstring(sub));
        }
        else if (m_oauthWaiting)
        {
            SyncStatusTitle().Text(L"等待浏览器完成网页 OAuth 授权...");
            SyncStatusSubtitle().Text(L"请在打开的浏览器窗口中登录并同意授权");
        }
        else
        {
            SyncStatusTitle().Text(localMode != SyncLockMode::None ? L"" : L"云同步");
            if (localMode == SyncLockMode::SyncPassword)
                SyncStatusSubtitle().Text(L"未连接");
            else if (localMode == SyncLockMode::AppPassword)
                SyncStatusSubtitle().Text(L"未连接");
            else
                SyncStatusSubtitle().Text(L"未连接");
        }

        SyncForgotAccountLink().Visibility((!connected && !m_oauthWaiting) ? Visibility::Visible : Visibility::Collapsed);

        SyncConnectButton().Visibility(connected ? Visibility::Collapsed : Visibility::Visible);
        SyncConnectButton().Content(box_value(m_oauthWaiting ? L"等待授权..." : (apiKeyMode ? L"连接并同步" : L"网页登录")));
        SyncConnectButton().IsEnabled(!m_syncBusy && !m_oauthWaiting);

        SyncCancelButton().Visibility(m_oauthWaiting ? Visibility::Visible : Visibility::Collapsed);

        SyncNowButton().Visibility(connected ? Visibility::Visible : Visibility::Collapsed);
        SyncNowButton().IsEnabled(!m_syncBusy);
        SyncNowButton().Content(box_value(m_syncBusy ? L"同步中..." : L"立即同步"));

        SyncDisconnectButton().Visibility(connected ? Visibility::Visible : Visibility::Collapsed);
        SyncDisconnectButton().IsEnabled(!m_syncBusy);

        SyncNowQuickButton().Visibility(connected ? Visibility::Visible : Visibility::Collapsed);
        SyncNowQuickButton().IsEnabled(!m_syncBusy);

        m_loadingSettings = false;
    }

    void MainWindow::SyncProviderCombo_SelectionChanged(IInspectable const&, SelectionChangedEventArgs const&)
    {
        if (m_loadingSettings) return;
        bool wasSelf = (m_settings.syncProviderMode == static_cast<int>(SyncProviderMode::SelfHosted));
        m_settings.syncProviderMode = (SyncProviderCombo().SelectedIndex() == 1) ? 1 : 0;
        if (m_settings.syncProviderMode == 0)
            m_settings.syncAuthMode = static_cast<int>(SyncAuthMode::WebOAuth);
        m_vault.SaveSettings(m_settings);
        SyncCloudControls();
        if (m_isLoaded && !wasSelf && m_settings.syncProviderMode == 1)
            ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(SyncSelfHostCard(), -8.0f, 180);
    }

    void MainWindow::SyncAuthModeCombo_SelectionChanged(IInspectable const&, SelectionChangedEventArgs const&)
    {
        if (m_loadingSettings) return;
        m_settings.syncAuthMode = (SyncAuthModeCombo().SelectedIndex() == 1) ? 1 : 0;
        m_vault.SaveSettings(m_settings);
        SyncCloudControls();
    }

    void MainWindow::SyncSelfHostField_LostFocus(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_loadingSettings) return;
        m_settings.syncServerUrl = WideToUtf8(SyncServerUrlBox().Text());
        m_settings.syncOAuthClientId = WideToUtf8(SyncClientIdBox().Text());
        m_vault.SaveSettings(m_settings);
    }

    void MainWindow::SyncAutoToggle_Toggled(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_loadingSettings) return;
        m_settings.syncAutoEnabled = SyncAutoToggle().IsOn();
        m_vault.SaveSettings(m_settings);
    }

    void MainWindow::SyncCancelOAuth_Click(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_oauthCancelFlag) m_oauthCancelFlag->store(true);
    }

    std::string MainWindow::ResolveActiveSyncServerUrl(bool updateFromSelfHostInputs)
    {
        if (updateFromSelfHostInputs && m_settings.syncProviderMode == static_cast<int>(SyncProviderMode::SelfHosted))
        {
            m_settings.syncServerUrl = WideToUtf8(SyncServerUrlBox().Text());
            m_settings.syncOAuthClientId = WideToUtf8(SyncClientIdBox().Text());
        }
        std::string url, err;
        if (!SyncService::ResolveServerBaseUrl(m_settings, url, err))
            return {};
        return url;
    }

    void MainWindow::SyncForgotAccount_Click(IInspectable const&, RoutedEventArgs const&)
    {
        std::string serverUrl = ResolveActiveSyncServerUrl(true);
        if (serverUrl.empty())
        {
            ShowInfo(
                m_settings.syncProviderMode == 0 ? L"官方云服务接口已预留" : L"服务器地址无效",
                L"请先填写有效的云同步服务器地址 (HTTPS)",
                InfoBarSeverity::Informational);
            return;
        }
        std::string err;
        if (!SyncService::OpenServerForgetPage(serverUrl, "account", err))
            ShowInfo(L"无法打开忘记密码页面", hstring(Utf8ToWide(err)), InfoBarSeverity::Warning);
    }

    void MainWindow::ApplyLocalLockStateDisabled()
    {
        m_settings.lockEnabled = false;
        m_settings.useWindowsHello = false;
        m_settings.passwordSaltHex.clear();
        m_settings.passwordHashHex.clear();
        m_settings.passwordKdfIterations = SecurityService::kPbkdf2Iterations;
        m_settings.localLockSetAt = 0;
        m_settings.syncRemoteLockMode = static_cast<int>(SyncLockMode::None);
        m_settings.syncRemoteLockRequired = false;

        if (!m_sessionVaultPassword.empty())
        {
            SecureZeroMemory(m_sessionVaultPassword.data(), m_sessionVaultPassword.size());
            m_sessionVaultPassword.clear();
        }
        if (!m_syncCred.syncPassword.empty())
        {
            SecureZeroMemory(m_syncCred.syncPassword.data(), m_syncCred.syncPassword.size());
            m_syncCred.syncPassword.clear();
        }

        m_vault.SaveSettings(m_settings);
        SaveVault();
        if (m_syncCred.HasAuthMaterial() || m_syncCred.HasVaultKey())
            SaveSyncCreds();
        else
            m_vault.ClearSyncCredentials();
    }

    void MainWindow::HandleSyncAuthRevoked(bool silent)
    {
        if (!m_syncCred.accessToken.empty())
            SecureZeroMemory(m_syncCred.accessToken.data(), m_syncCred.accessToken.size());
        m_syncCred.accessToken.clear();
        if (!m_syncCred.refreshToken.empty())
            SecureZeroMemory(m_syncCred.refreshToken.data(), m_syncCred.refreshToken.size());
        m_syncCred.refreshToken.clear();
        if (!m_syncCred.apiKey.empty())
            SecureZeroMemory(m_syncCred.apiKey.data(), m_syncCred.apiKey.size());
        m_syncCred.apiKey.clear();
        if (!m_syncCred.vaultKey.empty())
            SecureZeroMemory(m_syncCred.vaultKey.data(), m_syncCred.vaultKey.size());
        m_syncCred.vaultKey.clear();
        if (!m_syncCred.syncPassword.empty())
            SecureZeroMemory(m_syncCred.syncPassword.data(), m_syncCred.syncPassword.size());
        m_syncCred.syncPassword.clear();
        m_syncCred.tokenExpiresAt = 0;

        m_settings.syncEnabled = false;
        m_vault.SaveSettings(m_settings);
        if (!m_isLocked || m_settings.LocalSyncLockMode() != SyncLockMode::AppPassword)
            m_vault.ClearSyncCredentials();

        SyncCloudControls();
        if (!silent)
        {
            ShowInfo(
                L"云同步授权已失效",
                L"登录凭证已被吊销或过期（可能已在其他端重置安全设置），请重新登录云同步",
                InfoBarSeverity::Warning);
        }
    }

    Windows::Foundation::IAsyncOperation<bool> MainWindow::CheckAndApplyCloudLockResetAsync(bool silent)
    {
        if (m_isLocked || m_syncBusy || m_oauthWaiting) co_return false;
        if (!m_settings.syncEnabled || !m_syncCred.HasAuthMaterial()) co_return false;

        std::string serverUrl, urlErr;
        if (!SyncService::ResolveServerBaseUrl(m_settings, serverUrl, urlErr))
            co_return false;

        auto lifetime = get_strong();
        auto uiDispatcher = DispatcherQueue();

        bool isSelfHosted = (m_settings.syncProviderMode == static_cast<int>(SyncProviderMode::SelfHosted));
        SyncAuthMode authMode = (isSelfHosted && m_settings.syncAuthMode == static_cast<int>(SyncAuthMode::ApiKey))
            ? SyncAuthMode::ApiKey
            : SyncAuthMode::WebOAuth;
        std::string clientId = isSelfHosted
            ? (m_settings.syncOAuthClientId.empty() ? std::string(SyncConfig::kDefaultSelfHostedClientId) : m_settings.syncOAuthClientId)
            : std::string(SyncConfig::kOfficialOAuthClientId);
        std::string devId = m_settings.syncDeviceId;
        SyncCredentials credCopy = m_syncCred;
        bool credUpdated = false;

        m_syncBusy = true;
        SyncCloudControls();
        co_await resume_background();
        auto acctInfo = SyncService::VerifyConnection(serverUrl, authMode, credCopy, clientId, devId, credUpdated, true);
        co_await wil::resume_foreground(uiDispatcher);
        m_syncBusy = false;

        if (credUpdated)
        {
            m_syncCred.accessToken = credCopy.accessToken;
            m_syncCred.refreshToken = credCopy.refreshToken;
            m_syncCred.tokenExpiresAt = credCopy.tokenExpiresAt;
            if (!credCopy.vaultKey.empty())
                m_syncCred.vaultKey = credCopy.vaultKey;
        }
        credCopy.ClearSecure();
        SyncCloudControls();

        if (acctInfo.status == SyncStatus::AuthFailed)
        {
            HandleSyncAuthRevoked(silent);
            co_return false;
        }
        if (acctInfo.status != SyncStatus::Ok)
        {
            if (!silent)
                ShowInfo(L"检查云端状态失败", hstring(Utf8ToWide(acctInfo.errorMessage)), InfoBarSeverity::Warning);
            co_return false;
        }

        if (!acctInfo.email.empty() && acctInfo.email != m_settings.syncAccountEmail)
            m_settings.syncAccountEmail = acctInfo.email;

        int64_t lastResetAt = m_settings.GetLastHandledResetAt(serverUrl, m_settings.syncAccountEmail);
        bool resetTriggered = SyncService::ShouldApplyGlobalLockReset(
            acctInfo.lockMode, acctInfo.lockResetAt, lastResetAt, m_settings.localLockSetAt);

        if (resetTriggered)
        {
            bool synced = co_await EnsureSyncPasswordAndSyncAsync(
                acctInfo.hasVault,
                acctInfo.lockMode,
                /*silent=*/true,
                /*allowDowngrade=*/true,
                {},
                {},
                false,
                /*preverifiedRemote=*/true,
                acctInfo.lockResetAt);
            co_return synced;
        }

        if (acctInfo.lockMode == SyncLockMode::None && acctInfo.lockResetAt > 0 && acctInfo.lockResetAt > lastResetAt && !m_settings.IsSecurityActive())
        {
            // Device already unlocked: quietly record reset timestamp & updated vault_key without disturbing the user
            m_settings.SetLastHandledResetAt(acctInfo.lockResetAt, serverUrl, m_settings.syncAccountEmail);
            m_settings.syncRemoteLockMode = 0;
            m_settings.syncRemoteLockRequired = false;
            m_vault.SaveSettings(m_settings);
            if (credUpdated) SaveSyncCreds();
            SyncCloudControls();
            co_return false;
        }

        if (!silent)
        {
            ShowInfo(
                L"云端尚未重置",
                L"尚未检测到网页端「重置同步与应用锁密码」记录，请确认已在浏览器完成重置",
                InfoBarSeverity::Informational);
        }
        co_return false;
    }

    Windows::Foundation::IAsyncOperation<bool> MainWindow::ProbeAndHandleGlobalResetWhileLockedAsync(
        bool allowInteractiveOAuth,
        bool silent)
    {
        if (!m_isLocked) co_return false;
        if (!m_settings.syncEnabled && m_settings.syncAccountEmail.empty()) co_return false;

        std::string serverUrl = ResolveActiveSyncServerUrl();
        if (serverUrl.empty()) co_return false;

        auto lifetime = get_strong();
        auto uiDispatcher = DispatcherQueue();

        bool isSelfHosted = (m_settings.syncProviderMode == static_cast<int>(SyncProviderMode::SelfHosted));
        SyncAuthMode authMode = (isSelfHosted && m_settings.syncAuthMode == static_cast<int>(SyncAuthMode::ApiKey))
            ? SyncAuthMode::ApiKey
            : SyncAuthMode::WebOAuth;
        std::string clientId = isSelfHosted
            ? (m_settings.syncOAuthClientId.empty() ? std::string(SyncConfig::kDefaultSelfHostedClientId) : m_settings.syncOAuthClientId)
            : std::string(SyncConfig::kOfficialOAuthClientId);
        std::string devId = m_settings.syncDeviceId;
        std::string expectedEmail = m_settings.syncAccountEmail;
        VaultStorage vaultCopy(m_vault.GetStorageDir());

        SyncCredentials probeCred;
        SyncAccountInfo acctInfo;
        bool hasCred = false;
        bool credUpdated = false;

        co_await resume_background();
        hasCred = vaultCopy.LoadSyncCredentials(probeCred);
        if (hasCred && probeCred.HasAuthMaterial())
        {
            acctInfo = SyncService::VerifyConnection(serverUrl, authMode, probeCred, clientId, devId, credUpdated, true);
        }
        co_await wil::resume_foreground(uiDispatcher);

        if (!m_isLocked)
        {
            probeCred.ClearSecure();
            co_return false;
        }

        bool needInteractiveLogin = (!hasCred || !probeCred.HasAuthMaterial() || acctInfo.status == SyncStatus::AuthFailed);
        if (needInteractiveLogin)
        {
            if (acctInfo.status == SyncStatus::AuthFailed)
            {
                // Clean up revoked token state
                if (!m_isLocked || m_settings.LocalSyncLockMode() != SyncLockMode::AppPassword)
                    m_vault.ClearSyncCredentials();
                m_settings.syncEnabled = false;
                m_vault.SaveSettings(m_settings);
            }
            if (!allowInteractiveOAuth)
            {
                probeCred.ClearSecure();
                co_return false;
            }
            if (authMode != SyncAuthMode::WebOAuth)
            {
                probeCred.ClearSecure();
                if (!silent)
                {
                    LockErrorText().Text(L"API Key 模式需本地输入原密码解锁，无法在锁屏页通过网页登录校验");
                    LockErrorText().Visibility(Visibility::Visible);
                }
                co_return false;
            }

            m_oauthCancelFlag = std::make_shared<std::atomic<bool>>(false);
            auto cancelFlag = m_oauthCancelFlag;
            LockErrorText().Text(L"请在打开的浏览器窗口中登录原云同步账号以确认重置...");
            LockErrorText().Visibility(Visibility::Visible);

            OAuthLoginResult oauthRes;
            co_await resume_background();
            oauthRes = SyncService::RunWebOAuthLogin(serverUrl, clientId, devId, cancelFlag.get(), 180);
            co_await wil::resume_foreground(uiDispatcher);
            m_oauthCancelFlag.reset();

            if (HWND hwnd = GetHwnd())
                SetForegroundWindow(hwnd);

            if (!m_isLocked)
            {
                oauthRes.credentials.ClearSecure();
                co_return false;
            }
            if (oauthRes.status != SyncStatus::Ok)
            {
                oauthRes.credentials.ClearSecure();
                if (!silent)
                {
                    LockErrorText().Text(hstring(Utf8ToWide(oauthRes.errorMessage.empty() ? "浏览器登录未完成" : oauthRes.errorMessage)));
                    LockErrorText().Visibility(Visibility::Visible);
                }
                co_return false;
            }

            probeCred = std::move(oauthRes.credentials);
            acctInfo = std::move(oauthRes.accountInfo);
            credUpdated = true;
        }

        if (acctInfo.status != SyncStatus::Ok)
        {
            probeCred.ClearSecure();
            if (!silent)
            {
                LockErrorText().Text(hstring(Utf8ToWide(acctInfo.errorMessage)));
                LockErrorText().Visibility(Visibility::Visible);
            }
            co_return false;
        }

        if (!expectedEmail.empty() && !acctInfo.email.empty() &&
            ToLowerUtf8(expectedEmail) != ToLowerUtf8(acctInfo.email))
        {
            probeCred.ClearSecure();
            if (!silent)
            {
                LockErrorText().Text(hstring(L"登录账号不匹配，请使用原绑定账号 " + Utf8ToWide(expectedEmail) + L" 验证"));
                LockErrorText().Visibility(Visibility::Visible);
            }
            co_return false;
        }

        std::string activeEmail = !acctInfo.email.empty() ? acctInfo.email : expectedEmail;
        int64_t lastResetAt = m_settings.GetLastHandledResetAt(serverUrl, activeEmail);
        if (!SyncService::ShouldApplyGlobalLockReset(acctInfo.lockMode, acctInfo.lockResetAt, lastResetAt, m_settings.localLockSetAt))
        {
            probeCred.ClearSecure();
            if (!silent)
            {
                LockErrorText().Text(L"云端尚未开启「全平台关闭应用锁」重置，请先在网页端完成 /forget 操作");
                LockErrorText().Visibility(Visibility::Visible);
            }
            co_return false;
        }

        // Valid global lock reset confirmed for the bound account -> fetch remote vault with new vault_key & unlock!
        std::vector<OtpAccount> localAccs;
        std::vector<DeletedAccountTombstone> localTombs;
        bool localReadable = vaultCopy.LoadVaultData(localAccs, localTombs);

        SyncVaultOptions opts;
        opts.localDeviceLockMode = localReadable ? m_settings.LocalSyncLockMode() : SyncLockMode::None;
        opts.knownRemoteLockMode = m_settings.RemoteSyncLockMode();
        opts.knownRevision = m_settings.syncLastRevision;
        opts.localLockSetAt = localReadable ? m_settings.localLockSetAt : 0;
        opts.lastHandledResetAt = lastResetAt;
        opts.allowDowngrade = true;

        bool syncCredUpdated = false;
        SyncVaultResult syncRes;
        co_await resume_background();
        syncRes = SyncService::SyncVault(
            serverUrl, authMode, probeCred, clientId, devId,
            opts, localAccs, localTombs, syncCredUpdated);
        for (auto& a : localAccs) a.ClearSecure();
        co_await wil::resume_foreground(uiDispatcher);

        if (!m_isLocked)
        {
            probeCred.ClearSecure();
            co_return false;
        }

        if (syncRes.status != SyncStatus::Ok)
        {
            probeCred.ClearSecure();
            if (!silent)
            {
                LockErrorText().Text(hstring(Utf8ToWide(syncRes.errorMessage.empty() ? "同步解密云端密钥库失败" : syncRes.errorMessage)));
                LockErrorText().Visibility(Visibility::Visible);
            }
            co_return false;
        }

        m_accounts = std::move(syncRes.mergedAccounts);
        m_tombstones = std::move(syncRes.mergedTombstones);
        m_syncCred.ClearSecure();
        m_syncCred = std::move(probeCred);

        m_settings.syncEnabled = true;
        if (!activeEmail.empty())
            m_settings.syncAccountEmail = activeEmail;
        m_settings.syncLastRevision = syncRes.newRevision;
        m_settings.syncLastTime = GetCurrentUnixTimeSeconds();
        m_settings.SetLastHandledResetAt(std::max(acctInfo.lockResetAt, syncRes.remoteLockResetAt), serverUrl, activeEmail);

        ApplyLocalLockStateDisabled();

        m_isLocked = false;
        m_unlockBusy = false;
        m_pendingInitialHelloPrompt = false;
        m_failedUnlockCount = 0;
        m_unlockLockoutUntil = {};
        RecordUserActivity();

        LockPasswordBox().Password(L"");
        LockErrorText().Text(L"");
        LockErrorText().Visibility(Visibility::Collapsed);
        ::Lan2FA::UI::FluentMotion::ResetVisual(LockCardBorder());
        LockScreenOverlay().Visibility(Visibility::Collapsed);
        NavView().Visibility(Visibility::Visible);
        SearchBox().Visibility(Visibility::Visible);

        SyncSecurityControls();
        SyncCloudControls();
        RefreshFilteredAccounts();
        UpdateIdleLockTimer();

        if (m_isLoaded)
        {
            ::Lan2FA::UI::FluentMotion::AnimatePageEntrance(NavView(), 16.0f, 240);
            ::Lan2FA::UI::FluentMotion::AnimateOpacity(SearchBox(), 0.0f, 1.0f, 180);
        }
        NavView().Focus(FocusState::Programmatic);
        ShowInfo(L"全平台应用锁已关闭", L"已在其他端重置安全设置，全平台应用锁已关闭", InfoBarSeverity::Informational);
        co_return true;
    }

    fire_and_forget MainWindow::SyncConnect_Click(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_syncBusy || m_oauthWaiting || m_dialogOpen) co_return;
        auto lifetime = get_strong();
        auto uiDispatcher = DispatcherQueue();

        // Persist latest self-hosted inputs first
        if (m_settings.syncProviderMode == static_cast<int>(SyncProviderMode::SelfHosted))
        {
            m_settings.syncServerUrl = WideToUtf8(SyncServerUrlBox().Text());
            m_settings.syncOAuthClientId = WideToUtf8(SyncClientIdBox().Text());
        }

        std::string serverUrl, urlErr;
        if (!SyncService::ResolveServerBaseUrl(m_settings, serverUrl, urlErr))
        {
            ShowInfo(
                m_settings.syncProviderMode == 0 ? L"官方云服务接口已预留" : L"服务器地址无效",
                hstring(Utf8ToWide(urlErr)),
                InfoBarSeverity::Informational);
            co_return;
        }

        bool isSelfHosted = (m_settings.syncProviderMode == static_cast<int>(SyncProviderMode::SelfHosted));
        SyncAuthMode authMode = (isSelfHosted && m_settings.syncAuthMode == static_cast<int>(SyncAuthMode::ApiKey))
            ? SyncAuthMode::ApiKey
            : SyncAuthMode::WebOAuth;

        std::string clientId = isSelfHosted
            ? (m_settings.syncOAuthClientId.empty() ? std::string(SyncConfig::kDefaultSelfHostedClientId) : m_settings.syncOAuthClientId)
            : std::string(SyncConfig::kOfficialOAuthClientId);
        std::string deviceId = m_settings.syncDeviceId;

        SyncCredentials newCred;
        SyncAccountInfo acctInfo;

        if (authMode == SyncAuthMode::ApiKey)
        {
            std::string apiKey = WideToUtf8(SyncApiKeyBox().Password());
            if (apiKey.empty())
            {
                ShowInfo(L"请输入 API Key", L"在自部署网站后台生成一个同步 API Key 后填入", InfoBarSeverity::Warning);
                SyncApiKeyBox().Focus(FocusState::Programmatic);
                co_return;
            }
            newCred.apiKey = std::move(apiKey);
            SyncApiKeyBox().Password(L"");

            m_syncBusy = true;
            SyncCloudControls();

            bool credUpdated = false;
            co_await resume_background();
            acctInfo = SyncService::VerifyConnection(serverUrl, SyncAuthMode::ApiKey, newCred, clientId, deviceId, credUpdated);
            co_await wil::resume_foreground(uiDispatcher);

            m_syncBusy = false;
            if (acctInfo.status != SyncStatus::Ok)
            {
                newCred.ClearSecure();
                SyncCloudControls();
                ShowInfo(L"连接失败", hstring(Utf8ToWide(acctInfo.errorMessage)), InfoBarSeverity::Error);
                co_return;
            }
        }
        else
        {
            m_oauthCancelFlag = std::make_shared<std::atomic<bool>>(false);
            auto cancelFlag = m_oauthCancelFlag;
            m_oauthWaiting = true;
            m_syncBusy = true;
            SyncCloudControls();

            OAuthLoginResult oauthRes;
            co_await resume_background();
            oauthRes = SyncService::RunWebOAuthLogin(serverUrl, clientId, deviceId, cancelFlag.get(), 180);
            co_await wil::resume_foreground(uiDispatcher);

            m_oauthWaiting = false;
            m_syncBusy = false;
            m_oauthCancelFlag.reset();

            if (HWND hwnd = GetHwnd())
                SetForegroundWindow(hwnd);

            if (oauthRes.status != SyncStatus::Ok)
            {
                oauthRes.credentials.ClearSecure();
                SyncCloudControls();
                auto sev = (oauthRes.status == SyncStatus::Cancelled) ? InfoBarSeverity::Informational : InfoBarSeverity::Error;
                ShowInfo(
                    oauthRes.status == SyncStatus::Cancelled ? L"已取消登录" : L"网页 OAuth 登录失败",
                    hstring(Utf8ToWide(oauthRes.errorMessage)),
                    sev);
                co_return;
            }

            newCred = std::move(oauthRes.credentials);
            acctInfo = std::move(oauthRes.accountInfo);
        }

        std::string prevEmail = m_settings.syncAccountEmail;
        int64_t prevRev = m_settings.syncLastRevision;
        bool hadOrphanReauth = !prevEmail.empty() && prevRev > 0 && m_accounts.empty() && m_tombstones.empty();

        m_syncCred.ClearSecure();
        m_syncCred = std::move(newCred);
        m_settings.syncServerUrl = isSelfHosted ? serverUrl : m_settings.syncServerUrl;
        if (!acctInfo.email.empty())
            m_settings.syncAccountEmail = acctInfo.email;
        else if (!acctInfo.displayName.empty())
            m_settings.syncAccountEmail = acctInfo.displayName;
        m_settings.syncRemoteLockMode = static_cast<int>(acctInfo.lockMode);
        m_settings.syncRemoteLockRequired = acctInfo.lockRequired;

        bool allowOrphanReset = hadOrphanReauth && (acctInfo.lockMode == SyncLockMode::None) && m_settings.IsSecurityActive();
        bool ok = co_await EnsureSyncPasswordAndSyncAsync(
            acctInfo.hasVault,
            acctInfo.lockMode,
            false,
            /*allowDowngrade=*/allowOrphanReset,
            {},
            {},
            false,
            /*preverifiedRemote=*/true,
            allowOrphanReset ? std::max<int64_t>(acctInfo.lockResetAt, m_settings.localLockSetAt) : acctInfo.lockResetAt);
        if (ok)
        {
            m_settings.syncEnabled = true;
            m_vault.SaveSettings(m_settings);
            SaveSyncCreds();
            SyncCloudControls();
        }
        else
        {
            // User cancelled verification or sync failed -> discard unverified token cleanly
            m_syncCred.ClearSecure();
            m_vault.ClearSyncCredentials();
            m_settings.syncEnabled = false;
            m_settings.syncRemoteLockMode = 0;
            m_settings.syncRemoteLockRequired = false;
            SyncCloudControls();
        }
    }

    Windows::Foundation::IAsyncOperation<bool> MainWindow::EnsureSyncPasswordAndSyncAsync(
        bool remoteHasVault,
        SyncLockMode remoteLockMode,
        bool silent,
        bool allowDowngrade,
        std::string overrideDecryptSecret,
        std::string overrideEncryptSecret,
        bool forcePush,
        bool preverifiedRemote,
        int64_t knownRemoteLockResetAt)
    {
        auto lifetime = get_strong();
        auto uiDispatcher = DispatcherQueue();

        auto wipeOverrides = [&]() {
            if (!overrideDecryptSecret.empty())
            {
                SecureZeroMemory(overrideDecryptSecret.data(), overrideDecryptSecret.size());
                overrideDecryptSecret.clear();
            }
            if (!overrideEncryptSecret.empty())
            {
                SecureZeroMemory(overrideEncryptSecret.data(), overrideEncryptSecret.size());
                overrideEncryptSecret.clear();
            }
        };

        std::string serverUrl, urlErr;
        if (!SyncService::ResolveServerBaseUrl(m_settings, serverUrl, urlErr))
        {
            wipeOverrides();
            if (!silent) ShowInfo(L"云同步配置异常", hstring(Utf8ToWide(urlErr)), InfoBarSeverity::Warning);
            co_return false;
        }

        bool isSelfHosted = (m_settings.syncProviderMode == static_cast<int>(SyncProviderMode::SelfHosted));
        SyncAuthMode authMode = (isSelfHosted && m_settings.syncAuthMode == static_cast<int>(SyncAuthMode::ApiKey))
            ? SyncAuthMode::ApiKey
            : SyncAuthMode::WebOAuth;
        std::string clientId = isSelfHosted
            ? (m_settings.syncOAuthClientId.empty() ? std::string(SyncConfig::kDefaultSelfHostedClientId) : m_settings.syncOAuthClientId)
            : std::string(SyncConfig::kOfficialOAuthClientId);

        int64_t latestRemoteLockResetAt = knownRemoteLockResetAt;
        bool forcePreflight = false;
        std::wstring errBanner;

        for (int pass = 0; pass < 10; ++pass)
        {
            SyncLockMode localLockMode = m_settings.LocalSyncLockMode();
            int64_t lastResetAt = m_settings.GetLastHandledResetAt(serverUrl, m_settings.syncAccountEmail);
            bool globalResetActive = SyncService::ShouldApplyGlobalLockReset(
                remoteLockMode, latestRemoteLockResetAt, lastResetAt, m_settings.localLockSetAt);

            SyncLockMode effectiveLockMode = (globalResetActive || allowDowngrade)
                ? (globalResetActive ? SyncLockMode::None : localLockMode)
                : MaxSyncLockMode(localLockMode, remoteLockMode);

            bool needPasswordUi = false;
            if (effectiveLockMode == SyncLockMode::AppPassword)
                needPasswordUi = overrideEncryptSecret.empty() && !m_syncCred.HasSyncPassword();
            else if (effectiveLockMode == SyncLockMode::SyncPassword)
            {
                if (remoteHasVault && remoteLockMode == SyncLockMode::AppPassword)
                    needPasswordUi = (overrideDecryptSecret.empty() && !m_syncCred.HasSyncPassword()) || overrideEncryptSecret.empty();
                else
                {
                    bool creatingNew = (!remoteHasVault || remoteLockMode != SyncLockMode::SyncPassword);
                    bool hasKey = !overrideEncryptSecret.empty() ||
                                  (!creatingNew && m_syncCred.HasSyncPassword()) ||
                                  (creatingNew && m_syncCred.HasSyncPassword() && (remoteLockMode == SyncLockMode::SyncPassword || (!remoteHasVault && remoteLockMode == SyncLockMode::None)));
                    needPasswordUi = !hasKey;
                }
            }

            // Before prompting user for any password (or when user requested a cloud reset recheck),
            // probe /api/v1/auth/verify first so /forget resets never get blocked behind stale local lock prompts.
            if (forcePreflight || (!preverifiedRemote && pass == 0 && needPasswordUi))
            {
                bool wasUserRecheck = forcePreflight;
                forcePreflight = false;
                preverifiedRemote = true;

                m_syncBusy = true;
                SyncCloudControls();

                std::string devId = m_settings.syncDeviceId;
                SyncCredentials credCopy = m_syncCred;
                bool credUpdated = false;
                co_await resume_background();
                auto acctInfo = SyncService::VerifyConnection(serverUrl, authMode, credCopy, clientId, devId, credUpdated, true);
                co_await wil::resume_foreground(uiDispatcher);
                m_syncBusy = false;

                if (credUpdated)
                {
                    m_syncCred.accessToken = credCopy.accessToken;
                    m_syncCred.refreshToken = credCopy.refreshToken;
                    m_syncCred.tokenExpiresAt = credCopy.tokenExpiresAt;
                    if (!credCopy.vaultKey.empty())
                        m_syncCred.vaultKey = credCopy.vaultKey;
                }
                credCopy.ClearSecure();
                SyncCloudControls();

                if (acctInfo.status == SyncStatus::AuthFailed)
                {
                    wipeOverrides();
                    HandleSyncAuthRevoked(silent);
                    co_return false;
                }
                if (acctInfo.status != SyncStatus::Ok)
                {
                    wipeOverrides();
                    if (!silent) ShowInfo(L"云同步检查失败", hstring(Utf8ToWide(acctInfo.errorMessage)), InfoBarSeverity::Error);
                    co_return false;
                }

                if (!acctInfo.email.empty())
                    m_settings.syncAccountEmail = acctInfo.email;
                remoteHasVault = acctInfo.hasVault;
                remoteLockMode = acctInfo.lockMode;
                latestRemoteLockResetAt = std::max(latestRemoteLockResetAt, acctInfo.lockResetAt);
                m_settings.syncRemoteLockMode = static_cast<int>(acctInfo.lockMode);
                m_settings.syncRemoteLockRequired = acctInfo.lockRequired;

                lastResetAt = m_settings.GetLastHandledResetAt(serverUrl, m_settings.syncAccountEmail);
                globalResetActive = SyncService::ShouldApplyGlobalLockReset(
                    remoteLockMode, latestRemoteLockResetAt, lastResetAt, m_settings.localLockSetAt);
                effectiveLockMode = (globalResetActive || allowDowngrade)
                    ? (globalResetActive ? SyncLockMode::None : localLockMode)
                    : MaxSyncLockMode(localLockMode, remoteLockMode);

                if (wasUserRecheck && !globalResetActive)
                {
                    errBanner = L"云端尚未检测到安全重置记录，请确认已在浏览器完成操作";
                }
            }

            // Lock mode prompt rules:
            // 1. None (or /forget global lock reset triggered): NEVER prompt for any password!
            // 2. AppPassword (App Lock with password, no Windows Hello anywhere): prompt once for App Lock Password.
            // 3. SyncPassword (Windows Hello enabled on any device): prompt once to set/verify dedicated Sync Password.
            if (effectiveLockMode == SyncLockMode::AppPassword)
            {
                bool hasKey = !overrideEncryptSecret.empty() || m_syncCred.HasSyncPassword();
                if (!hasKey)
                {
                    if (silent || m_dialogOpen) { wipeOverrides(); co_return false; }

                    bool verifyAgainstLocal = (localLockMode == SyncLockMode::AppPassword) &&
                        (!remoteHasVault || remoteLockMode == SyncLockMode::None);
                    hstring subtitle = verifyAgainstLocal
                        ? L"已开启应用锁，请输入应用锁密码。"
                        : L"已在某端开启应用锁，请输入应用锁密码。";

                    m_dialogOpen = true;
                    bool checkCloudReset = false;
                    std::string enteredPw;
                    bool pwOk = co_await ::Lan2FA::UI::ShowSyncPasswordDialogAsync(
                        RootGrid().XamlRoot(),
                        DispatcherQueue(),
                        false,
                        L"验证应用锁密码",
                        subtitle,
                        hstring(errBanner),
                        enteredPw,
                        L"应用锁密码",
                        verifyAgainstLocal ? m_settings.passwordSaltHex : std::string{},
                        verifyAgainstLocal ? m_settings.passwordHashHex : std::string{},
                        m_settings.passwordKdfIterations,
                        serverUrl,
                        &checkCloudReset);
                    m_dialogOpen = false;
                    if (checkCloudReset)
                    {
                        wipeOverrides();
                        forcePreflight = true;
                        errBanner.clear();
                        continue;
                    }
                    if (!pwOk || enteredPw.empty())
                    {
                        wipeOverrides();
                        co_return false;
                    }

                    if (!overrideDecryptSecret.empty())
                        overrideEncryptSecret = std::move(enteredPw);
                    else
                        m_syncCred.syncPassword = std::move(enteredPw);
                    errBanner.clear();
                }
            }
            else if (effectiveLockMode == SyncLockMode::SyncPassword)
            {
                // Subcase A: Remote vault is currently AppPassword-encrypted, while this Windows PC has Windows Hello.
                // Need the existing App Lock Password to decrypt remote + a new Sync Password to re-encrypt & upgrade.
                if (remoteHasVault && remoteLockMode == SyncLockMode::AppPassword)
                {
                    if (overrideDecryptSecret.empty())
                    {
                        if (m_syncCred.HasSyncPassword())
                        {
                            overrideDecryptSecret = m_syncCred.syncPassword;
                        }
                        else
                        {
                            if (silent || m_dialogOpen) { wipeOverrides(); co_return false; }
                            m_dialogOpen = true;
                            bool checkCloudReset = false;
                            std::string existingAppPw;
                            bool appOk = co_await ::Lan2FA::UI::ShowSyncPasswordDialogAsync(
                                RootGrid().XamlRoot(),
                                DispatcherQueue(),
                                false,
                                L"验证应用锁密码",
                                L"请先输入应用锁密码，然后设置同步密码。",
                                hstring(errBanner),
                                existingAppPw,
                                L"应用锁密码",
                                {},
                                {},
                                SecurityService::kLegacyPbkdf2Iterations,
                                serverUrl,
                                &checkCloudReset);
                            m_dialogOpen = false;
                            if (checkCloudReset)
                            {
                                wipeOverrides();
                                forcePreflight = true;
                                errBanner.clear();
                                continue;
                            }
                            if (!appOk || existingAppPw.empty())
                            {
                                wipeOverrides();
                                co_return false;
                            }
                            overrideDecryptSecret = std::move(existingAppPw);
                            errBanner.clear();
                        }
                    }

                    if (overrideEncryptSecret.empty())
                    {
                        if (silent || m_dialogOpen) { wipeOverrides(); co_return false; }
                        m_dialogOpen = true;
                        std::string newSyncPw;
                        bool syncOk = co_await ::Lan2FA::UI::ShowSyncPasswordDialogAsync(
                            RootGrid().XamlRoot(),
                            DispatcherQueue(),
                            true,
                            L"设置同步密码",
                            L"请设置同步密码",
                            L"",
                            newSyncPw,
                            L"同步密码");
                        m_dialogOpen = false;
                        if (!syncOk || newSyncPw.empty())
                        {
                            wipeOverrides();
                            co_return false;
                        }
                        overrideEncryptSecret = std::move(newSyncPw);
                    }
                }
                else
                {
                    // Subcase B: Creating new Sync Password (Windows Hello PC upgrading None/empty cloud)
                    // or verifying an existing Sync Password from another Windows Hello PC.
                    bool creatingNew = (!remoteHasVault || remoteLockMode != SyncLockMode::SyncPassword);
                    bool hasKey = !overrideEncryptSecret.empty() || (!creatingNew && m_syncCred.HasSyncPassword()) || (creatingNew && m_syncCred.HasSyncPassword() && remoteLockMode == SyncLockMode::SyncPassword);
                    if (creatingNew && overrideEncryptSecret.empty() && m_syncCred.HasSyncPassword() && !remoteHasVault && remoteLockMode == SyncLockMode::None)
                    {
                        // Just entered on a previous loop pass
                        hasKey = true;
                    }
                    if (!hasKey)
                    {
                        if (silent || m_dialogOpen) { wipeOverrides(); co_return false; }

                        hstring title = creatingNew ? L"设置同步密码" : L"验证同步密码";
                        hstring subtitle = creatingNew
                            ? L"设置同步密码"
                            : L"请输入同步密码";

                        m_dialogOpen = true;
                        bool checkCloudReset = false;
                        std::string enteredPw;
                        bool pwOk = co_await ::Lan2FA::UI::ShowSyncPasswordDialogAsync(
                            RootGrid().XamlRoot(),
                            DispatcherQueue(),
                            creatingNew,
                            title,
                            subtitle,
                            hstring(errBanner),
                            enteredPw,
                            L"同步密码",
                            {},
                            {},
                            SecurityService::kLegacyPbkdf2Iterations,
                            creatingNew ? std::string{} : serverUrl,
                            creatingNew ? nullptr : &checkCloudReset);
                        m_dialogOpen = false;
                        if (checkCloudReset)
                        {
                            wipeOverrides();
                            forcePreflight = true;
                            errBanner.clear();
                            continue;
                        }
                        if (!pwOk || enteredPw.empty())
                        {
                            wipeOverrides();
                            co_return false;
                        }

                        if (creatingNew)
                            overrideEncryptSecret = std::move(enteredPw);
                        else
                            m_syncCred.syncPassword = std::move(enteredPw);
                        errBanner.clear();
                    }
                }
            }

            m_syncBusy = true;
            SyncCloudControls();

            auto localAccountsSnap = m_accounts;
            auto localTombstonesSnap = m_tombstones;
            std::string deviceId = m_settings.syncDeviceId;
            bool credUpdated = false;
            SyncCredentials credCopy = m_syncCred;

            SyncVaultOptions syncOpts;
            syncOpts.localDeviceLockMode = localLockMode;
            syncOpts.knownRemoteLockMode = m_settings.RemoteSyncLockMode();
            syncOpts.knownRevision = m_settings.syncLastRevision;
            syncOpts.localLockSetAt = (globalResetActive || allowDowngrade) ? 0 : m_settings.localLockSetAt;
            syncOpts.lastHandledResetAt = m_settings.GetLastHandledResetAt(serverUrl, m_settings.syncAccountEmail);
            syncOpts.allowDowngrade = allowDowngrade;
            syncOpts.forcePush = forcePush;
            syncOpts.overrideDecryptSecret = overrideDecryptSecret;
            syncOpts.overrideEncryptSecret = overrideEncryptSecret;

            SyncVaultResult syncRes;
            co_await resume_background();
            syncRes = SyncService::SyncVault(
                serverUrl, authMode, credCopy, clientId, deviceId,
                syncOpts, localAccountsSnap, localTombstonesSnap, credUpdated);
            if (!syncOpts.overrideDecryptSecret.empty())
                SecureZeroMemory(syncOpts.overrideDecryptSecret.data(), syncOpts.overrideDecryptSecret.size());
            if (!syncOpts.overrideEncryptSecret.empty())
                SecureZeroMemory(syncOpts.overrideEncryptSecret.data(), syncOpts.overrideEncryptSecret.size());
            co_await wil::resume_foreground(uiDispatcher);

            m_syncBusy = false;

            if (credUpdated)
            {
                m_syncCred.accessToken = credCopy.accessToken;
                m_syncCred.refreshToken = credCopy.refreshToken;
                m_syncCred.tokenExpiresAt = credCopy.tokenExpiresAt;
                if (!credCopy.vaultKey.empty())
                    m_syncCred.vaultKey = credCopy.vaultKey;
            }
            credCopy.ClearSecure();

            if (syncRes.remoteLockResetAt > latestRemoteLockResetAt)
                latestRemoteLockResetAt = syncRes.remoteLockResetAt;

            if (syncRes.status == SyncStatus::AuthFailed)
            {
                wipeOverrides();
                HandleSyncAuthRevoked(silent);
                co_return false;
            }

            if (syncRes.status == SyncStatus::SyncPasswordRequired)
            {
                // Server reports a higher lock mode than cached locally -> prompt the right dialog on next pass
                remoteLockMode = syncRes.remoteLockMode;
                remoteHasVault = syncRes.remoteHasVault;
                allowDowngrade = false;
                preverifiedRemote = true;
                SyncCloudControls();
                if (silent) { wipeOverrides(); co_return false; }
                continue;
            }

            if (syncRes.status == SyncStatus::SyncUpgradePasswordRequired)
            {
                // Remote vault was AppPassword-encrypted while this Windows PC has Windows Hello enabled
                if (overrideDecryptSecret.empty() && m_syncCred.HasSyncPassword())
                    overrideDecryptSecret = m_syncCred.syncPassword;
                remoteLockMode = SyncLockMode::AppPassword;
                remoteHasVault = true;
                allowDowngrade = false;
                preverifiedRemote = true;
                SyncCloudControls();
                if (silent) { wipeOverrides(); co_return false; }
                continue;
            }

            if (syncRes.status == SyncStatus::SyncPasswordMismatch)
            {
                remoteHasVault = true;
                remoteLockMode = syncRes.remoteLockMode;
                allowDowngrade = false;
                preverifiedRemote = true;

                if (!overrideDecryptSecret.empty())
                {
                    SecureZeroMemory(overrideDecryptSecret.data(), overrideDecryptSecret.size());
                    overrideDecryptSecret.clear();
                    errBanner = L"密码错误，请重新输入";
                }
                else
                {
                    if (!m_syncCred.syncPassword.empty())
                    {
                        SecureZeroMemory(m_syncCred.syncPassword.data(), m_syncCred.syncPassword.size());
                        m_syncCred.syncPassword.clear();
                    }
                    errBanner = (remoteLockMode == SyncLockMode::AppPassword)
                        ? L"密码错误，请重新输入"
                        : L"同步密码错误，请重新输入";
                }
                SyncCloudControls();
                if (silent) { wipeOverrides(); co_return false; }
                continue;
            }

            if (syncRes.status != SyncStatus::Ok)
            {
                wipeOverrides();
                SyncCloudControls();
                if (!silent)
                    ShowInfo(L"云同步失败", hstring(Utf8ToWide(syncRes.errorMessage)), InfoBarSeverity::Error);
                co_return false;
            }

            // Success! Persist active encryption key / reset timestamps & auto-downgrade local lock if /forget triggered
            bool appliedGlobalDowngrade =
                syncRes.localLockAutoDisabled ||
                (globalResetActive && localLockMode != SyncLockMode::None && syncRes.remoteLockMode == SyncLockMode::None) ||
                (allowDowngrade && !forcePush && syncRes.remoteLockMode == SyncLockMode::None && m_settings.IsSecurityActive());

            if (syncRes.remoteLockMode == SyncLockMode::None)
            {
                if (!m_syncCred.syncPassword.empty())
                {
                    SecureZeroMemory(m_syncCred.syncPassword.data(), m_syncCred.syncPassword.size());
                    m_syncCred.syncPassword.clear();
                }
            }
            else if (!overrideEncryptSecret.empty())
            {
                if (!m_syncCred.syncPassword.empty())
                    SecureZeroMemory(m_syncCred.syncPassword.data(), m_syncCred.syncPassword.size());
                m_syncCred.syncPassword = overrideEncryptSecret;
            }
            wipeOverrides();

            if (syncRes.remoteLockResetAt > 0)
                m_settings.SetLastHandledResetAt(syncRes.remoteLockResetAt, serverUrl, m_settings.syncAccountEmail);
            else if (latestRemoteLockResetAt > 0 && syncRes.remoteLockMode == SyncLockMode::None)
                m_settings.SetLastHandledResetAt(latestRemoteLockResetAt, serverUrl, m_settings.syncAccountEmail);

            m_settings.syncLastRevision = syncRes.newRevision;
            m_settings.syncLastTime = GetCurrentUnixTimeSeconds();
            m_settings.syncRemoteLockMode = static_cast<int>(syncRes.remoteLockMode);
            m_settings.syncRemoteLockRequired = syncRes.remoteLockRequired;

            if (syncRes.localChanged)
            {
                m_accounts = std::move(syncRes.mergedAccounts);
                m_tombstones = std::move(syncRes.mergedTombstones);
            }

            if (appliedGlobalDowngrade)
            {
                ApplyLocalLockStateDisabled();
                SyncSecurityControls();
                SyncCloudControls();
                if (syncRes.localChanged) RefreshFilteredAccounts();
                ShowInfo(L"全平台应用锁已关闭", L"已在其他端重置安全设置，全平台应用锁已关闭", InfoBarSeverity::Informational);
            }
            else
            {
                if (syncRes.localChanged)
                {
                    SaveVault();
                    RefreshFilteredAccounts();
                }
                m_vault.SaveSettings(m_settings);
                SaveSyncCreds();
                SyncCloudControls();

                if (!silent)
                {
                    hstring msg = syncRes.localChanged
                        ? hstring(L"已合并 · 共 " + std::to_wstring(m_accounts.size()) + L" 个账户")
                        : (syncRes.pushedToCloud ? L"已上传至云端" : L"已是最新状态");
                    ShowInfo(L"云同步完成", msg, InfoBarSeverity::Success);
                }
            }
            co_return true;
        }

        wipeOverrides();
        co_return false;
    }

    Windows::Foundation::IAsyncAction MainWindow::ReconcileCloudSyncLockStateAsync(
        std::string newlySetAppPassword,
        std::string previousAppPassword,
        bool isDisablingLock)
    {
        auto lifetime = get_strong();
        auto uiDispatcher = DispatcherQueue();

        auto wipeLocals = [&]() {
            if (!newlySetAppPassword.empty())
            {
                SecureZeroMemory(newlySetAppPassword.data(), newlySetAppPassword.size());
                newlySetAppPassword.clear();
            }
            if (!previousAppPassword.empty())
            {
                SecureZeroMemory(previousAppPassword.data(), previousAppPassword.size());
                previousAppPassword.clear();
            }
        };

        if (!m_settings.syncEnabled || !m_syncCred.HasAuthMaterial() || m_syncBusy || m_oauthWaiting)
        {
            wipeLocals();
            co_return;
        }

        SyncLockMode localMode = m_settings.LocalSyncLockMode();
        SyncLockMode remoteMode = m_settings.RemoteSyncLockMode();

        // Case 1: Local device enabled Windows Hello -> ensure cloud upgrades to SyncPassword
        if (localMode == SyncLockMode::SyncPassword)
        {
            if (remoteMode != SyncLockMode::SyncPassword || !m_syncCred.HasSyncPassword())
            {
                std::string oldDecrypt = (remoteMode == SyncLockMode::AppPassword) ? m_syncCred.syncPassword : std::string{};
                wipeLocals();
                co_await EnsureSyncPasswordAndSyncAsync(true, remoteMode, false, false, std::move(oldDecrypt), {}, true);
                co_return;
            }
            wipeLocals();
            co_return;
        }

        // Case 2: Local device created or changed App Password (without Windows Hello)
        if (localMode == SyncLockMode::AppPassword && !isDisablingLock)
        {
            if (remoteMode == SyncLockMode::SyncPassword)
            {
                // Another Windows Hello device still governs the cloud SyncPassword; keep synced cleanly
                wipeLocals();
                co_return;
            }
            if (!newlySetAppPassword.empty())
            {
                std::string oldDecrypt;
                if (remoteMode == SyncLockMode::AppPassword)
                    oldDecrypt = m_syncCred.HasSyncPassword() ? m_syncCred.syncPassword : previousAppPassword;
                std::string newEnc = std::move(newlySetAppPassword);
                wipeLocals();
                co_await EnsureSyncPasswordAndSyncAsync(true, remoteMode, false, false, std::move(oldDecrypt), std::move(newEnc), true);
                co_return;
            }
            // Re-enabled existing App Password when cloud was previously None
            if (remoteMode == SyncLockMode::None)
            {
                wipeLocals();
                co_await EnsureSyncPasswordAndSyncAsync(true, SyncLockMode::None, false, false, {}, {}, true);
                co_return;
            }
            wipeLocals();
            co_return;
        }

        // Case 3: Local device disabled App Lock or disabled Windows Hello -> check whether cloud can downgrade
        if (isDisablingLock)
        {
            std::string serverUrl, urlErr;
            if (!SyncService::ResolveServerBaseUrl(m_settings, serverUrl, urlErr))
            {
                wipeLocals();
                co_return;
            }

            bool isSelfHosted = (m_settings.syncProviderMode == static_cast<int>(SyncProviderMode::SelfHosted));
            SyncAuthMode authMode = (isSelfHosted && m_settings.syncAuthMode == static_cast<int>(SyncAuthMode::ApiKey))
                ? SyncAuthMode::ApiKey
                : SyncAuthMode::WebOAuth;
            std::string clientId = isSelfHosted
                ? (m_settings.syncOAuthClientId.empty() ? std::string(SyncConfig::kDefaultSelfHostedClientId) : m_settings.syncOAuthClientId)
                : std::string(SyncConfig::kOfficialOAuthClientId);
            std::string devId = m_settings.syncDeviceId;
            SyncCredentials credCopy = m_syncCred;
            bool credUpdated = false;

            m_syncBusy = true;
            SyncCloudControls();
            co_await resume_background();
            auto acctInfo = SyncService::VerifyConnection(serverUrl, authMode, credCopy, clientId, devId, credUpdated, true);
            co_await wil::resume_foreground(uiDispatcher);
            m_syncBusy = false;

            if (credUpdated)
            {
                m_syncCred.accessToken = credCopy.accessToken;
                m_syncCred.refreshToken = credCopy.refreshToken;
                m_syncCred.tokenExpiresAt = credCopy.tokenExpiresAt;
                if (!credCopy.vaultKey.empty())
                    m_syncCred.vaultKey = credCopy.vaultKey;
            }
            credCopy.ClearSecure();
            SyncCloudControls();

            if (acctInfo.status == SyncStatus::AuthFailed)
            {
                wipeLocals();
                HandleSyncAuthRevoked(false);
                co_return;
            }
            if (acctInfo.status != SyncStatus::Ok)
            {
                wipeLocals();
                co_return;
            }

            if (acctInfo.lockMode == SyncLockMode::None && acctInfo.lockResetAt > 0)
            {
                m_settings.SetLastHandledResetAt(acctInfo.lockResetAt, serverUrl, m_settings.syncAccountEmail);
                m_settings.syncRemoteLockMode = 0;
                m_settings.syncRemoteLockRequired = false;
                m_vault.SaveSettings(m_settings);
                if (credUpdated) SaveSyncCreds();
            }

            SyncLockMode desiredMode = MaxSyncLockMode(localMode, acctInfo.otherDevicesLockMode);
            if (desiredMode == SyncLockMode::None && acctInfo.lockMode != SyncLockMode::None && !m_syncCred.vaultKey.empty())
            {
                // Require explicit user confirmation before downgrading cloud vault from zero-knowledge E2EE to server-managed vault_key
                bool confirmedDowngrade = false;
                if (!m_dialogOpen)
                {
                    m_dialogOpen = true;
                    confirmedDowngrade = co_await ::Lan2FA::UI::ShowConfirmCloudDowngradeDialogAsync(RootGrid().XamlRoot());
                    m_dialogOpen = false;
                }
                if (confirmedDowngrade)
                {
                    std::string oldDecrypt = m_syncCred.syncPassword;
                    std::string vk = m_syncCred.vaultKey;
                    wipeLocals();
                    co_await EnsureSyncPasswordAndSyncAsync(
                        acctInfo.hasVault, acctInfo.lockMode, false, /*allowDowngrade=*/true,
                        std::move(oldDecrypt), std::move(vk), /*forcePush=*/true, /*preverifiedRemote=*/true, acctInfo.lockResetAt);
                    co_return;
                }
                wipeLocals();
                co_return;
            }
            if (desiredMode == SyncLockMode::AppPassword && acctInfo.lockMode == SyncLockMode::SyncPassword)
            {
                // Windows Hello turned off on this PC, App Password remains active, no other Hello device -> downgrade to AppPassword
                std::string targetAppPw = std::move(newlySetAppPassword);
                if (targetAppPw.empty() && !m_dialogOpen)
                {
                    m_dialogOpen = true;
                    bool checkCloudReset = false;
                    bool okPw = co_await ::Lan2FA::UI::ShowSyncPasswordDialogAsync(
                        RootGrid().XamlRoot(),
                        DispatcherQueue(),
                        false,
                        L"切换为应用锁密码同步",
                        L"请输入应用锁密码",
                        L"",
                        targetAppPw,
                        L"应用锁密码",
                        m_settings.passwordSaltHex,
                        m_settings.passwordHashHex,
                        m_settings.passwordKdfIterations,
                        serverUrl,
                        &checkCloudReset);
                    m_dialogOpen = false;
                    if (checkCloudReset)
                    {
                        wipeLocals();
                        co_await CheckAndApplyCloudLockResetAsync(false);
                        co_return;
                    }
                    if (!okPw) targetAppPw.clear();
                }
                if (!targetAppPw.empty())
                {
                    std::string oldDecrypt = m_syncCred.syncPassword;
                    wipeLocals();
                    co_await EnsureSyncPasswordAndSyncAsync(
                        acctInfo.hasVault, acctInfo.lockMode, false, /*allowDowngrade=*/true,
                        std::move(oldDecrypt), std::move(targetAppPw), /*forcePush=*/true, /*preverifiedRemote=*/true, acctInfo.lockResetAt);
                    co_return;
                }
            }
        }

        wipeLocals();
    }

    fire_and_forget MainWindow::SyncNow_Click(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_syncBusy || m_oauthWaiting || !m_settings.syncEnabled) co_return;
        co_await EnsureSyncPasswordAndSyncAsync(true, m_settings.RemoteSyncLockMode(), false);
    }

    fire_and_forget MainWindow::TriggerAutoSyncIfConnected()
    {
        if (!m_settings.syncEnabled || !m_settings.syncAutoEnabled || m_syncBusy || m_oauthWaiting || m_isLocked)
            co_return;
        if (!m_syncCred.HasAuthMaterial())
            co_return;
        SyncLockMode effMode = m_settings.EffectiveSyncLockMode();
        if (effMode != SyncLockMode::None && !m_syncCred.HasSyncPassword())
        {
            // Silently check if remote /forget cleared the lock, without popping any password prompt
            co_await CheckAndApplyCloudLockResetAsync(true);
            co_return;
        }
        co_await EnsureSyncPasswordAndSyncAsync(true, m_settings.RemoteSyncLockMode(), true);
    }

    fire_and_forget MainWindow::SyncDisconnect_Click(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_syncBusy || m_oauthWaiting) co_return;
        auto lifetime = get_strong();
        auto uiDispatcher = DispatcherQueue();

        std::string serverUrl, err;
        bool hasUrl = SyncService::ResolveServerBaseUrl(m_settings, serverUrl, err);
        bool isSelfHosted = (m_settings.syncProviderMode == static_cast<int>(SyncProviderMode::SelfHosted));
        SyncAuthMode authMode = (isSelfHosted && m_settings.syncAuthMode == static_cast<int>(SyncAuthMode::ApiKey))
            ? SyncAuthMode::ApiKey
            : SyncAuthMode::WebOAuth;
        SyncCredentials credCopy = m_syncCred;
        std::string deviceId = m_settings.syncDeviceId;

        m_syncCred.ClearSecure();
        m_vault.ClearSyncCredentials();
        m_settings.syncEnabled = false;
        m_settings.syncAccountEmail.clear();
        m_settings.syncLastRevision = 0;
        m_settings.syncLastTime = 0;
        m_settings.syncRemoteLockMode = 0;
        m_settings.syncRemoteLockRequired = false;
        m_vault.SaveSettings(m_settings);
        SyncCloudControls();

        if (hasUrl && credCopy.HasAuthMaterial())
        {
            co_await resume_background();
            SyncService::RevokeSession(serverUrl, authMode, credCopy, deviceId);
            credCopy.ClearSecure();
            co_await wil::resume_foreground(uiDispatcher);
        }
        else
        {
            credCopy.ClearSecure();
        }

        ShowInfo(L"已退出云同步", L"", InfoBarSeverity::Informational);
    }

    fire_and_forget MainWindow::ChangeSyncPassword_Click(IInspectable const&, RoutedEventArgs const&)
    {
        if (m_syncBusy || m_dialogOpen || !m_settings.syncEnabled) co_return;
        if (m_settings.EffectiveSyncLockMode() != SyncLockMode::SyncPassword) co_return;
        auto lifetime = get_strong();

        if (m_settings.IsSecurityActive())
        {
            bool checkCloudReset = false;
            std::string forgetUrl = ResolveActiveSyncServerUrl();
            m_dialogOpen = true;
            bool verified = co_await ::Lan2FA::UI::ShowVerifyIdentityDialogAsync(
                RootGrid().XamlRoot(), GetHwnd(), DispatcherQueue(), m_settings, L"验证身份以修改云同步密码",
                nullptr, false, forgetUrl, &checkCloudReset);
            m_dialogOpen = false;
            if (checkCloudReset)
            {
                co_await CheckAndApplyCloudLockResetAsync(false);
                co_return;
            }
            if (!verified) co_return;
        }

        m_dialogOpen = true;
        std::string newPw;
        bool ok = co_await ::Lan2FA::UI::ShowSyncPasswordDialogAsync(
            RootGrid().XamlRoot(),
            DispatcherQueue(),
            true,
            L"修改同步密码",
            L"",
            L"",
            newPw,
            L"同步密码");
        m_dialogOpen = false;
        if (!ok || newPw.empty()) co_return;

        // First pull & merge with old password, then re-encrypt & push atomically with the new password
        if (m_syncCred.HasSyncPassword())
        {
            bool preSync = co_await EnsureSyncPasswordAndSyncAsync(true, SyncLockMode::SyncPassword, false);
            if (!preSync)
            {
                SecureZeroMemory(newPw.data(), newPw.size());
                co_return;
            }
        }

        std::string oldPw = m_syncCred.syncPassword;
        if (!m_syncCred.syncPassword.empty())
            SecureZeroMemory(m_syncCred.syncPassword.data(), m_syncCred.syncPassword.size());
        m_syncCred.syncPassword = std::move(newPw);

        std::string serverUrl, urlErr;
        if (!SyncService::ResolveServerBaseUrl(m_settings, serverUrl, urlErr))
        {
            m_syncCred.syncPassword = std::move(oldPw);
            ShowInfo(L"修改失败", hstring(Utf8ToWide(urlErr)), InfoBarSeverity::Error);
            co_return;
        }

        bool isSelfHosted = (m_settings.syncProviderMode == static_cast<int>(SyncProviderMode::SelfHosted));
        SyncAuthMode authMode = (isSelfHosted && m_settings.syncAuthMode == static_cast<int>(SyncAuthMode::ApiKey))
            ? SyncAuthMode::ApiKey : SyncAuthMode::WebOAuth;
        std::string clientId = isSelfHosted
            ? (m_settings.syncOAuthClientId.empty() ? std::string(SyncConfig::kDefaultSelfHostedClientId) : m_settings.syncOAuthClientId)
            : std::string(SyncConfig::kOfficialOAuthClientId);

        m_syncBusy = true;
        SyncCloudControls();

        auto uiDispatcher = DispatcherQueue();
        auto accSnap = m_accounts;
        auto tombSnap = m_tombstones;
        SyncLockMode localMode = m_settings.LocalSyncLockMode();
        int64_t baseRev = m_settings.syncLastRevision;
        std::string devId = m_settings.syncDeviceId;
        SyncCredentials credCopy = m_syncCred;
        bool credUpdated = false;

        SyncVaultResult pushRes;
        co_await resume_background();
        pushRes = SyncService::PushEncryptedVault(
            serverUrl, authMode, credCopy, clientId, devId,
            localMode, SyncLockMode::SyncPassword, baseRev, accSnap, tombSnap, credUpdated);
        co_await wil::resume_foreground(uiDispatcher);

        m_syncBusy = false;
        if (credUpdated)
        {
            m_syncCred.accessToken = credCopy.accessToken;
            m_syncCred.refreshToken = credCopy.refreshToken;
            m_syncCred.tokenExpiresAt = credCopy.tokenExpiresAt;
        }
        credCopy.ClearSecure();

        if (pushRes.status == SyncStatus::Ok)
        {
            if (!oldPw.empty()) SecureZeroMemory(oldPw.data(), oldPw.size());
            m_settings.syncLastRevision = pushRes.newRevision;
            m_settings.syncLastTime = GetCurrentUnixTimeSeconds();
            m_settings.syncRemoteLockMode = static_cast<int>(SyncLockMode::SyncPassword);
            m_settings.syncRemoteLockRequired = true;
            m_vault.SaveSettings(m_settings);
            SaveSyncCreds();
            SyncCloudControls();
            ShowInfo(L"同步密码已更新", L"", InfoBarSeverity::Success);
        }
        else if (pushRes.status == SyncStatus::AuthFailed)
        {
            if (!oldPw.empty()) SecureZeroMemory(oldPw.data(), oldPw.size());
            HandleSyncAuthRevoked(false);
        }
        else if (pushRes.httpStatus == 409)
        {
            // Revision bumped (e.g. concurrent web /forget reset or another client's push) -> converge via full sync
            if (!m_syncCred.syncPassword.empty())
                SecureZeroMemory(m_syncCred.syncPassword.data(), m_syncCred.syncPassword.size());
            m_syncCred.syncPassword = std::move(oldPw);
            SyncCloudControls();
            co_await EnsureSyncPasswordAndSyncAsync(true, m_settings.RemoteSyncLockMode(), false);
        }
        else
        {
            // Roll back local cached password if server push failed so next sync can still decrypt cloud
            if (!m_syncCred.syncPassword.empty())
                SecureZeroMemory(m_syncCred.syncPassword.data(), m_syncCred.syncPassword.size());
            m_syncCred.syncPassword = std::move(oldPw);
            SyncCloudControls();
            ShowInfo(L"修改同步密码失败", hstring(Utf8ToWide(pushRes.errorMessage)), InfoBarSeverity::Error);
        }
    }

    // ==================== APP UPDATES (MICROSOFT STORE / INSTALLER) ====================

    void MainWindow::SyncUpdateControls()
    {
        bool isStore = UpdateService::IsPackagedStoreApp();
        std::wstring verW = Utf8ToWide(UpdateService::GetCurrentVersionString());

        AppVersionTitleText().Text(hstring(L"Lan2FA v" + verW));
        OpenStoreButton().Visibility(isStore ? Visibility::Visible : Visibility::Collapsed);
        CheckUpdateButton().IsEnabled(!m_updateBusy);
        CheckUpdateButton().Content(box_value(m_updateBusy ? L"检查中..." : L"检查更新"));

        if (!m_updateBusy)
        {
            UpdateStatusSubtitleText().Text(
                isStore
                    ? L"Microsoft Store 版本 · 通过 Microsoft Store 获取更新"
                    : L"安装包版本 · 通过 GitHub Releases 获取更新");
        }
    }

    void MainWindow::OpenStorePage_Click(IInspectable const&, RoutedEventArgs const&)
    {
        UpdateService::OpenMicrosoftStorePage();
    }

    fire_and_forget MainWindow::CheckUpdate_Click(IInspectable const&, RoutedEventArgs const&)
    {
        co_await CheckForUpdatesAsync(false);
    }

    Windows::Foundation::IAsyncAction MainWindow::CheckForUpdatesAsync(bool silent)
    {
        if (m_updateBusy) co_return;
        if (!silent && m_dialogOpen) co_return;

        auto lifetime = get_strong();
        auto uiDispatcher = DispatcherQueue();
        m_updateBusy = true;
        if (!silent)
        {
            CheckUpdateButton().IsEnabled(false);
            CheckUpdateButton().Content(box_value(L"检查中..."));
            UpdateStatusSubtitleText().Text(L"正在检查更新...");
        }

        const bool isStore = UpdateService::IsPackagedStoreApp();

        if (isStore)
        {
            bool storeApiHandled = false;
            try
            {
                using winrt::Windows::Services::Store::StoreContext;
                using winrt::Windows::Services::Store::StorePackageUpdate;
                using winrt::Windows::Services::Store::StorePackageUpdateState;

                auto storeCtx = StoreContext::GetDefault();
                if (HWND hwnd = GetHwnd())
                {
                    if (auto initWin = storeCtx.try_as<::IInitializeWithWindow>())
                        initWin->Initialize(hwnd);
                }

                auto updates = co_await storeCtx.GetAppAndOptionalStorePackageUpdatesAsync();
                storeApiHandled = true;

                if (updates && updates.Size() > 0)
                {
                    UpdateStatusSubtitleText().Text(L"发现 Microsoft Store 新版本");
                    if (silent)
                    {
                        m_updateBusy = false;
                        CheckUpdateButton().IsEnabled(true);
                        CheckUpdateButton().Content(box_value(L"检查更新"));
                        ShowInfo(L"发现新版本", L"Microsoft Store 有可用更新，可在「设置 → 更新与关于」立即更新", InfoBarSeverity::Informational);
                        co_return;
                    }

                    m_dialogOpen = true;
                    int choice = co_await ::Lan2FA::UI::ShowUpdateAvailableDialogAsync(
                        RootGrid().XamlRoot(),
                        L"发现 Microsoft Store 新版本",
                        L"检测到可用的 Microsoft Store 更新，可直接下载并安装，或前往 Microsoft Store 查看详情。",
                        L"",
                        L"立即更新",
                        L"打开 Microsoft Store");
                    m_dialogOpen = false;

                    if (choice == 1)
                    {
                        UpdateStatusSubtitleText().Text(L"正在通过 Microsoft Store 下载并安装更新...");
                        auto dlRes = co_await storeCtx.RequestDownloadAndInstallStorePackageUpdatesAsync(updates);
                        if (dlRes.OverallState() == StorePackageUpdateState::Completed)
                        {
                            ShowInfo(L"更新已完成", L"请重启 Lan2FA 以应用新版本", InfoBarSeverity::Success);
                        }
                        else if (dlRes.OverallState() == StorePackageUpdateState::Canceled)
                        {
                            ShowInfo(L"已取消更新", L"", InfoBarSeverity::Informational);
                        }
                        else
                        {
                            ShowInfo(L"未能自动完成更新", L"正在为您打开 Microsoft Store 页面", InfoBarSeverity::Warning);
                            UpdateService::OpenMicrosoftStorePage();
                        }
                    }
                    else if (choice == 2)
                    {
                        UpdateService::OpenMicrosoftStorePage();
                    }
                }
                else
                {
                    if (!silent)
                        ShowInfo(L"已是最新版本", L"当前已为 Microsoft Store 最新版本", InfoBarSeverity::Success);
                }
            }
            catch (...)
            {
                storeApiHandled = false;
            }

            if (storeApiHandled)
            {
                m_updateBusy = false;
                SyncUpdateControls();
                co_return;
            }

            // Fallback for sideloaded MSIX when StoreContext is unavailable: check version & direct to Microsoft Store
            if (silent)
            {
                m_updateBusy = false;
                SyncUpdateControls();
                co_return;
            }

            UpdateReleaseInfo ghInfo;
            co_await resume_background();
            ghInfo = UpdateService::CheckGitHubRelease();
            co_await wil::resume_foreground(uiDispatcher);

            m_updateBusy = false;
            SyncUpdateControls();

            if (ghInfo.status == UpdateCheckStatus::UpdateAvailable)
            {
                m_dialogOpen = true;
                int choice = co_await ::Lan2FA::UI::ShowUpdateAvailableDialogAsync(
                    RootGrid().XamlRoot(),
                    hstring(L"发现新版本 v" + Utf8ToWide(ghInfo.latestVersion)),
                    hstring(L"当前版本 v" + Utf8ToWide(ghInfo.currentVersion) + L" → 最新版本 v" + Utf8ToWide(ghInfo.latestVersion) + L"\n商店版请前往 Microsoft Store 获取更新。"),
                    hstring(Utf8ToWide(ghInfo.releaseNotes)),
                    L"前往 Microsoft Store 更新",
                    L"");
                m_dialogOpen = false;
                if (choice == 1)
                    UpdateService::OpenMicrosoftStorePage();
            }
            else if (ghInfo.status == UpdateCheckStatus::UpToDate)
            {
                ShowInfo(L"已是最新版本", hstring(L"当前版本 v" + Utf8ToWide(ghInfo.currentVersion)), InfoBarSeverity::Success);
            }
            else
            {
                ShowInfo(L"无法自动检查商店更新", L"可点击「Microsoft Store」手动查看更新", InfoBarSeverity::Informational);
            }
            co_return;
        }

        // Unpackaged (Inno Setup / Portable) channel -> check GitHub Releases over HTTPS
        UpdateReleaseInfo info;
        co_await resume_background();
        info = UpdateService::CheckGitHubRelease();
        co_await wil::resume_foreground(uiDispatcher);

        if (info.status == UpdateCheckStatus::UpToDate)
        {
            m_updateBusy = false;
            SyncUpdateControls();
            if (!silent)
                ShowInfo(L"已是最新版本", hstring(L"当前版本 v" + Utf8ToWide(info.currentVersion)), InfoBarSeverity::Success);
            co_return;
        }

        if (info.status != UpdateCheckStatus::UpdateAvailable)
        {
            m_updateBusy = false;
            SyncUpdateControls();
            if (!silent)
                ShowInfo(L"检查更新失败", hstring(Utf8ToWide(info.errorMessage)), InfoBarSeverity::Warning);
            co_return;
        }

        std::wstring latestW = Utf8ToWide(info.latestVersion);
        std::wstring currentW = Utf8ToWide(info.currentVersion);
        UpdateStatusSubtitleText().Text(hstring(L"发现新版本 v" + latestW + L"（当前 v" + currentW + L"）"));

        if (silent)
        {
            m_updateBusy = false;
            CheckUpdateButton().IsEnabled(true);
            CheckUpdateButton().Content(box_value(L"检查更新"));
            ShowInfo(hstring(L"发现新版本 v" + latestW), L"可在「设置 → 更新与关于」下载并安装", InfoBarSeverity::Informational);
            co_return;
        }

        m_dialogOpen = true;
        bool hasExe = !info.installerDownloadUrl.empty();
        int choice = co_await ::Lan2FA::UI::ShowUpdateAvailableDialogAsync(
            RootGrid().XamlRoot(),
            hstring(L"发现新版本 v" + latestW),
            hstring(L"当前版本 v" + currentW + L" → 最新版本 v" + latestW),
            hstring(Utf8ToWide(info.releaseNotes)),
            hasExe ? L"下载并安装" : L"",
            L"打开发布页");
        m_dialogOpen = false;

        if (choice == 2)
        {
            std::wstring url = info.releasePageUrl.empty()
                ? std::wstring(AppVersion::kGitHubReleasesPageUrl)
                : Utf8ToWide(info.releasePageUrl);
            UpdateService::OpenExternalUrl(url);
            m_updateBusy = false;
            SyncUpdateControls();
            co_return;
        }

        if (choice == 1 && hasExe)
        {
            CheckUpdateButton().Content(box_value(L"下载中..."));
            UpdateStatusSubtitleText().Text(hstring(L"正在下载 v" + latestW + L" 安装程序..."));

            auto weakThis = get_weak();
            UpdateDownloadResult dlRes;
            co_await resume_background();
            dlRes = UpdateService::DownloadInstaller(info, [weakThis, uiDispatcher, latestW](int64_t done, int64_t total) {
                if (total <= 0) return;
                int pct = static_cast<int>(std::clamp<int64_t>((done * 100) / total, 0, 100));
                uiDispatcher.TryEnqueue([weakThis, pct, latestW]() {
                    if (auto self = weakThis.get())
                    {
                        self->UpdateStatusSubtitleText().Text(
                            hstring(L"正在下载 v" + latestW + L" 安装程序 (" + std::to_wstring(pct) + L"%)..."));
                    }
                });
            });
            co_await wil::resume_foreground(uiDispatcher);

            m_updateBusy = false;
            SyncUpdateControls();

            if (!dlRes.ok)
            {
                ShowInfo(L"下载更新失败", hstring(Utf8ToWide(dlRes.errorMessage)), InfoBarSeverity::Error);
                co_return;
            }

            if (UpdateService::LaunchInstaller(dlRes.localFilePath))
            {
                ShowInfo(L"已启动更新安装程序", dlRes.checksumVerified ? L"已完成 SHA-256 校验，请按向导完成更新" : L"请按向导完成更新", InfoBarSeverity::Success);
            }
            else
            {
                ShowInfo(L"无法启动安装程序", L"请手动前往 GitHub Releases 下载安装", InfoBarSeverity::Error);
            }
            co_return;
        }

        m_updateBusy = false;
        SyncUpdateControls();
    }
}
