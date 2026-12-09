#pragma once
#include "MainWindow.g.h"
#include "AccountItem.h"
#include "Core/OtpModels.h"
#include "Core/VaultStorage.h"
#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace winrt::Lan2FA::implementation
{
    struct MainWindow : MainWindowT<MainWindow>
    {
        MainWindow();
        ~MainWindow();

        Windows::Foundation::Collections::IObservableVector<Lan2FA::AccountItem> DisplayedAccounts() const
        {
            return m_displayedAccounts;
        }

        // Drag & drop + keyboard shortcuts
        void RootGrid_DragOver(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::DragEventArgs const& e);
        void RootGrid_DragLeave(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::DragEventArgs const& e);
        fire_and_forget RootGrid_Drop(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::DragEventArgs const& e);
        void RootGrid_KeyDown(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::Input::KeyRoutedEventArgs const& e);

        // TitleBar search & Navigation
        void SearchBox_TextChanged(Microsoft::UI::Xaml::Controls::AutoSuggestBox const& sender, Microsoft::UI::Xaml::Controls::AutoSuggestBoxTextChangedEventArgs const& args);
        void NavView_SelectionChanged(Microsoft::UI::Xaml::Controls::NavigationView const& sender, Microsoft::UI::Xaml::Controls::NavigationViewSelectionChangedEventArgs const& args);

        // Capture & Import commands
        void SnipSplitButton_Click(Microsoft::UI::Xaml::Controls::SplitButton const& sender, Microsoft::UI::Xaml::Controls::SplitButtonClickEventArgs const& args);
        void SnipRegion_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void FullScreenScan_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget ClipboardImport_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget CameraScan_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget PickImagesImport_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget PickBackupFileImport_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget ManualAdd_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void PrivacyQuickToggle_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void GoToImportHub_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void FavoriteEmptyButton_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);

        // Card interaction handlers
        void AccountCard_PointerEntered(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::Input::PointerRoutedEventArgs const& e);
        void AccountCard_PointerExited(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::Input::PointerRoutedEventArgs const& e);
        void ToggleFavorite_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void CodeArea_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void CopyCode_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void CopyNextCode_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget ShowAccountQr_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget EditAccount_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget DeleteAccount_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void IncrementHotp_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);

        // Batch text import
        void ClearBatchText_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget ParseBatchText_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);

        // Settings, Security & Export
        void ThemeCombo_SelectionChanged(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const& e);
        void BackdropCombo_SelectionChanged(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const& e);
        void SettingsToggle_Toggled(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget LockEnabledToggle_Toggled(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget WindowsHelloToggle_Toggled(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget SetPassword_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget RemovePassword_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void AutoLockCombo_SelectionChanged(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const& e);
        void LockNowButton_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void LockHelloUnlock_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void LockPasswordUnlock_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void LockPasswordBox_KeyDown(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::Input::KeyRoutedEventArgs const& e);
        void LockForget_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget LockCheckReset_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget ExportLanp_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget CheckUpdate_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void OpenStorePage_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);

        // Cloud Sync (E2EE)
        fire_and_forget SyncConnect_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void SyncForgotAccount_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void SyncCancelOAuth_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget SyncNow_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget SyncDisconnect_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void SyncProviderCombo_SelectionChanged(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const& e);
        void SyncAuthModeCombo_SelectionChanged(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const& e);
        void SyncSelfHostField_LostFocus(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        void SyncAutoToggle_Toggled(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);
        fire_and_forget ChangeSyncPassword_Click(Windows::Foundation::IInspectable const& sender, Microsoft::UI::Xaml::RoutedEventArgs const& e);

    private:
        HWND GetHwnd() const;
        bool IsDarkThemeActive();
        void ConfigureFluentWindow();
        void UpdateTitleBarColors();
        void UpdateItemThemes();
        void ApplyThemeSetting();
        void ApplyBackdropSetting();
        void SyncQuickPrivacyToggle();
        void SyncSettingsControls();
        void SyncSecurityControls();
        void SyncCloudControls();
        void SyncUpdateControls();
        Windows::Foundation::IAsyncAction CheckForUpdatesAsync(bool silent);
        void SetDragOverlayVisible(bool visible);
        void UpdateTimerState();
        void UpdateIdleLockTimer();
        void RecordUserActivity();
        void WipeLoadedAccounts();
        void LockApp(bool autoPromptHello);
        void UnlockApp(std::string verifiedAppPassword = {});
        fire_and_forget TryUnlockWithWindowsHelloAsync();
        fire_and_forget TryUnlockWithPasswordAsync();
        void RefreshFilteredAccounts();
        void TickVisibleAccounts();
        void SaveVault();
        void SaveSyncCreds();
        void ShowInfo(hstring const& title, hstring const& message, Microsoft::UI::Xaml::Controls::InfoBarSeverity severity);

        ::Lan2FA::Core::OtpAccount* FindAccountById(std::string const& id);
        com_ptr<implementation::AccountItem> FindItemById(std::string const& id);
        void HideAllRevealedCodes();
        void CopyAccountCode(std::string const& id, bool nextCode, bool revealIfHidden);

        fire_and_forget RunScreenCaptureAsync(bool fullScreenImmediate);
        Windows::Foundation::IAsyncAction PresentImportCandidatesAsync(
            std::vector<::Lan2FA::Core::OtpAccount> candidates,
            hstring sourceDesc);
        Windows::Foundation::IAsyncAction ImportImagePathsAsync(
            std::vector<std::wstring> paths,
            hstring sourceDesc);
        Windows::Foundation::IAsyncAction ImportBackupFileAsync(
            Windows::Storage::StorageFile file);
        Windows::Foundation::IAsyncAction ExportLanpBackupAsync();
        Windows::Foundation::IAsyncOperation<bool> EnsureSyncPasswordAndSyncAsync(
            bool remoteHasVault,
            ::Lan2FA::Core::SyncLockMode remoteLockMode,
            bool silent,
            bool allowDowngrade = false,
            std::string overrideDecryptSecret = {},
            std::string overrideEncryptSecret = {},
            bool forcePush = false,
            bool preverifiedRemote = false,
            int64_t knownRemoteLockResetAt = 0);
        Windows::Foundation::IAsyncAction ReconcileCloudSyncLockStateAsync(
            std::string newlySetAppPassword = {},
            std::string previousAppPassword = {},
            bool isDisablingLock = false);
        fire_and_forget TriggerAutoSyncIfConnected();
        std::string ResolveActiveSyncServerUrl(bool updateFromSelfHostInputs = false);
        void ApplyLocalLockStateDisabled();
        void HandleSyncAuthRevoked(bool silent);
        Windows::Foundation::IAsyncOperation<bool> CheckAndApplyCloudLockResetAsync(bool silent = false);
        Windows::Foundation::IAsyncOperation<bool> ProbeAndHandleGlobalResetWhileLockedAsync(bool allowInteractiveOAuth, bool silent);

        ::Lan2FA::Core::VaultStorage m_vault;
        ::Lan2FA::Core::AppSettings m_settings{};
        ::Lan2FA::Core::SyncCredentials m_syncCred{};
        std::string m_sessionVaultPassword; // In-memory only for PasswordOnly vault v2; wiped on lock/close
        int m_failedUnlockCount{ 0 };
        std::chrono::steady_clock::time_point m_unlockLockoutUntil{};
        std::vector<::Lan2FA::Core::OtpAccount> m_accounts;
        std::vector<::Lan2FA::Core::DeletedAccountTombstone> m_tombstones;
        std::unordered_map<std::string, com_ptr<implementation::AccountItem>> m_itemPool;
        Windows::Foundation::Collections::IObservableVector<Lan2FA::AccountItem> m_displayedAccounts{
            single_threaded_observable_vector<Lan2FA::AccountItem>()
        };

        std::string m_currentNav{ "all" };
        std::string m_searchQuery;
        bool m_loadingSettings{ false };
        bool m_isLoaded{ false };
        bool m_windowActive{ true };
        bool m_windowMinimized{ false };
        bool m_captureBusy{ false };
        bool m_dialogOpen{ false };
        bool m_isLocked{ false };
        bool m_unlockBusy{ false };
        bool m_securityBusy{ false };
        bool m_syncBusy{ false };
        bool m_oauthWaiting{ false };
        bool m_updateBusy{ false };
        bool m_startupUpdateChecked{ false };
        std::shared_ptr<std::atomic<bool>> m_oauthCancelFlag;
        bool m_pendingInitialHelloPrompt{ false };
        std::chrono::steady_clock::time_point m_lastActivityTime{ std::chrono::steady_clock::now() };

        Microsoft::UI::Dispatching::DispatcherQueueTimer m_tickTimer{ nullptr };
        Microsoft::UI::Dispatching::DispatcherQueueTimer m_infoDismissTimer{ nullptr };
        Microsoft::UI::Dispatching::DispatcherQueueTimer m_idleLockTimer{ nullptr };
    };
}

namespace winrt::Lan2FA::factory_implementation
{
    struct MainWindow : MainWindowT<MainWindow, implementation::MainWindow>
    {
    };
}
