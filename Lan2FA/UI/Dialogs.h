#pragma once
#include "Core/OtpModels.h"
#include "Core/QrService.h"
#include "Core/SecurityService.h"
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace Lan2FA::UI
{
    // Tracks the currently shown ContentDialog on the UI thread so auto-lock can dismiss it immediately.
    void RegisterActiveContentDialog(winrt::Microsoft::UI::Xaml::Controls::ContentDialog const& dialog);
    void UnregisterActiveContentDialog(winrt::Microsoft::UI::Xaml::Controls::ContentDialog const& dialog);
    void DismissActiveContentDialog();

    // Copies sensitive text (OTP code or otpauth:// secret URI) without Windows Clipboard History / Cloud Sync
    // and automatically clears the clipboard after autoClearSeconds if unchanged.
    void CopySensitiveTextToClipboard(
        std::wstring_view text,
        winrt::Microsoft::UI::Dispatching::DispatcherQueue const& dispatcher,
        int autoClearSeconds = 30);

    // Helper to convert BgraImage into a WinUI WriteableBitmap
    winrt::Microsoft::UI::Xaml::Media::Imaging::WriteableBitmap BgraToWriteableBitmap(
        const Lan2FA::Core::BgraImage& img);

    // Fluent Dialog: Add or Edit a 2FA account with Provider Dropdown, Templates & Local/Remote Logo Picker
    winrt::Windows::Foundation::IAsyncOperation<bool> ShowManualAccountDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot,
        HWND ownerHwnd,
        winrt::Microsoft::UI::Dispatching::DispatcherQueue dispatcher,
        Lan2FA::Core::OtpAccount& inOutAccount,
        bool isEditing);

    // Fluent Dialog: Multi-account batch import preview with duplicate detection & selective checkboxes
    winrt::Windows::Foundation::IAsyncOperation<bool> ShowImportPreviewDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot,
        std::vector<Lan2FA::Core::OtpAccount> candidates,
        std::unordered_set<std::string> existingDedupKeys,
        winrt::hstring sourceDescription,
        std::vector<Lan2FA::Core::OtpAccount>& outSelected);

    // Fluent Dialog: Display QR code for exporting/sharing an account
    winrt::Windows::Foundation::IAsyncAction ShowAccountQrDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot,
        winrt::Microsoft::UI::Dispatching::DispatcherQueue dispatcher,
        Lan2FA::Core::OtpAccount const& account);

    // Fluent Dialog: Confirm account deletion
    winrt::Windows::Foundation::IAsyncOperation<bool> ShowConfirmDeleteDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot,
        Lan2FA::Core::OtpAccount const& account);

    // Fluent Dialog: Explicit confirmation before downgrading cloud vault from zero-knowledge password encryption
    // to server-managed vault_key mode.
    winrt::Windows::Foundation::IAsyncOperation<bool> ShowConfirmCloudDowngradeDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot);

    // ==================== SECURITY (WINDOWS HELLO & APP PASSWORD) ====================

    // Checks whether Windows Hello (biometrics or PIN) is configured on this device.
    winrt::Windows::Foundation::IAsyncOperation<bool> CheckWindowsHelloAvailableAsync();

    // Prompts Windows Hello verification parented to ownerHwnd via IUserConsentVerifierInterop.
    winrt::Windows::Foundation::IAsyncOperation<bool> RequestWindowsHelloAsync(
        HWND ownerHwnd,
        winrt::hstring message);

    // Fluent Dialog: Choose initial protection method when turning on App Lock without credentials configured.
    // Returns: 0 = Cancelled, 1 = Windows Hello, 2 = App Password
    winrt::Windows::Foundation::IAsyncOperation<int> ShowChooseLockMethodDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot,
        bool helloAvailable);

    // Fluent Dialog: Set or change the local App Password (PBKDF2-HMAC-SHA256, async KDF).
    winrt::Windows::Foundation::IAsyncOperation<bool> ShowSetPasswordDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot,
        winrt::Microsoft::UI::Dispatching::DispatcherQueue dispatcher,
        bool requireCurrentPassword,
        std::string currentSaltHex,
        std::string currentHashHex,
        uint32_t currentKdfIterations,
        std::string& outNewSaltHex,
        std::string& outNewHashHex,
        uint32_t& outNewKdfIterations,
        std::string* outRawNewPassword = nullptr,
        std::string* outRawCurrentPassword = nullptr,
        std::string forgetServerBaseUrl = {},
        bool* outCheckCloudReset = nullptr);

    // Verifies user identity via Windows Hello and/or App Password before sensitive actions.
    winrt::Windows::Foundation::IAsyncOperation<bool> ShowVerifyIdentityDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot,
        HWND ownerHwnd,
        winrt::Microsoft::UI::Dispatching::DispatcherQueue dispatcher,
        Lan2FA::Core::AppSettings const& settings,
        winrt::hstring reason,
        std::string* outVerifiedAppPassword = nullptr,
        bool forceAppPassword = false,
        std::string forgetServerBaseUrl = {},
        bool* outCheckCloudReset = nullptr);

    // Fluent Dialog: Set & confirm encryption password for exporting an encrypted ".lanp" backup.
    winrt::Windows::Foundation::IAsyncOperation<bool> ShowExportPasswordDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot,
        std::string& outPassword);

    // Fluent Dialog: Prompt password and decrypt an encrypted ".lanp" backup buffer asynchronously.
    winrt::Windows::Foundation::IAsyncOperation<bool> ShowDecryptLanpDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot,
        winrt::Microsoft::UI::Dispatching::DispatcherQueue dispatcher,
        winrt::hstring fileName,
        std::vector<uint8_t> encryptedBytes,
        std::string& outPlaintextJson);

    // Fluent Dialog: Set (with confirmation) or enter the App Lock Password / Sync Password for Cloud Sync.
    winrt::Windows::Foundation::IAsyncOperation<bool> ShowSyncPasswordDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot,
        winrt::Microsoft::UI::Dispatching::DispatcherQueue dispatcher,
        bool isCreatingNew,
        winrt::hstring title,
        winrt::hstring subtitle,
        winrt::hstring initialError,
        std::string& outPassword,
        winrt::hstring fieldLabel = L"",
        std::string verifyLocalSaltHex = {},
        std::string verifyLocalHashHex = {},
        uint32_t verifyLocalKdfIterations = Lan2FA::Core::SecurityService::kLegacyPbkdf2Iterations,
        std::string forgetServerBaseUrl = {},
        bool* outCheckCloudReset = nullptr);

    // Fluent Dialog: Present an available update (Microsoft Store or Installer) with release notes.
    // Returns: 1 = Primary action (Update / Download & Install), 2 = Secondary action (Open Store / Release Page), 0 = Later
    winrt::Windows::Foundation::IAsyncOperation<int> ShowUpdateAvailableDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot,
        winrt::hstring title,
        winrt::hstring subtitle,
        winrt::hstring releaseNotes,
        winrt::hstring primaryButtonText,
        winrt::hstring secondaryButtonText);
}
