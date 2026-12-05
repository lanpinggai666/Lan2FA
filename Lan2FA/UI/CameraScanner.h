#pragma once
#include "Core/OtpModels.h"
#include <vector>

namespace Lan2FA::UI
{
    struct CameraScanOutcome
    {
        bool foundAccounts = false;
        bool fallbackToSnip = false;
        bool fallbackToFile = false;
        std::vector<Lan2FA::Core::OtpAccount> accounts;
    };

    // Opens a Fluent ContentDialog with live webcam preview & real-time QR scanning
    winrt::Windows::Foundation::IAsyncOperation<bool> ShowCameraScanDialogAsync(
        winrt::Microsoft::UI::Xaml::XamlRoot xamlRoot,
        winrt::Microsoft::UI::Dispatching::DispatcherQueue dispatcher,
        CameraScanOutcome& outOutcome);
}
