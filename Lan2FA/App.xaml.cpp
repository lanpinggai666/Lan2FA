#include "pch.h"
#include "App.xaml.h"
#include "MainWindow.xaml.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;

namespace winrt::Lan2FA::implementation
{
    App::App()
    {
        UnhandledException([](IInspectable const&, UnhandledExceptionEventArgs const& e)
        {
            OutputDebugStringW((L"[Lan2FA UnhandledException] " + std::wstring(e.Message()) + L"\n").c_str());
            wchar_t tmp[MAX_PATH]{};
            if (GetTempPathW(MAX_PATH, tmp))
            {
                std::wstring logPath = std::wstring(tmp) + L"lan2fa_error.log";
                HANDLE h = CreateFileW(logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (h != INVALID_HANDLE_VALUE)
                {
                    std::wstring msg = L"UnhandledException: " + std::wstring(e.Message()) + L"\r\n";
                    DWORD written = 0;
                    WriteFile(h, msg.c_str(), static_cast<DWORD>(msg.size() * sizeof(wchar_t)), &written, nullptr);
                    CloseHandle(h);
                }
            }
#if defined _DEBUG && !defined DISABLE_XAML_GENERATED_BREAK_ON_UNHANDLED_EXCEPTION
            if (IsDebuggerPresent())
            {
                __debugbreak();
            }
#endif
        });
    }

    void App::OnLaunched([[maybe_unused]] LaunchActivatedEventArgs const& e)
    {
        window = make<MainWindow>();
        window.Activate();
    }
}
