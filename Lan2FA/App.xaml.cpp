#include "pch.h"
#include "App.xaml.h"
#include "MainWindow.xaml.h"
#include <shlobj.h>

using namespace winrt;
using namespace Microsoft::UI::Xaml;

namespace winrt::Lan2FA::implementation
{
    App::App()
    {
        UnhandledException([](IInspectable const&, UnhandledExceptionEventArgs const& e)
        {
#ifdef _DEBUG
            OutputDebugStringW((L"[Lan2FA UnhandledException] " + std::wstring(e.Message()) + L"\n").c_str());
#endif
            PWSTR localAppData = nullptr;
            if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localAppData)) && localAppData)
            {
                std::wstring logDir = std::wstring(localAppData) + L"\\Lan2FA\\logs";
                CoTaskMemFree(localAppData);
                SHCreateDirectoryExW(nullptr, logDir.c_str(), nullptr);

                std::wstring logPath = logDir + L"\\error.log";
                HANDLE h = CreateFileW(
                    logPath.c_str(),
                    FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ,
                    nullptr,
                    OPEN_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr);
                if (h != INVALID_HANDLE_VALUE)
                {
                    LARGE_INTEGER sz{};
                    if (GetFileSizeEx(h, &sz) && sz.QuadPart < 1024 * 1024)
                    {
                        std::wstring msg = L"UnhandledException: " + std::wstring(e.Message()) + L"\r\n";
                        DWORD written = 0;
                        WriteFile(h, msg.c_str(), static_cast<DWORD>(msg.size() * sizeof(wchar_t)), &written, nullptr);
                    }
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
