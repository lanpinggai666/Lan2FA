#pragma once
#include "QrService.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace Lan2FA::Core
{
    struct ScreenCaptureResult
    {
        bool succeeded = false;
        bool cancelled = false;
        bool isFullScreen = false;
        BgraImage image;
    };

    class ScreenCaptureService
    {
    public:
        // Captures the entire virtual desktop across all monitors into a top-down BGRA32 image
        static BgraImage CaptureVirtualScreen();

        // One-click full-screen capture (optionally hides owner window briefly)
        static ScreenCaptureResult CaptureFullScreen(HWND ownerHwnd, bool hideOwnerWindow = true);

        // Interactive Fluent snip overlay: lets user drag a rectangle OR click "Full Screen Scan" OR Esc
        // Must be called from a worker thread (runs its own modal Win32 message loop so the WinUI thread stays responsive)
        static ScreenCaptureResult CaptureInteractiveRegion(HWND ownerHwnd, bool hideOwnerWindow = true);
    };
}
