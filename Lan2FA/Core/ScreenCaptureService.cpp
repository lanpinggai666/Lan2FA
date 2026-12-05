#include "ScreenCaptureService.h"
#include <objidl.h>
#include <gdiplus.h>
#include <algorithm>
#include <cmath>
#include <cstring>
#include <string>

namespace Lan2FA::Core
{
    namespace
    {
        struct GdiPlusScope
        {
            ULONG_PTR token = 0;
            bool ok = false;
            GdiPlusScope()
            {
                Gdiplus::GdiplusStartupInput input;
                ok = (Gdiplus::GdiplusStartup(&token, &input, nullptr) == Gdiplus::Ok);
            }
            ~GdiPlusScope()
            {
                if (ok) Gdiplus::GdiplusShutdown(token);
            }
        };

        void FillRoundedRect(Gdiplus::Graphics& g, const Gdiplus::Brush& brush, float x, float y, float w, float h, float r)
        {
            Gdiplus::GraphicsPath path;
            float d = r * 2.0f;
            path.AddArc(x, y, d, d, 180.0f, 90.0f);
            path.AddArc(x + w - d, y, d, d, 270.0f, 90.0f);
            path.AddArc(x + w - d, y + h - d, d, d, 0.0f, 90.0f);
            path.AddArc(x, y + h - d, d, d, 90.0f, 90.0f);
            path.CloseFigure();
            g.FillPath(&brush, &path);
        }

        void DrawRoundedRect(Gdiplus::Graphics& g, const Gdiplus::Pen& pen, float x, float y, float w, float h, float r)
        {
            Gdiplus::GraphicsPath path;
            float d = r * 2.0f;
            path.AddArc(x, y, d, d, 180.0f, 90.0f);
            path.AddArc(x + w - d, y, d, d, 270.0f, 90.0f);
            path.AddArc(x + w - d, y + h - d, d, d, 0.0f, 90.0f);
            path.AddArc(x, y + h - d, d, d, 90.0f, 90.0f);
            path.CloseFigure();
            g.DrawPath(&pen, &path);
        }

        BgraImage CropRawBgra(const uint8_t* srcPixels, int srcW, int srcH, int x, int y, int w, int h)
        {
            BgraImage dst;
            if (!srcPixels || srcW <= 0 || srcH <= 0) return dst;
            x = std::clamp(x, 0, srcW);
            y = std::clamp(y, 0, srcH);
            w = std::clamp(w, 0, srcW - x);
            h = std::clamp(h, 0, srcH - y);
            if (w <= 0 || h <= 0) return dst;

            dst.width = w;
            dst.height = h;
            dst.pixels.resize(static_cast<size_t>(w) * h * 4);
            for (int row = 0; row < h; ++row)
            {
                std::memcpy(
                    dst.pixels.data() + static_cast<size_t>(row) * w * 4,
                    srcPixels + (static_cast<size_t>(y + row) * srcW + x) * 4,
                    static_cast<size_t>(w) * 4);
            }
            return dst;
        }

        struct OverlayState
        {
            int vx = 0, vy = 0, vw = 0, vh = 0;

            // Captured directly into DIBSection (no redundant extra std::vector copy!)
            HBITMAP hBrightBmp = nullptr;
            uint8_t* brightBits = nullptr;
            HBITMAP hDimBmp = nullptr;
            HDC hBrightDc = nullptr;
            HDC hDimDc = nullptr;

            // Single reusable backbuffer allocated once (zero GDI allocations on WM_MOUSEMOVE!)
            HBITMAP hBackBmp = nullptr;
            HDC hBackDc = nullptr;

            RECT toolbarRect{};
            RECT btnFullRect{};
            RECT btnCancelRect{};
            int hoverBtn = 0;

            bool dragging = false;
            POINT startPt{};
            POINT currPt{};

            bool done = false;
            bool cancelled = false;
            bool fullScreenChosen = false;
            RECT selectedRect{};

            void ComputeToolbarRects()
            {
                int primaryW = GetSystemMetrics(SM_CXSCREEN);
                int primaryOriginX = -vx;
                int primaryOriginY = -vy;

                UINT dpi = GetDpiForSystem();
                float s = static_cast<float>(dpi) / 96.0f;
                int tbW = static_cast<int>(288 * s);
                int tbH = static_cast<int>(44 * s);
                int tbX = primaryOriginX + (primaryW - tbW) / 2;
                int tbY = primaryOriginY + static_cast<int>(22 * s);

                toolbarRect = { tbX, tbY, tbX + tbW, tbY + tbH };

                int pad = static_cast<int>(7 * s);
                int btnH = tbH - pad * 2;
                int cancelW = static_cast<int>(64 * s);
                int fullW = static_cast<int>(64 * s);

                btnCancelRect = { toolbarRect.right - pad - cancelW, tbY + pad, toolbarRect.right - pad, tbY + pad + btnH };
                btnFullRect = { btnCancelRect.left - pad - fullW, tbY + pad, btnCancelRect.left - pad, tbY + pad + btnH };
            }

            bool CaptureAndPrepareBitmaps()
            {
                vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
                vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
                vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
                vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
                if (vw <= 0 || vh <= 0) return false;

                HDC screenDc = GetDC(nullptr);

                BITMAPINFO bi{};
                bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                bi.bmiHeader.biWidth = vw;
                bi.bmiHeader.biHeight = -vh;
                bi.bmiHeader.biPlanes = 1;
                bi.bmiHeader.biBitCount = 32;
                bi.bmiHeader.biCompression = BI_RGB;

                void* bBits = nullptr;
                hBrightBmp = CreateDIBSection(screenDc, &bi, DIB_RGB_COLORS, &bBits, nullptr, 0);
                if (!hBrightBmp || !bBits)
                {
                    ReleaseDC(nullptr, screenDc);
                    return false;
                }
                brightBits = static_cast<uint8_t*>(bBits);
                hBrightDc = CreateCompatibleDC(screenDc);
                SelectObject(hBrightDc, hBrightBmp);
                bool ok = BitBlt(hBrightDc, 0, 0, vw, vh, screenDc, vx, vy, SRCCOPY | CAPTUREBLT) != FALSE;

                if (ok)
                {
                    void* dBits = nullptr;
                    hDimBmp = CreateDIBSection(screenDc, &bi, DIB_RGB_COLORS, &dBits, nullptr, 0);
                    if (hDimBmp && dBits)
                    {
                        const uint8_t* src = brightBits;
                        uint8_t* dst = static_cast<uint8_t*>(dBits);
                        const size_t total = static_cast<size_t>(vw) * vh * 4;
                        for (size_t i = 0; i < total; i += 4)
                        {
                            dst[i + 0] = static_cast<uint8_t>((src[i + 0] * 130 + 20 * 125) >> 8);
                            dst[i + 1] = static_cast<uint8_t>((src[i + 1] * 130 + 18 * 125) >> 8);
                            dst[i + 2] = static_cast<uint8_t>((src[i + 2] * 130 + 16 * 125) >> 8);
                            dst[i + 3] = 255;
                        }
                        hDimDc = CreateCompatibleDC(screenDc);
                        SelectObject(hDimDc, hDimBmp);
                    }

                    hBackDc = CreateCompatibleDC(screenDc);
                    hBackBmp = CreateCompatibleBitmap(screenDc, vw, vh);
                    if (hBackDc && hBackBmp) SelectObject(hBackDc, hBackBmp);
                }

                ReleaseDC(nullptr, screenDc);
                return ok && hDimDc != nullptr;
            }

            void Cleanup()
            {
                if (hBackDc) { DeleteDC(hBackDc); hBackDc = nullptr; }
                if (hBackBmp) { DeleteObject(hBackBmp); hBackBmp = nullptr; }
                if (hBrightDc) { DeleteDC(hBrightDc); hBrightDc = nullptr; }
                if (hDimDc) { DeleteDC(hDimDc); hDimDc = nullptr; }
                if (hBrightBmp) { DeleteObject(hBrightBmp); hBrightBmp = nullptr; }
                if (hDimBmp) { DeleteObject(hDimBmp); hDimBmp = nullptr; }
                brightBits = nullptr;
            }

            RECT NormalizedSelection() const
            {
                return {
                    std::min(startPt.x, currPt.x),
                    std::min(startPt.y, currPt.y),
                    std::max(startPt.x, currPt.x),
                    std::max(startPt.y, currPt.y)
                };
            }
        };

        void PaintOverlay(HWND hwnd, OverlayState* st)
        {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            HDC targetDc = st->hBackDc ? st->hBackDc : hdc;

            if (st->hDimDc)
            {
                BitBlt(targetDc, 0, 0, st->vw, st->vh, st->hDimDc, 0, 0, SRCCOPY);
            }

            Gdiplus::Graphics g(targetDc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

            UINT dpi = GetDpiForSystem();
            float s = static_cast<float>(dpi) / 96.0f;

            if (st->dragging)
            {
                RECT sel = st->NormalizedSelection();
                int sw = sel.right - sel.left;
                int sh = sel.bottom - sel.top;
                if (sw > 1 && sh > 1 && st->hBrightDc)
                {
                    BitBlt(targetDc, sel.left, sel.top, sw, sh, st->hBrightDc, sel.left, sel.top, SRCCOPY);

                    Gdiplus::Pen borderPen(Gdiplus::Color(255, 96, 205, 255), 2.0f * s);
                    g.DrawRectangle(&borderPen,
                        static_cast<float>(sel.left), static_cast<float>(sel.top),
                        static_cast<float>(sw), static_cast<float>(sh));

                    std::wstring dimText = std::to_wstring(sw) + L" × " + std::to_wstring(sh);
                    Gdiplus::FontFamily fontFam(L"Segoe UI Variable Text");
                    Gdiplus::Font dimFont(&fontFam, 10.5f * s, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
                    Gdiplus::RectF textBounds;
                    g.MeasureString(dimText.c_str(), -1, &dimFont, Gdiplus::PointF(0, 0), &textBounds);

                    float pillW = textBounds.Width + 14.0f * s;
                    float pillH = 22.0f * s;
                    float pillX = static_cast<float>(sel.left);
                    float pillY = static_cast<float>(sel.top) - pillH - 6.0f * s;
                    if (pillY < 8.0f) pillY = static_cast<float>(sel.bottom) + 6.0f * s;

                    Gdiplus::SolidBrush pillBg(Gdiplus::Color(235, 32, 32, 36));
                    FillRoundedRect(g, pillBg, pillX, pillY, pillW, pillH, 5.0f * s);

                    Gdiplus::SolidBrush whiteBrush(Gdiplus::Color(255, 245, 245, 245));
                    Gdiplus::StringFormat sf;
                    sf.SetAlignment(Gdiplus::StringAlignmentCenter);
                    sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                    g.DrawString(dimText.c_str(), -1, &dimFont, Gdiplus::RectF(pillX, pillY, pillW, pillH), &sf, &whiteBrush);
                }
            }

            // Compact Floating Fluent Pill Toolbar
            {
                float tbX = static_cast<float>(st->toolbarRect.left);
                float tbY = static_cast<float>(st->toolbarRect.top);
                float tbW = static_cast<float>(st->toolbarRect.right - st->toolbarRect.left);
                float tbH = static_cast<float>(st->toolbarRect.bottom - st->toolbarRect.top);

                Gdiplus::SolidBrush shadowBrush(Gdiplus::Color(85, 0, 0, 0));
                FillRoundedRect(g, shadowBrush, tbX, tbY + 3.0f * s, tbW, tbH, 10.0f * s);

                Gdiplus::SolidBrush tbBg(Gdiplus::Color(242, 36, 36, 40));
                Gdiplus::Pen tbBorder(Gdiplus::Color(65, 255, 255, 255), 1.0f);
                FillRoundedRect(g, tbBg, tbX, tbY, tbW, tbH, 10.0f * s);
                DrawRoundedRect(g, tbBorder, tbX, tbY, tbW, tbH, 10.0f * s);

                Gdiplus::FontFamily uiFam(L"Microsoft YaHei UI");
                Gdiplus::Font labelFont(&uiFam, 12.5f * s, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
                Gdiplus::Font btnFont(&uiFam, 12.0f * s, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);

                Gdiplus::SolidBrush hintBrush(Gdiplus::Color(235, 235, 235, 240));
                Gdiplus::StringFormat leftFmt;
                leftFmt.SetAlignment(Gdiplus::StringAlignmentNear);
                leftFmt.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                g.DrawString(L"框选二维码", -1, &labelFont,
                    Gdiplus::RectF(tbX + 14.0f * s, tbY, static_cast<float>(st->btnFullRect.left) - tbX - 18.0f * s, tbH),
                    &leftFmt, &hintBrush);

                Gdiplus::StringFormat centerFmt;
                centerFmt.SetAlignment(Gdiplus::StringAlignmentCenter);
                centerFmt.SetLineAlignment(Gdiplus::StringAlignmentCenter);

                {
                    float bx = static_cast<float>(st->btnFullRect.left);
                    float by = static_cast<float>(st->btnFullRect.top);
                    float bw = static_cast<float>(st->btnFullRect.right - st->btnFullRect.left);
                    float bh = static_cast<float>(st->btnFullRect.bottom - st->btnFullRect.top);
                    Gdiplus::SolidBrush bBrush(st->hoverBtn == 1
                        ? Gdiplus::Color(255, 26, 140, 226)
                        : Gdiplus::Color(255, 0, 120, 212));
                    FillRoundedRect(g, bBrush, bx, by, bw, bh, 6.0f * s);
                    Gdiplus::SolidBrush white(Gdiplus::Color(255, 255, 255, 255));
                    g.DrawString(L"全屏", -1, &btnFont, Gdiplus::RectF(bx, by, bw, bh), &centerFmt, &white);
                }

                {
                    float bx = static_cast<float>(st->btnCancelRect.left);
                    float by = static_cast<float>(st->btnCancelRect.top);
                    float bw = static_cast<float>(st->btnCancelRect.right - st->btnCancelRect.left);
                    float bh = static_cast<float>(st->btnCancelRect.bottom - st->btnCancelRect.top);
                    Gdiplus::SolidBrush bBrush(st->hoverBtn == 2
                        ? Gdiplus::Color(255, 72, 72, 78)
                        : Gdiplus::Color(255, 54, 54, 60));
                    FillRoundedRect(g, bBrush, bx, by, bw, bh, 6.0f * s);
                    Gdiplus::SolidBrush white(Gdiplus::Color(255, 235, 235, 235));
                    g.DrawString(L"取消", -1, &labelFont, Gdiplus::RectF(bx, by, bw, bh), &centerFmt, &white);
                }
            }

            if (st->hBackDc)
            {
                BitBlt(hdc, 0, 0, st->vw, st->vh, st->hBackDc, 0, 0, SRCCOPY);
            }
            EndPaint(hwnd, &ps);
        }

        LRESULT CALLBACK SnipOverlayWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
        {
            auto* st = reinterpret_cast<OverlayState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
            if (msg == WM_NCCREATE)
            {
                auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
                return TRUE;
            }
            if (!st) return DefWindowProcW(hwnd, msg, wParam, lParam);

            switch (msg)
            {
            case WM_ERASEBKGND:
                return 1;
            case WM_PAINT:
                PaintOverlay(hwnd, st);
                return 0;
            case WM_SETCURSOR:
            {
                POINT pt{};
                GetCursorPos(&pt);
                ScreenToClient(hwnd, &pt);
                SetCursor(LoadCursorW(nullptr, (!st->dragging && PtInRect(&st->toolbarRect, pt)) ? IDC_ARROW : IDC_CROSS));
                return TRUE;
            }
            case WM_KEYDOWN:
                if (wParam == VK_ESCAPE) { st->cancelled = true; st->done = true; DestroyWindow(hwnd); return 0; }
                if (wParam == VK_RETURN || wParam == VK_SPACE) { st->fullScreenChosen = true; st->done = true; DestroyWindow(hwnd); return 0; }
                break;
            case WM_RBUTTONUP:
                st->cancelled = true; st->done = true; DestroyWindow(hwnd); return 0;
            case WM_LBUTTONDOWN:
            {
                POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
                if (PtInRect(&st->btnFullRect, pt)) { st->fullScreenChosen = true; st->done = true; DestroyWindow(hwnd); return 0; }
                if (PtInRect(&st->btnCancelRect, pt)) { st->cancelled = true; st->done = true; DestroyWindow(hwnd); return 0; }
                if (PtInRect(&st->toolbarRect, pt)) return 0;
                st->dragging = true;
                st->startPt = pt;
                st->currPt = pt;
                SetCapture(hwnd);
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            case WM_MOUSEMOVE:
            {
                POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
                if (st->dragging)
                {
                    st->currPt = pt;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
                else
                {
                    int newHover = PtInRect(&st->btnFullRect, pt) ? 1 : (PtInRect(&st->btnCancelRect, pt) ? 2 : 0);
                    if (newHover != st->hoverBtn)
                    {
                        st->hoverBtn = newHover;
                        InvalidateRect(hwnd, &st->toolbarRect, FALSE);
                    }
                }
                return 0;
            }
            case WM_LBUTTONUP:
                if (st->dragging)
                {
                    ReleaseCapture();
                    st->dragging = false;
                    st->currPt = { static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
                    RECT sel = st->NormalizedSelection();
                    if ((sel.right - sel.left) >= 24 && (sel.bottom - sel.top) >= 24)
                    {
                        st->selectedRect = sel;
                        st->done = true;
                        DestroyWindow(hwnd);
                    }
                    else
                    {
                        InvalidateRect(hwnd, nullptr, FALSE);
                    }
                }
                return 0;
            case WM_DESTROY:
                PostQuitMessage(0);
                return 0;
            }
            return DefWindowProcW(hwnd, msg, wParam, lParam);
        }

        struct OwnerWindowGuard
        {
            HWND hwnd = nullptr;
            bool wasHidden = false;
            OwnerWindowGuard(HWND h, bool shouldHide) : hwnd(h)
            {
                if (hwnd && shouldHide && IsWindowVisible(hwnd))
                {
                    ShowWindow(hwnd, SW_HIDE);
                    wasHidden = true;
                    Sleep(220);
                }
            }
            ~OwnerWindowGuard()
            {
                if (hwnd && wasHidden)
                {
                    ShowWindow(hwnd, SW_SHOW);
                    SetForegroundWindow(hwnd);
                }
            }
        };
    }

    BgraImage ScreenCaptureService::CaptureVirtualScreen()
    {
        BgraImage img;
        int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if (vw <= 0 || vh <= 0) return img;

        HDC screenDc = GetDC(nullptr);
        HDC memDc = CreateCompatibleDC(screenDc);

        BITMAPINFO bi{};
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = vw;
        bi.bmiHeader.biHeight = -vh;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;

        void* bits = nullptr;
        HBITMAP dib = CreateDIBSection(screenDc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
        if (dib && bits)
        {
            HGDIOBJ old = SelectObject(memDc, dib);
            if (BitBlt(memDc, 0, 0, vw, vh, screenDc, vx, vy, SRCCOPY | CAPTUREBLT))
            {
                img.width = vw;
                img.height = vh;
                img.pixels.resize(static_cast<size_t>(vw) * vh * 4);
                std::memcpy(img.pixels.data(), bits, img.pixels.size());
            }
            SelectObject(memDc, old);
            DeleteObject(dib);
        }

        DeleteDC(memDc);
        ReleaseDC(nullptr, screenDc);
        return img;
    }

    ScreenCaptureResult ScreenCaptureService::CaptureFullScreen(HWND ownerHwnd, bool hideOwnerWindow)
    {
        ScreenCaptureResult res;
        OwnerWindowGuard guard(ownerHwnd, hideOwnerWindow);

        res.image = CaptureVirtualScreen();
        res.succeeded = !res.image.pixels.empty();
        res.isFullScreen = true;
        return res;
    }

    ScreenCaptureResult ScreenCaptureService::CaptureInteractiveRegion(HWND ownerHwnd, bool hideOwnerWindow)
    {
        ScreenCaptureResult res;
        GdiPlusScope gdip;
        OwnerWindowGuard guard(ownerHwnd, hideOwnerWindow);

        OverlayState st;
        if (!st.CaptureAndPrepareBitmaps())
        {
            st.Cleanup();
            return res;
        }
        st.ComputeToolbarRects();

        static constexpr wchar_t kClassName[] = L"Lan2FA_FluentSnipOverlayWnd";
        HINSTANCE hInst = GetModuleHandleW(nullptr);
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = SnipOverlayWndProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_CROSS);
        wc.lpszClassName = kClassName;
        RegisterClassExW(&wc);

        HWND overlay = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            kClassName,
            L"Lan2FA",
            WS_POPUP | WS_VISIBLE,
            st.vx, st.vy, st.vw, st.vh,
            nullptr, nullptr, hInst, &st);

        if (overlay)
        {
            SetForegroundWindow(overlay);
            SetFocus(overlay);
            InvalidateRect(overlay, nullptr, FALSE);
            UpdateWindow(overlay);

            MSG msg{};
            while (GetMessageW(&msg, nullptr, 0, 0) > 0)
            {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        if (st.cancelled || !st.done)
        {
            st.Cleanup();
            res.cancelled = true;
            return res;
        }

        if (st.fullScreenChosen)
        {
            res.image = CropRawBgra(st.brightBits, st.vw, st.vh, 0, 0, st.vw, st.vh);
            res.succeeded = !res.image.pixels.empty();
            res.isFullScreen = true;
        }
        else
        {
            res.image = CropRawBgra(
                st.brightBits, st.vw, st.vh,
                st.selectedRect.left,
                st.selectedRect.top,
                st.selectedRect.right - st.selectedRect.left,
                st.selectedRect.bottom - st.selectedRect.top);
            res.succeeded = !res.image.pixels.empty();
            res.isFullScreen = false;
        }

        st.Cleanup();
        return res;
    }
}
