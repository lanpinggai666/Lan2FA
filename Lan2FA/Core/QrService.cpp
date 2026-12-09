#include "QrService.h"
#include "quirc.h"
#include "qrcodegen.hpp"
#include <wincodec.h>
#include <wrl/client.h>
#include <algorithm>
#include <cmath>
#include <cstring>
#include <unordered_set>

namespace Lan2FA::Core
{
    namespace
    {
        struct QuircGuard
        {
            struct quirc* ptr = nullptr;
            int curW = 0;
            int curH = 0;

            QuircGuard() : ptr(quirc_new()) {}
            ~QuircGuard() { if (ptr) quirc_destroy(ptr); }

            bool EnsureSize(int w, int h)
            {
                if (!ptr || w <= 0 || h <= 0 || w > 16384 || h > 16384) return false;
                if (curW == w && curH == h) return true;
                if (quirc_resize(ptr, w, h) < 0) return false;
                curW = w;
                curH = h;
                return true;
            }
        };

        void AddUnique(std::vector<std::string>& dest, std::unordered_set<std::string>& seen, std::string payload)
        {
            if (payload.empty()) return;
            if (seen.insert(payload).second) dest.push_back(std::move(payload));
        }

        // Run quirc directly on a sub-rectangle of `gray` (zero intermediate tile copies!)
        void RunQuircRectPass(
            QuircGuard& qg,
            const uint8_t* gray, int srcStride,
            int x0, int y0, int w, int h,
            int border, bool invert,
            std::vector<std::string>& out,
            std::unordered_set<std::string>& seen)
        {
            if (!gray || w <= 0 || h <= 0) return;

            int pw = w + border * 2;
            int ph = h + border * 2;
            if (!qg.EnsureSize(pw, ph)) return;

            int bw = 0, bh = 0;
            uint8_t* dst = quirc_begin(qg.ptr, &bw, &bh);
            std::memset(dst, 0xFF, static_cast<size_t>(bw) * static_cast<size_t>(bh));

            for (int y = 0; y < h; ++y)
            {
                const uint8_t* srcRow = gray + static_cast<size_t>(y0 + y) * srcStride + x0;
                uint8_t* dstRow = dst + static_cast<size_t>(y + border) * bw + border;
                if (!invert)
                {
                    std::memcpy(dstRow, srcRow, static_cast<size_t>(w));
                }
                else
                {
                    for (int x = 0; x < w; ++x)
                        dstRow[x] = static_cast<uint8_t>(255u - srcRow[x]);
                }
            }

            quirc_end(qg.ptr);

            int count = quirc_count(qg.ptr);
            for (int i = 0; i < count; ++i)
            {
                struct quirc_code code{};
                struct quirc_data data{};
                quirc_extract(qg.ptr, i, &code);
                quirc_decode_error_t err = quirc_decode(&code, &data);
                if (err == QUIRC_ERROR_DATA_ECC)
                {
                    quirc_flip(&code);
                    err = quirc_decode(&code, &data);
                }
                if (err == QUIRC_SUCCESS && data.payload_len > 0)
                {
                    std::string payload(reinterpret_cast<const char*>(data.payload), static_cast<size_t>(data.payload_len));
                    AddUnique(out, seen, std::move(payload));
                }
                SecureZeroMemory(&data, sizeof(data));
                SecureZeroMemory(&code, sizeof(code));
            }
        }

        std::vector<uint8_t> DownscaleHalf(const uint8_t* gray, int w, int h, int& outW, int& outH)
        {
            outW = w / 2;
            outH = h / 2;
            std::vector<uint8_t> dst(static_cast<size_t>(outW) * outH);
            for (int y = 0; y < outH; ++y)
            {
                const uint8_t* r0 = gray + static_cast<size_t>(y * 2) * w;
                const uint8_t* r1 = gray + static_cast<size_t>(y * 2 + 1) * w;
                uint8_t* outRow = dst.data() + static_cast<size_t>(y) * outW;
                for (int x = 0; x < outW; ++x)
                {
                    int sum = r0[x * 2] + r0[x * 2 + 1] + r1[x * 2] + r1[x * 2 + 1];
                    outRow[x] = static_cast<uint8_t>(sum >> 2);
                }
            }
            return dst;
        }

        std::vector<uint8_t> Upscale2x(const uint8_t* gray, int w, int h, int& outW, int& outH)
        {
            outW = w * 2;
            outH = h * 2;
            std::vector<uint8_t> dst(static_cast<size_t>(outW) * outH);
            for (int y = 0; y < h; ++y)
            {
                const uint8_t* srcRow = gray + static_cast<size_t>(y) * w;
                uint8_t* dstRow0 = dst.data() + static_cast<size_t>(y * 2) * outW;
                uint8_t* dstRow1 = dst.data() + static_cast<size_t>(y * 2 + 1) * outW;
                for (int x = 0; x < w; ++x)
                {
                    uint8_t v = srcRow[x];
                    dstRow0[x * 2] = v;
                    dstRow0[x * 2 + 1] = v;
                    dstRow1[x * 2] = v;
                    dstRow1[x * 2 + 1] = v;
                }
            }
            return dst;
        }
    }

    std::vector<std::string> QrService::DecodeGrayscale(
        const uint8_t* gray, int width, int height, bool deepFullScreenScan)
    {
        std::vector<std::string> results;
        std::unordered_set<std::string> seen;
        if (!gray || width < 21 || height < 21) return results;

        // Reuse ONE quirc instance across all passes in this call
        QuircGuard qg;
        if (!qg.ptr) return results;

        int border = std::clamp(std::min(width, height) / 16, 12, 32);

        // Pass 1: Normal polarity with quiet-zone border
        RunQuircRectPass(qg, gray, width, 0, 0, width, height, border, false, results, seen);

        // Pass 2: Inverted polarity (dark-mode QR codes)
        if (results.empty() || deepFullScreenScan)
        {
            RunQuircRectPass(qg, gray, width, 0, 0, width, height, border, true, results, seen);
        }

        // Pass 3: Upscale tiny images (< 300px) if needed
        if (results.empty() && std::min(width, height) < 300)
        {
            int uw = 0, uh = 0;
            auto up = Upscale2x(gray, width, height, uw, uh);
            RunQuircRectPass(qg, up.data(), uw, 0, 0, uw, uh, 24, false, results, seen);
            if (results.empty())
                RunQuircRectPass(qg, up.data(), uw, 0, 0, uw, uh, 24, true, results, seen);
        }

        // Pass 4: Full-screen multi-scale & zero-copy overlapping tiles
        if ((deepFullScreenScan || results.empty()) && std::max(width, height) >= 900)
        {
            int dw = 0, dh = 0;
            auto half = DownscaleHalf(gray, width, height, dw, dh);
            if (dw >= 64 && dh >= 64)
            {
                RunQuircRectPass(qg, half.data(), dw, 0, 0, dw, dh, 16, false, results, seen);
                if (results.empty() || deepFullScreenScan)
                    RunQuircRectPass(qg, half.data(), dw, 0, 0, dw, dh, 16, true, results, seen);
            }

            if (deepFullScreenScan || results.empty())
            {
                int cols = width >= 2400 ? 3 : 2;
                int rows = height >= 1600 ? 3 : 2;
                int tileW = std::min((width * 60) / (cols * 50), width);
                int tileH = std::min((height * 60) / (rows * 50), height);

                for (int r = 0; r < rows; ++r)
                {
                    int y0 = (rows == 1) ? 0 : (r * (height - tileH)) / (rows - 1);
                    for (int c = 0; c < cols; ++c)
                    {
                        int x0 = (cols == 1) ? 0 : (c * (width - tileW)) / (cols - 1);
                        RunQuircRectPass(qg, gray, width, x0, y0, tileW, tileH, 16, false, results, seen);
                        if (deepFullScreenScan || results.empty())
                            RunQuircRectPass(qg, gray, width, x0, y0, tileW, tileH, 16, true, results, seen);
                    }
                }
            }
        }

        return results;
    }

    std::vector<std::string> QrService::DecodeBgra32(
        const uint8_t* bgra, int width, int height, int strideBytes, bool deepFullScreenScan)
    {
        constexpr int kMaxDecodeDim = 8192;
        constexpr uint64_t kMaxDecodePixels = 33554432ULL; // 32M pixels cap
        if (!bgra || width <= 0 || height <= 0 || width > kMaxDecodeDim || height > kMaxDecodeDim)
            return {};
        if (static_cast<uint64_t>(width) * static_cast<uint64_t>(height) > kMaxDecodePixels)
            return {};
        if (static_cast<int64_t>(strideBytes) < static_cast<int64_t>(width) * 4)
            return {};

        std::vector<uint8_t> gray(static_cast<size_t>(width) * height);
        for (int y = 0; y < height; ++y)
        {
            const uint8_t* src = bgra + static_cast<size_t>(y) * strideBytes;
            uint8_t* dst = gray.data() + static_cast<size_t>(y) * width;
            for (int x = 0; x < width; ++x)
            {
                uint32_t b = src[x * 4 + 0];
                uint32_t g = src[x * 4 + 1];
                uint32_t r = src[x * 4 + 2];
                dst[x] = static_cast<uint8_t>((77u * r + 150u * g + 29u * b) >> 8);
            }
        }
        return DecodeGrayscale(gray.data(), width, height, deepFullScreenScan);
    }

    BgraImage QrService::LoadImageFileToBgra32(const std::wstring& filePath)
    {
        BgraImage img;
        HRESULT hrInit = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        bool didInit = (hrInit == S_OK || hrInit == S_FALSE);

        {
            Microsoft::WRL::ComPtr<IWICImagingFactory> factory;
            HRESULT hr = CoCreateInstance(
                CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory));
            if (SUCCEEDED(hr))
            {
                Microsoft::WRL::ComPtr<IWICBitmapDecoder> decoder;
                hr = factory->CreateDecoderFromFilename(
                    filePath.c_str(), nullptr, GENERIC_READ, WICDecodeMetadataCacheOnLoad, &decoder);
                if (SUCCEEDED(hr))
                {
                    Microsoft::WRL::ComPtr<IWICBitmapFrameDecode> frame;
                    if (SUCCEEDED(decoder->GetFrame(0, &frame)))
                    {
                        UINT w = 0, h = 0;
                        // Guard against image decompression bombs: reject >16384px, downscale >4096px before pixel copy
                        if (SUCCEEDED(frame->GetSize(&w, &h)) && w > 0 && h > 0 && w <= 16384 && h <= 16384)
                        {
                            Microsoft::WRL::ComPtr<IWICBitmapSource> src = frame;
                            constexpr UINT kMaxTargetDim = 4096;
                            if (w > kMaxTargetDim || h > kMaxTargetDim)
                            {
                                double scale = static_cast<double>(kMaxTargetDim) / static_cast<double>(std::max(w, h));
                                UINT nw = std::max<UINT>(1, static_cast<UINT>(w * scale + 0.5));
                                UINT nh = std::max<UINT>(1, static_cast<UINT>(h * scale + 0.5));
                                Microsoft::WRL::ComPtr<IWICBitmapScaler> scaler;
                                if (SUCCEEDED(factory->CreateBitmapScaler(&scaler)) &&
                                    SUCCEEDED(scaler->Initialize(frame.Get(), nw, nh, WICBitmapInterpolationModeFant)))
                                {
                                    src = scaler;
                                    w = nw;
                                    h = nh;
                                }
                                else
                                {
                                    w = 0;
                                    h = 0;
                                }
                            }

                            if (w > 0 && h > 0 && static_cast<uint64_t>(w) * static_cast<uint64_t>(h) <= 16777216ULL)
                            {
                                Microsoft::WRL::ComPtr<IWICFormatConverter> converter;
                                if (SUCCEEDED(factory->CreateFormatConverter(&converter)) &&
                                    SUCCEEDED(converter->Initialize(
                                        src.Get(), GUID_WICPixelFormat32bppBGRA,
                                        WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom)))
                                {
                                    img.width = static_cast<int>(w);
                                    img.height = static_cast<int>(h);
                                    UINT stride = w * 4;
                                    img.pixels.resize(static_cast<size_t>(stride) * h);
                                    if (FAILED(converter->CopyPixels(nullptr, stride, static_cast<UINT>(img.pixels.size()), img.pixels.data())))
                                    {
                                        img = {};
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if (didInit) CoUninitialize();
        return img;
    }

    std::vector<std::string> QrService::DecodeImageFile(const std::wstring& filePath)
    {
        auto img = LoadImageFileToBgra32(filePath);
        if (img.pixels.empty()) return {};
        return DecodeBgra32(img.pixels.data(), img.width, img.height, img.width * 4, true);
    }

    std::vector<std::string> QrService::DecodeHBitmap(HBITMAP hbmp, bool deepFullScreenScan)
    {
        if (!hbmp) return {};
        BITMAP bm{};
        if (!GetObjectW(hbmp, sizeof(bm), &bm) || bm.bmWidth <= 0 || bm.bmHeight == 0 || bm.bmHeight == INT_MIN)
            return {};

        int w = bm.bmWidth;
        int h = (bm.bmHeight < 0) ? -bm.bmHeight : bm.bmHeight;
        if (w > 8192 || h > 8192 || static_cast<uint64_t>(w) * static_cast<uint64_t>(h) > 33554432ULL)
            return {};

        BITMAPINFO bi{};
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = w;
        bi.bmiHeader.biHeight = -h;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;

        std::vector<uint8_t> pixels(static_cast<size_t>(w) * h * 4);
        HDC hdc = GetDC(nullptr);
        int lines = GetDIBits(hdc, hbmp, 0, static_cast<UINT>(h), pixels.data(), &bi, DIB_RGB_COLORS);
        ReleaseDC(nullptr, hdc);
        if (lines == 0) return {};

        return DecodeBgra32(pixels.data(), w, h, w * 4, deepFullScreenScan);
    }

    QrMatrix QrService::GenerateQrMatrix(const std::string& text)
    {
        QrMatrix mat;
        if (text.empty()) return mat;
        try
        {
            auto qr = qrcodegen::QrCode::encodeText(text.c_str(), qrcodegen::QrCode::Ecc::MEDIUM);
            mat.size = qr.getSize();
            mat.modules.resize(static_cast<size_t>(mat.size) * mat.size);
            for (int y = 0; y < mat.size; ++y)
            {
                for (int x = 0; x < mat.size; ++x)
                {
                    mat.modules[static_cast<size_t>(y) * mat.size + x] = qr.getModule(x, y) ? 1u : 0u;
                }
            }
        }
        catch (...)
        {
            mat = {};
        }
        return mat;
    }

    BgraImage QrService::RenderQrToBgra32(const QrMatrix& matrix, int pixelSize, int quietZoneModules)
    {
        BgraImage img;
        if (matrix.size <= 0 || matrix.modules.size() < static_cast<size_t>(matrix.size) * matrix.size)
            return img;

        int totalModules = matrix.size + quietZoneModules * 2;
        int scale = std::max(1, pixelSize / totalModules);
        int finalSize = totalModules * scale;

        img.width = finalSize;
        img.height = finalSize;
        img.pixels.assign(static_cast<size_t>(finalSize) * finalSize * 4, 0xFFu);

        for (int my = 0; my < matrix.size; ++my)
        {
            for (int mx = 0; mx < matrix.size; ++mx)
            {
                if (!matrix.modules[static_cast<size_t>(my) * matrix.size + mx]) continue;
                int px0 = (mx + quietZoneModules) * scale;
                int py0 = (my + quietZoneModules) * scale;
                for (int dy = 0; dy < scale; ++dy)
                {
                    uint8_t* row = img.pixels.data() + static_cast<size_t>(py0 + dy) * finalSize * 4 + static_cast<size_t>(px0) * 4;
                    for (int dx = 0; dx < scale; ++dx)
                    {
                        row[dx * 4 + 0] = 0x18;
                        row[dx * 4 + 1] = 0x18;
                        row[dx * 4 + 2] = 0x18;
                        row[dx * 4 + 3] = 0xFF;
                    }
                }
            }
        }
        return img;
    }
}
