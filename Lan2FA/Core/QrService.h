#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace Lan2FA::Core
{
    struct QrMatrix
    {
        int size = 0;
        std::vector<uint8_t> modules; // 1 = dark, 0 = light, row-major size*size
    };

    struct BgraImage
    {
        int width = 0;
        int height = 0;
        std::vector<uint8_t> pixels; // BGRA32, top-down, stride = width * 4
    };

    class QrService
    {
    public:
        // Decode ALL QR codes found in a grayscale image (row-major, w * h bytes)
        static std::vector<std::string> DecodeGrayscale(
            const uint8_t* gray, int width, int height, bool deepFullScreenScan = false);

        // Decode ALL QR codes found in a BGRA32 buffer (top-down, strideBytes >= width * 4)
        static std::vector<std::string> DecodeBgra32(
            const uint8_t* bgra, int width, int height, int strideBytes, bool deepFullScreenScan = false);

        // Decode ALL QR codes from an image file (PNG, JPG, BMP, GIF, WebP, TIFF) via WIC
        static std::vector<std::string> DecodeImageFile(const std::wstring& filePath);

        // Decode ALL QR codes from an HBITMAP
        static std::vector<std::string> DecodeHBitmap(HBITMAP hbmp, bool deepFullScreenScan = false);

        // Load any WIC-supported image file into BGRA32
        static BgraImage LoadImageFileToBgra32(const std::wstring& filePath);

        // Generate a QR code matrix from UTF-8 text
        static QrMatrix GenerateQrMatrix(const std::string& text);

        // Render a QR code matrix into a crisp BGRA32 bitmap with quiet zone
        static BgraImage RenderQrToBgra32(const QrMatrix& matrix, int pixelSize = 320, int quietZoneModules = 4);
    };
}
