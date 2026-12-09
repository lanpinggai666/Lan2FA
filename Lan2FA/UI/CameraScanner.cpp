#include "pch.h"
#include "UI/CameraScanner.h"
#include "UI/Dialogs.h"
#include "Core/OtpUriParser.h"
#include "Core/QrService.h"
#include <MemoryBuffer.h>
#include <robuffer.h>
#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Media;
using namespace Microsoft::UI::Xaml::Media::Imaging;
using namespace Microsoft::UI::Dispatching;
using namespace winrt::Windows::Devices::Enumeration;
using namespace winrt::Windows::Graphics::Imaging;
using namespace winrt::Windows::Media::Capture;
using namespace winrt::Windows::Media::Capture::Frames;
using namespace winrt::Windows::Media::MediaProperties;
using namespace ::Lan2FA::Core;

namespace Lan2FA::UI
{
    namespace
    {
        Style TryGetDialogStyle()
        {
            auto res = Application::Current().Resources();
            if (res.HasKey(box_value(L"DefaultContentDialogStyle")))
                return res.Lookup(box_value(L"DefaultContentDialogStyle")).try_as<Style>();
            return nullptr;
        }

        // Zero-allocation steady-state copy into caller-owned reusable buffer
        bool ExtractBgraPixelsInto(SoftwareBitmap const& bmp, std::vector<uint8_t>& outPixels, int& outW, int& outH)
        {
            SoftwareBitmap converted = bmp;
            if (bmp.BitmapPixelFormat() != BitmapPixelFormat::Bgra8 ||
                bmp.BitmapAlphaMode() == BitmapAlphaMode::Straight)
            {
                converted = SoftwareBitmap::Convert(bmp, BitmapPixelFormat::Bgra8, BitmapAlphaMode::Premultiplied);
            }

            outW = converted.PixelWidth();
            outH = converted.PixelHeight();
            if (outW <= 0 || outH <= 0) return false;

            auto buf = converted.LockBuffer(BitmapBufferAccessMode::Read);
            auto ref = buf.CreateReference();
            auto plane = buf.GetPlaneDescription(0);

            auto byteAccess = ref.try_as<::Windows::Foundation::IMemoryBufferByteAccess>();
            uint8_t* src = nullptr;
            uint32_t capacity = 0;
            if (!byteAccess || FAILED(byteAccess->GetBuffer(&src, &capacity)) || !src)
            {
                ref.Close();
                buf.Close();
                if (converted != bmp) converted.Close();
                return false;
            }

            const size_t needed = static_cast<size_t>(outW) * outH * 4;
            if (outPixels.size() != needed) outPixels.resize(needed);

            for (int y = 0; y < outH; ++y)
            {
                size_t srcOffset = static_cast<size_t>(plane.StartIndex) + static_cast<size_t>(y) * plane.Stride;
                if (srcOffset + static_cast<size_t>(outW) * 4 <= capacity)
                {
                    std::memcpy(
                        outPixels.data() + static_cast<size_t>(y) * outW * 4,
                        src + srcOffset,
                        static_cast<size_t>(outW) * 4);
                }
            }

            ref.Close();
            buf.Close();
            if (converted != bmp) converted.Close();
            return true;
        }
    }

    winrt::Windows::Foundation::IAsyncOperation<bool> ShowCameraScanDialogAsync(
        XamlRoot xamlRoot,
        DispatcherQueue dispatcher,
        CameraScanOutcome& outOutcome)
    {
        outOutcome = {};

        ContentDialog dialog;
        dialog.XamlRoot(xamlRoot);
        if (auto st = TryGetDialogStyle()) dialog.Style(st);
        if (xamlRoot)
        {
            if (auto fe = xamlRoot.Content().try_as<FrameworkElement>())
                dialog.RequestedTheme(fe.ActualTheme());
        }
        dialog.Title(box_value(L"扫码导入"));
        dialog.CloseButtonText(L"取消");
        dialog.DefaultButton(ContentDialogButton::Close);

        StackPanel root;
        root.Spacing(10);
        root.MinWidth(460);

        Grid topBar;
        topBar.ColumnSpacing(8);
        ColumnDefinition tc0, tc1;
        tc0.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        tc1.Width(GridLengthHelper::Auto());
        topBar.ColumnDefinitions().Append(tc0);
        topBar.ColumnDefinitions().Append(tc1);

        ComboBox cameraCombo;
        cameraCombo.HorizontalAlignment(HorizontalAlignment::Stretch);
        cameraCombo.PlaceholderText(L"检测摄像头...");
        cameraCombo.IsEnabled(false);
        Grid::SetColumn(cameraCombo, 0);
        topBar.Children().Append(cameraCombo);

        Button snipFallbackBtn;
        snipFallbackBtn.Content(box_value(L"截屏导入"));
        Grid::SetColumn(snipFallbackBtn, 1);
        topBar.Children().Append(snipFallbackBtn);
        root.Children().Append(topBar);

        Border viewfinderHost;
        viewfinderHost.Height(290);
        viewfinderHost.CornerRadius({ 10, 10, 10, 10 });
        viewfinderHost.Background(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(255, 18, 20, 24)));
        viewfinderHost.BorderThickness({ 1, 1, 1, 1 });
        viewfinderHost.BorderBrush(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(80, 255, 255, 255)));

        Grid vfGrid;
        Image previewImg;
        previewImg.Stretch(Stretch::UniformToFill);
        vfGrid.Children().Append(previewImg);

        Border targetBox;
        targetBox.Width(190);
        targetBox.Height(190);
        targetBox.CornerRadius({ 12, 12, 12, 12 });
        targetBox.BorderThickness({ 2, 2, 2, 2 });
        targetBox.BorderBrush(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(220, 96, 205, 255)));
        targetBox.HorizontalAlignment(HorizontalAlignment::Center);
        targetBox.VerticalAlignment(VerticalAlignment::Center);
        targetBox.Visibility(Visibility::Collapsed);
        vfGrid.Children().Append(targetBox);

        StackPanel overlayPanel;
        overlayPanel.Spacing(10);
        overlayPanel.HorizontalAlignment(HorizontalAlignment::Center);
        overlayPanel.VerticalAlignment(VerticalAlignment::Center);
        overlayPanel.Padding({ 20, 20, 20, 20 });

        ProgressRing loadingRing;
        loadingRing.IsActive(true);
        loadingRing.Width(32);
        loadingRing.Height(32);
        overlayPanel.Children().Append(loadingRing);

        TextBlock overlayMsg;
        overlayMsg.Text(L"启动中...");
        overlayMsg.Foreground(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(235, 240, 240, 245)));
        overlayMsg.TextAlignment(TextAlignment::Center);
        overlayPanel.Children().Append(overlayMsg);

        StackPanel fallbackButtons;
        fallbackButtons.Orientation(Orientation::Horizontal);
        fallbackButtons.Spacing(8);
        fallbackButtons.HorizontalAlignment(HorizontalAlignment::Center);
        fallbackButtons.Visibility(Visibility::Collapsed);

        Button emptySnipBtn;
        emptySnipBtn.Content(box_value(L"截屏导入"));
        if (auto accSt = Application::Current().Resources().TryLookup(box_value(L"AccentButtonStyle")).try_as<Style>())
            emptySnipBtn.Style(accSt);
        Button emptyFileBtn;
        emptyFileBtn.Content(box_value(L"选择图片"));
        fallbackButtons.Children().Append(emptySnipBtn);
        fallbackButtons.Children().Append(emptyFileBtn);
        overlayPanel.Children().Append(fallbackButtons);

        vfGrid.Children().Append(overlayPanel);
        viewfinderHost.Child(vfGrid);
        root.Children().Append(viewfinderHost);

        dialog.Content(root);

        struct SharedScannerState
        {
            MediaCapture capture{ nullptr };
            MediaFrameReader reader{ nullptr };
            event_token frameToken{};
            WriteableBitmap wb{ nullptr };
            int wbW = 0, wbH = 0;

            // Pre-allocated double buffers: ZERO per-frame heap allocations at steady state!
            std::mutex bufMutex;
            std::vector<uint8_t> decodeBuf;
            std::vector<uint8_t> previewBuf;
            int previewW = 0, previewH = 0;

            std::atomic<bool> closed{ false };
            std::atomic<bool> found{ false };
            std::atomic<bool> uiUpdating{ false };
            std::chrono::steady_clock::time_point lastPreview{};
            std::chrono::steady_clock::time_point lastDecode{};
            std::mutex resultMutex;
            std::vector<OtpAccount> detectedAccounts;
            std::vector<hstring> deviceIds;
        };

        auto state = std::make_shared<SharedScannerState>();

        auto stopCameraAsync = [state]() -> winrt::Windows::Foundation::IAsyncAction {
            try
            {
                if (state->reader)
                {
                    state->reader.FrameArrived(state->frameToken);
                    co_await state->reader.StopAsync();
                    state->reader.Close();
                    state->reader = nullptr;
                }
                if (state->capture)
                {
                    state->capture.Close();
                    state->capture = nullptr;
                }
            }
            catch (...) {}
            std::lock_guard<std::mutex> lock(state->bufMutex);
            state->decodeBuf.clear(); state->decodeBuf.shrink_to_fit();
            state->previewBuf.clear(); state->previewBuf.shrink_to_fit();
        };

        auto startCameraAsync = [state, dispatcher, previewImg, targetBox, overlayPanel, loadingRing, overlayMsg, fallbackButtons, dialog, stopCameraAsync](hstring deviceId) -> winrt::Windows::Foundation::IAsyncAction {
            co_await stopCameraAsync();
            if (state->closed.load()) co_return;

            loadingRing.IsActive(true);
            loadingRing.Visibility(Visibility::Visible);
            fallbackButtons.Visibility(Visibility::Collapsed);
            overlayMsg.Text(L"连接中...");
            overlayPanel.Visibility(Visibility::Visible);
            targetBox.Visibility(Visibility::Collapsed);

            try
            {
                MediaCapture cap;
                MediaCaptureInitializationSettings settings;
                settings.VideoDeviceId(deviceId);
                settings.StreamingCaptureMode(StreamingCaptureMode::Video);
                settings.MemoryPreference(MediaCaptureMemoryPreference::Cpu);
                settings.SharingMode(MediaCaptureSharingMode::SharedReadOnly);

                co_await cap.InitializeAsync(settings);
                if (state->closed.load()) { cap.Close(); co_return; }

                MediaFrameSource colorSource{ nullptr };
                for (auto const& pair : cap.FrameSources())
                {
                    auto src = pair.Value();
                    if (src.Info().SourceKind() == MediaFrameSourceKind::Color) { colorSource = src; break; }
                }

                if (!colorSource)
                {
                    cap.Close();
                    loadingRing.IsActive(false);
                    loadingRing.Visibility(Visibility::Collapsed);
                    overlayMsg.Text(L"不支持的摄像头格式");
                    fallbackButtons.Visibility(Visibility::Visible);
                    co_return;
                }

                auto reader = co_await cap.CreateFrameReaderAsync(colorSource, MediaEncodingSubtypes::Bgra8());
                state->capture = cap;
                state->reader = reader;

                state->frameToken = reader.FrameArrived([state, dispatcher, previewImg, targetBox, dialog](MediaFrameReader const& sender, MediaFrameArrivedEventArgs const&) {
                    if (state->closed.load() || state->found.load()) return;

                    auto now = std::chrono::steady_clock::now();
                    bool wantPreview = !state->uiUpdating.load() && (now - state->lastPreview >= std::chrono::milliseconds(50)); // ~20fps preview
                    bool wantDecode = (now - state->lastDecode >= std::chrono::milliseconds(200)); // ~5Hz QR decode
                    if (!wantPreview && !wantDecode) return;

                    auto frame = sender.TryAcquireLatestFrame();
                    if (!frame) return;
                    auto vmf = frame.VideoMediaFrame();
                    if (!vmf) { frame.Close(); return; }
                    auto sb = vmf.SoftwareBitmap();
                    if (!sb) { frame.Close(); return; }

                    int w = 0, h = 0;
                    bool copied = false;
                    {
                        std::lock_guard<std::mutex> lock(state->bufMutex);
                        copied = ExtractBgraPixelsInto(sb, state->decodeBuf, w, h);
                        if (copied && wantPreview && !state->uiUpdating.exchange(true))
                        {
                            state->lastPreview = now;
                            state->previewBuf = state->decodeBuf;
                            state->previewW = w;
                            state->previewH = h;
                            dispatcher.TryEnqueue([state, previewImg]() {
                                if (!state->closed.load())
                                {
                                    std::lock_guard<std::mutex> lk(state->bufMutex);
                                    if (!state->previewBuf.empty() && state->previewW > 0 && state->previewH > 0)
                                    {
                                        if (!state->wb || state->wbW != state->previewW || state->wbH != state->previewH)
                                        {
                                            state->wb = WriteableBitmap(state->previewW, state->previewH);
                                            state->wbW = state->previewW;
                                            state->wbH = state->previewH;
                                            previewImg.Source(state->wb);
                                        }
                                        auto buf = state->wb.PixelBuffer();
                                        auto ba = buf.try_as<::Windows::Storage::Streams::IBufferByteAccess>();
                                        uint8_t* dst = nullptr;
                                        if (ba && SUCCEEDED(ba->Buffer(&dst)) && dst)
                                        {
                                            std::memcpy(dst, state->previewBuf.data(), std::min<size_t>(state->previewBuf.size(), buf.Capacity()));
                                            state->wb.Invalidate();
                                        }
                                    }
                                }
                                state->uiUpdating.store(false);
                            });
                        }
                    }
                    frame.Close();

                    if (!copied || !wantDecode) return;
                    state->lastDecode = now;

                    std::vector<std::string> payloads;
                    {
                        std::lock_guard<std::mutex> lock(state->bufMutex);
                        if (!state->decodeBuf.empty())
                            payloads = QrService::DecodeBgra32(state->decodeBuf.data(), w, h, w * 4, false);
                    }

                    std::vector<OtpAccount> foundAccs;
                    for (const auto& payload : payloads)
                    {
                        auto parsed = OtpUriParser::ParseAnyText(payload);
                        for (auto& a : parsed) foundAccs.push_back(std::move(a));
                    }

                    if (!foundAccs.empty() && !state->found.exchange(true))
                    {
                        {
                            std::lock_guard<std::mutex> lock(state->resultMutex);
                            state->detectedAccounts = std::move(foundAccs);
                        }
                        dispatcher.TryEnqueue([state, targetBox, dialog]() {
                            if (!state->closed.load())
                            {
                                targetBox.BorderBrush(SolidColorBrush(winrt::Windows::UI::ColorHelper::FromArgb(255, 16, 185, 129)));
                                dialog.Hide();
                            }
                        });
                    }
                });

                auto status = co_await reader.StartAsync();
                if (status == MediaFrameReaderStartStatus::Success && !state->closed.load())
                {
                    loadingRing.IsActive(false);
                    overlayPanel.Visibility(Visibility::Collapsed);
                    targetBox.Visibility(Visibility::Visible);
                }
                else if (!state->closed.load())
                {
                    loadingRing.IsActive(false);
                    loadingRing.Visibility(Visibility::Collapsed);
                    overlayMsg.Text(L"摄像头被占用");
                    fallbackButtons.Visibility(Visibility::Visible);
                }
            }
            catch (hresult_error const&)
            {
                if (!state->closed.load())
                {
                    loadingRing.IsActive(false);
                    loadingRing.Visibility(Visibility::Collapsed);
                    overlayMsg.Text(L"无摄像头权限");
                    fallbackButtons.Visibility(Visibility::Visible);
                }
            }
        };

        snipFallbackBtn.Click([&](auto&&, auto&&) { outOutcome.fallbackToSnip = true; dialog.Hide(); });
        emptySnipBtn.Click([&](auto&&, auto&&) { outOutcome.fallbackToSnip = true; dialog.Hide(); });
        emptyFileBtn.Click([&](auto&&, auto&&) { outOutcome.fallbackToFile = true; dialog.Hide(); });

        cameraCombo.SelectionChanged([state, startCameraAsync](winrt::Windows::Foundation::IInspectable const& sender, SelectionChangedEventArgs const&) {
            if (state->closed.load()) return;
            int idx = sender.as<ComboBox>().SelectedIndex();
            if (idx >= 0 && static_cast<size_t>(idx) < state->deviceIds.size())
                startCameraAsync(state->deviceIds[static_cast<size_t>(idx)]);
        });

        dialog.Opened([state, cameraCombo, loadingRing, overlayMsg, fallbackButtons](ContentDialog const&, ContentDialogOpenedEventArgs const&) -> fire_and_forget {
            try
            {
                auto devices = co_await DeviceInformation::FindAllAsync(DeviceClass::VideoCapture);
                if (state->closed.load()) co_return;

                if (devices.Size() == 0)
                {
                    cameraCombo.PlaceholderText(L"无可用摄像头");
                    loadingRing.IsActive(false);
                    loadingRing.Visibility(Visibility::Collapsed);
                    overlayMsg.Text(L"未检测到摄像头");
                    fallbackButtons.Visibility(Visibility::Visible);
                    co_return;
                }

                for (auto const& dev : devices)
                {
                    state->deviceIds.push_back(dev.Id());
                    cameraCombo.Items().Append(box_value(dev.Name()));
                }
                cameraCombo.IsEnabled(true);
                cameraCombo.SelectedIndex(0);
            }
            catch (...)
            {
                if (!state->closed.load())
                {
                    loadingRing.IsActive(false);
                    loadingRing.Visibility(Visibility::Collapsed);
                    overlayMsg.Text(L"摄像头初始化失败");
                    fallbackButtons.Visibility(Visibility::Visible);
                }
            }
        });

        RegisterActiveContentDialog(dialog);
        co_await dialog.ShowAsync();
        UnregisterActiveContentDialog(dialog);
        state->closed.store(true);
        co_await stopCameraAsync();

        if (state->found.load())
        {
            std::lock_guard<std::mutex> lock(state->resultMutex);
            outOutcome.accounts = std::move(state->detectedAccounts);
            outOutcome.foundAccounts = !outOutcome.accounts.empty();
        }

        co_return outOutcome.foundAccounts;
    }
}
