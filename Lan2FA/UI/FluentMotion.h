#pragma once
#include <chrono>
#include <winrt/Windows.Foundation.Numerics.h>
#include <winrt/Windows.UI.ViewManagement.h>
#include <winrt/Microsoft.UI.Composition.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Hosting.h>

namespace Lan2FA::UI::FluentMotion
{
    inline bool IsEnabled()
    {
        try
        {
            static winrt::Windows::UI::ViewManagement::UISettings s_settings;
            return s_settings.AnimationsEnabled();
        }
        catch (...)
        {
            return true;
        }
    }

    inline winrt::Microsoft::UI::Composition::CubicBezierEasingFunction MakeDecelerateEase(
        winrt::Microsoft::UI::Composition::Compositor const& compositor)
    {
        // Official Windows 11 Fluent Decelerate curve (fast start, smooth settle)
        return compositor.CreateCubicBezierEasingFunction(
            winrt::Windows::Foundation::Numerics::float2{ 0.1f, 0.9f },
            winrt::Windows::Foundation::Numerics::float2{ 0.2f, 1.0f });
    }

    // Stops active Composition animations and resets transform/opacity cleanly.
    inline void ResetVisual(winrt::Microsoft::UI::Xaml::UIElement const& element)
    {
        if (!element) return;
        try
        {
            using winrt::Microsoft::UI::Xaml::Hosting::ElementCompositionPreview;
            using winrt::Windows::Foundation::Numerics::float3;

            auto visual = ElementCompositionPreview::GetElementVisual(element);
            visual.StopAnimation(L"Opacity");
            visual.StopAnimation(L"Translation");
            visual.StopAnimation(L"Scale");
            visual.Opacity(1.0f);
            visual.Scale(float3{ 1.0f, 1.0f, 1.0f });
            ElementCompositionPreview::SetIsTranslationEnabled(element, true);
            visual.Properties().InsertVector3(L"Translation", float3{ 0.0f, 0.0f, 0.0f });
        }
        catch (...) {}
    }

    // Windows 11 Fluent Page / View Entrance: GPU Opacity + Translation.Y glide.
    inline void AnimatePageEntrance(
        winrt::Microsoft::UI::Xaml::UIElement const& element,
        float fromOffsetY = 20.0f,
        int durationMs = 230,
        float fromOpacity = 0.0f)
    {
        if (!element) return;
        if (!IsEnabled())
        {
            ResetVisual(element);
            return;
        }

        try
        {
            using winrt::Microsoft::UI::Xaml::Hosting::ElementCompositionPreview;
            using winrt::Windows::Foundation::Numerics::float3;

            ElementCompositionPreview::SetIsTranslationEnabled(element, true);
            auto visual = ElementCompositionPreview::GetElementVisual(element);
            auto compositor = visual.Compositor();
            auto ease = MakeDecelerateEase(compositor);

            // Fade in slightly faster than slide so text reaches crisp readability quickly
            auto fade = compositor.CreateScalarKeyFrameAnimation();
            fade.InsertKeyFrame(0.0f, fromOpacity);
            fade.InsertKeyFrame(1.0f, 1.0f, ease);
            fade.Duration(std::chrono::milliseconds(static_cast<int>(durationMs * 0.78)));
            visual.StartAnimation(L"Opacity", fade);

            auto slide = compositor.CreateVector3KeyFrameAnimation();
            slide.InsertKeyFrame(0.0f, float3{ 0.0f, fromOffsetY, 0.0f });
            slide.InsertKeyFrame(1.0f, float3{ 0.0f, 0.0f, 0.0f }, ease);
            slide.Duration(std::chrono::milliseconds(durationMs));
            visual.StartAnimation(L"Translation", slide);
        }
        catch (...) {}
    }

    // Smooth Opacity-only cross-fade (e.g., theme switch or privacy mask toggle).
    inline void AnimateOpacity(
        winrt::Microsoft::UI::Xaml::UIElement const& element,
        float fromOpacity,
        float toOpacity = 1.0f,
        int durationMs = 160)
    {
        if (!element) return;
        if (!IsEnabled())
        {
            try
            {
                auto visual = winrt::Microsoft::UI::Xaml::Hosting::ElementCompositionPreview::GetElementVisual(element);
                visual.StopAnimation(L"Opacity");
                visual.Opacity(toOpacity);
            }
            catch (...) {}
            return;
        }

        try
        {
            auto visual = winrt::Microsoft::UI::Xaml::Hosting::ElementCompositionPreview::GetElementVisual(element);
            auto compositor = visual.Compositor();
            auto ease = MakeDecelerateEase(compositor);

            auto fade = compositor.CreateScalarKeyFrameAnimation();
            fade.InsertKeyFrame(0.0f, fromOpacity);
            fade.InsertKeyFrame(1.0f, toOpacity, ease);
            fade.Duration(std::chrono::milliseconds(durationMs));
            visual.StartAnimation(L"Opacity", fade);
        }
        catch (...) {}
    }

    // Fluent Scale + Fade + Rise pop-in for Lock Card & Drag Overlay card.
    inline void AnimatePopIn(
        winrt::Microsoft::UI::Xaml::FrameworkElement const& element,
        float fromScale = 0.95f,
        float fromOffsetY = 12.0f,
        int durationMs = 240,
        float fallbackHalfW = 172.0f,
        float fallbackHalfH = 140.0f)
    {
        if (!element) return;
        if (!IsEnabled())
        {
            ResetVisual(element);
            return;
        }

        try
        {
            using winrt::Microsoft::UI::Xaml::Hosting::ElementCompositionPreview;
            using winrt::Windows::Foundation::Numerics::float3;

            ElementCompositionPreview::SetIsTranslationEnabled(element, true);
            auto visual = ElementCompositionPreview::GetElementVisual(element);
            auto compositor = visual.Compositor();
            auto ease = MakeDecelerateEase(compositor);

            float w = static_cast<float>(element.ActualWidth());
            float h = static_cast<float>(element.ActualHeight());
            float cx = (w > 1.0f) ? (w * 0.5f) : fallbackHalfW;
            float cy = (h > 1.0f) ? (h * 0.5f) : fallbackHalfH;
            visual.CenterPoint(float3{ cx, cy, 0.0f });

            auto fade = compositor.CreateScalarKeyFrameAnimation();
            fade.InsertKeyFrame(0.0f, 0.0f);
            fade.InsertKeyFrame(1.0f, 1.0f, ease);
            fade.Duration(std::chrono::milliseconds(static_cast<int>(durationMs * 0.75)));
            visual.StartAnimation(L"Opacity", fade);

            auto scale = compositor.CreateVector3KeyFrameAnimation();
            scale.InsertKeyFrame(0.0f, float3{ fromScale, fromScale, 1.0f });
            scale.InsertKeyFrame(1.0f, float3{ 1.0f, 1.0f, 1.0f }, ease);
            scale.Duration(std::chrono::milliseconds(durationMs));
            visual.StartAnimation(L"Scale", scale);

            auto slide = compositor.CreateVector3KeyFrameAnimation();
            slide.InsertKeyFrame(0.0f, float3{ 0.0f, fromOffsetY, 0.0f });
            slide.InsertKeyFrame(1.0f, float3{ 0.0f, 0.0f, 0.0f }, ease);
            slide.Duration(std::chrono::milliseconds(durationMs));
            visual.StartAnimation(L"Translation", slide);
        }
        catch (...) {}
    }

    // Subtle GPU hover lift for interactive Fluent cards (Translation.Y -> -2px on enter, 0 on exit).
    inline void AnimateHoverLift(
        winrt::Microsoft::UI::Xaml::UIElement const& element,
        bool hovered)
    {
        if (!element) return;
        try
        {
            using winrt::Microsoft::UI::Xaml::Hosting::ElementCompositionPreview;
            using winrt::Windows::Foundation::Numerics::float3;

            ElementCompositionPreview::SetIsTranslationEnabled(element, true);
            auto visual = ElementCompositionPreview::GetElementVisual(element);
            float targetY = hovered ? -2.0f : 0.0f;

            if (!IsEnabled())
            {
                visual.StopAnimation(L"Translation");
                visual.Properties().InsertVector3(L"Translation", float3{ 0.0f, targetY, 0.0f });
                return;
            }

            auto compositor = visual.Compositor();
            auto ease = MakeDecelerateEase(compositor);

            auto lift = compositor.CreateVector3KeyFrameAnimation();
            lift.InsertKeyFrame(1.0f, float3{ 0.0f, targetY, 0.0f }, ease);
            lift.Duration(std::chrono::milliseconds(hovered ? 140 : 170));
            visual.StartAnimation(L"Translation", lift);
        }
        catch (...) {}
    }
}
