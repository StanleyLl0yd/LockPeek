#pragma once
#include <windows.h>
#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>

namespace lockpeek {
struct WindowPlacement {
    uint32_t version = 1;
    int32_t x = 0, y = 0, width = 900, height = 560;
    wchar_t monitor[CCHDEVICENAME]{};
};
static_assert(sizeof(WindowPlacement) == 84);

constexpr bool ValidPlacement(const WindowPlacement& p) noexcept {
    if (p.version != 1 || p.x < -32768 || p.x > 32768 || p.y < -32768 ||
        p.y > 32768 || p.width < 100 || p.width > 32768 ||
        p.height < 100 || p.height > 32768 || !p.monitor[0]) return false;
    for (wchar_t c : p.monitor) if (!c) return true;
    return false;
}
constexpr bool ValidPlacementDpi(UINT dpi) noexcept { return dpi >= 48 && dpi <= 768; }
constexpr int64_t ScalePlacement(int64_t value, UINT numerator, UINT denominator) noexcept {
    const int64_t scaled = value * numerator;
    return (scaled + (scaled < 0 ? -1 : 1) * static_cast<int64_t>(denominator / 2)) / denominator;
}

// All intermediate calculations use 64-bit coordinates. The final rectangle
// stays wholly within the monitor work area, including negative origins.
constexpr std::optional<RECT> FitPlacement(const WindowPlacement& p, RECT work,
                                             UINT dpi, bool sameMonitor) noexcept {
    if (!ValidPlacement(p) || !ValidPlacementDpi(dpi)) return std::nullopt;
    const int64_t w = static_cast<int64_t>(work.right) - work.left;
    const int64_t h = static_cast<int64_t>(work.bottom) - work.top;
    if (w <= 0 || h <= 0 || w > 1000000 || h > 1000000) return std::nullopt;
    const int64_t width = std::min(w, std::max(ScalePlacement(740, dpi, 96), ScalePlacement(p.width, dpi, 96)));
    const int64_t height = std::min(h, std::max(ScalePlacement(480, dpi, 96), ScalePlacement(p.height, dpi, 96)));
    const int64_t x = sameMonitor ? std::clamp(ScalePlacement(p.x, dpi, 96), int64_t{0}, w - width) : (w - width) / 2;
    const int64_t y = sameMonitor ? std::clamp(ScalePlacement(p.y, dpi, 96), int64_t{0}, h - height) : (h - height) / 2;
    return RECT{static_cast<LONG>(work.left + x), static_cast<LONG>(work.top + y),
                static_cast<LONG>(work.left + x + width), static_cast<LONG>(work.top + y + height)};
}
std::optional<WindowPlacement> LoadWindowPlacement();
std::optional<WindowPlacement> CaptureWindowPlacement(HWND window, UINT dpi);
DWORD SaveWindowPlacement(const WindowPlacement& placement);
bool RestoreWindowPlacement(HWND window, const WindowPlacement& placement);
}
