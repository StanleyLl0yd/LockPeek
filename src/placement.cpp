#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "placement.h"
#include "settings.h"
#include <cwchar>

namespace lockpeek {
namespace {
constexpr wchar_t kSettings[] = L"Software\\StanleyLl0yd\\LockPeek";
constexpr wchar_t kPlacement[] = L"WindowPlacementV1";

bool MonitorInfo(HMONITOR monitor, MONITORINFOEXW& info) {
    info = {};
    info.cbSize = sizeof(info);
    return monitor && GetMonitorInfoW(monitor, reinterpret_cast<MONITORINFO*>(&info)) != FALSE;
}

struct MonitorSearch {
    const wchar_t* name;
    HMONITOR found = nullptr;
};

BOOL CALLBACK FindMonitor(HMONITOR monitor, HDC, LPRECT, LPARAM data) {
    auto* search = reinterpret_cast<MonitorSearch*>(data);
    MONITORINFOEXW info{};
    if (MonitorInfo(monitor, info) && _wcsicmp(info.szDevice, search->name) == 0) {
        search->found = monitor;
        return FALSE;
    }
    return TRUE;
}

UINT CurrentDpi(HWND window) {
    using Fn = UINT(WINAPI*)(HWND);
    const auto user32 = GetModuleHandleW(L"user32.dll");
    const auto fn = user32 ? reinterpret_cast<Fn>(GetProcAddress(user32, "GetDpiForWindow")) : nullptr;
    const UINT dpi = fn ? fn(window) : 0;
    return ValidPlacementDpi(dpi) ? dpi : 96u;
}
} // namespace

std::optional<WindowPlacement> LoadWindowPlacement() {
    WindowPlacement result{};
    DWORD size = sizeof(result);
    if (RegGetValueW(HKEY_CURRENT_USER, kSettings, kPlacement, RRF_RT_REG_BINARY,
                    nullptr, &result, &size) != ERROR_SUCCESS ||
        size != sizeof(result) || !ValidPlacement(result)) return std::nullopt;
    return result;
}

std::optional<WindowPlacement> CaptureWindowPlacement(HWND window, UINT dpi) {
    if (!window || !IsWindowVisible(window) || IsIconic(window) || IsZoomed(window) ||
        !ValidPlacementDpi(dpi)) return std::nullopt;
    RECT rect{};
    MONITORINFOEXW monitor{};
    if (!GetWindowRect(window, &rect) ||
        !MonitorInfo(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), monitor)) return std::nullopt;
    const int64_t x = ScalePlacement(static_cast<int64_t>(rect.left) - monitor.rcWork.left, 96, dpi);
    const int64_t y = ScalePlacement(static_cast<int64_t>(rect.top) - monitor.rcWork.top, 96, dpi);
    const int64_t w = ScalePlacement(static_cast<int64_t>(rect.right) - rect.left, 96, dpi);
    const int64_t h = ScalePlacement(static_cast<int64_t>(rect.bottom) - rect.top, 96, dpi);
    if (x < -32768 || x > 32768 || y < -32768 || y > 32768 ||
        w < 100 || w > 32768 || h < 100 || h > 32768) return std::nullopt;
    WindowPlacement result{1, static_cast<int32_t>(x), static_cast<int32_t>(y),
                           static_cast<int32_t>(w), static_cast<int32_t>(h), {}};
    wcscpy_s(result.monitor, monitor.szDevice);
    return ValidPlacement(result) ? std::optional{result} : std::nullopt;
}

DWORD SaveWindowPlacement(const WindowPlacement& placement) {
    const DWORD token = RequireOrdinaryToken();
    if (token) return token;
    if (!ValidPlacement(placement)) return ERROR_INVALID_DATA;
    HKEY key = nullptr;
    LSTATUS status = RegCreateKeyExW(HKEY_CURRENT_USER, kSettings, 0, nullptr, 0,
                                    KEY_SET_VALUE, nullptr, &key, nullptr);
    if (status != ERROR_SUCCESS) return static_cast<DWORD>(status);
    status = RegSetValueExW(key, kPlacement, 0, REG_BINARY,
                            reinterpret_cast<const BYTE*>(&placement), sizeof(placement));
    RegCloseKey(key);
    return static_cast<DWORD>(status);
}

bool RestoreWindowPlacement(HWND window, const WindowPlacement& placement) {
    if (!window || !ValidPlacement(placement)) return false;
    MonitorSearch search{placement.monitor};
    EnumDisplayMonitors(nullptr, nullptr, FindMonitor, reinterpret_cast<LPARAM>(&search));
    const bool same = search.found != nullptr;
    const HMONITOR target = same ? search.found : MonitorFromPoint(POINT{0, 0}, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFOEXW monitor{};
    if (!MonitorInfo(target, monitor)) return false;
    // Moving first to a point on the desired monitor lets GetDpiForWindow
    // return its actual DPI. Avoid process-wide DPI assumptions.
    if (MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST) != target) {
        const auto initial = FitPlacement(placement, monitor.rcWork, CurrentDpi(window), false);
        if (!initial || !SetWindowPos(window, nullptr, initial->left, initial->top,
                initial->right - initial->left, initial->bottom - initial->top,
                SWP_NOZORDER | SWP_NOACTIVATE)) return false;
    }
    const auto rect = FitPlacement(placement, monitor.rcWork, CurrentDpi(window), same);
    return rect && SetWindowPos(window, nullptr, rect->left, rect->top,
                                rect->right - rect->left, rect->bottom - rect->top,
                                SWP_NOZORDER | SWP_NOACTIVATE);
}
} // namespace lockpeek
