#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "app.h"
#include "scanner.h"
#include "version.h"
#include "shell_integration.h"
#include "settings.h"
#include "placement.h"
#include "wait_observation.h"
#include "diagnostics.h"
#include "batch_ui.h"
#include "completion_slot.h"
#include <cstdio>
#include <commctrl.h>
#include <commdlg.h>
#include <cderr.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <iterator>
#include <map>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

namespace lockpeek {
namespace {
constexpr UINT kResultMessage = WM_APP + 7;
constexpr UINT kTrayMessage = WM_APP + 8;
constexpr UINT kTrayIconId = 1;
constexpr UINT kTrayOpen = 201, kTrayChoose = 202, kTrayRegister = 203,
               kTrayUnregister = 204, kTrayExit = 205, kTraySettings = 206, kTrayAbout = 207, kTrayFolder = 208;
constexpr wchar_t kTrayMutex[] = L"Local\\StanleyLl0yd.LockPeek.Tray.1";
constexpr UINT_PTR kWaitTimer = 1;
constexpr UINT_PTR kCopyFeedbackTimer = 2;
constexpr UINT_PTR kCompletionTimer = 3;
constexpr UINT kProcessDetails = 401, kProcessCopyPath = 402, kProcessReveal = 403, kD3Review = 404, kD3Force = 405, kD4Review = 406, kD4Close = 407;
constexpr int kChoose = 101;
constexpr int kRetry = 102;
constexpr int kWait = 103;
constexpr int kCopy = 104;
constexpr int kElevate = 105;
constexpr int kStatusSummary = 106;
constexpr int kStatusDetails = 107;
constexpr int kProcessList = 108;
constexpr int kFileField = 109;
constexpr int kModeLabel = 110;
constexpr int kSettingsButton = 111;
constexpr int kDeleteProbeButton = 112;
constexpr int kFolderPick = 113;
constexpr UINT_PTR kUiSubclass = 1;
constexpr DWORD kDwmImmersiveDarkMode = 20;
constexpr int kAppIcon = 201;

class App {
    HINSTANCE instance_;
    HWND window_ = nullptr;
    HWND file_ = nullptr, list_ = nullptr, status_ = nullptr, hint_ = nullptr;
    HWND title_ = nullptr, fileLabel_ = nullptr, section_ = nullptr;
    HWND statusDetails_ = nullptr, mode_ = nullptr, metrics_ = nullptr;
    RECT statusArea_{}, fileArea_{}, listArea_{};
    HWND hoveredButton_ = nullptr;
    HIMAGELIST rowHeightImages_ = nullptr;
    enum class Tone { Neutral, Active, Caution, Error };
    Tone tone_ = Tone::Neutral;
    enum class StatusKind { Empty, Scan, Scanning, Probe, Probing, WaitReplaced, WaitObserved, WaitStopped, WaitFailed, ElevationFailed, ElevationDeclined, ElevationRequested, ReviewingClose, ReviewingHandles, ReviewingHandleClose, D4RescanSame, D4RescanChanged, D4RescanUnknown };
    StatusKind statusKind_ = StatusKind::Empty;
    WaitObservation statusObservation_ = WaitObservation::None;
    DWORD statusError_ = 0;
    bool highContrast_ = false, dark_ = false;
    TokenMode tokenMode_ = TokenMode::Unknown;
    bool resident_ = false, trayAdded_ = false, trayVersion4_ = false;
    UINT taskbarCreated_ = 0;
    HANDLE trayMutex_ = nullptr;
    DWORD integrationError_ = ERROR_SUCCESS;
    HBRUSH backgroundBrush_ = nullptr, surfaceBrush_ = nullptr;
    COLORREF background_ = RGB(245, 247, 250), surface_ = RGB(255, 255, 255);
    COLORREF ink_ = RGB(25, 39, 55), muted_ = RGB(77, 91, 109);
    COLORREF accent_ = RGB(28, 91, 161), border_ = RGB(216, 224, 233);
    COLORREF headerFill_ = RGB(246, 248, 251), alternate_ = RGB(247, 249, 252);
    COLORREF hoverFill_ = RGB(235, 240, 246), pressedFill_ = RGB(224, 232, 241);
    COLORREF disabledInk_ = RGB(112, 124, 137), accentInk_ = RGB(255, 255, 255);
    COLORREF accentHover_ = RGB(24, 78, 142), accentPressed_ = RGB(20, 67, 123);
    HWND choose_ = nullptr, retry_ = nullptr, wait_ = nullptr, copy_ = nullptr, elevate_ = nullptr, settings_ = nullptr;
    HWND deleteProbeButton_ = nullptr, folderPick_ = nullptr;
    Preferences preferences_{};
    std::optional<WindowPlacement> normalPlacement_;
    bool placementDirty_ = false, restoringPlacement_ = false;
    bool settingsOpen_ = false;
    HFONT font_ = nullptr, headingFont_ = nullptr, emphasisFont_ = nullptr;
    std::wstring selected_;
    ScanResult result_{};
    std::wstring d4PostActionPath_;
    std::optional<TargetIdentity> d4PostActionIdentity_;
    std::thread thread_;
    // Cross-thread results stay in process-owned memory; no pointer travels in
    // a WM_APP message that another process could forge.
    std::mutex resultMutex_;
    CompletionSlot<ScanResult> pendingResult_;
    struct PendingDeleteProbe {
        TargetIdentity expected{};
        DeleteProbeResult observation{};
    };
    CompletionSlot<PendingDeleteProbe> pendingDeleteProbe_;
    DeleteProbeResult deleteProbe_{};
    bool probeBusy_ = false;
    enum class D3ReviewPurpose { Diagnostic, HandleDiagnostic, ForcePreflight, ConfirmedPreflight, D4Preflight, D4Confirmed };
    struct PendingD3Review {
        D3Selection selection{};
        D3ReviewResult observation{};
        D3ReviewPurpose purpose = D3ReviewPurpose::Diagnostic;
        ULONGLONG confirmationStarted = 0;
        D4Selection d4Selection{};
        D4ReviewResult d4Review{};
        D4CloseResult d4Close{};
    };
    CompletionSlot<PendingD3Review> pendingD3Review_;
    bool d3Busy_ = false, d3Executing_ = false, d4Executing_ = false;
    bool d3Confirming_ = false, d3ConfirmationChanged_ = false;
    // D4 opt-in is process-session only; restart always resets it to off.
    bool sessionHandleClose_ = false;
    std::wstring d4Origin_;
    StatusKind d3PreviousStatus_ = StatusKind::Scan;
    volatile LONG stop_ = 0;
    bool busy_ = false;
    bool pending_ = false;
    bool waiting_ = false;
    bool hadMatches_ = false;
    WaitIdentityHistory waitIdentity_{};
    bool english_ = true;
    uint64_t generation_ = 0;
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
    void (*regressionCheck_)(bool, const char*) = nullptr;
    UINT_PTR regressionFailTimer_ = 0;
    ULONGLONG regressionModalDeadline_ = 0;
    bool regressionModalCompleted_ = false;
    bool regressionAppearanceCompleted_ = false;
    HANDLE regressionD3Owned_ = nullptr;
    HANDLE regressionMappingOwned_ = nullptr;
    std::wstring regressionD3Path_;
    DWORD regressionD3Pid_ = 0;
    uint64_t regressionD3Creation_ = 0;
    int regressionD3Stage_ = 0; // 1-4 D3/read-only, 5-7 D4 Settings/No/Yes
    bool regressionD4Only_ = false;
    D4CloseResult regressionD4CloseResult_{};
    bool regressionD3Warning_ = false, regressionD3Result_ = false, regressionD4Review_ = false;
    static constexpr UINT_PTR kRegressionModalTimer = 4;
    unsigned regressionWaitSamples_ = 0;
    ScanResult RegressionScan(const std::wstring& path) {
        if (path == L"fixture:allocation") throw std::bad_alloc{};
        ScanResult result{};
        if (path == L"fixture:wait-provenance") {
            const unsigned sample = ++regressionWaitSamples_;
            if (sample == 1) {
                result.hits.push_back({GetCurrentProcessId(), 1, Match::Path, L"fixture", {}});
            } else {
                result.targetIdentityAvailable = true;
                result.targetVolume = 3;
                result.targetFileId[0] = 3;
                if (sample == 2)
                    result.hits.push_back({GetCurrentProcessId(), 1, Match::FileId, L"fixture", {}});
            }
            return result;
        }
        result.targetIdentityAvailable = true;
        result.targetVolume = path == L"fixture:B" ? 2 : 1;
        result.targetFileId[0] = path == L"fixture:B" ? 2 : 1;
        result.hits.push_back({GetCurrentProcessId(), 1, Match::FileId, L"fixture", {}});
        if (path == L"fixture:timeout") result.timeout = result.partial = true;
        if (path == L"fixture:ntstatus") {
            result.hits.clear();
            result.ntstatus = 0xc0000001u;
            result.partial = true;
        }
        return result;
    }
#endif

    const wchar_t* Text(const wchar_t* en, const wchar_t* ru) const { return english_ ? en : ru; }
    void SetFont(HWND control, HFONT font = nullptr) {
        HFONT chosen = font ? font : font_;
        if (control && chosen)
            SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(chosen), TRUE);
    }
    HWND Make(const wchar_t* type, const wchar_t* label, DWORD style, int id = 0, DWORD ex = 0) {
        auto h = CreateWindowExW(ex, type, label, style | WS_CHILD | WS_VISIBLE,
                                 0, 0, 100, 24, window_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                                 instance_, nullptr);
        SetFont(h);
        return h;
    }
    static UINT WindowDpi(HWND h) {
        using Fn = UINT(WINAPI*)(HWND);
        const auto user32 = GetModuleHandleW(L"user32.dll");
        auto* fn = user32 ? reinterpret_cast<Fn>(GetProcAddress(user32, "GetDpiForWindow")) : nullptr;
        const UINT dpi = fn ? fn(h) : 0u;
        return dpi ? dpi : 96u;
    }
    int U(int value) const {
        return MulDiv(value, static_cast<int>(WindowDpi(window_)), 96);
    }
    void Rounded(HDC dc, const RECT& rect, COLORREF fill, COLORREF edge, int radius = 8, int stroke = 1) const {
        if (rect.right <= rect.left || rect.bottom <= rect.top) return;
        const int saved = SaveDC(dc);
        if (!saved) return;
        SelectObject(dc, GetStockObject(DC_BRUSH));
        SelectObject(dc, GetStockObject(DC_PEN));
        SetDCBrushColor(dc, fill);
        SetDCPenColor(dc, edge);
        HPEN outline = stroke > 1 ? CreatePen(PS_SOLID, U(stroke), edge) : nullptr;
        if (outline) SelectObject(dc, outline);
        const int corner = highContrast_ ? 0 : U(radius);
        if (corner) RoundRect(dc, rect.left, rect.top, rect.right, rect.bottom, corner, corner);
        else Rectangle(dc, rect.left, rect.top, rect.right, rect.bottom);
        RestoreDC(dc, saved);
        if (outline) DeleteObject(outline);
    }
    static bool SystemPrefersDark() {
        DWORD light = 1;
        DWORD bytes = sizeof(light);
        return RegGetValueW(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &light, &bytes) == ERROR_SUCCESS && light == 0;
    }
    void ApplyCaptionTheme() const {
        // Use the documented DWM attribute when available. Older Windows
        // versions may retain a system-colored title bar. No private ordinals.
        const HMODULE module = LoadLibraryExW(L"dwmapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!module) return;
        using SetAttribute = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
        const auto fn = reinterpret_cast<SetAttribute>(GetProcAddress(module, "DwmSetWindowAttribute"));
        const BOOL enabled = dark_ && !highContrast_;
        if (fn) fn(window_, kDwmImmersiveDarkMode, &enabled, sizeof(enabled));
        FreeLibrary(module);
    }
    COLORREF ToneColor() const {
        if (highContrast_) return ink_;
        switch (tone_) {
        case Tone::Active: return accent_;
        case Tone::Caution: return dark_ ? RGB(246, 190, 96) : RGB(145, 84, 15);
        case Tone::Error: return dark_ ? RGB(255, 145, 153) : RGB(173, 45, 54);
        default: return muted_;
        }
    }
    void RebuildPalette() {
        HIGHCONTRASTW hc{};
        hc.cbSize = sizeof(hc);
        highContrast_ = SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(hc), &hc, 0) &&
                        (hc.dwFlags & HCF_HIGHCONTRASTON) != 0;
        dark_ = UseDark(preferences_.theme, SystemPrefersDark(), highContrast_);
        background_ = dark_ ? RGB(25, 30, 38) : RGB(245, 247, 250);
        surface_ = dark_ ? RGB(34, 41, 52) : RGB(255, 255, 255);
        ink_ = dark_ ? RGB(237, 241, 247) : RGB(25, 39, 55);
        muted_ = dark_ ? RGB(177, 190, 206) : RGB(77, 91, 109);
        accent_ = dark_ ? RGB(138, 190, 250) : RGB(28, 91, 161);
        border_ = dark_ ? RGB(70, 83, 101) : RGB(216, 224, 233);
        headerFill_ = dark_ ? RGB(42, 51, 64) : RGB(246, 248, 251);
        alternate_ = dark_ ? RGB(39, 46, 58) : RGB(247, 249, 252);
        hoverFill_ = dark_ ? RGB(50, 61, 76) : RGB(235, 240, 246);
        pressedFill_ = dark_ ? RGB(62, 75, 93) : RGB(224, 232, 241);
        disabledInk_ = dark_ ? RGB(136, 150, 169) : RGB(112, 124, 137);
        accentInk_ = dark_ ? RGB(15, 34, 54) : RGB(255, 255, 255);
        accentHover_ = dark_ ? RGB(164, 205, 255) : RGB(24, 78, 142);
        accentPressed_ = dark_ ? RGB(115, 171, 238) : RGB(20, 67, 123);
        if (highContrast_) {
            background_ = surface_ = GetSysColor(COLOR_WINDOW);
            ink_ = muted_ = border_ = GetSysColor(COLOR_WINDOWTEXT);
            accent_ = accentHover_ = accentPressed_ = GetSysColor(COLOR_HIGHLIGHT);
            accentInk_ = GetSysColor(COLOR_HIGHLIGHTTEXT);
            headerFill_ = alternate_ = surface_;
            hoverFill_ = pressedFill_ = GetSysColor(COLOR_BTNFACE);
            disabledInk_ = GetSysColor(COLOR_GRAYTEXT);
        }
        if (backgroundBrush_) DeleteObject(backgroundBrush_);
        if (surfaceBrush_) DeleteObject(surfaceBrush_);
        backgroundBrush_ = CreateSolidBrush(background_);
        surfaceBrush_ = CreateSolidBrush(surface_);
        if (list_) {
            ListView_SetBkColor(list_, surface_);
            ListView_SetTextBkColor(list_, surface_);
            ListView_SetTextColor(list_, ink_);
        }
        if (window_) {
            ApplyCaptionTheme();
            InvalidateRect(window_, nullptr, TRUE);
        }
    }
    void RebuildRowHeight() {
        if (!list_) return;
        const HIMAGELIST next = ImageList_Create(U(1), U(22), ILC_COLOR32 | ILC_MASK, 1, 1);
        if (!next) return;
        // A 1-pixel-wide, unused image slot sets native report-row height
        // without replacing the real list control or its accessibility.
        if (!ImageList_SetImageCount(next, 1)) { ImageList_Destroy(next); return; }
        ListView_SetImageList(list_, next, LVSIL_SMALL);
        if (rowHeightImages_) ImageList_Destroy(rowHeightImages_);
        rowHeightImages_ = next;
    }
    void RebuildFont() {
        NONCLIENTMETRICSW metrics{};
        metrics.cbSize = sizeof(metrics);
        if (!SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(metrics), &metrics, 0)) return;
        const int dpi = static_cast<int>(WindowDpi(window_));
        LOGFONTW base = metrics.lfMessageFont;
        base.lfHeight = -MulDiv(9, dpi, 72);
        base.lfWeight = FW_NORMAL;
        wcscpy_s(base.lfFaceName, L"Segoe UI");
        HFONT next = CreateFontIndirectW(&base);
        LOGFONTW large = base;
        large.lfHeight = -MulDiv(18, dpi, 72);
        large.lfWeight = FW_SEMIBOLD;
        HFONT nextHeading = CreateFontIndirectW(&large);
        LOGFONTW emphasis = base;
        emphasis.lfWeight = FW_SEMIBOLD;
        HFONT nextEmphasis = CreateFontIndirectW(&emphasis);
        if (!next || !nextHeading || !nextEmphasis) {
            if (next) DeleteObject(next);
            if (nextHeading) DeleteObject(nextHeading);
            if (nextEmphasis) DeleteObject(nextEmphasis);
            return;
        }
        const HFONT previous = font_;
        const HFONT previousHeading = headingFont_;
        const HFONT previousEmphasis = emphasisFont_;
        font_ = next;
        headingFont_ = nextHeading;
        emphasisFont_ = nextEmphasis;
        for (HWND c : {file_, list_, hint_, fileLabel_, statusDetails_, choose_,
                       retry_, wait_, copy_, elevate_, metrics_, settings_, deleteProbeButton_, folderPick_})
            SetFont(c);
        SetFont(title_, headingFont_);
        SetFont(section_, emphasisFont_);
        SetFont(mode_, emphasisFont_);
        if (list_) SetFont(ListView_GetHeader(list_), font_);
        RebuildRowHeight();
        SetFont(status_, emphasisFont_);
        if (previous) DeleteObject(previous);
        if (previousHeading) DeleteObject(previousHeading);
        if (previousEmphasis) DeleteObject(previousEmphasis);
    }
    int MeasureText(HWND control, HFONT font, int width, int fallback) const {
        if (!control || width <= 0) return fallback;
        const int length = GetWindowTextLengthW(control);
        if (!length) return fallback;
        std::wstring text(static_cast<size_t>(length) + 1, L'\0');
        GetWindowTextW(control, text.data(), length + 1);
        HDC dc = GetDC(window_);
        if (!dc) return fallback;
        HGDIOBJ previous = font ? SelectObject(dc, font) : nullptr;
        RECT rect{0, 0, width, 0};
        DrawTextW(dc, text.data(), length, &rect, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
        if (previous) SelectObject(dc, previous);
        ReleaseDC(window_, dc);
        return std::max(fallback, static_cast<int>(rect.bottom));
    }
    void Resize() {
        if (!window_ || !elevate_) return;
        RECT rc{};
        GetClientRect(window_, &rc);
        const int dpi = static_cast<int>(WindowDpi(window_));
        auto u = [dpi](int v) { return MulDiv(v, dpi, 96); };
        const int width = static_cast<int>(rc.right);
        const int height = static_cast<int>(rc.bottom);
        if (width <= 0 || height <= 0) return;
        const bool compact = height < u(450);
        const int gap = u(compact ? 14 : 20);
        const int inner = std::max(u(300), width - gap * 2);
        const int modeWidth = u(176);
        const int shift = compact ? 16 : 0;
        const int settingsWidth = u(104);
        MoveWindow(title_, gap, u(compact ? 8 : 13), std::max(u(150), inner - modeWidth - settingsWidth - u(8)), u(32), TRUE);
        MoveWindow(settings_, width - gap - modeWidth - settingsWidth - u(8), u(compact ? 12 : 19), settingsWidth, u(26), TRUE);
        MoveWindow(mode_, width - gap - modeWidth, u(compact ? 12 : 19), modeWidth, u(26), TRUE);
        MoveWindow(hint_, gap, u(compact ? 39 : 47), inner, u(20), TRUE);
        MoveWindow(fileLabel_, gap, u(78 - shift), inner, u(18), TRUE);
        const int buttonChoose = u(140);
        const int buttonFolder = Ordinary() ? u(122) : 0;
        const int folderSpace = Ordinary() ? buttonFolder + u(8) : 0;
        fileArea_ = RECT{gap, u(98 - shift), width - gap - folderSpace - buttonChoose - u(8), u(130 - shift)};
        const int editInset = u(7);
        MoveWindow(file_, fileArea_.left + editInset, fileArea_.top + u(6),
                   fileArea_.right - fileArea_.left - editInset * 2, u(20), TRUE);
        MoveWindow(choose_, width - gap - folderSpace - buttonChoose, u(98 - shift), buttonChoose, u(32), TRUE);
        if (Ordinary()) MoveWindow(folderPick_, width - gap - buttonFolder, u(98 - shift), buttonFolder, u(32), TRUE);
        SendMessageW(file_, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN,
                     MAKELPARAM(u(3), u(3)));
        const int metricWidth = u(240);
        MoveWindow(section_, gap, u(148 - shift), std::max(u(150), inner - metricWidth), u(21), TRUE);
        MoveWindow(metrics_, width - gap - metricWidth, u(148 - shift), metricWidth, u(21), TRUE);

        const int actionsY = height - u(compact ? 10 : 16) - u(32);
        const int textWidth = std::max(u(150), inner - u(46));
        const int summaryHeight = MeasureText(status_, emphasisFont_, textWidth, u(19));
        const int detailHeight = MeasureText(statusDetails_, font_, textWidth, u(18));
        const int statusHeight = std::max(u(compact ? 62 : 70), summaryHeight + detailHeight + u(25));
        const int statusTop = actionsY - u(compact ? 8 : 12) - statusHeight;
        const int listTop = u(173 - shift);
        const int listHeight = std::max(0, statusTop - listTop - u(compact ? 8 : 12));
        listArea_ = RECT{gap, listTop, width - gap, listTop + listHeight};
        MoveWindow(list_, gap + 1, listTop + 1, std::max(0, inner - 2), std::max(0, listHeight - 2), TRUE);
        statusArea_ = RECT{gap, statusTop, width - gap, statusTop + statusHeight};
        MoveWindow(status_, gap + u(33), statusTop + u(9), textWidth, summaryHeight, TRUE);
        MoveWindow(statusDetails_, gap + u(33), statusTop + u(12) + summaryHeight,
                   textWidth, detailHeight + u(2), TRUE);

        const int step = u(7);
        const int admin = u(150);
        const int probeWidth = u(120);
        const int available = inner - admin - probeWidth - step * 4;
        const int first = std::min(u(132), available * 30 / 100);
        const int second = std::min(u(158), (available - first) * 55 / 100);
        const int third = std::min(u(142), available - first - second);
        MoveWindow(retry_, gap, actionsY, first, u(32), TRUE);
        MoveWindow(wait_, gap + first + step, actionsY, second, u(32), TRUE);
        MoveWindow(copy_, gap + first + second + step * 2, actionsY, third, u(32), TRUE);
        MoveWindow(deleteProbeButton_, width - gap - admin - step - probeWidth, actionsY, probeWidth, u(32), TRUE);
        MoveWindow(elevate_, width - gap - admin, actionsY, admin, u(32), TRUE);

        RECT listClient{};
        GetClientRect(list_, &listClient);
        const int listWidth = static_cast<int>(listClient.right);
        const int firstCol = std::max(u(130), listWidth / 4);
        const int pidCol = u(64);
        const int matchCol = u(110);
        ListView_SetColumnWidth(list_, 0, firstCol);
        ListView_SetColumnWidth(list_, 1, pidCol);
        ListView_SetColumnWidth(list_, 2, matchCol);
        ListView_SetColumnWidth(list_, 3, std::max(u(130), listWidth - firstCol - pidCol - matchCol - u(3)));
        InvalidateRect(window_, nullptr, TRUE);
    }
    bool CanDeleteProbe() const noexcept {
        return !busy_ && !waiting_ && !selected_.empty() && result_.targetIdentityAvailable &&
               !DiagnosticHoldersOmitted(result_) &&
               RevealPathEligible(selected_) &&
               std::any_of(result_.targetFileId.begin(), result_.targetFileId.end(), [](uint8_t b) { return b != 0; });
    }
    void UpdateButtons() {
        EnableWindow(choose_, !d3Executing_);
        EnableWindow(folderPick_, Ordinary() && !d3Busy_ && !d3Executing_ && !d3Confirming_);
        EnableWindow(list_, !d3Executing_);
        EnableWindow(settings_, !d3Executing_);
        EnableWindow(retry_, !selected_.empty() && !busy_);
        EnableWindow(wait_, !selected_.empty() && !probeBusy_ && !d3Busy_);
        EnableWindow(deleteProbeButton_, CanDeleteProbe());
        EnableWindow(copy_, !selected_.empty() && !busy_);
        EnableWindow(elevate_, !busy_ && Ordinary());
        SetWindowTextW(wait_, waiting_ ? Text(L"Stop waiting", L"Остановить ожидание") :
                                       Text(L"Wait for handles", L"Ждать закрытия"));
        std::wstring metrics;
        if (d4Executing_) metrics = Text(L"Closing selected handle…", L"Закрытие выбранного дескриптора…");
        else if (d3Executing_) metrics = Text(L"Completing confirmed close…", L"Подтверждённое завершение…");
        else if (d3Busy_ && statusKind_ == StatusKind::ReviewingHandleClose)
            metrics = Text(L"Checking selected handle…", L"Проверка выбранного дескриптора…");
        else if (d3Busy_ && statusKind_ == StatusKind::ReviewingHandles)
            metrics = Text(L"Checking file handles…", L"Проверка дескрипторов файла…");
        else if (d3Busy_) metrics = Text(L"Checking close prerequisites…", L"Проверка условий завершения…");
        else if (probeBusy_) metrics = Text(L"DELETE-access check…", L"Проверка DELETE-доступа…");
        else if (busy_) metrics = (DiagnosticHoldersOmitted(result_) || result_.hits.empty()) ?
            Text(L"Scanning…", L"Проверка…") :
            Text(L"Previous result · scanning…", L"Прежний результат · проверка…");
        else if (!selected_.empty()) {
            if (waiting_) metrics = Text(L"Waiting · ", L"Ожидание · ");
            if (DiagnosticHoldersOmitted(result_))
                metrics += Text(L"Holder result unavailable", L"Результат недоступен");
            else metrics += std::to_wstring(result_.hits.size()) +
                std::wstring(Text(L" found", L" найдено"));
            if (result_.workersUsed && !DiagnosticHoldersOmitted(result_))
                metrics += L" · " + std::to_wstring(result_.elapsedMs) + Text(L" ms", L" мс");
        }
        SetWindowTextW(metrics_, metrics.c_str());
        for (HWND button : {choose_, retry_, wait_, copy_, elevate_, deleteProbeButton_, folderPick_}) InvalidateRect(button, nullptr, TRUE);
        InvalidateRect(list_, nullptr, TRUE);
    }
    bool Ordinary() const noexcept { return tokenMode_ == TokenMode::Ordinary; }
    bool ElevatedMode() const noexcept { return tokenMode_ == TokenMode::Elevated; }
    void ShowStatus(const std::wstring& title, const std::wstring& detail = {}, Tone tone = Tone::Neutral) {
        tone_ = tone;
        if (status_) SetWindowTextW(status_, title.c_str());
        if (statusDetails_) {
            const std::wstring fallback = Text(
                L"Open handles do not prove a deletion lock. Results may be incomplete.",
                L"Открытый дескриптор не доказывает блокировку удаления. Проверка может быть неполной.");
            SetWindowTextW(statusDetails_, (detail.empty() ? fallback : detail).c_str());
        }
        Resize();
    }
    static std::wstring WindowsMessage(DWORD code) {
        wchar_t buffer[512]{};
        DWORD count = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                                     nullptr, code, 0, buffer,
                                     static_cast<DWORD>(std::size(buffer)), nullptr);
        if (!count) return {};
        std::wstring message(buffer, count);
        while (!message.empty() && (message.back() == L'\r' || message.back() == L'\n' ||
                                    message.back() == L' ')) message.pop_back();
        return message;
    }
    void RefreshListRows() {
        SendMessageW(list_, WM_SETREDRAW, FALSE, 0);
        ListView_DeleteAllItems(list_);
        for (size_t i = 0; !DiagnosticHoldersOmitted(result_) && i < result_.hits.size(); ++i) {
            const auto& hit = result_.hits[i];
            const auto slash = hit.image.find_last_of(L"\\/");
            std::wstring base = hit.image.empty() ? Text(L"[unavailable]", L"[недоступно]") :
                                (slash == std::wstring::npos ? hit.image : hit.image.substr(slash + 1));
            if (!hit.service.empty()) base += L" [" + hit.service + L"]";
            LVITEMW item{};
            item.mask = LVIF_TEXT | LVIF_PARAM;
            item.lParam = static_cast<LPARAM>(i);
            item.iItem = static_cast<int>(i);
            item.pszText = base.data();
            const int index = ListView_InsertItem(list_, &item);
            if (index < 0) continue;
            const auto pid = std::to_wstring(hit.pid);
            ListView_SetItemText(list_, index, 1, const_cast<wchar_t*>(pid.c_str()));
            const wchar_t* method = hit.match == Match::FileId ? L"File ID" :
                Text(L"Path (heuristic)", L"Путь (оценка)");
            ListView_SetItemText(list_, index, 2, const_cast<wchar_t*>(method));
            const std::wstring extra = hit.image.empty() ? L"" : hit.image;
            ListView_SetItemText(list_, index, 3, const_cast<wchar_t*>(extra.c_str()));
        }
        SendMessageW(list_, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(list_, nullptr, TRUE);
    }
    void RefreshList() {
        RefreshListRows();
        statusKind_ = StatusKind::Scan;
        RenderStatus();
    }
    void RenderScanStatus() {
        std::wstring summary;
        std::wstring details = Text(
            L"Open handles do not prove a deletion lock; no matches do not guarantee release.",
            L"Найденные дескрипторы не доказывают блокировку. Пустой список не гарантирует освобождение.");
        if (result_.canceled) summary = Text(L"Scan canceled", L"Проверка отменена");
        else if (result_.timeout) summary = Text(L"Scan timed out", L"Время проверки истекло");
        else if (result_.win32Error || result_.ntstatus) {
            if (result_.win32Error) {
                summary = Text(L"Windows error: ", L"Ошибка Windows: ") + std::to_wstring(result_.win32Error);
                const auto detail = WindowsMessage(result_.win32Error);
                if (!detail.empty()) details = detail + L". " + details;
            } else summary = Text(L"Scan error", L"Ошибка проверки");
            if (result_.ntstatus) {
                wchar_t number[24]{};
                swprintf_s(number, L" (NTSTATUS 0x%08X)", result_.ntstatus);
                summary += number;
            }
        } else if (result_.hits.empty() && VisibleMappingCount(result_)) {
            summary = Text(L"Mapped-file path observations: ", L"Совпадений путей отображённых файлов: ") +
                std::to_wstring(VisibleMappingCount(result_));
        } else if (result_.hits.empty() &&
                   DiagnosticIncomplete(result_)) {
            summary = Text(L"Scan incomplete: no confirmed matches",
                           L"Проверка неполная: совпадения не подтверждены");
        } else if (result_.hits.empty()) {
            summary = Text(L"No matching file handles found", L"Совпадающие дескрипторы не найдены");
        } else {
            summary = Text(L"Processes with open handles: ", L"Процессов с открытыми дескрипторами: ") +
                      std::to_wstring(result_.hits.size());
        }
        if (DiagnosticIncomplete(result_)) {
            details = std::wstring(Text(L"Scan incomplete. ", L"Проверка неполная. ")) + details;
        }
        if (!result_.provisional.empty()) {
            details += Text(L" Unconfirmed initial observations: ", L" Неподтверждённых первоначальных наблюдений: ") +
                std::to_wstring(result_.provisional.size()) +
                Text(L". See copied report; no action targets.", L". См. копируемый отчёт; без действий.");
        }
        if (result_.mappingRequested) {
            details += Text(L" Mapped-file path observations: ", L" Совпадений путей отображённых файлов: ") +
                std::to_wstring(VisibleMappingCount(result_)) +
                Text(L". See copied report; no action targets.", L". См. копируемый отчёт; без действий.");
            const auto reasons = MappingReasons(result_, english_);
            if (!reasons.empty()) details += Text(L" Mapping coverage incomplete: ", L" Охват отображений неполный: ") +
                reasons + L".";
        } else details += Text(L" Mapped files not checked.", L" Отображённые файлы не проверялись.");
        if (result_.inaccessible) {
            details += Text(L" Inaccessible processes: ", L" Нет доступа к процессам: ") +
                       std::to_wstring(result_.inaccessible);
            if (result_.inaccessibleHandleCandidates)
                details += Text(L" (records skipped: ", L" (пропущено записей: ") +
                           std::to_wstring(result_.inaccessibleHandleCandidates) + L")";
            details += L".";
        }
        if (result_.uninspectable) {
            details += Text(L" Inspection failures: ", L" Ошибок проверки: ") +
                       std::to_wstring(result_.uninspectable) + L".";
        }
        if (result_.debugPrivilegeStatus == DebugPrivilegeStatus::Enabled) {
            details += L" SeDebugPrivilege: ON.";
        } else if (result_.debugPrivilegeStatus == DebugPrivilegeStatus::DisabledForAction) {
            details += Text(L" SeDebugPrivilege: OFF (Expert Mode).", L" SeDebugPrivilege: выключена (экспертный режим).");
        } else if (result_.debugPrivilegeStatus == DebugPrivilegeStatus::NotAssigned ||
                   result_.debugPrivilegeStatus == DebugPrivilegeStatus::Failed) {
            details += L" SeDebugPrivilege: unavailable.";
        }
        if (result_.timeout && result_.eligibleHandles) {
            details += Text(L" Candidates visited: ", L" Обработано записей снимка: ") +
                       std::to_wstring(result_.examinedHandles) + L"/" +
                       std::to_wstring(result_.eligibleHandles) + L".";
        }
        const bool incomplete = DiagnosticIncomplete(result_);
        ShowStatus(summary, details, (result_.win32Error || result_.ntstatus) ? Tone::Error :
                   (result_.timeout || incomplete) ? Tone::Caution : Tone::Neutral);
    }
    void NotifyWait(const wchar_t* summary, const wchar_t* details, WaitObservation observation) {
        if (!NotifyWaitObservation(preferences_.waitNotifications, observation)) return;
        // Only the ordinary resident owns a notification icon. Separate
        // and elevated windows use bounded taskbar attention instead.
        if (resident_ && trayAdded_ && Ordinary()) {
            NOTIFYICONDATAW icon{};
            icon.cbSize = sizeof(icon);
            icon.hWnd = window_;
            icon.uID = kTrayIconId;
            icon.uFlags = NIF_INFO;
            wcsncpy_s(icon.szInfoTitle, summary, _TRUNCATE);
            wcsncpy_s(icon.szInfo, details, _TRUNCATE);
            icon.dwInfoFlags = NIIF_WARNING | NIIF_RESPECT_QUIET_TIME;
            if (Shell_NotifyIconW(NIM_MODIFY, &icon)) return;
        }
        FLASHWINFO flash{};
        flash.cbSize = sizeof(flash);
        flash.hwnd = window_;
        flash.dwFlags = FLASHW_TRAY;
        flash.uCount = 3;
        FlashWindowEx(&flash);
    }
    std::pair<const wchar_t*, const wchar_t*> WaitStatusText() const {
        if (statusKind_ == StatusKind::WaitReplaced)
            return {Text(L"Waiting stopped: file changed", L"Ожидание остановлено: файл заменён"),
                    Text(L"The selected path now refers to a different file. No release is implied.",
                         L"По выбранному пути находится другой файл. Освобождение исходного файла не подтверждено.")};
        if (statusKind_ != StatusKind::WaitObserved) return {};
        const wchar_t* summary = Text(L"Previously found handles are no longer visible",
                                      L"Ранее найденные дескрипторы больше не видны");
        const wchar_t* details = nullptr;
        switch (statusObservation_) {
        case WaitObservation::PartialPinned:
            details = Text(L"Scan incomplete; the file may still be held. Deletion is not guaranteed.",
                           L"Проверка неполная. Файл может всё ещё удерживаться. Удаление не гарантировано.");
            break;
        case WaitObservation::PartialUnpinned:
            summary = Text(L"No matching handles visible at this path",
                           L"По этому пути совпадающих дескрипторов не видно");
            details = Text(L"Scan incomplete; earlier matches could not all be linked to the original file. It may still be held or replaced.",
                           L"Проверка неполная: не все прежние совпадения связаны с исходным файлом. Он мог быть заменён или всё ещё удерживаться.");
            break;
        case WaitObservation::MissingPinned:
            details = Text(L"Release cannot be guaranteed; deletion may still be blocked.",
                           L"Освобождение не гарантировано, удаление всё ещё может быть заблокировано.");
            break;
        case WaitObservation::MissingUnpinned:
            summary = Text(L"No matching handles visible at this path",
                           L"По этому пути совпадающих дескрипторов не видно");
            details = Text(L"Earlier matches could not all be linked to the original file; the path may have changed.",
                           L"Не все прежние совпадения связаны с исходным файлом. Файл по этому пути мог быть заменён.");
            break;
        default: break;
        }
        return {summary, details};
    }
    void RenderWaitStatus(bool notify) {
        const auto [summary, details] = WaitStatusText();
        if (summary && details) {
            ShowStatus(summary, details);
            if (notify && statusKind_ == StatusKind::WaitObserved)
                NotifyWait(summary, details, statusObservation_);
        }
    }
    void RenderStatus(bool notify = false) {
        switch (statusKind_) {
        case StatusKind::Empty:
            ShowStatus(Text(L"No file selected", L"Файл не выбран"),
                       Text(L"Choose a file above or drop it onto the window.",
                            L"Выберите файл выше или перетащите его в окно."));
            break;
        case StatusKind::Scan: RenderScanStatus(); break;
        case StatusKind::Scanning:
            ShowStatus(Text(L"Scanning handles…", L"Проверка дескрипторов…"),
                       Text(L"Checking file handles. You can choose a different file.",
                            L"Проверяются файловые дескрипторы. Можно выбрать другой файл."), Tone::Active);
            break;
        case StatusKind::Probe:
            ShowStatus(Text(L"Recorded DELETE-access observation", L"Результат проверки DELETE-доступа"),
                       DeleteProbeDescription(deleteProbe_, english_),
                       deleteProbe_.status == DeleteProbeStatus::Opened ? Tone::Neutral : Tone::Caution);
            break;
        case StatusKind::ReviewingHandles:
            ShowStatus(Text(L"Checking selected file handles…", L"Проверка дескрипторов выбранного файла…"),
                       Text(L"Read-only review. No handles or processes will be closed.",
                            L"Проверка без изменений. Дескрипторы и процессы не закрываются."), Tone::Active);
            break;
        case StatusKind::ReviewingHandleClose:
            ShowStatus(Text(L"Checking selected handle…", L"Проверка выбранного дескриптора…"),
                       Text(L"Read-only preflight. No handle will be closed until explicit confirmation.",
                            L"Проверка без изменений. Дескриптор не будет закрыт без явного подтверждения."), Tone::Active);
            break;
        case StatusKind::ReviewingClose:
            if (d4Executing_)
                ShowStatus(Text(L"Closing selected handle…", L"Закрытие выбранного дескриптора…"),
                           Text(L"Rechecking the selected process, file, slot and rights before one confirmed call.",
                                L"Повторная проверка выбранного процесса, файла, слота и прав перед одним подтверждённым вызовом."), Tone::Active);
            else if (d3Executing_)
                ShowStatus(Text(L"Completing confirmed close…", L"Подтверждённое завершение…"),
                           Text(L"Rechecking the selected process and file before the one confirmed operation.",
                                L"Повторная проверка выбранного процесса и файла перед одной подтверждённой операцией."), Tone::Active);
            else
                ShowStatus(Text(L"Checking close prerequisites…", L"Проверка условий завершения…"),
                           Text(L"Read-only review. No process will be closed.",
                                L"Проверка без изменений. Процессы не завершаются."), Tone::Active);
            break;
        case StatusKind::Probing:
            ShowStatus(Text(L"Checking DELETE access…", L"Проверка DELETE-доступа…"),
                       Text(L"Explicit open only; no deletion or rename.", L"Только открытие; без удаления и переименования."), Tone::Active);
            break;
        case StatusKind::WaitReplaced:
        case StatusKind::WaitObserved: RenderWaitStatus(notify); break;
        case StatusKind::WaitStopped: ShowStatus(Text(L"Waiting stopped.", L"Ожидание остановлено.")); break;
        case StatusKind::WaitFailed:
            ShowStatus(Text(L"Cannot start waiting", L"Не удалось начать ожидание"),
                       Text(L"Windows error: ", L"Ошибка Windows: ") + std::to_wstring(statusError_), Tone::Error);
            break;
        case StatusKind::ElevationFailed:
            ShowStatus(Text(L"Elevation failed: ", L"Не удалось повысить права: ") + std::to_wstring(statusError_));
            break;
        case StatusKind::ElevationDeclined:
            ShowStatus(Text(L"Elevation declined.", L"Повышение отменено."),
                       Text(L"No handle was closed.", L"Дескрипторы не закрывались."));
            break;
        case StatusKind::ElevationRequested:
            ShowStatus(Text(L"New elevated instance requested.", L"Запрошен новый экземпляр с повышением."),
                       Text(L"Use the new instance for a fresh scan. No operation was replayed.",
                            L"В новом экземпляре выполните новую проверку. Операция не повторялась."));
            break;
        case StatusKind::D4RescanSame:
            ShowStatus(Text(L"Post-action scan: same file identity", L"Проверка после действия: идентичность файла совпала"),
                       Text(L"The path still identifies the originally selected File ID. This does not prove that the file is released or safe to delete.",
                            L"Путь по-прежнему указывает на исходный File ID. Это не доказывает освобождение файла или безопасность удаления."));
            break;
        case StatusKind::D4RescanChanged:
            ShowStatus(Text(L"Post-action scan: file identity changed", L"Проверка после действия: идентичность файла изменилась"),
                       Text(L"The selected path now identifies a different File ID. The original file's release was not established.",
                            L"Теперь выбранный путь указывает на другой File ID. Освобождение исходного файла не подтверждено."), Tone::Caution);
            break;
        case StatusKind::D4RescanUnknown:
            ShowStatus(Text(L"Post-action scan: file identity unknown", L"Проверка после действия: идентичность файла неизвестна"),
                       Text(L"The scan could not verify the selected path's File ID. No release conclusion is available.",
                            L"Проверка не смогла подтвердить File ID по выбранному пути. Вывод об освобождении сделать нельзя."), Tone::Caution);
            break;
        }
    }
    void CompleteD4PostActionIdentity() {
        if (d4PostActionPath_.empty()) return;
        const auto expected = d4PostActionIdentity_;
        const bool samePath = selected_ == d4PostActionPath_;
        d4PostActionPath_.clear();
        d4PostActionIdentity_.reset();
        if (!samePath || !expected || !result_.targetIdentityAvailable) {
            statusKind_ = StatusKind::D4RescanUnknown;
        } else {
            const TargetIdentity observed{result_.targetVolume, result_.targetFileId};
            statusKind_ = observed == *expected ? StatusKind::D4RescanSame : StatusKind::D4RescanChanged;
        }
        RenderStatus();
    }
    void Finish() {
        KillTimer(window_, kCompletionTimer);
        if (thread_.joinable()) thread_.join();
        busy_ = false;
        if (pending_) {
            pending_ = false;
            Start();
            return;
        }
        if (waiting_ && waitIdentity_.pinned &&
            (!result_.targetIdentityAvailable || waitIdentity_.volume != result_.targetVolume ||
             waitIdentity_.fileId != result_.targetFileId))
            result_.provisional.clear();
        if (waiting_) {
            result_.mappingRequested = false;
            result_.mapping = {};
            result_.mappingNames.clear();
            result_.mappingElapsedMs.reset();
        }
        RefreshList();
        const auto observation = EvaluateWaitObservation(waiting_, hadMatches_, waitIdentity_, result_);
        if (observation == WaitObservation::Replaced) {
            waiting_ = false;
            KillTimer(window_, kWaitTimer);
            statusKind_ = StatusKind::WaitReplaced;
            RenderStatus();
            UpdateButtons();
            return;
        }
        if (waiting_ && !DiagnosticHoldersOmitted(result_)) waitIdentity_.ObserveMatches(result_);
        if (observation != WaitObservation::None) {
            waiting_ = false;
            KillTimer(window_, kWaitTimer);
            statusObservation_ = observation;
            statusKind_ = StatusKind::WaitObserved;
            RenderStatus(true);
        }
        if (!DiagnosticHoldersOmitted(result_) && !result_.hits.empty()) hadMatches_ = true;
        CompleteD4PostActionIdentity();
        UpdateButtons();
    }
    DWORD ArmTimer(UINT_PTR id, UINT interval) {
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
        if (regressionFailTimer_ == id) return ERROR_NOT_ENOUGH_MEMORY;
#endif
        SetLastError(ERROR_SUCCESS);
        if (SetTimer(window_, id, interval, nullptr)) return ERROR_SUCCESS;
        const DWORD error = GetLastError();
        return error ? error : ERROR_GEN_FAILURE;
    }
    void FailScanStart(DWORD error) {
        KillTimer(window_, kCompletionTimer);
        busy_ = waiting_ = false;
        KillTimer(window_, kWaitTimer);
        result_ = {};
        result_.win32Error = error;
        result_.partial = true;
        RefreshList();
        CompleteD4PostActionIdentity();
        UpdateButtons();
    }
    void Start() {
        if (selected_.empty() || d3Executing_) return;
        deleteProbe_ = {};
        if (busy_) {
            pending_ = true;
            InterlockedExchange(&stop_, 1);
            return;
        }
        if (thread_.joinable()) thread_.join();
        InterlockedExchange(&stop_, 0);
        busy_ = true;
        ++generation_;
        KillTimer(window_, kCopyFeedbackTimer);
        SetWindowTextW(copy_, Text(L"Copy report", L"Копировать отчёт"));
        const auto currentGeneration = generation_;
        HWND destination = window_;
        statusKind_ = StatusKind::Scanning;
        RenderStatus();
        UpdateButtons();
        const DWORD timerError = ArmTimer(kCompletionTimer, 200);
        if (timerError) { FailScanStart(timerError); return; }
        try {
            thread_ = std::thread([this, destination, path = selected_, currentGeneration, extended = !waiting_]() {
                uint32_t error = 0;
                try {
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
                    auto scan = regressionCheck_ && !regressionD3Owned_ && !regressionMappingOwned_ ?
                        RegressionScan(path) : (!d4Origin_.empty() ? RunIsolatedScan(path, &stop_, true) :
                        (extended ? RunExtendedDiagnosticScan(path, &stop_) : RunIsolatedScan(path, &stop_)));
#else
                    auto scan = !d4Origin_.empty() ? RunIsolatedScan(path, &stop_, true) :
                        (extended ? RunExtendedDiagnosticScan(path, &stop_) : RunIsolatedScan(path, &stop_));
#endif
                    std::lock_guard<std::mutex> lock(resultMutex_);
                    pendingResult_.Publish(currentGeneration, std::move(scan));
                } catch (const std::bad_alloc&) {
                    error = ERROR_NOT_ENOUGH_MEMORY;
                } catch (...) {
                    error = ERROR_GEN_FAILURE;
                }
                if (error) {
                    std::lock_guard<std::mutex> lock(resultMutex_);
                    pendingResult_.PublishFailure(currentGeneration, error);
                }
                // A failed post does not lose the owned completion.
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
                if (regressionCheck_ && !regressionD3Owned_ && path == L"fixture:B") return;
#endif
                PostMessageW(destination, kResultMessage,
                             static_cast<WPARAM>(currentGeneration), 0);
            });
        } catch (const std::bad_alloc&) {
            FailScanStart(ERROR_NOT_ENOUGH_MEMORY);
        } catch (...) {
            FailScanStart(ERROR_GEN_FAILURE);
        }
    }
    void StartDeleteProbe() {
        if (!CanDeleteProbe()) return;
        if (thread_.joinable()) thread_.join();
        InterlockedExchange(&stop_, 0);
        busy_ = probeBusy_ = true;
        deleteProbe_ = {};
        const auto currentGeneration = ++generation_;
        const TargetIdentity expected{result_.targetVolume, result_.targetFileId};
        HWND destination = window_;
        KillTimer(window_, kCopyFeedbackTimer);
        SetWindowTextW(copy_, Text(L"Copy report", L"Копировать отчёт"));
        statusKind_ = StatusKind::Probing;
        RenderStatus();
        UpdateButtons();
        const DWORD timerError = ArmTimer(kCompletionTimer, 200);
        if (timerError) {
            busy_ = probeBusy_ = false;
            deleteProbe_ = {DeleteProbeStatus::Unavailable, timerError};
            ShowDeleteProbe();
            return;
        }
        try {
            thread_ = std::thread([this, destination, path = selected_, expected, currentGeneration]() {
                DeleteProbeResult probe{DeleteProbeStatus::Unavailable, ERROR_GEN_FAILURE};
                try {
                    probe = RunIsolatedDeleteProbe(path, expected, &stop_);
                } catch (const std::bad_alloc&) {
                    probe.error = ERROR_NOT_ENOUGH_MEMORY;
                } catch (...) {}
                {
                    std::lock_guard<std::mutex> lock(resultMutex_);
                    pendingDeleteProbe_.Publish(currentGeneration, PendingDeleteProbe{expected, probe});
                }
                PostMessageW(destination, kResultMessage, static_cast<WPARAM>(currentGeneration), 0);
            });
        } catch (...) {
            KillTimer(window_, kCompletionTimer);
            busy_ = probeBusy_ = false;
            deleteProbe_ = {DeleteProbeStatus::Unavailable, ERROR_GEN_FAILURE};
            ShowDeleteProbe();
        }
    }
    void ShowDeleteProbe() {
        statusKind_ = StatusKind::Probe;
        RenderStatus();
        UpdateButtons();
    }
    void FinishDeleteProbe(const PendingDeleteProbe& probe, uint64_t requestedGeneration) {
        KillTimer(window_, kCompletionTimer);
        if (thread_.joinable()) thread_.join();
        busy_ = probeBusy_ = false;
        // A new selection supersedes the whole observation, including failures.
        if (pending_) {
            pending_ = false;
            Start();
            return;
        }
        if (!DeleteProbeResultCurrent(false, requestedGeneration, generation_, probe.expected, result_)) {
            deleteProbe_ = {};
            RefreshList();
            UpdateButtons();
            return;
        }
        deleteProbe_ = probe.observation;
        ShowDeleteProbe();
    }
    bool D3ForceRequested() const {
        return kD3ForceUiAvailable && Ordinary() && LoadPreferences().forceClose &&
            RequireOrdinaryToken() == ERROR_SUCCESS;
    }
    bool D3ForcePreflightAccepted(const D3ReviewResult& review) const noexcept {
        // Technical readiness is not role recognition or confirmation.
        const auto now = GetTickCount64();
        return kD3ForceUiAvailable && review.status == D3ReviewStatus::ForceReady && !review.error &&
            review.observedAt && now >= review.observedAt && now - review.observedAt <= kD3PreflightFreshMs;
    }
    void ConfirmD3Review(int row, const D3Selection& selection) {
        const auto index = ProcessIndex(row);
        if (!index || !D3ForceRequested() ||
            D3SelectionFor(result_, *index, generation_, GetCurrentProcessId()) != selection) return;
        std::wstring warning = ProcessDetails(result_.hits[*index], english_, false);
        warning += L"\r\n\r\n" + std::wstring(Text(L"Selected file: ", L"Выбранный файл: ")) + selected_;
        warning += Text(L"\r\n\r\nSave your work and try closing the application normally first. "
                        L"Forced termination can lose unsaved data, corrupt files and cause application failure. "
                        L"Windows cannot reliably identify every security or service role. "
                        L"Choose Yes only if you recognize this exact ordinary application, it is not system or security software or a service, "
                        L"you tried normal closure, and you want to force-terminate this one process after fresh verification. "
                        L"If unsure, choose No.",
                        L"\r\n\r\nСначала сохраните данные и попробуйте штатно закрыть приложение. "
                        L"Принудительное завершение может привести к потере данных, повреждению файлов и сбою приложения. "
                        L"Windows не может достоверно определить все служебные и защитные роли. "
                        L"Выберите «Да» только если узнали именно это обычное приложение, оно не является системным, защитным ПО или службой, "
                        L"штатное закрытие уже опробовано и вы хотите принудительно завершить только этот процесс после повторной проверки. "
                        L"Если сомневаетесь, выберите «Нет».");
        const ULONGLONG started = GetTickCount64();
        settingsOpen_ = d3Confirming_ = true;
        d3ConfirmationChanged_ = false;
        const int choice = MessageBoxW(window_, warning.c_str(),
            Text(L"LockPeek - Confirm forced application close", L"LockPeek - Подтверждение принудительного завершения"),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING);
        settingsOpen_ = d3Confirming_ = false;
        if (choice != IDYES || d3ConfirmationChanged_ || !IsWindow(window_) ||
            !IsWindowVisible(window_) || !IsWindowEnabled(window_)) return;
        const int selectedRow = ListView_GetNextItem(list_, -1, LVNI_SELECTED);
        const auto currentIndex = ProcessIndex(selectedRow);
        if (!currentIndex) return;
        const auto current = D3SelectionFor(result_, *currentIndex, generation_, GetCurrentProcessId());
        if (!current || !D3ConfirmationCurrent(selection, *current, started, GetTickCount64(), D3ForceRequested())) return;
        StartD3Review(selectedRow, D3ReviewPurpose::ConfirmedPreflight, started);
    }
    bool D4CallerContext() const {
        return d4Origin_.empty() ? Ordinary() && RequireOrdinaryToken() == ERROR_SUCCESS :
            ValidateD4ElevationOrigin(d4Origin_);
    }
    bool D4HandleActionRequested() const {
        return kD4HandleCloseUiAvailable && sessionHandleClose_ && D4CallerContext();
    }
    bool D4PreflightAccepted(const D4ReviewResult& review, ULONGLONG now) const noexcept {
        return kD4HandleCloseUiAvailable && review.status == D4ReviewStatus::Eligible &&
            !review.error && D4ScopedSelectionReady(review.scope) && review.observedAt && review.slot && review.retained &&
            review.retained->value && review.retained->value != INVALID_HANDLE_VALUE &&
            now >= review.observedAt && now - review.observedAt <= kD3PreflightFreshMs;
    }
    void ConfirmD4Close(int row, const D4Selection& observed, const D4ReviewResult& review) {
        const auto index = ProcessIndex(row);
        if (!index || !D4HandleActionRequested() || !observed.slot) return;
        const auto current = D4ActionSelectionFor(result_, *index, generation_, GetCurrentProcessId(),
            D4CallerContext(), D4HandleActionRequested(), !d4Origin_.empty());
        if (!current || current->process != observed.process || current->file != observed.file ||
            current->generation != observed.generation) return;
        std::wstring warning = ProcessDetails(result_.hits[*index], english_, false);
        warning += L"\r\n\r\n" + std::wstring(Text(L"Selected file: ", L"Выбранный файл: ")) + selected_;
        warning += L"\r\n" + std::wstring(Text(L"Observed handle: ", L"Наблюдаемый дескриптор: ")) +
            D4HandleLabel(observed.slot);
        warning += L"\r\n" + std::wstring(Text(L"Inspected candidate records: ", L"Обработано записей-кандидатов: ")) +
            std::to_wstring(review.scope.candidates) + L"; " +
            Text(L"uncertain other candidates: ", L"неопределённых других кандидатов: ") +
            std::to_wstring(review.scope.uncertain);
        warning += Text(L"\r\n\r\nSave unsaved work first and try closing the application normally. "
                        L"This expert action attempts to close the one observed handle in the selected process. "
                        L"The remote handle slot is not frozen: it can be reused between validation and action, so the single source-close call can close an unrelated object. "
                        L"Handle closure is not atomic, can crash or corrupt an application, and can cause data loss. "
                        L"Other handles may remain and deletion is not guaranteed. "
                        L"Choose Yes only if you understand this slot-reuse risk, the target is not system, security or service software, "
                        L"and you want this one attempt after fresh verification. If unsure, choose No.",
                        L"\r\n\r\nСначала сохраните несохранённые данные и попробуйте штатно закрыть приложение. "
                        L"Это экспертное действие пытается закрыть один наблюдаемый дескриптор в выбранном процессе. "
                        L"Удалённый слот дескриптора не зафиксирован: он может быть повторно использован между проверкой и действием, поэтому единственный вызов закрытия источника может закрыть посторонний объект. "
                        L"Закрытие дескриптора не атомарно, может привести к сбою или повреждению приложения и потере данных. "
                        L"Другие дескрипторы могут остаться, удаление не гарантировано. "
                        L"Выберите «Да» только если понимаете риск повторного использования слота, цель не является системным, защитным или служебным ПО "
                        L"и вы хотите выполнить одну попытку после повторной проверки. Если сомневаетесь, выберите «Нет».");
        const ULONGLONG started = GetTickCount64();
        settingsOpen_ = d3Confirming_ = true;
        d3ConfirmationChanged_ = false;
        const int choice = MessageBoxW(window_, warning.c_str(),
            Text(L"LockPeek - Confirm foreign handle close", L"LockPeek - Подтверждение закрытия чужого дескриптора"),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING);
        settingsOpen_ = d3Confirming_ = false;
        if (choice != IDYES || d3ConfirmationChanged_ || !IsWindow(window_) ||
            !IsWindowVisible(window_) || !IsWindowEnabled(window_)) return;
        const int selectedRow = ListView_GetNextItem(list_, -1, LVNI_SELECTED);
        const auto currentIndex = ProcessIndex(selectedRow);
        if (!currentIndex) return;
        const auto updated = D4ActionSelectionFor(result_, *currentIndex, generation_, GetCurrentProcessId(),
            D4CallerContext(), D4HandleActionRequested(), !d4Origin_.empty());
        if (!updated || !D4ConfirmationCurrent(observed, *updated, started, GetTickCount64(),
                D4HandleActionRequested())) return;
        StartD4Close(selectedRow, observed, review.retained, started);
    }
    void FinishD3Review(const PendingD3Review& review) {
        KillTimer(window_, kCompletionTimer);
        if (thread_.joinable()) thread_.join();
        // Keep the confirmed selection and action controls locked until its
        // result is acknowledged; a reentrant file drop must not redirect
        // the mandatory rescan to another file.
        d4Executing_ = review.purpose == D3ReviewPurpose::D4Confirmed;
        busy_ = d3Busy_ = d3Executing_ =
            review.purpose == D3ReviewPurpose::ConfirmedPreflight || d4Executing_;
        if (pending_ && review.purpose != D3ReviewPurpose::ConfirmedPreflight &&
            review.purpose != D3ReviewPurpose::D4Confirmed) {
            pending_ = false;
            Start();
            return;
        }
        pending_ = false;
        statusKind_ = d3PreviousStatus_;
        RenderStatus();
        UpdateButtons();
        if (review.purpose == D3ReviewPurpose::D4Confirmed) {
            // A source-close call may have changed the remote slot even when
            // the API reported failure. Report the observation and rescan same file.
            const auto description = D4CloseDescription(review.d4Close, english_);
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
            if (regressionD3Owned_) {
                regressionD4CloseResult_ = review.d4Close;
                std::printf("D4 native confirmed result status=%u error=%lu calls=%u api=%d slotAfter=%u\n",
                    static_cast<unsigned>(review.d4Close.status), review.d4Close.error,
                    review.d4Close.sourceCloseCalls, review.d4Close.apiSuccess ? 1 : 0,
                    static_cast<unsigned>(review.d4Close.slotAfter));
            }
#endif
            settingsOpen_ = true;
            MessageBoxW(window_, description.c_str(), L"LockPeek", MB_OK | MB_ICONWARNING);
            settingsOpen_ = false;
            busy_ = d3Busy_ = d3Executing_ = d4Executing_ = false;
            if (review.d4Close.status == D4CloseStatus::ActionAccessDeniedBeforeClose &&
                Ordinary() && D4HandleActionRequested()) {
                const auto stillSelected = [&]() {
                    const int row = ListView_GetNextItem(list_, -1, LVNI_SELECTED);
                    LVITEMW item{};
                    item.mask = LVIF_PARAM;
                    item.iItem = row;
                    if (row < 0 || !ListView_GetItem(list_, &item) || item.lParam < 0 ||
                        static_cast<size_t>(item.lParam) >= result_.hits.size()) return false;
                    const auto current = D4ActionSelectionFor(result_, static_cast<size_t>(item.lParam),
                        generation_, GetCurrentProcessId(), D4CallerContext(), D4HandleActionRequested(), !d4Origin_.empty());
                    // The offer starts a fresh scan and transfers no slot, so the
                    // confirmed selection's slot must not gate the fresh offer.
                    return current && current->process == review.d4Selection.process &&
                        current->file == review.d4Selection.file &&
                        current->generation == review.d4Selection.generation;
                };
                const auto path = selected_;
                if (stillSelected()) {
                    settingsOpen_ = true;
                    const int choice = MessageBoxW(window_,
                        Text(L"The confirmed handle action was blocked by access denial before any source-close call. No handle was closed and the action will not be retried. Open a separate elevated Expert Mode instance for a fresh scan and confirmation? No file, process, slot or consent will be transferred.",
                             L"Подтверждённое действие заблокировано отказом в доступе до вызова закрытия источника. Ни один дескриптор не закрыт, повтор действия не выполняется. Открыть отдельный экземпляр экспертного режима с повышением для новой проверки и подтверждения? Файл, процесс, слот и согласие не передаются."),
                        Text(L"LockPeek - Fresh Expert Mode", L"LockPeek - Новый экспертный режим"),
                        MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION);
                    settingsOpen_ = false;
                    if (choice == IDYES && selected_ == path && stillSelected())
                        Elevate(true, true, true);
                }
            }
            d4PostActionPath_ = selected_;
            d4PostActionIdentity_ = review.d4Selection.file;
            Start();
            return;
        }
        if (review.purpose == D3ReviewPurpose::D4Preflight) {
            const int row = ListView_GetNextItem(list_, -1, LVNI_SELECTED);
            const auto index = ProcessIndex(row);
            if (!index || !IsWindowVisible(window_) || !IsWindowEnabled(window_) ||
                InterlockedCompareExchange(&stop_, 0, 0)) return;
            const auto current = D4ActionSelectionFor(result_, *index, generation_, GetCurrentProcessId(),
                D4CallerContext(), D4HandleActionRequested(), !d4Origin_.empty());
            if (!current || current->process != review.d4Selection.process ||
                current->file != review.d4Selection.file ||
                current->generation != review.d4Selection.generation) return;
            if (D4PreflightAccepted(review.d4Review, GetTickCount64()) && review.d4Review.slot) {
                D4Selection observed{review.d4Selection.process, review.d4Selection.file,
                    review.d4Selection.generation, review.d4Review.slot};
                ConfirmD4Close(row, observed, review.d4Review);
                return;
            }
            std::wstring detail = ProcessDetails(result_.hits[*index], english_, false);
            detail += L"\r\n\r\n" + std::wstring(Text(L"Selected file: ", L"Выбранный файл: ")) + selected_;
            detail += L"\r\n\r\n" + D4ReviewDescription(review.d4Review, english_);
            settingsOpen_ = true;
            ShowReadOnlyTextDialog(window_, english_, preferences_.theme,
                Text(L"LockPeek - Handle closure check", L"LockPeek - Проверка закрытия дескриптора"), detail);
            settingsOpen_ = false;
            if (!D4ActionElevationOffer(review.d4Review) || !Ordinary()) return;
            const auto currentIndex = ProcessIndex(ListView_GetNextItem(list_, -1, LVNI_SELECTED));
            if (!currentIndex || busy_ || waiting_ || InterlockedCompareExchange(&stop_, 0, 0) ||
                !IsWindowVisible(window_) || !IsWindowEnabled(window_) ||
                !D4ActionElevationCurrent(review.d4Selection,
                    D4ActionSelectionFor(result_, *currentIndex, generation_, GetCurrentProcessId(),
                        D4CallerContext(),
                        D4HandleActionRequested(), !d4Origin_.empty()))) return;
            const auto path = selected_;
            settingsOpen_ = true;
            const int choice = MessageBoxW(window_,
                Text(L"Access was denied during the handle closure review. Open a separate administrator Expert Mode instance? "
                     L"No handle will be closed, no confirmation or slot is transferred, and the new instance starts a fresh scan with fresh selection. "
                     L"The same split-token user and logon are required. No debug privilege is used for the action.",
                     L"При проверке закрытия дескриптора получен отказ в доступе. Открыть отдельный экземпляр экспертного режима с правами администратора? "
                     L"Дескрипторы не будут закрыты, подтверждение и слот не передаются, а новый экземпляр начнёт новую проверку с новым выбором. "
                     L"Требуется тот же пользователь и связанный сеанс входа. Привилегия отладки для действия не используется."),
                Text(L"LockPeek - Request Expert Mode elevation", L"LockPeek - Запрос повышения для экспертного режима"),
                MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION);
            settingsOpen_ = false;
            const auto finalIndex = ProcessIndex(ListView_GetNextItem(list_, -1, LVNI_SELECTED));
            if (!finalIndex || busy_ || waiting_ || selected_ != path || !IsWindowVisible(window_) ||
                !IsWindowEnabled(window_) || InterlockedCompareExchange(&stop_, 0, 0) ||
                !D4ActionElevationCurrent(review.d4Selection,
                    D4ActionSelectionFor(result_, *finalIndex, generation_, GetCurrentProcessId(),
                        D4CallerContext(),
                        D4HandleActionRequested(), !d4Origin_.empty()))) return;
            if (choice == IDYES) Elevate(true, true, true);
            else if (choice == IDNO) {
                statusKind_ = StatusKind::ElevationDeclined;
                RenderStatus();
            }
            return;
        }
        if (review.purpose == D3ReviewPurpose::ConfirmedPreflight) {
            // An action may have occurred even when the target is no longer visible.
            // Report the actual result and rescan; never silently drop it.
            const auto description = D3ExecutionDescription(review.observation, english_);
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
            if (regressionD3Owned_)
                std::printf("D3 native confirmed result status=%u error=%lu\n",
                    static_cast<unsigned>(review.observation.status), review.observation.error);
#endif
            settingsOpen_ = true;
            MessageBoxW(window_, description.c_str(), L"LockPeek", MB_OK |
                (review.observation.status == D3ReviewStatus::Terminated ? MB_ICONINFORMATION : MB_ICONWARNING));
            settingsOpen_ = false;
            busy_ = d3Busy_ = d3Executing_ = false;
            Start();
            return;
        }
        const int row = ListView_GetNextItem(list_, -1, LVNI_SELECTED);
        const auto index = ProcessIndex(row);
        if (!index || !IsWindowVisible(window_) || !IsWindowEnabled(window_) ||
            InterlockedCompareExchange(&stop_, 0, 0) ||
            D3SelectionFor(result_, *index, generation_, GetCurrentProcessId()) != review.selection) return;
        if (review.purpose == D3ReviewPurpose::ForcePreflight && D3ForceRequested() &&
            D3ForcePreflightAccepted(review.observation)) {
            ConfirmD3Review(row, review.selection);
            return;
        }
        const bool handleReview = review.purpose == D3ReviewPurpose::HandleDiagnostic;
        if (handleReview && !D4ReviewSelectionFor(result_, *index, generation_, GetCurrentProcessId(), Ordinary()))
            return;
        std::wstring detail = ProcessDetails(result_.hits[*index], english_, false);
        if (handleReview)
            detail += L"\r\n\r\n" + std::wstring(Text(L"Selected file: ", L"Выбранный файл: ")) + selected_;
        detail += L"\r\n\r\n" + D3ReviewDescription(review.observation, english_, handleReview);
        settingsOpen_ = true;
        ShowReadOnlyTextDialog(window_, english_, preferences_.theme,
            handleReview ? Text(L"LockPeek - Read-only handle review", L"LockPeek - Проверка дескрипторов") :
                Text(L"LockPeek - Review application close", L"LockPeek - Проверка завершения приложения"), detail);
        settingsOpen_ = false;
        if (!handleReview || !D4DiagnosticElevationOffer(review.observation) || !Ordinary()) return;
        const auto currentIndex = ProcessIndex(ListView_GetNextItem(list_, -1, LVNI_SELECTED));
        if (!currentIndex || busy_ || waiting_ || !D4DiagnosticElevationCurrent(review.selection,
                D4ReviewSelectionFor(result_, *currentIndex, generation_, GetCurrentProcessId(),
                    Ordinary() && RequireOrdinaryToken() == ERROR_SUCCESS)) ||
            InterlockedCompareExchange(&stop_, 0, 0) || !IsWindowVisible(window_) || !IsWindowEnabled(window_)) return;
        const auto path = selected_;
        settingsOpen_ = true;
        const int choice = MessageBoxW(window_,
            Text(L"Access was denied during the read-only review. Open a separate administrator Expert Mode instance? "
                 L"No handle will be closed and no operation will be replayed. The same split-token user and logon are required. No debug privilege is used for the action.",
                 L"При проверке получен отказ в доступе. Открыть отдельный экземпляр экспертного режима с правами администратора? "
                 L"Дескрипторы не будут закрыты, операция не будет повторена. Требуется тот же пользователь и связанный сеанс входа. Привилегия отладки для действия не используется."),
            Text(L"LockPeek - Request Expert Mode elevation", L"LockPeek - Запрос повышения для экспертного режима"),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION);
        settingsOpen_ = false;
        const auto finalIndex = ProcessIndex(ListView_GetNextItem(list_, -1, LVNI_SELECTED));
        if (!finalIndex || busy_ || waiting_ || selected_ != path || !IsWindowVisible(window_) ||
            !IsWindowEnabled(window_) || InterlockedCompareExchange(&stop_, 0, 0) ||
            !D4DiagnosticElevationCurrent(review.selection,
                D4ReviewSelectionFor(result_, *finalIndex, generation_, GetCurrentProcessId(),
                    Ordinary() && RequireOrdinaryToken() == ERROR_SUCCESS))) return;
        if (choice == IDYES) Elevate(true);
        else if (choice == IDNO) {
            statusKind_ = StatusKind::ElevationDeclined;
            RenderStatus();
        }
    }
    void StartD3Review(int row, D3ReviewPurpose purpose = D3ReviewPurpose::Diagnostic,
                       ULONGLONG confirmationStarted = 0) {
        if ((purpose == D3ReviewPurpose::ForcePreflight || purpose == D3ReviewPurpose::ConfirmedPreflight) &&
            !D3ForceRequested()) return;
        const auto index = ProcessIndex(row);
        if (!index || !Ordinary() || !RevealPathEligible(selected_)) return;
        if (purpose == D3ReviewPurpose::HandleDiagnostic &&
            !D4ReviewSelectionFor(result_, *index, generation_, GetCurrentProcessId(), Ordinary())) return;
        const auto captured = D3SelectionFor(result_, *index, generation_, GetCurrentProcessId());
        if (!captured || generation_ == UINT64_MAX) return;
        if (thread_.joinable()) thread_.join();
        InterlockedExchange(&stop_, 0);
        auto selection = *captured;
        selection.generation = ++generation_;
        busy_ = d3Busy_ = true;
        d3Executing_ = purpose == D3ReviewPurpose::ConfirmedPreflight;
        d3PreviousStatus_ = statusKind_;
        statusKind_ = purpose == D3ReviewPurpose::HandleDiagnostic ?
            StatusKind::ReviewingHandles : StatusKind::ReviewingClose;
        RenderStatus();
        UpdateButtons();
        const DWORD timerError = ArmTimer(kCompletionTimer, 200);
        if (timerError) {
            FinishD3Review({selection, {D3ReviewStatus::Unavailable, timerError}, purpose, confirmationStarted});
            return;
        }
        const HWND destination = window_;
        try {
            thread_ = std::thread([this, destination, path = selected_, image = result_.hits[*index].image,
                                   selection, purpose, confirmationStarted]() {
                D3ReviewResult observation{};
                try {
                    if (purpose == D3ReviewPurpose::Diagnostic || purpose == D3ReviewPurpose::HandleDiagnostic)
                        observation = RunIsolatedD3Review(path, selection, &stop_);
                    else if (purpose == D3ReviewPurpose::ForcePreflight)
                        observation = RunIsolatedD3Preflight(path, selection, image, &stop_);
                    else if (purpose == D3ReviewPurpose::ConfirmedPreflight)
                        observation = RunConfirmedD3Close(path, selection, image, confirmationStarted, &stop_);
                }
                catch (const std::bad_alloc&) { observation.error = ERROR_NOT_ENOUGH_MEMORY; }
                catch (...) {}
                {
                    std::lock_guard<std::mutex> lock(resultMutex_);
                    pendingD3Review_.Publish(selection.generation,
                        PendingD3Review{selection, observation, purpose, confirmationStarted});
                }
                PostMessageW(destination, kResultMessage, static_cast<WPARAM>(selection.generation), 0);
            });
        } catch (...) {
            FinishD3Review({selection, {D3ReviewStatus::Unavailable, ERROR_GEN_FAILURE}, purpose, confirmationStarted});
        }
    }
    void StartD4Preflight(int row) {
        if (!D4HandleActionRequested() || !RevealPathEligible(selected_)) return;
        const auto index = ProcessIndex(row);
        if (!index) return;
        const auto captured = D4ActionSelectionFor(result_, *index, generation_, GetCurrentProcessId(),
            D4CallerContext(), D4HandleActionRequested(), !d4Origin_.empty());
        if (!captured || generation_ == UINT64_MAX) return;
        if (thread_.joinable()) thread_.join();
        InterlockedExchange(&stop_, 0);
        auto selection = *captured;
        selection.generation = ++generation_;
        selection.slot = 0;
        busy_ = d3Busy_ = true;
        d3Executing_ = d4Executing_ = false;
        d3PreviousStatus_ = statusKind_;
        statusKind_ = StatusKind::ReviewingHandleClose;
        RenderStatus();
        UpdateButtons();
        const DWORD timerError = ArmTimer(kCompletionTimer, 200);
        if (timerError) {
            PendingD3Review failed{};
            failed.purpose = D3ReviewPurpose::D4Preflight;
            failed.d4Selection = selection;
            failed.d4Review = {D4ReviewStatus::Unavailable, timerError};
            FinishD3Review(failed);
            return;
        }
        const HWND destination = window_;
        try {
            thread_ = std::thread([this, destination, path = selected_, image = result_.hits[*index].image,
                                   selection]() {
                D4ReviewResult review{};
                try {
                    review = RunIsolatedD4Preflight(path, selection, image, &stop_, d4Origin_);
                }
                catch (const std::bad_alloc&) { review = {D4ReviewStatus::Unavailable, ERROR_NOT_ENOUGH_MEMORY}; }
                catch (...) {}
                {
                    PendingD3Review pending{};
                    pending.purpose = D3ReviewPurpose::D4Preflight;
                    pending.d4Selection = selection;
                    pending.d4Review = review;
                    std::lock_guard<std::mutex> lock(resultMutex_);
                    pendingD3Review_.Publish(selection.generation, std::move(pending));
                }
                PostMessageW(destination, kResultMessage, static_cast<WPARAM>(selection.generation), 0);
            });
        } catch (...) {
            PendingD3Review failed{};
            failed.purpose = D3ReviewPurpose::D4Preflight;
            failed.d4Selection = selection;
            failed.d4Review = {D4ReviewStatus::Unavailable, ERROR_GEN_FAILURE};
            FinishD3Review(failed);
        }
    }
    void StartD4Close(int row, const D4Selection& observed,
                      std::shared_ptr<D4RetainedObject> confirmedObject, ULONGLONG started) {
        if (!D4HandleActionRequested() || !RevealPathEligible(selected_)) return;
        const auto index = ProcessIndex(row);
        if (!index || !observed.slot || !confirmedObject || !confirmedObject->value ||
            confirmedObject->value == INVALID_HANDLE_VALUE || generation_ == UINT64_MAX) return;
        const auto current = D4ActionSelectionFor(result_, *index, generation_, GetCurrentProcessId(),
            D4CallerContext(), D4HandleActionRequested(), !d4Origin_.empty());
        if (!current || current->process != observed.process || current->file != observed.file ||
            current->generation != observed.generation) return;
        if (thread_.joinable()) thread_.join();
        InterlockedExchange(&stop_, 0);
        auto selection = observed;
        selection.generation = ++generation_;
        busy_ = d3Busy_ = true;
        d3Executing_ = d4Executing_ = true;
        d3PreviousStatus_ = statusKind_;
        statusKind_ = StatusKind::ReviewingClose;
        RenderStatus();
        UpdateButtons();
        const DWORD timerError = ArmTimer(kCompletionTimer, 200);
        if (timerError) {
            PendingD3Review failed{};
            failed.purpose = D3ReviewPurpose::D4Confirmed;
            failed.d4Selection = selection;
            failed.d4Close = {D4CloseStatus::Refused, timerError, 0};
            FinishD3Review(failed);
            return;
        }
        const HWND destination = window_;
        const bool sessionOptIn = sessionHandleClose_;
        try {
            thread_ = std::thread([this, destination, path = selected_, image = result_.hits[*index].image,
                                   selection, confirmedObject = std::move(confirmedObject), started, sessionOptIn]() {
                D4CloseResult outcome{};
                try {
                    outcome = RunConfirmedD4Close(path, selection, image, confirmedObject,
                                                  sessionOptIn, started, &stop_, d4Origin_);
                }
                catch (const std::bad_alloc&) { outcome = {D4CloseStatus::Refused, ERROR_NOT_ENOUGH_MEMORY, 0}; }
                catch (...) {}
                {
                    PendingD3Review pending{};
                    pending.purpose = D3ReviewPurpose::D4Confirmed;
                    pending.d4Selection = selection;
                    pending.d4Close = outcome;
                    std::lock_guard<std::mutex> lock(resultMutex_);
                    pendingD3Review_.Publish(selection.generation, std::move(pending));
                }
                PostMessageW(destination, kResultMessage, static_cast<WPARAM>(selection.generation), 0);
            });
        } catch (...) {
            PendingD3Review failed{};
            failed.purpose = D3ReviewPurpose::D4Confirmed;
            failed.d4Selection = selection;
            failed.d4Close = {D4CloseStatus::Refused, ERROR_GEN_FAILURE, 0};
            FinishD3Review(failed);
        }
    }
    void DrainCompletion() {
        if (!busy_) return;
        uint32_t error = 0;
        if (d3Busy_) {
            PendingD3Review incoming{};
            {
                std::lock_guard<std::mutex> lock(resultMutex_);
                if (!pendingD3Review_.Take(generation_, false, incoming, error)) return;
            }
            FinishD3Review(incoming);
            return;
        }
        if (probeBusy_) {
            PendingDeleteProbe incoming{};
            {
                std::lock_guard<std::mutex> lock(resultMutex_);
                if (!pendingDeleteProbe_.Take(generation_, false, incoming, error)) return;
            }
            FinishDeleteProbe(incoming, generation_);
            return;
        }
        {
            std::lock_guard<std::mutex> lock(resultMutex_);
            if (!pendingResult_.Take(generation_, pending_, result_, error)) return;
        }
        if (!pending_ && error) {
            result_ = {};
            result_.win32Error = error;
            result_.partial = true;
        }
        Finish();
    }
    void Select(const std::wstring& path) {
        if (path.empty() || d3Executing_) return;
        if (d3Confirming_) d3ConfirmationChanged_ = true;
        waiting_ = false;
        KillTimer(window_, kWaitTimer);
        selected_ = path;
        d4PostActionPath_.clear();
        d4PostActionIdentity_.reset();
        result_ = {};
        deleteProbe_ = {};
        hadMatches_ = false;
        waitIdentity_ = {};
        SetWindowTextW(file_, selected_.c_str());
        ListView_DeleteAllItems(list_);
        Start();
    }
    void BatchSelectionError() {
        settingsOpen_ = true;
        MessageBoxW(window_, Text(
            L"Select two to eight supported absolute drive-letter file paths in ordinary mode.",
            L"Выберите от двух до восьми файлов с поддерживаемыми абсолютными путями в обычном режиме."),
            L"LockPeek", MB_OK | MB_ICONWARNING);
        settingsOpen_ = false;
    }
    bool LaunchDiagnosticWindow(const std::wstring& arguments) {
        if (!Ordinary() || RequireOrdinaryToken() != ERROR_SUCCESS ||
            d3Executing_ || d3Confirming_ || settingsOpen_) return false;
        // Separate nonresident diagnostic window; no single-file action
        // state, credentials or inheritable handles cross this boundary.
        std::wstring exe(32768, L'\0');
        const DWORD length = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
        if (!length || length >= exe.size()) return false;
        exe.resize(length);
        std::wstring command = QuoteArgument(exe) + arguments;
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE, 0,
                            nullptr, nullptr, &si, &pi)) return false;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return true;
    }
    void DiagnosticWindowError() {
        settingsOpen_ = true;
        MessageBoxW(window_, Text(L"Could not open the diagnostic window.", L"Не удалось открыть окно диагностики."),
                    L"LockPeek", MB_OK | MB_ICONERROR);
        settingsOpen_ = false;
    }
    void OpenSelectedPaths(const std::vector<std::wstring>& paths) {
        if (d3Executing_ || d3Confirming_ || settingsOpen_) return;
        if (paths.size() == 1) { Select(paths.front()); return; }
        if (!Ordinary() || RequireOrdinaryToken() != ERROR_SUCCESS ||
            paths.size() < 2 || !ValidDiagnosticPaths(paths)) {
            BatchSelectionError();
            return;
        }
        std::wstring arguments = L" --files";
        for (const auto& path : paths) arguments += L" " + QuoteArgument(path);
        if (!LaunchDiagnosticWindow(arguments)) DiagnosticWindowError();
    }
    HRESULT PickFolder(std::wstring& path) {
        const HRESULT initialized = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        if (FAILED(initialized)) return initialized;
        struct Apartment { ~Apartment() { CoUninitialize(); } } apartment;
        IFileOpenDialog* dialog = nullptr;
        HRESULT hr = CoCreateInstance(__uuidof(FileOpenDialog), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog));
        if (FAILED(hr)) return hr;
        struct DialogGuard { IFileOpenDialog* p; ~DialogGuard() { p->Release(); } } ownedDialog{dialog};
        FILEOPENDIALOGOPTIONS options{};
        hr = dialog->GetOptions(&options);
        if (SUCCEEDED(hr)) hr = dialog->SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM |
            FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR | FOS_DONTADDTORECENT);
        if (SUCCEEDED(hr)) hr = dialog->SetTitle(Text(L"Choose folder", L"Выбрать папку"));
        if (SUCCEEDED(hr)) hr = dialog->Show(window_);
        if (FAILED(hr)) return hr;
        IShellItem* item = nullptr;
        hr = dialog->GetResult(&item);
        if (FAILED(hr)) return hr;
        struct ItemGuard { IShellItem* p; ~ItemGuard() { p->Release(); } } ownedItem{item};
        PWSTR raw = nullptr;
        hr = item->GetDisplayName(SIGDN_FILESYSPATH, &raw);
        struct PathGuard { PWSTR p; ~PathGuard() { CoTaskMemFree(p); } } ownedPath{raw};
        if (SUCCEEDED(hr) && raw) path = raw;
        return hr;
    }
    void ChooseFolder() {
        if (!Ordinary() || RequireOrdinaryToken() != ERROR_SUCCESS ||
            d3Busy_ || d3Confirming_ || d3Executing_ || settingsOpen_) return;
        settingsOpen_ = true;
        std::wstring path;
        HRESULT hr = E_FAIL;
        try { hr = PickFolder(path); }
        catch (...) { hr = E_OUTOFMEMORY; }
        settingsOpen_ = false;
        if (!IsWindow(window_) || hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) return;
        if (FAILED(hr)) { DiagnosticWindowError(); return; }
        if (!RevealPathEligible(path)) {
            settingsOpen_ = true;
            MessageBoxW(window_, Text(L"Choose a supported local folder (not a drive root).",
                L"Выберите поддерживаемую локальную папку (не корень диска)."),
                L"LockPeek", MB_OK | MB_ICONWARNING);
            settingsOpen_ = false;
            return;
        }
        try {
            if (!LaunchDiagnosticWindow(L" --folder " + QuoteArgument(path))) DiagnosticWindowError();
        } catch (...) { DiagnosticWindowError(); }
    }
    void Choose() {
        if (d3Executing_ || d3Confirming_ || settingsOpen_) return;
        std::wstring name(32768, L'\0');
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = window_;
        ofn.lpstrFile = name.data();
        ofn.nMaxFile = static_cast<DWORD>(name.size());
        ofn.lpstrFilter = Text(L"All files\0*.*\0\0", L"Все файлы\0*.*\0\0");
        ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if (Ordinary()) ofn.Flags |= OFN_ALLOWMULTISELECT;
        if (GetOpenFileNameW(&ofn)) {
            try {
                if (ofn.Flags & OFN_ALLOWMULTISELECT) OpenSelectedPaths(DecodeFileSelection(name));
                else Select(name.c_str());
            } catch (...) { BatchSelectionError(); }
        }
        else if (CommDlgExtendedError() == FNERR_BUFFERTOOSMALL) BatchSelectionError();
    }
    void ToggleWait() {
        if (probeBusy_ || d3Busy_) return;
        if (waiting_) {
            waiting_ = false;
            KillTimer(window_, kWaitTimer);
            if (busy_) InterlockedExchange(&stop_, 1);
            statusKind_ = StatusKind::WaitStopped;
            RenderStatus();
        } else if (!selected_.empty()) {
            const DWORD timerError = ArmTimer(kWaitTimer, 2000);
            if (timerError) {
                statusKind_ = StatusKind::WaitFailed;
                statusError_ = timerError;
                RenderStatus();
                UpdateButtons();
                return;
            }
            waiting_ = true;
            hadMatches_ = !DiagnosticHoldersOmitted(result_) && !result_.hits.empty();
            waitIdentity_ = {};
            if (!DiagnosticHoldersOmitted(result_)) waitIdentity_.Begin(result_);
            if (!busy_) Start();
        }
        UpdateButtons();
    }
    std::wstring Report() const {
        std::wstring report = L"LockPeek " LOCKPEEK_VERSION_WIDE L"\r\n";
        report += Text(L"File: ", L"Файл: ") + selected_ + L"\r\n";
        const auto [waitSummary, waitDetails] = WaitStatusText();
        if (waitSummary && waitDetails) {
            report += Text(L"Waiting observation: ", L"Результат ожидания: ");
            report += waitSummary;
            report += L"\r\n";
            report += waitDetails;
            report += L"\r\n";
        } else if (waiting_) {
            report += Text(L"Waiting active; report reflects the latest recorded scan only.\r\n",
                           L"Ожидание продолжается; отчёт отражает только последнюю проверку.\r\n");
        }
        report += Text(L"Explicit DELETE-access check: ", L"Явная проверка DELETE-доступа: ");
        report += DeleteProbeDescription(deleteProbe_, english_) + L"\r\n";
        if (DiagnosticHoldersOmitted(result_))
            report += BatchHolderSummary(result_, false, english_);
        else report += Text(L"Matching processes: ", L"Совпадающих процессов: ") +
                  std::to_wstring(result_.hits.size()) + L"\r\n";
        if (!DiagnosticHoldersOmitted(result_)) for (const auto& hit : result_.hits) {
            const std::wstring image = hit.image.empty() ?
                Text(L"[unavailable]", L"[недоступно]") : hit.image;
            report += L"PID " + std::to_wstring(hit.pid) + L" | " + image + L" | " +
                      (hit.match == Match::FileId ? L"File ID" :
                       Text(L"Path (heuristic)", L"Путь (эвристика)")) +
                      (hit.service.empty() ?
                       (RecordedImageAvailable(hit) && hit.serviceMetadataUnavailable ?
                        Text(L" | Service metadata unavailable", L" | Сведения о службах недоступны") : L"") :
                       std::wstring(Text(L" | Service: ", L" | Служба: ")) + hit.service) + L"\r\n";
        }
        report += ProvisionalReport(result_, english_);
        report += MappingReport(result_, english_);
        report += Text(L"Target file identity: ", L"Идентичность выбранного файла: ");
        report += result_.targetIdentityAvailable ?
            Text(L"verified in scan", L"подтверждена при проверке") :
            Text(L"unavailable; path matching is heuristic", L"недоступна; сравнение по пути эвристическое");
        report += L"\r\n";
        report += Text(L"Observation: ", L"Результат проверки: ");
        report += DiagnosticIncomplete(result_) ?
            Text(L"incomplete", L"неполный") : Text(L"no recorded incompleteness indicators", L"признаки неполноты не зарегистрированы");
        const auto reasons = DiagnosticReasons(result_, english_);
        if (!reasons.empty()) report += L" (" + reasons + L")";
        report += L"\r\n";
        report += Text(L"Unverified candidates after obtaining process duplication access: ",
                       L"Непроверенные кандидаты при наличии доступа к процессу: ") +
                  std::to_wstring(result_.uninspectable) + L"\r\n";
        report += Text(L"  DuplicateHandle failures: ", L"  Ошибки DuplicateHandle: ") +
                  std::to_wstring(result_.duplicateFailures) + L"\r\n";
        report += Text(L"  Unknown or unsupported file types: ", L"  Неизвестный или неподдерживаемый тип файла: ") +
                  std::to_wstring(result_.unknownFileTypes) + L"\r\n";
        report += Text(L"  Final path unavailable: ", L"  Не удалось получить конечный путь: ") +
                  std::to_wstring(result_.unavailablePaths) + L"\r\n";
        report += Text(L"  Path lookup skipped (candidate File ID unavailable, target ID known): ",
                       L"  Запрос пути пропущен (File ID кандидата недоступен, ID цели известен): ") +
                  std::to_wstring(result_.skippedPathQueries) + L"\r\n";
        report += Text(L"Candidates skipped because process duplication access failed: ",
                       L"Кандидаты, пропущенные из-за отсутствия доступа PROCESS_DUP_HANDLE: ") +
                  std::to_wstring(result_.inaccessibleHandleCandidates) + L"\r\n";
        report += Text(L"Scan diagnostics: visited snapshot records ", L"Диагностика сканирования: обработано записей снимка ") +
                  std::to_wstring(result_.examinedHandles) + L"/" +
                  std::to_wstring(result_.eligibleHandles) +
                  Text(L"; cached negative observations ", L"; отрицательных совпадений из кэша ") +
                  std::to_wstring(result_.cachedNegativeHandles) +
                  Text(L"; elapsed ms ", L"; длительность, мс ") +
                  std::to_wstring(result_.elapsedMs) + L"\r\n";
        report += Text(L"Visited records include skipped candidates; counts are not verified file-holder counts.\r\n",
                       L"Обход записей включает пропуски; счётчики не равны числу подтверждённых держателей файла.\r\n");
        report += Text(L"Concurrent scanner workers: ", L"Параллельных потоков сканирования: ") +
                  std::to_wstring(result_.workersUsed) + L"\r\n";
        const wchar_t* debugState = Text(L"not elevated", L"обычный режим");
        switch (result_.debugPrivilegeStatus) {
        case DebugPrivilegeStatus::DisabledForAction: debugState = Text(L"disabled for Expert Mode", L"выключена для экспертного режима"); break;
        case DebugPrivilegeStatus::Enabled: debugState = Text(L"enabled and verified", L"включена и проверена"); break;
        case DebugPrivilegeStatus::NotAssigned: debugState = Text(L"not assigned to token", L"не назначена токену"); break;
        case DebugPrivilegeStatus::Failed: debugState = Text(L"verification/activation failed", L"ошибка включения или проверки"); break;
        default: break;
        }
        report += std::wstring(L"SeDebugPrivilege: ") + debugState +
                  Text(L"; Win32 error: ", L"; ошибка Win32: ") +
                  std::to_wstring(result_.debugPrivilegeError) + L"\r\n";
        if (result_.slowestOperationStage != ScanStage::None) {
            const wchar_t* stage = L"unknown";
            switch (result_.slowestOperationStage) {
            case ScanStage::OpenProcess: stage = L"OpenProcess"; break;
            case ScanStage::Duplicate: stage = L"DuplicateHandle"; break;
            case ScanStage::FileType: stage = L"GetFileType"; break;
            case ScanStage::FileId: stage = L"FileIdInfo"; break;
            case ScanStage::Path: stage = L"FinalPath"; break;
            default: break;
            }
            report += std::wstring(Text(L"Slowest measured operation: ", L"Самая медленная операция: ")) +
                      stage + L" | PID " + std::to_wstring(result_.slowestOperationPid) +
                      L" | " + std::to_wstring(result_.slowestOperationMs) + L" ms\r\n";
        }
        if (result_.win32Error) {
            report += Text(L"Windows error: ", L"Ошибка Windows: ") +
                      std::to_wstring(result_.win32Error) + L"\r\n";
        }
        if (result_.ntstatus) {
            wchar_t buffer[24]{};
            swprintf_s(buffer, L"0x%08X", result_.ntstatus);
            report += std::wstring(L"NTSTATUS: ") + buffer + L"\r\n";
        }
        if (result_.inaccessible) {
            report += Text(L"Inaccessible processes: ", L"Недоступных процессов: ") +
                      std::to_wstring(result_.inaccessible) + L"\r\n";
            const auto count = result_.inaccessibleProcesses.size();
            report += Text(L"Access diagnostics (unique PIDs, PROCESS_DUP_HANDLE): ",
                           L"Диагностика доступа (уникальные PID, PROCESS_DUP_HANDLE): ") +
                      std::to_wstring(count) + L"/" + std::to_wstring(result_.inaccessible) + L"\r\n";
            if (count < result_.inaccessible) {
                report += Text(L"Details unavailable or limit reached; remaining PIDs omitted.\r\n",
                               L"Детали недоступны или достигнут лимит; остальные PID пропущены.\r\n");
            }
            std::map<DWORD, uint32_t> byError;
            for (const auto& entry : result_.inaccessibleProcesses) ++byError[entry.win32Error];
            report += Text(L"Access failure reasons (captured PIDs):\r\n",
                           L"Причины отказов доступа (учтённые PID):\r\n");
            for (const auto& [error, failures] : byError) {
                report += L"  Win32 " + std::to_wstring(error) + L": " + std::to_wstring(failures);
                const auto description = WindowsMessage(error);
                if (!description.empty()) report += L" (" + description + L")";
                report += L"\r\n";
            }
            report += Text(L"Inaccessible PID details (name only after PID identity verification):\r\n",
                           L"Недоступные PID (имя только при подтверждении идентичности PID):\r\n");
            for (const auto& entry : result_.inaccessibleProcesses) {
                report += L"  PID " + std::to_wstring(entry.pid) + L" | " +
                          (entry.image.empty() ? Text(L"[name unavailable]", L"[имя недоступно]") : entry.image) +
                          L" | Win32 " + std::to_wstring(entry.win32Error) + L"\r\n";
            }
            report += Text(L"Access errors do not prove PPL protection or use of the selected file.\r\n",
                           L"Ошибки доступа не доказывают защиту PPL или использование выбранного файла.\r\n");
        }
        report += Text(L"Not proof of a deletion lock. ", L"Не доказывает блокировку удаления. ");
        report += DiagnosticIncomplete(result_) ?
                  Text(L"Scan incomplete.", L"Проверка неполная.") :
                  Text(L"No other handles are guaranteed to be absent.", L"Отсутствие других дескрипторов не гарантировано.");
        report += L"\r\n";
        return report;
    }
    void CopyFeedback(bool ok) {
        SetWindowTextW(copy_, ok ? Text(L"Copied", L"Скопировано") :
                                   Text(L"Copy failed", L"Не скопировано"));
        SetTimer(window_, kCopyFeedbackTimer, 1800, nullptr);
    }
    bool CopyText(const std::wstring& text) {
        const size_t bytes = (text.size() + 1) * sizeof(wchar_t);
        HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if (!mem) return false;
        void* ptr = GlobalLock(mem);
        if (!ptr) { GlobalFree(mem); return false; }
        std::memcpy(ptr, text.c_str(), bytes);
        GlobalUnlock(mem);
        bool copied = false;
        if (OpenClipboard(window_)) {
            if (EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, mem)) {
                mem = nullptr;
                copied = true;
            }
            CloseClipboard();
        }
        if (mem) GlobalFree(mem);
        return copied;
    }
    void Copy() {
        if (selected_.empty() || busy_) return;
        CopyFeedback(CopyText(Report()));
    }
    // Resolve only the row's stored snapshot index, never a PID parsed from
    // displayed text. During wait/scan or after a new generation, refuse.
    std::optional<size_t> ProcessIndex(int row) const {
        if (busy_ || waiting_ || settingsOpen_ || DiagnosticHoldersOmitted(result_) || row < 0 ||
            row >= ListView_GetItemCount(list_)) return {};
        LVITEMW item{};
        item.mask = LVIF_PARAM;
        item.iItem = row;
        if (!ListView_GetItem(list_, &item) || item.lParam < 0 ||
            static_cast<size_t>(item.lParam) >= result_.hits.size()) return {};
        return static_cast<size_t>(item.lParam);
    }
    void ShowProcessDetails(int row) {
        const auto index = ProcessIndex(row);
        if (!index) return;
        const auto detail = ProcessDetails(result_.hits[*index], english_);
        settingsOpen_ = true;
        ShowReadOnlyTextDialog(window_, english_, preferences_.theme, Text(L"LockPeek - Process details", L"LockPeek - Сведения о процессе"), detail);
        settingsOpen_ = false;
    }
    void CopyProcessPath(int row) {
        const auto index = ProcessIndex(row);
        if (!index || !RecordedImageAvailable(result_.hits[*index])) return;
        const bool ok = CopyText(result_.hits[*index].image);
        settingsOpen_ = true;
        MessageBoxW(window_, ok ? Text(L"Recorded executable path copied.", L"Зафиксированный путь программы скопирован.") :
            Text(L"Could not copy the path.", L"Не удалось скопировать путь."),
            L"LockPeek", MB_OK | (ok ? MB_ICONINFORMATION : MB_ICONWARNING));
        settingsOpen_ = false;
    }
    void RevealProcessLocation(int row) {
        const auto index = ProcessIndex(row);
        if (!index || !Ordinary() || !RecordedImageAvailable(result_.hits[*index])) return;
        const auto path = result_.hits[*index].image;
        settingsOpen_ = true;
        const HRESULT result = RevealRecordedExecutable(path);
        if (FAILED(result)) {
            wchar_t code[24]{};
            swprintf_s(code, L"0x%08X", static_cast<unsigned>(result));
            const std::wstring message = Text(L"Could not select the recorded executable in Explorer. HRESULT ",
                L"Не удалось выделить зафиксированный файл программы в Проводнике. HRESULT ") + std::wstring(code);
            MessageBoxW(window_, message.c_str(), L"LockPeek", MB_OK | MB_ICONWARNING);
        }
        settingsOpen_ = false;
    }
    void ProcessMenu(LPARAM position) {
        if (busy_ || waiting_ || settingsOpen_) return;
        POINT point{static_cast<short>(LOWORD(position)), static_cast<short>(HIWORD(position))};
        int row = -1;
        if (point.x == -1 && point.y == -1) {
            row = ListView_GetNextItem(list_, -1, LVNI_SELECTED);
            RECT rect{};
            if (row < 0 || !ListView_GetItemRect(list_, row, &rect, LVIR_BOUNDS)) return;
            point = {rect.left, rect.bottom};
            ClientToScreen(list_, &point);
        } else {
            LVHITTESTINFO hit{};
            hit.pt = point;
            ScreenToClient(list_, &hit.pt);
            row = ListView_SubItemHitTest(list_, &hit);
        }
        const auto index = ProcessIndex(row);
        if (!index) return;
        const auto generation = generation_;
        ListView_SetItemState(list_, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        ListView_SetItemState(list_, row, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        HMENU menu = CreatePopupMenu();
        if (!menu) return;
        AppendMenuW(menu, MF_STRING, kProcessDetails, Text(L"Process details", L"Сведения о процессе"));
        AppendMenuW(menu, MF_STRING | (RecordedImageAvailable(result_.hits[*index]) ? MF_ENABLED : MF_GRAYED),
            kProcessCopyPath, Text(L"Copy executable path", L"Копировать путь программы"));
        AppendMenuW(menu, MF_STRING | (Ordinary() && RecordedImageAvailable(result_.hits[*index]) &&
            RevealPathEligible(result_.hits[*index].image) ? MF_ENABLED : MF_GRAYED),
            kProcessReveal, Text(L"Open recorded location in Explorer", L"Открыть расположение в Проводнике"));
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(menu, MF_STRING | (Ordinary() && RevealPathEligible(selected_) &&
            D3SelectionFor(result_, *index, generation_, GetCurrentProcessId()) ? MF_ENABLED : MF_GRAYED),
            kD3Review, Text(L"Review application close…", L"Проверить условия завершения…"));
        AppendMenuW(menu, MF_STRING | (D3ForceRequested() && RevealPathEligible(selected_) &&
            D3SelectionFor(result_, *index, generation_, GetCurrentProcessId()) ? MF_ENABLED : MF_GRAYED),
            kD3Force, Text(L"Force close…", L"Принудительно завершить…"));
        AppendMenuW(menu, MF_STRING | (RevealPathEligible(selected_) &&
            D4ReviewSelectionFor(result_, *index, generation_, GetCurrentProcessId(), Ordinary()) ? MF_ENABLED : MF_GRAYED),
            kD4Review, Text(L"Review file handles (read-only)…", L"Проверить дескрипторы файла…"));
        AppendMenuW(menu, MF_STRING | (RevealPathEligible(selected_) && D4HandleActionRequested() &&
            D4ActionSelectionFor(result_, *index, generation_, GetCurrentProcessId(),
                D4CallerContext(), D4HandleActionRequested(), !d4Origin_.empty()) ? MF_ENABLED : MF_GRAYED),
            kD4Close, Text(L"Close selected file handle… (expert)", L"Закрыть выбранный дескриптор файла… (эксперт)"));
        SetMenuDefaultItem(menu, kProcessDetails, FALSE);
        settingsOpen_ = true;
        const UINT action = static_cast<UINT>(TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
            point.x, point.y, 0, window_, nullptr));
        DestroyMenu(menu);
        settingsOpen_ = false;
        if (generation_ != generation || ProcessIndex(row) != index) return;
        if (action == kProcessDetails) ShowProcessDetails(row);
        else if (action == kProcessCopyPath) CopyProcessPath(row);
        else if (action == kProcessReveal) RevealProcessLocation(row);
        else if (action == kD3Review) StartD3Review(row);
        else if (action == kD3Force) StartD3Review(row, D3ReviewPurpose::ForcePreflight);
        else if (action == kD4Review) StartD3Review(row, D3ReviewPurpose::HandleDiagnostic);
        else if (action == kD4Close) StartD4Preflight(row);
    }
    void Elevate(bool diagnosticReview = false, bool freshSelection = false, bool d4Action = false) {
        if (busy_ || settingsOpen_ || (diagnosticReview && waiting_) ||
            !Ordinary() || RequireOrdinaryToken() != ERROR_SUCCESS) return;
        std::wstring exe(32768, L'\0');
        DWORD n = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
        if (!n || n >= exe.size()) {
            if (diagnosticReview) {
                statusKind_ = StatusKind::ElevationFailed;
                statusError_ = n ? ERROR_INSUFFICIENT_BUFFER : GetLastError();
                if (!statusError_) statusError_ = ERROR_GEN_FAILURE;
                RenderStatus();
            }
            return;
        }
        exe.resize(n);
        auto quoted = (selected_.empty() || freshSelection) ? std::wstring(L"--show") :
            L"--file " + QuoteArgument(selected_);
        if (d4Action) {
            const auto origin = D4ElevationOrigin();
            if (origin.empty()) {
                statusKind_ = StatusKind::ElevationFailed;
                statusError_ = ERROR_INVALID_DATA;
                RenderStatus();
                return;
            }
            quoted = L"--d4-elevated " + origin;
        }
        SHELLEXECUTEINFOW info{};
        info.cbSize = sizeof(info);
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.hwnd = window_;
        info.lpVerb = L"runas";
        info.lpFile = exe.c_str();
        info.lpParameters = quoted.c_str();
        info.nShow = SW_SHOWNORMAL;
        const auto launchGeneration = generation_;
        settingsOpen_ = true;
        const BOOL launched = ShellExecuteExW(&info);
        const DWORD error = launched ? ERROR_SUCCESS : GetLastError();
        if (launched && info.hProcess) CloseHandle(info.hProcess);
        settingsOpen_ = false;
        if (busy_ || generation_ != launchGeneration) return;
        if (diagnosticReview && (launched || error == ERROR_CANCELLED)) {
            statusKind_ = launched ? StatusKind::ElevationRequested : StatusKind::ElevationDeclined;
            RenderStatus();
        } else if (!launched && error != ERROR_CANCELLED) {
            statusKind_ = StatusKind::ElevationFailed;
            statusError_ = error ? error : ERROR_GEN_FAILURE;
            RenderStatus();
        }
    }

    bool AddTrayIcon() {
        NOTIFYICONDATAW icon{};
        icon.cbSize = sizeof(icon);
        icon.hWnd = window_;
        icon.uID = kTrayIconId;
        icon.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        icon.uCallbackMessage = kTrayMessage;
        icon.hIcon = static_cast<HICON>(LoadImageW(instance_, MAKEINTRESOURCEW(kAppIcon),
                       IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED));
        if (!icon.hIcon) icon.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
        wcscpy_s(icon.szTip, L"LockPeek " LOCKPEEK_VERSION_WIDE);
        trayAdded_ = Shell_NotifyIconW(NIM_ADD, &icon) != FALSE;
        trayVersion4_ = false;
        if (trayAdded_) {
            icon.uVersion = NOTIFYICON_VERSION_4;
            trayVersion4_ = Shell_NotifyIconW(NIM_SETVERSION, &icon) != FALSE;
        }
        return trayAdded_;
    }
    void RemoveTrayIcon() {
        if (!trayAdded_) return;
        NOTIFYICONDATAW icon{};
        icon.cbSize = sizeof(icon);
        icon.hWnd = window_;
        icon.uID = kTrayIconId;
        Shell_NotifyIconW(NIM_DELETE, &icon);
        trayAdded_ = trayVersion4_ = false;
    }
    void RememberPlacement() {
        if (!Ordinary() || restoringPlacement_) return;
        const auto next = CaptureWindowPlacement(window_, WindowDpi(window_));
        if (!next) return;
        if (normalPlacement_ && normalPlacement_->x == next->x && normalPlacement_->y == next->y &&
            normalPlacement_->width == next->width && normalPlacement_->height == next->height &&
            wcscmp(normalPlacement_->monitor, next->monitor) == 0) return;
        normalPlacement_ = next;
        placementDirty_ = true;
    }
    void PersistPlacement() {
        RememberPlacement();
        if (Ordinary() && placementDirty_ && normalPlacement_ &&
            SaveWindowPlacement(*normalPlacement_) == ERROR_SUCCESS)
            placementDirty_ = false;
    }
    void RestorePlacement() {
        if (!normalPlacement_ || IsIconic(window_) || IsZoomed(window_)) return;
        restoringPlacement_ = true;
        RestoreWindowPlacement(window_, *normalPlacement_);
        restoringPlacement_ = false;
    }
    void ShowMainWindow() {
        if (!IsWindowVisible(window_)) RestorePlacement();
        if (IsIconic(window_)) ShowWindow(window_, SW_RESTORE);
        else ShowWindow(window_, SW_SHOW);
        SetForegroundWindow(window_);
        SetFocus(choose_);
    }
    void HideMainWindow() {
        if (d3Executing_) return;
        PersistPlacement();
        if (d3Busy_) InterlockedExchange(&stop_, 1);
        if (d3Confirming_) d3ConfirmationChanged_ = true;
        // Stop repeated monitoring. Let an explicitly requested scan finish,
        // including a pending selection change, so its result cannot be
        // attributed to the wrong file when the resident is reopened.
        waiting_ = false;
        KillTimer(window_, kWaitTimer);
        UpdateButtons();
        ShowWindow(window_, SW_HIDE);
    }
    void ApplyAppearance(Preferences next) {
        const bool english = PreferencesEnglish(next);
        const bool languageChanged = english_ != english;
        english_ = english;
        preferences_.language = next.language;
        preferences_.theme = next.theme;
        if (!window_) return;
        if (languageChanged) {
            SetWindowTextW(mode_, ElevatedMode() ? Text(L"Administrator mode", L"Режим администратора") :
                Ordinary() ? Text(L"Standard mode", L"Обычный режим") : Text(L"Token unverified", L"Токен не проверен"));
            SetWindowTextW(settings_, Text(L"Settings", L"Настройки"));
            SetWindowTextW(hint_, Text(L"Find processes that have a file open", L"Найдите процессы, открывшие выбранный файл"));
            SetWindowTextW(fileLabel_, Text(L"Selected file", L"Выбранный файл"));
            SetWindowTextW(choose_, (Ordinary() ? Text(L"Choose files", L"Выбрать файлы") : Text(L"Choose file", L"Выбрать файл")));
            SetWindowTextW(folderPick_, Text(L"Choose folder", L"Выбрать папку"));
            SetWindowTextW(section_, Text(L"Detected processes", L"Обнаруженные процессы"));
            SetWindowTextW(retry_, Text(L"Scan again", L"Проверить снова"));
            KillTimer(window_, kCopyFeedbackTimer);
            SetWindowTextW(copy_, Text(L"Copy report", L"Копировать отчёт"));
            SetWindowTextW(deleteProbeButton_, Text(L"DELETE access", L"DELETE-доступ"));
            SetWindowTextW(elevate_, ElevatedMode() ? Text(L"Elevated", L"Повышенные права") :
                Ordinary() ? Text(L"Run as admin", L"Повысить права") : Text(L"Unavailable", L"Недоступно"));
            const wchar_t* headers[] = {Text(L"Process", L"Процесс"), L"PID", Text(L"Match", L"Совпадение"),
                                       Text(L"Executable path", L"Путь к программе")};
            for (int i = 0; i < 4; ++i) {
                LVCOLUMNW column{};
                column.mask = LVCF_TEXT;
                column.pszText = const_cast<wchar_t*>(headers[i]);
                ListView_SetColumn(list_, i, &column);
            }
            const int selectedRow = ListView_GetNextItem(list_, -1, LVNI_SELECTED);
            const int focusedRow = ListView_GetNextItem(list_, -1, LVNI_FOCUSED);
            RefreshListRows();
            if (selectedRow >= 0) ListView_SetItemState(list_, selectedRow, LVIS_SELECTED, LVIS_SELECTED);
            if (focusedRow >= 0) ListView_SetItemState(list_, focusedRow, LVIS_FOCUSED, LVIS_FOCUSED);
            RenderStatus();
            UpdateButtons();
        }
        RebuildPalette();
        Resize();
        RedrawWindow(window_, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
    }
    static void PreviewAppearance(void* context, Preferences next) {
        static_cast<App*>(context)->ApplyAppearance(next);
    }
    void OpenSettings() { RunSettingsModal(!Ordinary()); }
    void RunSettingsModal(bool readOnly) {
        if (settingsOpen_ || d3Executing_) return;
        settingsOpen_ = true;
        const auto previous = LoadPreferences();
        const bool previousSessionHandleClose = sessionHandleClose_;
        preferences_.waitNotifications = previous.waitNotifications;
        preferences_.forceClose = previous.forceClose;
        preferences_.handleClose = sessionHandleClose_;
        ApplyAppearance(previous);
        const bool saved = ShowSettingsDialog(instance_, window_, preferences_, readOnly, PreviewAppearance, this);
        settingsOpen_ = false;
        if (!IsWindow(window_)) return;
        const auto next = saved ? LoadPreferences() : previous;
        preferences_.waitNotifications = next.waitNotifications;
        preferences_.forceClose = next.forceClose;
        sessionHandleClose_ = saved ? preferences_.handleClose : previousSessionHandleClose;
        preferences_.handleClose = sessionHandleClose_;
        ApplyAppearance(next);
        // Integration actions are immediate and independent of Save/Cancel.
        bool registered = false;
        integrationError_ = QueryExplorerMenu(registered);
    }
    void OpenAbout() {
        if (settingsOpen_ || d3Executing_) return;
        // The same modal guard protects settings and read-only help.
        settingsOpen_ = true;
        ShowAboutDialog(window_, english_, preferences_.theme);
        settingsOpen_ = false;
    }
    void TrayMenu(POINT point) {
        if (d3Executing_ || settingsOpen_) return;
        HMENU menu = CreatePopupMenu();
        if (!menu) return;
        AppendMenuW(menu, MF_STRING, kTrayOpen, Text(L"Open LockPeek", L"Открыть LockPeek"));
        AppendMenuW(menu, MF_STRING, kTrayChoose, (Ordinary() ? Text(L"Choose files…", L"Выбрать файлы…") : Text(L"Choose file…", L"Выбрать файл…")));
        if (Ordinary()) AppendMenuW(menu, MF_STRING | (d3Busy_ ? MF_GRAYED : 0), kTrayFolder,
            Text(L"Choose folder…", L"Выбрать папку…"));
        AppendMenuW(menu, MF_STRING, kTraySettings, Text(L"Settings…", L"Настройки…"));
        AppendMenuW(menu, MF_STRING, kTrayAbout, Text(L"About / help…", L"О программе / справка…"));
        SetMenuDefaultItem(menu, kTrayOpen, FALSE);
        if (Ordinary()) {
            AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(menu, MF_STRING, kTrayRegister,
                Text(L"Add / refresh Explorer menu", L"Добавить / обновить меню Проводника"));
            AppendMenuW(menu, MF_STRING, kTrayUnregister,
                Text(L"Remove Explorer menu", L"Удалить меню Проводника"));
            if (integrationError_) AppendMenuW(menu, MF_STRING | MF_GRAYED, 0,
                Text(L"Explorer integration unavailable", L"Интеграция с Проводником недоступна"));
        }
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(menu, MF_STRING, kTrayExit, Text(L"Exit", L"Выход"));
        SetForegroundWindow(window_);
        const UINT action = static_cast<UINT>(TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                                           point.x, point.y, 0, window_, nullptr));
        DestroyMenu(menu);
        PostMessageW(window_, WM_NULL, 0, 0);
        switch (action) {
        case kTrayOpen: ShowMainWindow(); break;
        case kTrayChoose: ShowMainWindow(); Choose(); break;
        case kTrayFolder: ShowMainWindow(); ChooseFolder(); break;
        case kTraySettings: OpenSettings(); break;
        case kTrayAbout: OpenAbout(); break;
        case kTrayRegister:
        case kTrayUnregister: {
            if (!Ordinary()) break;
            integrationError_ = SetExplorerMenu(action == kTrayRegister);
            const std::wstring message = integrationError_ ?
                Text(L"Explorer integration error: ", L"Ошибка интеграции с Проводником: ") +
                    std::to_wstring(integrationError_) :
                (action == kTrayRegister ?
                    Text(L"Explorer entries for files and folders are enabled.", L"Пункты меню для файлов и папок добавлены.") :
                    Text(L"Explorer menu entries are removed.", L"Пункты меню Проводника удалены."));
            MessageBoxW(window_, message.c_str(), L"LockPeek", MB_OK |
                        (integrationError_ ? MB_ICONWARNING : MB_ICONINFORMATION));
            break;
        }
        case kTrayExit: if (!d3Executing_) { PersistPlacement(); DestroyWindow(window_); } break;
        default: break;
        }
    }


#ifdef LOCKPEEK_UI_REGRESSION_TESTS
    bool PumpRegressionCompletion(ULONGLONG budgetMs = 5000) {
        const auto started = GetTickCount64();
        const auto deadline = started + budgetMs;
        while (busy_ && GetTickCount64() < deadline) {
            MSG message{};
            if (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
                if (message.message == WM_QUIT) {
                    std::printf("UI REGRESSION completion interrupted: WM_QUIT code=%llu elapsed_ms=%llu generation=%llu\n",
                        static_cast<unsigned long long>(message.wParam),
                        static_cast<unsigned long long>(GetTickCount64() - started),
                        static_cast<unsigned long long>(generation_));
                    return false;
                }
                TranslateMessage(&message);
                DispatchMessageW(&message);
            } else Sleep(10);
        }
        if (busy_) std::printf("UI REGRESSION completion timeout elapsed_ms=%llu budget_ms=%llu generation=%llu\n",
            static_cast<unsigned long long>(GetTickCount64() - started),
            static_cast<unsigned long long>(budgetMs), static_cast<unsigned long long>(generation_));
        return !busy_;
    }
    struct RegressionDialogSearch { HWND owner; HWND dialog; };
    static BOOL CALLBACK FindRegressionDialog(HWND dialog, LPARAM data) {
        auto& search = *reinterpret_cast<RegressionDialogSearch*>(data);
        if (GetWindow(dialog, GW_OWNER) != search.owner || !GetDlgItem(dialog, 311)) return TRUE;
        search.dialog = dialog;
        return FALSE;
    }
    static void CALLBACK RegressionModalTimer(HWND window, UINT, UINT_PTR id, DWORD) {
        auto* app = reinterpret_cast<App*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (!app) { KillTimer(window, id); return; }
        const bool expired = GetTickCount64() >= app->regressionModalDeadline_;
        if (app->busy_ && !expired) return;
        RegressionDialogSearch search{window, nullptr};
        EnumThreadWindows(GetCurrentThreadId(), FindRegressionDialog, reinterpret_cast<LPARAM>(&search));
        if (!search.dialog) {
            if (expired) { KillTimer(window, id); PostQuitMessage(1); }
            return;
        }
        app->regressionModalCompleted_ = !app->busy_ && app->settingsOpen_ &&
            !IsWindowEnabled(window) && app->result_.targetVolume == 2;
        KillTimer(window, id);
        SendMessageW(search.dialog, WM_CLOSE, 0, 0);
    }
    static bool RegressionTextIs(HWND control, const wchar_t* expected) {
        wchar_t text[128]{};
        GetWindowTextW(control, text, static_cast<int>(std::size(text)));
        return std::wstring(text) == expected;
    }
    static void CALLBACK RegressionAppearanceTimer(HWND window, UINT, UINT_PTR id, DWORD) {
        auto* app = reinterpret_cast<App*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (!app) { KillTimer(window, id); return; }
        RegressionDialogSearch search{window, nullptr};
        EnumThreadWindows(GetCurrentThreadId(), FindRegressionDialog, reinterpret_cast<LPARAM>(&search));
        if (!search.dialog) {
            if (GetTickCount64() >= app->regressionModalDeadline_) {
                KillTimer(window, id);
                PostQuitMessage(1);
            }
            return;
        }
        KillTimer(window, id);
        auto check = app->regressionCheck_;
        const HWND language = GetDlgItem(search.dialog, 311), theme = GetDlgItem(search.dialog, 313);
        const HWND notifications = GetDlgItem(search.dialog, 322);
        const bool committedNotifications = app->preferences_.waitNotifications;
        CheckDlgButton(search.dialog, 322, committedNotifications ? BST_UNCHECKED : BST_CHECKED);
        auto select = [&search](HWND control, int index) {
            if (!control || !IsWindowEnabled(control) ||
                SendMessageW(control, CB_SETCURSEL, static_cast<WPARAM>(index), 0) != index) return false;
            SendMessageW(search.dialog, WM_COMMAND, MAKEWPARAM(GetDlgCtrlID(control), CBN_SELCHANGE),
                         reinterpret_cast<LPARAM>(control));
            return SendMessageW(control, CB_GETCURSEL, 0, 0) == index;
        };
        check(select(language, static_cast<int>(Language::English)) &&
              RegressionTextIs(search.dialog, L"LockPeek settings") &&
              RegressionTextIs(app->settings_, L"Settings") &&
              RegressionTextIs(app->status_, L"Waiting stopped."),
              "native Settings English selection immediately localizes dialog and retained owner status");
        check(select(theme, static_cast<int>(Theme::Dark)) && app->dark_ == !app->highContrast_,
              "native Settings dark selection immediately updates owner and respects high contrast");
        if (!app->highContrast_) {
            const HDC dc = GetDC(search.dialog);
            LOGBRUSH brush{};
            bool painted = false;
            if (dc) {
                const auto background = reinterpret_cast<HBRUSH>(SendMessageW(search.dialog, WM_CTLCOLORDLG,
                    reinterpret_cast<WPARAM>(dc), reinterpret_cast<LPARAM>(search.dialog)));
                painted = background && GetObjectW(background, sizeof(brush), &brush) == sizeof(brush) &&
                          brush.lbColor == app->background_;
                ReleaseDC(search.dialog, dc);
            }
            check(painted, "native dark Settings dialog uses the same background as its owner");
        }
        check(select(language, static_cast<int>(Language::Russian)) &&
              RegressionTextIs(search.dialog, L"Настройки LockPeek") &&
              RegressionTextIs(app->settings_, L"Настройки") &&
              RegressionTextIs(app->status_, L"Ожидание остановлено.") &&
              SendMessageW(theme, CB_GETCURSEL, 0, 0) == static_cast<LRESULT>(Theme::Dark),
              "native Settings Russian selection preserves chosen theme and retained status");
        check(notifications &&
              IsDlgButtonChecked(search.dialog, 322) == static_cast<UINT>(committedNotifications ? BST_UNCHECKED : BST_CHECKED) &&
              app->preferences_.waitNotifications == committedNotifications,
              "appearance preview preserves unsaved checkbox without changing committed notification behavior");
        check(select(theme, static_cast<int>(Theme::Light)) && !app->dark_,
              "native Settings light selection immediately updates owner");
        app->regressionAppearanceCompleted_ = true;
        SendMessageW(search.dialog, WM_CLOSE, 0, 0);
    }
    // This regression is compiled only into LockPeekTests. It drives actual
    // native dialogs solely for a retained, harness-created disposable child.
    // No production entry point or simulated scan/action backend is added.
    bool RegressionD3TargetCurrent() const {
        return regressionD3Owned_ && WaitForSingleObject(regressionD3Owned_, 0) == WAIT_TIMEOUT &&
            GetProcessId(regressionD3Owned_) == regressionD3Pid_ && selected_ == regressionD3Path_ &&
            result_.hits.size() == 1 && result_.hits[0].pid == regressionD3Pid_ &&
            result_.hits[0].creation == regressionD3Creation_ &&
            ListView_GetNextItem(list_, -1, LVNI_SELECTED) == 0 &&
            D3SelectionFor(result_, 0, generation_, GetCurrentProcessId()).has_value();
    }
    static BOOL CALLBACK FindOwnedD3Modal(HWND dialog, LPARAM data) {
        auto& search = *reinterpret_cast<RegressionDialogSearch*>(data);
        wchar_t type[32]{};
        if (GetWindow(dialog, GW_OWNER) != search.owner || !IsWindowVisible(dialog) ||
            !GetClassNameW(dialog, type, static_cast<int>(std::size(type))) ||
            lstrcmpW(type, L"#32770") != 0) return TRUE;
        search.dialog = dialog;
        return FALSE;
    }
    static BOOL CALLBACK ReadD3ModalText(HWND child, LPARAM data) {
        wchar_t text[4096]{};
        wchar_t type[16]{};
        if (GetClassNameW(child, type, static_cast<int>(std::size(type))) &&
            CompareStringOrdinal(type, -1, L"Static", -1, TRUE) == CSTR_EQUAL &&
            GetWindowTextW(child, text, static_cast<int>(std::size(text)))) {
            auto& out = *reinterpret_cast<std::wstring*>(data);
            out += text;
            out += L"\n";
        }
        return TRUE;
    }
    static void CALLBACK RegressionD3ModalTimer(HWND window, UINT, UINT_PTR id, DWORD) {
        auto* app = reinterpret_cast<App*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (!app || !app->regressionD3Owned_) { KillTimer(window, id); return; }
        RegressionDialogSearch search{window, nullptr};
        EnumThreadWindows(GetCurrentThreadId(), FindOwnedD3Modal, reinterpret_cast<LPARAM>(&search));
        if (!search.dialog) {
            if (GetTickCount64() >= app->regressionModalDeadline_) KillTimer(window, id);
            return;
        }
        const auto dialog = search.dialog;
        auto check = app->regressionCheck_;
        const auto click = [&](int control) {
            const auto button = GetDlgItem(dialog, control);
            if (button && IsWindowEnabled(button))
                PostMessageW(dialog, WM_COMMAND, MAKEWPARAM(control, BN_CLICKED), reinterpret_cast<LPARAM>(button));
            else PostMessageW(dialog, WM_CLOSE, 0, 0);
        };
        if (app->regressionD3Stage_ == 5) {
            const auto expert = GetDlgItem(dialog, 331);
            const bool off = expert && IsWindowEnabled(expert) &&
                IsDlgButtonChecked(dialog, 331) == BST_UNCHECKED &&
                !app->sessionHandleClose_ && !LoadPreferences().handleClose;
            check(off, "D4 native Settings is enabled and session opt-in starts unchecked");
            KillTimer(window, id);
            if (off) { CheckDlgButton(dialog, 331, BST_CHECKED); click(IDOK); }
            else click(IDCANCEL);
            return;
        }
        if (app->regressionD3Stage_ == 6 || app->regressionD3Stage_ == 7) {
            std::wstring message;
            EnumChildWindows(dialog, ReadD3ModalText, reinterpret_cast<LPARAM>(&message));
            if (GetDlgItem(dialog, IDYES) && GetDlgItem(dialog, IDNO)) {
                const auto defaultButton = SendMessageW(dialog, DM_GETDEFID, 0, 0);
                const bool bound = app->d3Confirming_ && app->RegressionD3TargetCurrent() &&
                    app->D4HandleActionRequested() && HIWORD(defaultButton) == DC_HASDEFID &&
                    LOWORD(defaultButton) == IDNO &&
                    message.find(L"PID " + std::to_wstring(app->regressionD3Pid_)) != std::wstring::npos &&
                    message.find(app->regressionD3Path_) != std::wstring::npos &&
                    !app->result_.hits[0].image.empty() &&
                    message.find(app->result_.hits[0].image) != std::wstring::npos &&
                    message.find(app->Text(L"Observed handle: ", L"Наблюдаемый дескриптор: ")) != std::wstring::npos &&
                    message.find(app->Text(L"so the single source-close call can close an unrelated object.",
                        L"поэтому единственный вызов закрытия источника может закрыть посторонний объект.")) != std::wstring::npos &&
                    RegressionTextIs(dialog, app->Text(L"LockPeek - Confirm foreign handle close",
                        L"LockPeek - Подтверждение закрытия чужого дескриптора"));
                app->regressionD3Warning_ = bound;
                check(bound, "D4 native warning binds exact disposable holder, file and slot-reuse risk, default No");
                const bool yes = bound && app->regressionD3Stage_ == 7 &&
                    GetTickCount64() < app->regressionModalDeadline_;
                if (!yes) KillTimer(window, id);
                click(yes ? IDYES : IDNO);
                return;
            }
            if (app->regressionD3Stage_ == 7 && app->regressionD3Warning_ &&
                app->d4Executing_ && RegressionTextIs(dialog, L"LockPeek")) {
                if (message.empty() && GetTickCount64() < app->regressionModalDeadline_) return;
                const auto& result = app->regressionD4CloseResult_;
                const bool closed = result.status == D4CloseStatus::ClosedExpected && !result.error &&
                    result.sourceCloseCalls == 1 && result.apiSuccess && result.returnedExpectedObject &&
                    result.slotAfter == D4SlotAfter::Absent &&
                    WaitForSingleObject(app->regressionD3Owned_, 0) == WAIT_TIMEOUT &&
                    message.find(app->Text(L"succeeded (one call)", L"успешен (один вызов)")) != std::wstring::npos &&
                    message.find(app->Text(L"retained expected object returned", L"возвращён сохранённый ожидаемый объект")) != std::wstring::npos;
                app->regressionD3Result_ = closed;
                check(closed, "D4 native result reports one expected-object closure and owned process remains alive");
                app->Select(L"fixture:blocked-result-selection");
                check(app->selected_ == app->regressionD3Path_, "D4 result acknowledgment cannot redirect same-file rescan");
                KillTimer(window, id);
                click(IDOK);
                return;
            }
        }
        if (app->regressionD3Stage_ == 4) {
            const auto edit = GetDlgItem(dialog, 324);
            std::wstring body(8192, L'\0');
            const bool readOnly = edit && (GetWindowLongPtrW(edit, GWL_STYLE) & ES_READONLY) &&
                GetWindowTextW(edit, body.data(), static_cast<int>(body.size()));
            const std::wstring_view description(body.c_str());
            const bool bound = readOnly && app->RegressionD3TargetCurrent() &&
                !app->d3Executing_ && !app->d3Confirming_ && !app->D3ForceRequested() &&
                !app->d4Executing_ && !app->sessionHandleClose_ && !app->D4HandleActionRequested() &&
                RegressionTextIs(dialog, app->Text(L"LockPeek - Read-only handle review",
                    L"LockPeek - Проверка дескрипторов")) &&
                description.find(app->regressionD3Path_) != std::wstring_view::npos &&
                description.find(L"PID " + std::to_wstring(app->regressionD3Pid_)) != std::wstring_view::npos &&
                description.find(app->Text(L"A matching file handle was observed in the selected process during this read-only review.",
                    L"При проверке без изменений в выбранном процессе наблюдался совпадающий файловый дескриптор.")) != std::wstring_view::npos &&
                description.find(app->Text(L"Same kernel object on repeat slot observation: ",
                    L"Тот же объект ядра при повторной проверке дескриптора: ")) != std::wstring_view::npos &&
                description.find(app->Text(L"No handle or process was closed.",
                    L"Ни один дескриптор или процесс не закрыт.")) != std::wstring_view::npos &&
                description.find(app->Text(L"Closing a foreign handle is a separate expert action with slot-reuse risk and is never performed by this review.",
                    L"Закрытие чужого дескриптора — отдельное экспертное действие с риском повторного использования слота; эта проверка его не выполняет.")) != std::wstring_view::npos &&
                description.find(app->Text(L"A matching File ID is not proof of exact handle identity or permission to close it.",
                    L"Совпадение File ID не доказывает идентичность конкретного дескриптора и не разрешает его закрытие.")) != std::wstring_view::npos;
            app->regressionD4Review_ = bound;
            check(bound, "D4 native read-only dialog identifies exact owned process and file without action authority");
            if (GetDlgItem(dialog, IDNO)) click(IDNO);
            else click(IDOK);
            return;
        }
        if (app->regressionD3Stage_ == 1) {
            const auto force = GetDlgItem(dialog, 325);
            const bool off = force && IsWindowEnabled(force) && IsDlgButtonChecked(dialog, 325) == BST_UNCHECKED;
            check(off, "D3 native Settings is enabled but unchecked by default");
            KillTimer(window, id);
            if (off) { CheckDlgButton(dialog, 325, BST_CHECKED); click(IDOK); }
            else click(IDCANCEL);
            return;
        }
        if (GetDlgItem(dialog, IDYES) && GetDlgItem(dialog, IDNO)) {
            const auto defaultButton = SendMessageW(dialog, DM_GETDEFID, 0, 0);
            std::wstring message;
            EnumChildWindows(dialog, ReadD3ModalText, reinterpret_cast<LPARAM>(&message));
            const bool bound = app->d3Confirming_ && app->RegressionD3TargetCurrent() &&
                HIWORD(defaultButton) == DC_HASDEFID && LOWORD(defaultButton) == IDNO &&
                message.find(L"PID " + std::to_wstring(app->regressionD3Pid_)) != std::wstring::npos &&
                message.find(app->regressionD3Path_) != std::wstring::npos &&
                !app->result_.hits[0].image.empty() &&
                message.find(app->result_.hits[0].image) != std::wstring::npos &&
                RegressionTextIs(dialog, app->Text(L"LockPeek - Confirm forced application close",
                    L"LockPeek - Подтверждение принудительного завершения"));
            app->regressionD3Warning_ = bound;
            check(bound, "D3 native warning names exact owned process and file and defaults to No");
            // A Yes is permitted here only for the exact disposable owned
            // object, verified in the actual dialog. Every mismatch selects No.
            const bool yes = bound && app->regressionD3Stage_ == 3 &&
                GetTickCount64() < app->regressionModalDeadline_;
            if (!yes) KillTimer(window, id);
            click(yes ? IDYES : IDNO);
            return;
        }
        if (app->regressionD3Stage_ == 3 && app->regressionD3Warning_ &&
            app->d3Executing_ && RegressionTextIs(dialog, L"LockPeek")) {
            DWORD code = 0;
            std::wstring message;
            EnumChildWindows(dialog, ReadD3ModalText, reinterpret_cast<LPARAM>(&message));
            const auto expected = D3ExecutionDescription({D3ReviewStatus::Terminated, ERROR_SUCCESS}, app->english_);
            // The MB_OK dialog may be visible with its static text before
            // GetDlgItem(IDOK) is available. Match the actual result and
            // rescan sentences independently of native line wrapping.
            const auto split = expected.find(L"\r\n");
            const bool resultText = split != std::wstring::npos &&
                message.find(expected.substr(0, split)) != std::wstring::npos &&
                message.find(expected.substr(split + 2)) != std::wstring::npos;
            if (message.empty() && GetTickCount64() < app->regressionModalDeadline_) return;
            const bool exited = WaitForSingleObject(app->regressionD3Owned_, 0) == WAIT_OBJECT_0 &&
                GetExitCodeProcess(app->regressionD3Owned_, &code) && code == ERROR_CANCELLED &&
                resultText;
            app->regressionD3Result_ = exited;
            check(exited, "D3 actual native result reports observed owned termination");
            app->Select(L"fixture:blocked-result-selection");
            check(app->selected_ == app->regressionD3Path_,
                  "D3 result acknowledgment cannot redirect same-file rescan");
            KillTimer(window, id);
            // Closing a verified MB_OK result is acknowledgment, not a
            // synthetic destructive confirmation. Never send Yes here.
            click(IDOK);
            return;
        }
        wchar_t title[256]{};
        GetWindowTextW(dialog, title, static_cast<int>(std::size(title)));
        std::wstring body;
        EnumChildWindows(dialog, ReadD3ModalText, reinterpret_cast<LPARAM>(&body));
        std::printf("D3 native unexpected dialog title=%ls stage=%d warning=%d executing=%d ok=%d yes=%d no=%d body=%ls\n",
            title, app->regressionD3Stage_, static_cast<int>(app->regressionD3Warning_),
            static_cast<int>(app->d3Executing_), GetDlgItem(dialog, IDOK) != nullptr,
            GetDlgItem(dialog, IDYES) != nullptr, GetDlgItem(dialog, IDNO) != nullptr, body.c_str());
        check(false, "D3 unexpected native dialog refuses test confirmation");
        KillTimer(window, id);
        if (GetDlgItem(dialog, IDOK)) click(IDOK);
        else click(IDCANCEL);
    }
    void RunMappingRegressionChecks(const std::wstring& path) {
        auto check = regressionCheck_;
        FILETIME created{}, exited{}, kernel{}, user{};
        const DWORD pid = GetProcessId(regressionMappingOwned_);
        const bool context = Ordinary() && pid &&
            WaitForSingleObject(regressionMappingOwned_, 0) == WAIT_TIMEOUT &&
            GetProcessTimes(regressionMappingOwned_, &created, &exited, &kernel, &user);
        check(context, "mapping UI fixture uses ordinary retained owned process");
        if (!context) return;
        ULARGE_INTEGER stamp{};
        stamp.LowPart = created.dwLowDateTime;
        stamp.HighPart = created.dwHighDateTime;
        Select(path);
        if (!PumpRegressionCompletion(30000)) {
            check(false, "mapping native scan completes"); return;
        }
        bool mapped = false, holder = false, named = false;
        std::wstring executable(32768, L'\0');
        DWORD length = static_cast<DWORD>(executable.size());
        const bool imageKnown = QueryFullProcessImageNameW(regressionMappingOwned_, 0,
            executable.data(), &length) && length && length < executable.size();
        if (imageKnown) executable.resize(length);
        else executable.clear();
        const auto slash = executable.find_last_of(L"\\/");
        const auto expectedName = executable.substr(slash == std::wstring::npos ? 0 : slash + 1);
        for (uint32_t i = 0; i < result_.mapping.count; ++i) {
            const auto& row = result_.mapping.hits[i];
            if (row.pid == pid && row.creation == stamp.QuadPart && row.dataRegions && !row.imageRegions) {
                mapped = true;
                named = imageKnown && !expectedName.empty() && MappingProcessName(result_, i) == expectedName;
            }
        }
        check(named && Report().find(expectedName) != std::wstring::npos,
              "ordinary native mapping report names the exact owned executable");
        for (const auto& hit : result_.hits) if (hit.pid == pid) holder = true;
        wchar_t details[1024]{};
        GetWindowTextW(statusDetails_, details, static_cast<int>(std::size(details)));
        check(result_.mappingRequested && !result_.mapping.error && mapped &&
            std::wstring_view(details).find(Text(L"Mapped-file path observations:",
                L"Совпадений путей отображённых файлов:")) != std::wstring_view::npos &&
            Report().find(Text(L"Mapped images/data (exact native path; heuristic; not action targets)",
                L"Отображённые EXE/DLL и данные (точный системный путь; эвристика; без действий)")) != std::wstring::npos &&
            Report().find(L"PID " + std::to_wstring(pid) + L" |") != std::wstring::npos &&
            IsWindowEnabled(copy_), "ordinary native mapping status and copied report identify owned mapped child");
        check(!holder && ListView_GetItemCount(list_) == static_cast<int>(result_.hits.size()) &&
            WaitForSingleObject(regressionMappingOwned_, 0) == WAIT_TIMEOUT,
            "ordinary native mapping-only observation creates no actionable handle row");
    }
    void RunD4RegressionChecks(const std::wstring& path) {
        auto check = regressionCheck_;
        const TargetIdentity initial{result_.targetVolume, result_.targetFileId};
        const bool defaultOff = !D4HandleActionRequested() && !sessionHandleClose_ && !LoadPreferences().handleClose;
        check(defaultOff, "D4 native action refuses without session opt-in");
        if (!defaultOff) return;
        StartD4Preflight(0);
        if (busy_ || d4Executing_ || !RegressionD3TargetCurrent()) {
            check(false, "D4 default-off preflight must not act"); return;
        }
        regressionD3Stage_ = 5;
        regressionModalDeadline_ = GetTickCount64() + 10000;
        if (!SetTimer(window_, kRegressionModalTimer, 50, RegressionD3ModalTimer)) {
            check(false, "D4 Settings modal timer"); return;
        }
        OpenSettings();
        KillTimer(window_, kRegressionModalTimer);
        const bool optedIn = D4HandleActionRequested() && !LoadPreferences().handleClose && !D3ForceRequested();
        check(optedIn, "D4 native Settings enables only this session, without persistent or D3 authority");
        if (!optedIn) return;
        for (const int stage : {6, 7}) {
            if (!RegressionD3TargetCurrent()) { check(false, "D4 target changed before owned UI action"); return; }
            regressionD3Stage_ = stage;
            regressionD3Warning_ = regressionD3Result_ = false;
            regressionD4CloseResult_ = {};
            regressionModalDeadline_ = GetTickCount64() + 45000;
            if (!SetTimer(window_, kRegressionModalTimer, 50, RegressionD3ModalTimer)) {
                check(false, "D4 action modal timer"); return;
            }
            StartD4Preflight(0);
            const bool completed = PumpRegressionCompletion(45000);
            KillTimer(window_, kRegressionModalTimer);
            if (stage == 6) {
                const bool no = completed && regressionD3Warning_ && !regressionD4CloseResult_.sourceCloseCalls &&
                    RegressionD3TargetCurrent();
                check(no, "D4 native No leaves owned process and observed handle unchanged");
                if (!no) return;
                Select(path);
                if (!PumpRegressionCompletion(30000)) { check(false, "D4 No fresh scan completes"); return; }
                if (ListView_GetItemCount(list_) == 1)
                    ListView_SetItemState(list_, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                check(RegressionD3TargetCurrent(), "D4 No fresh scan confirms exact owned holder remains");
            } else {
                const bool refreshed = completed && regressionD3Warning_ && regressionD3Result_ &&
                    selected_ == path && result_.targetIdentityAvailable && !result_.win32Error && !result_.ntstatus &&
                    !result_.timeout && !result_.canceled && result_.hits.empty() && ListView_GetItemCount(list_) == 0 &&
                    TargetIdentity{result_.targetVolume, result_.targetFileId} == initial &&
                    statusKind_ == StatusKind::D4RescanSame &&
                    WaitForSingleObject(regressionD3Owned_, 0) == WAIT_TIMEOUT;
                check(refreshed, "D4 native Yes and acknowledgment rescan same File ID with owned process alive and no holder");
            }
        }
    }
    void RunD3RegressionChecks(const std::wstring& path) {
        auto check = regressionCheck_;
        const auto previous = LoadPreferences();
        struct Restore {
            Preferences previous;
            ~Restore() { SavePreferences(previous); }
        } restore{previous};
        FILETIME creation{}, exit{}, kernel{}, user{};
        const bool context = Ordinary() && kD3ForceUiAvailable && !previous.forceClose &&
            regressionD3Owned_ && WaitForSingleObject(regressionD3Owned_, 0) == WAIT_TIMEOUT &&
            GetProcessTimes(regressionD3Owned_, &creation, &exit, &kernel, &user);
        check(context, "D3 hosted native UI uses ordinary context and disposable default-off profile");
        if (!context) return;
        ULARGE_INTEGER stamp{};
        stamp.LowPart = creation.dwLowDateTime;
        stamp.HighPart = creation.dwHighDateTime;
        regressionD3Creation_ = stamp.QuadPart;
        regressionD3Pid_ = GetProcessId(regressionD3Owned_);
        regressionD3Path_ = path;
        Select(path);
        if (!PumpRegressionCompletion(30000)) { check(false, "D3 native initial scan completes"); return; }
        if (ListView_GetItemCount(list_) == 1)
            ListView_SetItemState(list_, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        check(RegressionD3TargetCurrent(), "D3 actual native scan selects exact retained owned holder");
        if (!RegressionD3TargetCurrent()) return;
        if (regressionD4Only_) { RunD4RegressionChecks(path); return; }
        // Exercise the real isolated scanner and native presentation before D3.
        {
            struct ClearProgressFault {
                ~ClearProgressFault() {
                    SetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", nullptr);
                    SetEnvironmentVariableW(L"LOCKPEEK_TEST_PROGRESS_PID", nullptr);
                }
            };
            const ClearProgressFault clear{};
            if (!SetEnvironmentVariableW(L"LOCKPEEK_TEST_PROGRESS_PID",
                    std::to_wstring(regressionD3Pid_).c_str()) ||
                !SetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", L"progress-exit")) {
                check(false, "prepare ordinary native progressive report fixture"); return;
            }
            Select(path);
            if (!PumpRegressionCompletion(30000)) {
                check(false, "ordinary native interrupted scan completes"); return;
            }
            const auto observed = std::find_if(result_.provisional.begin(), result_.provisional.end(),
                [&](const ProvisionalHit& hit) {
                    return hit.pid == regressionD3Pid_ && hit.creation == regressionD3Creation_ &&
                        hit.match == Match::FileId;
                });
            wchar_t details[1024]{};
            GetWindowTextW(statusDetails_, details, static_cast<int>(std::size(details)));
            const auto report = Report();
            check(result_.win32Error == ERROR_GEN_FAILURE && result_.partial &&
                observed != result_.provisional.end() && result_.hits.empty() &&
                ListView_GetItemCount(list_) == 0 && !ProcessIndex(0) &&
                !NoMatchingHandlesObserved(result_) &&
                report.find(Text(L"Unconfirmed initial observations (historical; not action targets)",
                    L"Неподтверждённые первоначальные наблюдения (исторические; без действий)")) != std::wstring::npos &&
                report.find(L"PID " + std::to_wstring(regressionD3Pid_) + L" |") != std::wstring::npos &&
                std::wstring_view(details).find(Text(L"Unconfirmed initial observations: ",
                    L"Неподтверждённых первоначальных наблюдений: ")) != std::wstring_view::npos &&
                WaitForSingleObject(regressionD3Owned_, 0) == WAIT_TIMEOUT,
                "ordinary native interrupted scan retains historical report without actionable rows");
        }
        Select(path);
        if (!PumpRegressionCompletion(30000)) { check(false, "ordinary native fresh rescan completes"); return; }
        if (ListView_GetItemCount(list_) == 1)
            ListView_SetItemState(list_, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        check(result_.provisional.empty() && RegressionD3TargetCurrent() &&
              Report().find(Text(L"Unconfirmed initial observations (historical; not action targets)",
                    L"Неподтверждённые первоначальные наблюдения (исторические; без действий)")) == std::wstring::npos,
              "ordinary native fresh scan clears provisional records and restores exact holder");
        if (!RegressionD3TargetCurrent()) return;
        // Observe the actual ordinary scan already obtained for the owned fixture.
        const auto d4Index = ProcessIndex(ListView_GetNextItem(list_, -1, LVNI_SELECTED));
        if (!d4Index) { check(false, "D4 actual owned scan selection available"); return; }
        const bool ordinaryContext = RequireOrdinaryToken() == ERROR_SUCCESS;
        const bool incomplete = DiagnosticIncomplete(result_);
        const bool ordinaryScan = result_.debugPrivilegeStatus == DebugPrivilegeStatus::NotElevated &&
            !result_.debugPrivilegeError;
        const auto d4Review = D4ReviewSelectionFor(result_, *d4Index, generation_, GetCurrentProcessId(), ordinaryContext);
        std::printf("D4 REVIEW COVERAGE ordinary=%d incomplete=%d inaccessible=%lu uninspectable=%lu skippedPaths=%lu debug=%u eligible=%d\n",
            ordinaryContext, incomplete, static_cast<unsigned long>(result_.inaccessible),
            static_cast<unsigned long>(result_.uninspectable), static_cast<unsigned long>(result_.skippedPathQueries),
            static_cast<unsigned>(result_.debugPrivilegeStatus), d4Review.has_value());
        check(d4Review.has_value() == (ordinaryContext && ordinaryScan && !result_.truncated) &&
            (!d4Review || (d4Review->process.pid == regressionD3Pid_ &&
                d4Review->process.creation == regressionD3Creation_ &&
                d4Review->file == TargetIdentity{result_.targetVolume, result_.targetFileId} &&
                d4Review->generation == generation_)) &&
            DiagnosticIncomplete(result_) == incomplete &&
            WaitForSingleObject(regressionD3Owned_, 0) == WAIT_TIMEOUT,
            "D4 actual ordinary owned scan admits exact read-only selection despite global coverage gaps");
        check(!D3ForceRequested(), "D3 native action refuses without opt-in");
        if (!d4Review) { check(false, "D4 owned fixture requires read-only review admission"); return; }
        regressionD3Stage_ = 4;
        regressionD4Review_ = false;
        regressionModalDeadline_ = GetTickCount64() + 45000;
        if (!SetTimer(window_, kRegressionModalTimer, 50, RegressionD3ModalTimer)) {
            check(false, "D4 read-only modal timer"); return;
        }
        StartD3Review(0, D3ReviewPurpose::HandleDiagnostic);
        check(busy_ && statusKind_ == StatusKind::ReviewingHandles && !d3Executing_ &&
            RegressionTextIs(metrics_, Text(L"Checking file handles…", L"Проверка дескрипторов файла…")),
            "D4 native review uses distinct read-only status");
        const bool reviewed = PumpRegressionCompletion(45000);
        KillTimer(window_, kRegressionModalTimer);
        const bool stillOwned = reviewed && regressionD4Review_ && RegressionD3TargetCurrent() &&
            !settingsOpen_ && !D3ForceRequested() && !d4Executing_ && !sessionHandleClose_ &&
            !D4HandleActionRequested();
        check(stillOwned, "D4 native read-only completion leaves the exact owned holder and selection unchanged");
        if (!stillOwned) return;
        regressionD3Stage_ = 1;
        regressionModalDeadline_ = GetTickCount64() + 10000;
        if (!SetTimer(window_, kRegressionModalTimer, 50, RegressionD3ModalTimer)) {
            check(false, "D3 Settings modal timer"); return;
        }
        OpenSettings();
        KillTimer(window_, kRegressionModalTimer);
        check(D3ForceRequested() && LoadPreferences().forceClose, "D3 native Settings saves explicit opt-in");
        if (!D3ForceRequested()) return;
        for (const int stage : {2, 3}) {
            if (!RegressionD3TargetCurrent()) { check(false, "D3 target changed before owned UI action"); return; }
            regressionD3Stage_ = stage;
            regressionD3Warning_ = regressionD3Result_ = false;
            regressionModalDeadline_ = GetTickCount64() + 45000;
            if (!SetTimer(window_, kRegressionModalTimer, 50, RegressionD3ModalTimer)) {
                check(false, "D3 action modal timer"); return;
            }
            StartD3Review(0, D3ReviewPurpose::ForcePreflight);
            const bool completed = PumpRegressionCompletion(45000);
            KillTimer(window_, kRegressionModalTimer);
            if (stage == 2) {
                const bool no = completed && regressionD3Warning_ && RegressionD3TargetCurrent();
                check(no, "D3 native No leaves exact owned holder alive");
                if (!no) return;
            } else {
                const bool refreshed = completed && regressionD3Warning_ && regressionD3Result_ &&
                    selected_ == path && result_.targetIdentityAvailable && !result_.win32Error &&
                    !result_.ntstatus && !result_.timeout && !result_.canceled && result_.hits.empty() &&
                    ListView_GetItemCount(list_) == 0;
                check(refreshed, "D3 native Yes and acknowledgment automatically rescan exact owned file");
            }
        }
    }
    void RunRegressionChecks() {
        auto check = regressionCheck_;
        Select(L"fixture:A");
        check(busy_ && thread_.joinable(), "UI fixture A starts an owned scan");
        if (!thread_.joinable()) return;
        thread_.join();
        const auto oldGeneration = generation_;
        Select(L"fixture:B");
        check(pending_ && !result_.targetIdentityAvailable, "A to B selection clears previous evidence");
        SendMessageW(window_, kResultMessage, static_cast<WPARAM>(oldGeneration), 0);
        check(busy_ && !pending_ && generation_ != oldGeneration &&
              !result_.targetIdentityAvailable && result_.hits.empty(),
              "superseded A completion is discarded before starting B");
        SendMessageW(window_, WM_COMMAND, MAKEWPARAM(kWait, BN_CLICKED), reinterpret_cast<LPARAM>(wait_));
        check(waiting_ && !waitIdentity_.pinned && !hadMatches_, "wait during B scan cannot pin A identity");
        if (thread_.joinable()) thread_.join();
        check(PumpRegressionCompletion(), "native recovery timer drains B without a posted wakeup");
        check(waiting_ && waitIdentity_.OriginalVerified() && waitIdentity_.volume == 2 && waitIdentity_.fileId[0] == 2 &&
              result_.targetVolume == 2 && ListView_GetItemCount(list_) == 1,
              "only B evidence reaches waiting state and result list");
        if (waiting_) ToggleWait();
        if (busy_) return;
        const auto previousAppearance = LoadPreferences();
        const auto previousGeneration = generation_;
        regressionModalDeadline_ = GetTickCount64() + 5000;
        const auto appearanceTimer = SetTimer(window_, kRegressionModalTimer, 50, RegressionAppearanceTimer);
        check(appearanceTimer != 0, "native appearance regression watchdog armed");
        if (appearanceTimer) {
            RunSettingsModal(false);
            KillTimer(window_, kRegressionModalTimer);
            check(regressionAppearanceCompleted_ && !settingsOpen_ && IsWindowEnabled(window_) &&
                  preferences_ == previousAppearance && LoadPreferences() == previousAppearance,
                  "native Settings Cancel restores committed appearance without writing preferences");
        }
        check(generation_ == previousGeneration && result_.targetVolume == 2 && ListView_GetItemCount(list_) == 1 &&
              preferences_.waitNotifications == previousAppearance.waitNotifications,
              "native appearance preview preserves scan evidence and committed notification preference");

        // Deliver an old read-only review through the actual completion path while
        // a different file supersedes it. No native target is opened in this fixture.
        const auto reviewGeneration = ++generation_;
        d3PreviousStatus_ = statusKind_;
        statusKind_ = StatusKind::ReviewingClose;
        d3Busy_ = busy_ = true;
        pendingD3Review_.Publish(reviewGeneration, PendingD3Review{
            {{GetCurrentProcessId(), 1}, {result_.targetVolume, result_.targetFileId}, reviewGeneration},
            {D3ReviewStatus::HolderObserved, ERROR_SUCCESS}});
        Select(L"fixture:A");
        SendMessageW(window_, kResultMessage, static_cast<WPARAM>(reviewGeneration), 0);
        check(!d3Busy_ && busy_ && !pending_ && generation_ != reviewGeneration &&
              !result_.targetIdentityAvailable, "superseded D3 completion starts the new scan without showing old evidence");
        if (thread_.joinable()) thread_.join();
        if (!PumpRegressionCompletion()) { check(false, "new selection completes after D3 review"); return; }
        Select(L"fixture:B");
        if (thread_.joinable()) thread_.join();
        if (!PumpRegressionCompletion()) { check(false, "restore B fixture after D3 supersession"); return; }
        regressionFailTimer_ = kWaitTimer;
        ToggleWait();
        check(!waiting_ && !busy_ && !thread_.joinable(), "failed wait timer does not enter waiting state");
        regressionFailTimer_ = kCompletionTimer;
        Select(L"fixture:A");
        check(!busy_ && !thread_.joinable() && result_.partial &&
              result_.win32Error == ERROR_NOT_ENOUGH_MEMORY,
              "failed recovery timer prevents scan launch and reports error");
        regressionFailTimer_ = 0;

        Select(L"fixture:allocation");
        if (thread_.joinable()) thread_.join();
        check(PumpRegressionCompletion() && result_.partial && result_.win32Error == ERROR_NOT_ENOUGH_MEMORY,
              "worker allocation exception is delivered to native UI as failure");
        if (busy_) return;

        Select(L"fixture:B");
        if (thread_.joinable()) thread_.join();
        regressionModalDeadline_ = GetTickCount64() + 5000;
        const auto timer = SetTimer(window_, kRegressionModalTimer, 50, RegressionModalTimer);
        check(timer != 0, "modal regression watchdog armed");
        if (timer) {
            OpenSettings();
            KillTimer(window_, kRegressionModalTimer);
            check(regressionModalCompleted_ && !settingsOpen_ && IsWindowEnabled(window_),
                  "real settings modal dispatches recovery timer and restores owner");
        }
        if (settingsOpen_ || !PumpRegressionCompletion()) return;

        Select(L"fixture:wait-provenance");
        const bool initial = PumpRegressionCompletion() && !result_.targetIdentityAvailable &&
            result_.hits.size() == 1 && result_.hits.front().match == Match::Path;
        check(initial, "native wait fixture begins with path-only holder evidence");
        if (!initial) return;
        SendMessageW(window_, WM_COMMAND, MAKEWPARAM(kWait, BN_CLICKED), reinterpret_cast<LPARAM>(wait_));
        const bool latePin = PumpRegressionCompletion() && waiting_ && waitIdentity_.pinned &&
            !waitIdentity_.OriginalVerified() && result_.targetIdentityAvailable &&
            ListView_GetItemCount(list_) == 1;
        check(latePin, "native waiting retains earlier uncertainty after a verified positive scan");
        if (!latePin) { if (waiting_) ToggleWait(); return; }
        check(Report().find(Text(L"Waiting active; report reflects the latest recorded scan only.",
            L"Ожидание продолжается; отчёт отражает только последнюю проверку.")) != std::wstring::npos,
            "native report labels an active wait as the latest observation only");
        SendMessageW(window_, WM_TIMER, kWaitTimer, 0);
        const bool finished = PumpRegressionCompletion();
        wchar_t summary[256]{};
        GetWindowTextW(status_, summary, static_cast<int>(std::size(summary)));
        check(finished && !waiting_ && statusKind_ == StatusKind::WaitObserved &&
            statusObservation_ == WaitObservation::MissingUnpinned && ListView_GetItemCount(list_) == 0 &&
            std::wstring_view(summary) == Text(L"No matching handles visible at this path",
                L"По этому пути совпадающих дескрипторов не видно"),
            "native wait completion displays path-only absence after late identity pin");
        if (!finished) return;
        wchar_t details[512]{};
        GetWindowTextW(statusDetails_, details, static_cast<int>(std::size(details)));
        const auto report = Report();
        check(*summary && *details && report.find(summary) != std::wstring::npos &&
            report.find(details) != std::wstring::npos,
            "native report includes actual wait status and identity uncertainty");
        Select(L"fixture:A");
        const bool next = PumpRegressionCompletion();
        check(next && Report().find(Text(L"Waiting observation: ", L"Результат ожидания: ")) == std::wstring::npos,
            "new file observation does not retain previous wait report status");
        for (const auto* path : {L"fixture:timeout", L"fixture:ntstatus"}) {
            Select(path);
            if (!PumpRegressionCompletion()) { check(false, "native failed scan fixture completes"); return; }
            wchar_t failedSummary[256]{}, failedMetrics[256]{};
            GetWindowTextW(status_, failedSummary, static_cast<int>(std::size(failedSummary)));
            GetWindowTextW(metrics_, failedMetrics, static_cast<int>(std::size(failedMetrics)));
            const auto failedReport = Report();
            const auto expectedSummary = result_.timeout ? Text(L"Scan timed out", L"Время проверки истекло") :
                Text(L"Scan error (NTSTATUS 0xC0000001)", L"Ошибка проверки (NTSTATUS 0xC0000001)");
            check(std::wstring_view(failedSummary) == expectedSummary &&
                std::wstring_view(failedMetrics) == Text(L"Holder result unavailable", L"Результат недоступен") &&
                ListView_GetItemCount(list_) == 0 && !hadMatches_ && !CanDeleteProbe() && !ProcessIndex(0) &&
                failedReport.find(BatchHolderSummary(result_, false, english_)) != std::wstring::npos &&
                failedReport.find(Text(L"Matching processes: ", L"Совпадающих процессов: ")) == std::wstring::npos,
                "native interrupted or failed scan omits holder count and rows");
            ToggleWait();
            check(waiting_ && !hadMatches_ && !waitIdentity_.pinned,
                "native waiting cannot seed holder history from an omitted scan");
            if (waiting_) ToggleWait();
            if (!PumpRegressionCompletion()) { check(false, "native omitted-scan wait stops"); return; }
        }
        Select(L"fixture:A");
        check(PumpRegressionCompletion() && ListView_GetItemCount(list_) == 1 &&
            Report().find(Text(L"Matching processes: 1", L"Совпадающих процессов: 1")) != std::wstring::npos,
            "native fresh valid scan restores holder presentation");
    }
#endif

public:
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
    int RunRegression(void (*check)(bool, const char*)) {
        regressionCheck_ = check;
        return Run({}, SW_SHOWNORMAL, false);
    }
    int RunMappingRegression(const std::wstring& path, HANDLE owned, void (*check)(bool, const char*)) {
        regressionCheck_ = check;
        regressionMappingOwned_ = owned;
        return Run(path, SW_SHOWNORMAL, false);
    }
    int RunD3Regression(const std::wstring& path, HANDLE owned, void (*check)(bool, const char*), bool d4Only) {
        regressionCheck_ = check;
        regressionD4Only_ = d4Only;
        regressionD3Owned_ = owned;
        return Run(path, SW_SHOWNORMAL, false);
    }
#endif
    explicit App(HINSTANCE instance) : instance_(instance) {
        preferences_ = LoadPreferences();
        english_ = PreferencesEnglish(preferences_);
        tokenMode_ = QueryTokenMode().mode;
    }
    ~App() {
        InterlockedExchange(&stop_, 1);
        if (thread_.joinable()) thread_.join();
        if (font_) DeleteObject(font_);
        if (headingFont_) DeleteObject(headingFont_);
        if (emphasisFont_) DeleteObject(emphasisFont_);
        if (backgroundBrush_) DeleteObject(backgroundBrush_);
        if (surfaceBrush_) DeleteObject(surfaceBrush_);
        if (rowHeightImages_) ImageList_Destroy(rowHeightImages_);
        if (trayMutex_) CloseHandle(trayMutex_);
    }
    int Run(const std::wstring& initialFile, int show, bool resident, const std::wstring& d4Origin = {}) {
        if (!d4Origin.empty()) {
            if (!kD4HandleCloseUiAvailable || !ValidateD4ElevationOrigin(d4Origin)) {
                MessageBoxW(nullptr,
                    Text(L"Expert Mode elevation refused: the original ordinary session and linked administrator token could not be verified.",
                         L"Повышение экспертного режима отклонено: не удалось подтвердить исходный обычный сеанс и связанный токен администратора."),
                    L"LockPeek", MB_OK | MB_ICONWARNING);
                return ERROR_ACCESS_DENIED;
            }
            d4Origin_ = d4Origin;
        }
        // Explorer's medium-integrity notification callbacks are not an
        // activation channel for elevated windows. Never hide an elevated
        // instance behind an icon that would require relaxing UIPI.
        resident_ = resident && Ordinary();
        if (resident_) {
            trayMutex_ = CreateMutexW(nullptr, FALSE, kTrayMutex);
            if (trayMutex_ && GetLastError() == ERROR_ALREADY_EXISTS) return 0;
            if (!trayMutex_) resident_ = false; // visible fallback rather than an unreachable process
            taskbarCreated_ = RegisterWindowMessageW(L"TaskbarCreated");
        }
        INITCOMMONCONTROLSEX cc{sizeof(cc), ICC_LISTVIEW_CLASSES};
        InitCommonControlsEx(&cc);
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.hInstance = instance_;
        wc.lpszClassName = L"LockPeekMainWindow";
        wc.lpfnWndProc = WindowProc;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(instance_, MAKEINTRESOURCEW(kAppIcon));
        if (!wc.hIcon) wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
        wc.hIconSm = static_cast<HICON>(LoadImageW(instance_, MAKEINTRESOURCEW(kAppIcon),
                        IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED));
        wc.hbrBackground = nullptr;
        if (!RegisterClassExW(&wc)) return 1;
        using DpiFn = UINT(WINAPI*)();
        const auto user32 = GetModuleHandleW(L"user32.dll");
        const auto systemDpi = user32 ? reinterpret_cast<DpiFn>(GetProcAddress(user32, "GetDpiForSystem")) : nullptr;
        const int dpi = systemDpi ? static_cast<int>(systemDpi()) : 96;
        RECT work{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
        const int initialWidth = MulDiv(900, dpi, 96);
        const int initialHeight = MulDiv(560, dpi, 96);
        const int workWidth = static_cast<int>(work.right - work.left);
        const int workHeight = static_cast<int>(work.bottom - work.top);
        window_ = CreateWindowExW(WS_EX_CONTROLPARENT, wc.lpszClassName, L"LockPeek " LOCKPEEK_VERSION_WIDE,
                                 WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT,
                                 CW_USEDEFAULT, workWidth > 0 ? std::min(initialWidth, workWidth) : initialWidth,
                                 workHeight > 0 ? std::min(initialHeight, workHeight) : initialHeight,
                                 nullptr, nullptr, instance_, this);
        if (!window_) return 2;
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
        if (regressionCheck_) {
            ShowWindow(window_, SW_SHOWNORMAL);
            UpdateWindow(window_);
            if (regressionD3Owned_) RunD3RegressionChecks(initialFile);
            else if (regressionMappingOwned_) RunMappingRegressionChecks(initialFile);
            else RunRegressionChecks();
            const BOOL destroyed = DestroyWindow(window_);
            MSG quit{};
            PeekMessageW(&quit, nullptr, WM_QUIT, WM_QUIT, PM_REMOVE);
            const BOOL unregistered = UnregisterClassW(wc.lpszClassName, instance_);
            return destroyed && unregistered ? 0 : 4;
        }
#endif
        normalPlacement_ = LoadWindowPlacement();
        RestorePlacement();
        if (resident_ && Ordinary()) integrationError_ = EnsureExplorerMenu();
        if (!resident_ || !AddTrayIcon()) {
            ShowWindow(window_, show == SW_HIDE ? SW_SHOWNORMAL : show);
            UpdateWindow(window_);
            SetFocus(choose_);
        }
        if (!d4Origin_.empty()) {
            SetWindowTextW(window_, Text(L"LockPeek - Elevated Expert Mode", L"LockPeek - Экспертный режим с повышением"));
            sessionHandleClose_ = MessageBoxW(window_,
                Text(L"Enable Expert Mode for this elevated instance only? Choose the file again, perform a fresh scan, and separately confirm any handle closure. Keep the original LockPeek instance open. Closing foreign handles can corrupt application state or lose data; use normal application closure first.",
                     L"Включить экспертный режим только для этого экземпляра с повышением? Снова выберите файл, выполните новую проверку и отдельно подтвердите закрытие дескриптора. Оставьте исходный экземпляр LockPeek открытым. Закрытие чужих дескрипторов может повредить состояние приложения или привести к потере данных; сначала попробуйте обычное закрытие приложения."),
                L"LockPeek", MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) == IDYES;
            if (!sessionHandleClose_) { DestroyWindow(window_); return 0; }
            preferences_.handleClose = sessionHandleClose_;
            UpdateButtons();
        }
        if (!initialFile.empty() && d4Origin_.empty()) Select(initialFile);
        MSG msg{};
        BOOL received = 0;
        while ((received = GetMessageW(&msg, nullptr, 0, 0)) > 0) {
            if (msg.message == WM_KEYDOWN && (msg.hwnd == window_ || IsChild(window_, msg.hwnd))) {
                const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
                const bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
                if (ctrl && msg.wParam == 'O') { Choose(); continue; }
                if (msg.wParam == VK_F5 && IsWindowEnabled(retry_)) { Start(); continue; }
                if (ctrl && shift && msg.wParam == 'C' && IsWindowEnabled(copy_)) { Copy(); continue; }
                if (msg.hwnd == list_ && msg.wParam == VK_RETURN) {
                    ShowProcessDetails(ListView_GetNextItem(list_, -1, LVNI_SELECTED)); continue;
                }
            }
            if (!IsDialogMessageW(window_, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        return received < 0 ? 3 : static_cast<int>(msg.wParam);
    }
private:
    bool IsActionButton(HWND h) const {
        return h && (h == choose_ || h == retry_ || h == wait_ || h == copy_ || h == elevate_ || h == settings_ || h == deleteProbeButton_ || h == folderPick_);
    }
    void DrawMode(const DRAWITEMSTRUCT& draw) const {
        RECT rect = draw.rcItem;
        FillRect(draw.hDC, &rect, backgroundBrush_ ? backgroundBrush_ : GetSysColorBrush(COLOR_WINDOW));
        // A concise badge, with a text label so color is never the only signal.
        const COLORREF color = !Ordinary() && !highContrast_ ? accent_ : muted_;
        Rounded(draw.hDC, rect, surface_, border_, 24);
        const int saved = SaveDC(draw.hDC);
        if (!saved) return;
        SetBkMode(draw.hDC, TRANSPARENT);
        SetTextColor(draw.hDC, color);
        if (font_) SelectObject(draw.hDC, font_);
        wchar_t label[128]{};
        GetWindowTextW(mode_, label, static_cast<int>(std::size(label)));
        DrawTextW(draw.hDC, label, -1, &rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
        RestoreDC(draw.hDC, saved);
    }
    void DrawButton(const DRAWITEMSTRUCT& draw) const {
        const HWND button = draw.hwndItem;
        const bool disabled = (draw.itemState & ODS_DISABLED) != 0;
        const bool pressed = (draw.itemState & ODS_SELECTED) != 0;
        const bool focused = (draw.itemState & ODS_FOCUS) && !(draw.itemState & ODS_NOFOCUSRECT);
        const bool hot = hoveredButton_ == button;
        const bool primary = button == choose_;
        RECT rect = draw.rcItem;
        FillRect(draw.hDC, &rect, backgroundBrush_ ? backgroundBrush_ : GetSysColorBrush(COLOR_WINDOW));
        COLORREF fill = disabled ? background_ : pressed ? pressedFill_ : hot ? hoverFill_ : surface_;
        COLORREF fg = disabled ? disabledInk_ : ink_;
        COLORREF edge = border_;
        if (primary && !disabled) {
            fill = pressed ? accentPressed_ : hot ? accentHover_ : accent_;
            fg = accentInk_;
            edge = fill;
        }
        if (focused && !disabled) edge = primary ? fg : accent_;
        if (highContrast_) {
            fill = disabled ? GetSysColor(COLOR_BTNFACE) :
                   primary || pressed ? GetSysColor(COLOR_HIGHLIGHT) : GetSysColor(COLOR_BTNFACE);
            fg = disabled ? GetSysColor(COLOR_GRAYTEXT) :
                 primary || pressed ? GetSysColor(COLOR_HIGHLIGHTTEXT) : GetSysColor(COLOR_BTNTEXT);
            edge = ink_;
        }
        // A single thick contrasting border replaces the old double focus ring.
        if (focused && !disabled && !highContrast_) {
            RECT ring = rect;
            InflateRect(&ring, -U(1), -U(1));
            Rounded(draw.hDC, ring, fill, edge, 10, 2);
        } else {
            Rounded(draw.hDC, rect, fill, edge, 10);
        }
        const int saved = SaveDC(draw.hDC);
        if (!saved) return;
        if (primary && emphasisFont_) SelectObject(draw.hDC, emphasisFont_);
        else if (font_) SelectObject(draw.hDC, font_);
        SetBkMode(draw.hDC, TRANSPARENT);
        SetTextColor(draw.hDC, fg);
        wchar_t label[128]{};
        GetWindowTextW(button, label, static_cast<int>(std::size(label)));
        InflateRect(&rect, -U(6), 0);
        if (button == elevate_ && Ordinary() && !disabled) {
            const HICON shield = LoadIconW(nullptr, IDI_SHIELD);
            if (shield) {
                SIZE textSize{};
                GetTextExtentPoint32W(draw.hDC, label, lstrlenW(label), &textSize);
                const int size = U(16), gap = U(5);
                const int left = std::max(static_cast<int>(rect.left),
                    static_cast<int>((rect.left + rect.right - textSize.cx - size - gap) / 2));
                DrawIconEx(draw.hDC, left, (rect.top + rect.bottom - size) / 2,
                           shield, size, size, 0, nullptr, DI_NORMAL);
                rect.left = left + size + gap;
                DrawTextW(draw.hDC, label, -1, &rect, DT_SINGLELINE | DT_LEFT | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS);
            } else DrawTextW(draw.hDC, label, -1, &rect, DT_SINGLELINE | DT_CENTER | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS);
        } else {
            DrawTextW(draw.hDC, label, -1, &rect, DT_SINGLELINE | DT_CENTER | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS);
        }
        if (focused && highContrast_) {
            RECT focus = draw.rcItem;
            InflateRect(&focus, -U(4), -U(4));
            DrawFocusRect(draw.hDC, &focus);
        }
        RestoreDC(draw.hDC, saved);
    }
    void DrawEmptyList(HDC dc) const {
        RECT area{}, header{};
        GetClientRect(list_, &area);
        if (const HWND hd = ListView_GetHeader(list_); hd && GetWindowRect(hd, &header)) {
            MapWindowPoints(nullptr, list_, reinterpret_cast<POINT*>(&header), 2);
            area.top = std::max(area.top, header.bottom);
        }
        if (area.bottom <= area.top) return;
        const int saved = SaveDC(dc);
        if (!saved) return;
        IntersectClipRect(dc, area.left, area.top, area.right, area.bottom);
        SetBkMode(dc, TRANSPARENT);
        const wchar_t* title = busy_ ? Text(L"Scanning file…", L"Проверяем файл…") :
            selected_.empty() ? Text(L"Select a file to begin", L"Выберите файл для проверки") :
            DiagnosticHoldersOmitted(result_) ?
                Text(L"Scan did not complete", L"Проверка не завершена") :
                Text(L"No confirmed matches", L"Подтверждённых совпадений нет");
        const wchar_t* detail = busy_ ? Text(L"Please wait for the results", L"Ожидаем результаты проверки") :
            selected_.empty() ? Text(L"Drop a file here or use Ctrl+O", L"Перетащите файл сюда или нажмите Ctrl+O") :
                Text(L"See the status below for details", L"Подробности в статусе ниже");
        const int cy = (area.top + area.bottom) / 2;
        const int available = area.bottom - area.top;
        if (available >= U(84)) {
            // Small native GDI document glyph; no external assets or icon font.
            const int cx = (area.left + area.right) / 2;
            RECT icon{cx - U(12), cy - U(39), cx + U(12), cy - U(11)};
            Rounded(dc, icon, headerFill_, muted_, 6);
            SelectObject(dc, GetStockObject(DC_PEN));
            SetDCPenColor(dc, muted_);
            for (int line = 0; line < 3; ++line) {
                MoveToEx(dc, icon.left + U(5), icon.top + U(7 + 5 * line), nullptr);
                LineTo(dc, icon.right - U(5), icon.top + U(7 + 5 * line));
            }
        }
        RECT mainText{area.left + U(6), cy - U(7), area.right - U(6), cy + U(11)};
        if (emphasisFont_) SelectObject(dc, emphasisFont_);
        SetTextColor(dc, ink_);
        DrawTextW(dc, title, -1, &mainText, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
        if (available >= U(48)) {
            RECT subText{area.left + U(6), cy + U(13), area.right - U(6), cy + U(31)};
            if (font_) SelectObject(dc, font_);
            SetTextColor(dc, muted_);
            DrawTextW(dc, detail, -1, &subText, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
        }
        RestoreDC(dc, saved);
    }
    LRESULT DrawHeader(NMCUSTOMDRAW& draw, HWND header) const {
        if (draw.dwDrawStage == CDDS_PREPAINT) {
            RECT area{};
            GetClientRect(header, &area);
            const int saved = SaveDC(draw.hdc);
            if (saved) {
                SelectObject(draw.hdc, GetStockObject(DC_BRUSH));
                SetDCBrushColor(draw.hdc, headerFill_);
                FillRect(draw.hdc, &area, reinterpret_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
                RestoreDC(draw.hdc, saved);
            }
            return CDRF_NOTIFYITEMDRAW;
        }
        if (draw.dwDrawStage == CDDS_ITEMPREPAINT) {
            RECT rect{};
            const int index = static_cast<int>(draw.dwItemSpec);
            if (!Header_GetItemRect(header, index, &rect)) return CDRF_DODEFAULT;
            wchar_t label[128]{};
            HDITEMW item{};
            item.mask = HDI_TEXT;
            item.pszText = label;
            item.cchTextMax = static_cast<int>(std::size(label));
            if (!Header_GetItem(header, index, &item)) return CDRF_DODEFAULT;
            const int saved = SaveDC(draw.hdc);
            if (!saved) return CDRF_DODEFAULT;
            SelectObject(draw.hdc, GetStockObject(DC_BRUSH));
            SetDCBrushColor(draw.hdc, headerFill_);
            FillRect(draw.hdc, &rect, reinterpret_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
            SelectObject(draw.hdc, GetStockObject(DC_PEN));
            SetDCPenColor(draw.hdc, border_);
            MoveToEx(draw.hdc, rect.left, rect.bottom - 1, nullptr);
            LineTo(draw.hdc, rect.right, rect.bottom - 1);
            MoveToEx(draw.hdc, rect.right - 1, rect.top + U(5), nullptr);
            LineTo(draw.hdc, rect.right - 1, rect.bottom - U(5));
            InflateRect(&rect, -U(8), 0);
            if (font_) SelectObject(draw.hdc, font_);
            SetTextColor(draw.hdc, muted_);
            SetBkMode(draw.hdc, TRANSPARENT);
            DrawTextW(draw.hdc, label, -1, &rect, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            RestoreDC(draw.hdc, saved);
            return CDRF_SKIPDEFAULT;
        }
        return CDRF_DODEFAULT;
    }
    static LRESULT CALLBACK UiChildProc(HWND child, UINT message, WPARAM w, LPARAM l,
                                         UINT_PTR id, DWORD_PTR data) {
        auto* app = reinterpret_cast<App*>(data);
        if (message == WM_NCDESTROY) {
            RemoveWindowSubclass(child, UiChildProc, id);
            if (app->hoveredButton_ == child) app->hoveredButton_ = nullptr;
            return DefSubclassProc(child, message, w, l);
        }
        if (app->IsActionButton(child)) {
            if (message == WM_MOUSEMOVE && app->hoveredButton_ != child) {
                const HWND previous = app->hoveredButton_;
                app->hoveredButton_ = child;
                if (previous) InvalidateRect(previous, nullptr, TRUE);
                TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, child, 0};
                TrackMouseEvent(&track);
                InvalidateRect(child, nullptr, TRUE);
            } else if (message == WM_MOUSELEAVE && app->hoveredButton_ == child) {
                app->hoveredButton_ = nullptr;
                InvalidateRect(child, nullptr, TRUE);
            }
        } else if (child == app->file_) {
            if (message == WM_SETFOCUS || message == WM_KILLFOCUS)
                InvalidateRect(app->window_, &app->fileArea_, TRUE);
            if (message == WM_PAINT && GetWindowTextLengthW(child) == 0) {
                const LRESULT result = DefSubclassProc(child, message, w, l);
                HDC dc = GetDC(child);
                if (dc) {
                    RECT rect{};
                    GetClientRect(child, &rect);
                    const int saved = SaveDC(dc);
                    if (saved) {
                        if (app->font_) SelectObject(dc, app->font_);
                        SetBkMode(dc, TRANSPARENT);
                        SetTextColor(dc, app->muted_);
                        rect.left += app->U(3);
                        DrawTextW(dc, app->Text(L"Choose or drop a file", L"Выберите или перетащите файл"), -1,
                                  &rect, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
                        RestoreDC(dc, saved);
                    }
                    ReleaseDC(child, dc);
                }
                return result;
            }
        } else if (child == app->list_ && message == WM_NOTIFY && !app->highContrast_) {
            const auto* nm = reinterpret_cast<const NMHDR*>(l);
            const HWND header = ListView_GetHeader(child);
            if (nm && nm->hwndFrom == header && nm->code == NM_CUSTOMDRAW)
                return app->DrawHeader(*reinterpret_cast<NMCUSTOMDRAW*>(l), header);
        }
        return DefSubclassProc(child, message, w, l);
    }
    static LRESULT CALLBACK WindowProc(HWND h, UINT m, WPARAM w, LPARAM l) {
        if (m == WM_NCCREATE) {
            auto* create = reinterpret_cast<CREATESTRUCTW*>(l);
            auto* self = static_cast<App*>(create->lpCreateParams);
            SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
            self->window_ = h;
        }
        auto* self = reinterpret_cast<App*>(GetWindowLongPtrW(h, GWLP_USERDATA));
        return self ? self->Dispatch(h, m, w, l) : DefWindowProcW(h, m, w, l);
    }
    LRESULT Dispatch(HWND h, UINT m, WPARAM w, LPARAM l) {
        if (resident_ && taskbarCreated_ && m == taskbarCreated_) {
            RemoveTrayIcon();
            if (!AddTrayIcon()) ShowMainWindow(); // never strand a hidden resident
            return 0;
        }
        switch (m) {
        case kTrayMessage: {
            if (!resident_ || !trayAdded_ || settingsOpen_) return 0;
            const UINT event = trayVersion4_ ? LOWORD(l) : static_cast<UINT>(l);
            const UINT id = trayVersion4_ ? HIWORD(l) : static_cast<UINT>(w);
            if (id != kTrayIconId) return 0;
            if (event == NIN_SELECT || event == NIN_KEYSELECT ||
                (!trayVersion4_ && event == WM_LBUTTONDBLCLK)) ShowMainWindow();
            else if (event == WM_CONTEXTMENU || (!trayVersion4_ && event == WM_RBUTTONUP)) {
                POINT point{};
                if (trayVersion4_) {
                    point.x = static_cast<short>(LOWORD(w));
                    point.y = static_cast<short>(HIWORD(w));
                } else GetCursorPos(&point);
                TrayMenu(point);
            }
            return 0;
        }
        case WM_CREATE: {
            title_ = Make(L"STATIC", L"LockPeek", SS_LEFT | SS_NOPREFIX);
            mode_ = Make(L"STATIC", ElevatedMode() ? Text(L"Administrator mode", L"Режим администратора") :
                Ordinary() ? Text(L"Standard mode", L"Обычный режим") :
                Text(L"Token unverified", L"Токен не проверен"), SS_OWNERDRAW, kModeLabel);
            settings_ = Make(L"BUTTON", Text(L"Settings", L"Настройки"), WS_TABSTOP | BS_OWNERDRAW, kSettingsButton);
            hint_ = Make(L"STATIC", Text(L"Find processes that have a file open",
                                          L"Найдите процессы, открывшие выбранный файл"), SS_LEFT);
            fileLabel_ = Make(L"STATIC", Text(L"Selected file", L"Выбранный файл"), SS_LEFT);
            file_ = Make(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL | ES_READONLY, kFileField);
            choose_ = Make(L"BUTTON", (Ordinary() ? Text(L"Choose files", L"Выбрать файлы") : Text(L"Choose file", L"Выбрать файл")), WS_TABSTOP | BS_OWNERDRAW, kChoose);
            folderPick_ = Make(L"BUTTON", Text(L"Choose folder", L"Выбрать папку"), WS_TABSTOP | BS_OWNERDRAW, kFolderPick);
            if (!Ordinary() && folderPick_) ShowWindow(folderPick_, SW_HIDE);
            section_ = Make(L"STATIC", Text(L"Detected processes", L"Обнаруженные процессы"), SS_LEFT);
            metrics_ = Make(L"STATIC", L"", SS_RIGHT | SS_NOPREFIX);
            list_ = Make(WC_LISTVIEWW, L"", WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_SHAREIMAGELISTS, kProcessList);
            ListView_SetExtendedListViewStyle(list_, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER |
                                                      LVS_EX_LABELTIP);
            const wchar_t* headersEn[] = {L"Process", L"PID", L"Match", L"Executable path"};
            const wchar_t* headersRu[] = {L"Процесс", L"PID", L"Совпадение", L"Путь к программе"};
            for (int i = 0; i < 4; ++i) {
                LVCOLUMNW col{};
                col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
                col.iSubItem = i;
                col.cx = 160;
                col.pszText = const_cast<wchar_t*>(english_ ? headersEn[i] : headersRu[i]);
                ListView_InsertColumn(list_, i, &col);
            }
            status_ = Make(L"STATIC", Text(L"No file selected", L"Файл не выбран"), SS_LEFT | SS_NOPREFIX, kStatusSummary);
            statusDetails_ = Make(L"STATIC",
                Text(L"Choose a file above or drop it onto the window.",
                     L"Выберите файл выше или перетащите его в окно."), SS_LEFT | SS_NOPREFIX, kStatusDetails);
            retry_ = Make(L"BUTTON", Text(L"Scan again", L"Проверить снова"), WS_TABSTOP | BS_OWNERDRAW, kRetry);
            wait_ = Make(L"BUTTON", Text(L"Wait for handles", L"Ждать закрытия"), WS_TABSTOP | BS_OWNERDRAW, kWait);
            copy_ = Make(L"BUTTON", Text(L"Copy report", L"Копировать отчёт"), WS_TABSTOP | BS_OWNERDRAW, kCopy);
            deleteProbeButton_ = Make(L"BUTTON", Text(L"DELETE access", L"DELETE-доступ"),
                                      WS_TABSTOP | BS_OWNERDRAW, kDeleteProbeButton);
            elevate_ = Make(L"BUTTON", ElevatedMode() ? Text(L"Elevated", L"Повышенные права") :
                Ordinary() ? Text(L"Run as admin", L"Повысить права") :
                Text(L"Unavailable", L"Недоступно"), WS_TABSTOP | BS_OWNERDRAW, kElevate);
            for (HWND child : {file_, list_, choose_, retry_, wait_, copy_, elevate_, settings_, deleteProbeButton_, folderPick_}) {
                if (!child || !SetWindowSubclass(child, UiChildProc, kUiSubclass, reinterpret_cast<DWORD_PTR>(this))) return -1;
            }
            RebuildFont();
            RebuildPalette();
            DragAcceptFiles(h, TRUE);
            Resize();
            UpdateButtons();
            return 0;
        }
        case WM_ACTIVATE:
            if (LOWORD(w) != WA_INACTIVE && list_ && !settingsOpen_) {
                const auto current = LoadPreferences();
                if (current != preferences_) {
                    preferences_.waitNotifications = current.waitNotifications;
                    preferences_.forceClose = current.forceClose;
                    preferences_.handleClose = sessionHandleClose_;
                    if ((d4Executing_ && !sessionHandleClose_) ||
                        (!d4Executing_ && d3Executing_ && !current.forceClose))
                        InterlockedExchange(&stop_, 1);
                    ApplyAppearance(current);
                }
            }
            return DefWindowProcW(h, m, w, l);
        case WM_MOVE: RememberPlacement(); return 0;
        case WM_SIZE: Resize(); RememberPlacement(); return 0;
        case WM_EXITSIZEMOVE: PersistPlacement(); return 0;
        case WM_DPICHANGED: {
            const auto* area = reinterpret_cast<RECT*>(l);
            SetWindowPos(h, nullptr, area->left, area->top, area->right - area->left,
                         area->bottom - area->top, SWP_NOZORDER | SWP_NOACTIVATE);
            RebuildFont();
            Resize();
            return 0;
        }
        case WM_GETMINMAXINFO: {
            auto* info = reinterpret_cast<MINMAXINFO*>(l);
            const int scale = static_cast<int>(WindowDpi(h));
            info->ptMinTrackSize.x = MulDiv(740, scale, 96);
            info->ptMinTrackSize.y = MulDiv(480, scale, 96);
            return 0;
        }
        case WM_DROPFILES: {
            const auto drop = reinterpret_cast<HDROP>(w);
            const UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
            if (count && d3Confirming_) d3ConfirmationChanged_ = true;
            std::vector<std::wstring> paths;
            if (!d3Executing_ && !d3Confirming_ && !settingsOpen_ &&
                count && count <= kDiagnosticMaxFiles) {
                try {
                    for (UINT i = 0; i < count; ++i) {
                        const UINT length = DragQueryFileW(drop, i, nullptr, 0);
                        if (!length || length >= 32767) { paths.clear(); break; }
                        std::wstring name(length + 1, L'\0');
                        if (DragQueryFileW(drop, i, name.data(), static_cast<UINT>(name.size())) != length) {
                            paths.clear(); break;
                        }
                        name.resize(length);
                        paths.push_back(std::move(name));
                    }
                } catch (...) { paths.clear(); }
            }
            DragFinish(drop);
            if (count && !d3Executing_ && !d3Confirming_ && !settingsOpen_) {
                try { OpenSelectedPaths(paths); }
                catch (...) { BatchSelectionError(); }
            }
            return 0;
        }
        case WM_SETTINGCHANGE:
        case WM_SYSCOLORCHANGE:
        case WM_THEMECHANGED:
            RebuildPalette();
            Resize();
            RedrawWindow(h, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
            return DefWindowProcW(h, m, w, l);
        case WM_ERASEBKGND: {
            HDC dc = reinterpret_cast<HDC>(w);
            RECT client{};
            GetClientRect(h, &client);
            FillRect(dc, &client, backgroundBrush_ ? backgroundBrush_ : GetSysColorBrush(COLOR_WINDOW));
            Rounded(dc, fileArea_, surface_, GetFocus() == file_ ? accent_ : border_, 10);
            Rounded(dc, listArea_, surface_, border_, 4);
            Rounded(dc, statusArea_, surface_, border_, 12);
            if (statusArea_.bottom > statusArea_.top) {
                RECT icon{statusArea_.left + U(10), statusArea_.top + U(10),
                          statusArea_.left + U(26), statusArea_.top + U(26)};
                Rounded(dc, icon, surface_, ToneColor(), 16);
                const wchar_t* symbol = tone_ == Tone::Caution || tone_ == Tone::Error ? L"!" :
                                        tone_ == Tone::Active ? L"·" : L"i";
                const int saved = SaveDC(dc);
                if (saved) {
                    if (emphasisFont_) SelectObject(dc, emphasisFont_);
                    SetBkMode(dc, TRANSPARENT);
                    SetTextColor(dc, ToneColor());
                    DrawTextW(dc, symbol, -1, &icon, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                    RestoreDC(dc, saved);
                }
            }
            return 1;
        }
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORSTATIC: {
            const auto dc = reinterpret_cast<HDC>(w);
            const auto control = reinterpret_cast<HWND>(l);
            const bool panel = control == file_ || control == status_ || control == statusDetails_;
            const bool muted = control == hint_ || control == fileLabel_ || control == statusDetails_ || control == metrics_;
            SetBkMode(dc, OPAQUE);
            SetBkColor(dc, panel ? surface_ : background_);
            SetTextColor(dc, control == mode_ && !highContrast_ && !Ordinary() ? accent_ : muted ? muted_ : ink_);
            return reinterpret_cast<LRESULT>(panel ?
                (surfaceBrush_ ? surfaceBrush_ : GetSysColorBrush(COLOR_WINDOW)) :
                (backgroundBrush_ ? backgroundBrush_ : GetSysColorBrush(COLOR_WINDOW)));
        }
        case WM_DRAWITEM: {
            const auto* draw = reinterpret_cast<const DRAWITEMSTRUCT*>(l);
            if (!draw) break;
            if (draw->hwndItem == mode_) {
                DrawMode(*draw);
                return TRUE;
            }
            if (IsActionButton(draw->hwndItem)) {
                DrawButton(*draw);
                return TRUE;
            }
            break;
        }
        case WM_CONTEXTMENU:
            if (reinterpret_cast<HWND>(w) == list_) { ProcessMenu(l); return 0; }
            break;
        case WM_NOTIFY: {
            const auto* nm = reinterpret_cast<const NMHDR*>(l);
            if (!nm || nm->hwndFrom != list_) break;
            if ((d3Busy_ || d3Confirming_) && nm->code == LVN_ITEMCHANGED) {
                const auto* change = reinterpret_cast<const NMLISTVIEW*>(l);
                if ((change->uChanged & LVIF_STATE) &&
                    ((change->uOldState ^ change->uNewState) & LVIS_SELECTED)) {
                    if (d3Busy_) InterlockedExchange(&stop_, 1);
                    if (d3Confirming_) d3ConfirmationChanged_ = true;
                }
            }
            if (nm->code == LVN_GETEMPTYMARKUP) {
                if (!highContrast_) return FALSE;
                auto* empty = reinterpret_cast<NMLVEMPTYMARKUP*>(l);
                empty->dwFlags = EMF_CENTERED;
                const wchar_t* message = busy_ ? Text(L"Scanning…", L"Выполняется проверка…") :
                    selected_.empty() ? Text(L"Choose or drop a file", L"Выберите или перетащите файл") :
                    DiagnosticHoldersOmitted(result_) ?
                        Text(L"Scan did not complete", L"Проверка не завершена") :
                        Text(L"No confirmed matches", L"Подтверждённых совпадений нет");
                wcscpy_s(empty->szMarkup, message);
                return TRUE;
            }
            if (nm->code == NM_CUSTOMDRAW) {
                auto* draw = reinterpret_cast<NMLVCUSTOMDRAW*>(l);
                if (draw->nmcd.dwDrawStage == CDDS_PREPAINT)
                    return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
                if (draw->nmcd.dwDrawStage == CDDS_POSTPAINT) {
                    if (!highContrast_ && ListView_GetItemCount(list_) == 0) DrawEmptyList(draw->nmcd.hdc);
                    return CDRF_DODEFAULT;
                }
                if (draw->nmcd.dwDrawStage == CDDS_ITEMPREPAINT && !highContrast_) {
                    const auto item = static_cast<int>(draw->nmcd.dwItemSpec);
                    if (!(ListView_GetItemState(list_, item, LVIS_SELECTED) & LVIS_SELECTED)) {
                        draw->clrText = ink_;
                        draw->clrTextBk = (item % 2 != 0) ? alternate_ : surface_;
                    } else if (dark_) {
                        draw->clrText = GetSysColor(COLOR_HIGHLIGHTTEXT);
                        draw->clrTextBk = GetSysColor(COLOR_HIGHLIGHT);
                    }
                    return CDRF_NEWFONT;
                }
            }
            break;
        }
        case WM_COMMAND:
            if (HIWORD(w) != BN_CLICKED) return 0;
            switch (LOWORD(w)) {
            case kSettingsButton: if (reinterpret_cast<HWND>(l) == settings_ && IsWindowEnabled(settings_)) OpenSettings(); break;
            case kChoose: if (reinterpret_cast<HWND>(l) == choose_ && IsWindowEnabled(choose_)) Choose(); break;
            case kFolderPick: if (reinterpret_cast<HWND>(l) == folderPick_ && IsWindowEnabled(folderPick_)) ChooseFolder(); break;
            case kRetry: if (reinterpret_cast<HWND>(l) == retry_ && IsWindowEnabled(retry_)) Start(); break;
            case kDeleteProbeButton:
                if (reinterpret_cast<HWND>(l) == deleteProbeButton_ && IsWindowEnabled(deleteProbeButton_)) StartDeleteProbe();
                break;
            case kWait: if (reinterpret_cast<HWND>(l) == wait_ && IsWindowEnabled(wait_)) ToggleWait(); break;
            case kCopy: if (reinterpret_cast<HWND>(l) == copy_ && IsWindowEnabled(copy_)) Copy(); break;
            case kElevate: if (reinterpret_cast<HWND>(l) == elevate_ && IsWindowEnabled(elevate_)) Elevate(); break;
            default: break;
            }
            return 0;
        case WM_TIMER:
            if (w == kCompletionTimer) { DrainCompletion(); return 0; }
            if (w == kWaitTimer && waiting_ && !busy_) Start();
            if (w == kCopyFeedbackTimer) {
                KillTimer(h, kCopyFeedbackTimer);
                SetWindowTextW(copy_, Text(L"Copy report", L"Копировать отчёт"));
            }
            return 0;
        case kResultMessage:
            if (l == 0 && static_cast<uint64_t>(w) == generation_) DrainCompletion();
            return 0;
        case WM_CLOSE:
            if (settingsOpen_ || d3Executing_) return 0;
            if (resident_ && trayAdded_) { HideMainWindow(); return 0; }
            PersistPlacement();
            InterlockedExchange(&stop_, 1);
            waiting_ = false;
            KillTimer(h, kWaitTimer);
            DestroyWindow(h);
            return 0;
        case WM_ENDSESSION:
            if (w) { PersistPlacement(); DestroyWindow(h); }
            return 0;
        case WM_DESTROY: {
            KillTimer(h, kCompletionTimer);
            RemoveTrayIcon();
            InterlockedExchange(&stop_, 1);
            if (thread_.joinable()) thread_.join();
            // Drain notifications; their LPARAM never carries owned memory.
            // The process-owned pendingResult_ is destroyed with App.
            MSG pending{};
            while (PeekMessageW(&pending, h, kResultMessage, kResultMessage, PM_REMOVE)) {}
            PostQuitMessage(0);
            return 0;
        }
        default: break;
        }
        return DefWindowProcW(h, m, w, l);
    }
};
} // namespace

int RunApplication(HINSTANCE instance, const std::wstring& initialFile, int show, bool resident, const std::wstring& d4Origin) {
    App app(instance);
    return app.Run(initialFile, show, resident, d4Origin);
}
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
namespace {
// Each sequential native fixture owns a fresh GUI message queue. Never let a
// previous fixture's thread messages affect the next fixture's completion.
template<class Scenario>
int RunRegressionThread(Scenario scenario) {
    int result = 5;
    try {
        std::thread gui([&] {
            try { result = scenario(); }
            catch (...) { result = 5; }
        });
        gui.join();
    } catch (...) { return 5; }
    return result;
}
}
int RunUiCompletionRegression(HINSTANCE instance, void (*check)(bool, const char*)) {
    return RunRegressionThread([&] {
        App app(instance);
        return app.RunRegression(check);
    });
}
int RunUiMappingRegression(HINSTANCE instance, const std::wstring& path, HANDLE owned, void (*check)(bool, const char*)) {
    return RunRegressionThread([&] {
        App app(instance);
        return app.RunMappingRegression(path, owned, check);
    });
}
int RunUiD3Regression(HINSTANCE instance, const std::wstring& path, HANDLE owned, void (*check)(bool, const char*), bool d4Only) {
    return RunRegressionThread([&] {
        App app(instance);
        return app.RunD3Regression(path, owned, check, d4Only);
    });
}
#endif
} // namespace lockpeek
