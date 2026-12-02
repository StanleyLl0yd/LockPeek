#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "app.h"
#include "scanner.h"
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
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
constexpr UINT_PTR kWaitTimer = 1;
constexpr UINT_PTR kCopyFeedbackTimer = 2;
constexpr int kChoose = 101;
constexpr int kRetry = 102;
constexpr int kWait = 103;
constexpr int kCopy = 104;
constexpr int kElevate = 105;
constexpr int kStatusSummary = 106;
constexpr int kStatusDetails = 107;
constexpr int kProcessList = 108;
constexpr int kAppIcon = 201;

class App {
    HINSTANCE instance_;
    HWND window_ = nullptr;
    HWND file_ = nullptr, list_ = nullptr, status_ = nullptr, hint_ = nullptr;
    HWND title_ = nullptr, fileLabel_ = nullptr, section_ = nullptr;
    HWND statusDetails_ = nullptr, mode_ = nullptr, metrics_ = nullptr;
    RECT statusArea_{};
    enum class Tone { Neutral, Active, Caution, Error };
    Tone tone_ = Tone::Neutral;
    bool highContrast_ = false, elevated_ = false;
    HBRUSH backgroundBrush_ = nullptr, surfaceBrush_ = nullptr;
    COLORREF background_ = RGB(245, 247, 250), surface_ = RGB(255, 255, 255);
    COLORREF ink_ = RGB(25, 39, 55), muted_ = RGB(77, 91, 109);
    COLORREF accent_ = RGB(28, 91, 161), border_ = RGB(216, 224, 233);
    HWND choose_ = nullptr, retry_ = nullptr, wait_ = nullptr, copy_ = nullptr, elevate_ = nullptr;
    HFONT font_ = nullptr, headingFont_ = nullptr, emphasisFont_ = nullptr;
    std::wstring selected_;
    ScanResult result_{};
    std::thread thread_;
    // Cross-thread results stay in process-owned memory; no pointer travels in
    // a WM_APP message that another process could forge.
    std::mutex resultMutex_;
    std::unique_ptr<ScanResult> pendingResult_;
    uint64_t pendingGeneration_ = 0;
    volatile LONG stop_ = 0;
    bool busy_ = false;
    bool pending_ = false;
    bool waiting_ = false;
    bool hadMatches_ = false;
    bool waitIdentityPinned_ = false;
    uint64_t waitVolume_ = 0;
    std::array<uint8_t, 16> waitFileId_{};
    bool english_ = true;
    uint64_t generation_ = 0;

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
        auto* fn = reinterpret_cast<Fn>(GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow"));
        const UINT dpi = fn ? fn(h) : 0u;
        return dpi ? dpi : 96u;
    }
    COLORREF ToneColor() const {
        if (highContrast_) return ink_;
        switch (tone_) {
        case Tone::Active: return accent_;
        case Tone::Caution: return RGB(152, 86, 13);
        case Tone::Error: return RGB(173, 45, 54);
        default: return RGB(117, 132, 150);
        }
    }
    void RebuildPalette() {
        HIGHCONTRASTW hc{};
        hc.cbSize = sizeof(hc);
        highContrast_ = SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(hc), &hc, 0) &&
                        (hc.dwFlags & HCF_HIGHCONTRASTON) != 0;
        background_ = highContrast_ ? GetSysColor(COLOR_WINDOW) : RGB(245, 247, 250);
        surface_ = highContrast_ ? GetSysColor(COLOR_WINDOW) : RGB(255, 255, 255);
        ink_ = highContrast_ ? GetSysColor(COLOR_WINDOWTEXT) : RGB(25, 39, 55);
        muted_ = highContrast_ ? ink_ : RGB(77, 91, 109);
        accent_ = highContrast_ ? GetSysColor(COLOR_HIGHLIGHT) : RGB(28, 91, 161);
        border_ = highContrast_ ? ink_ : RGB(216, 224, 233);
        if (backgroundBrush_) DeleteObject(backgroundBrush_);
        if (surfaceBrush_) DeleteObject(surfaceBrush_);
        backgroundBrush_ = CreateSolidBrush(background_);
        surfaceBrush_ = CreateSolidBrush(surface_);
        if (list_) {
            ListView_SetBkColor(list_, surface_);
            ListView_SetTextBkColor(list_, surface_);
            ListView_SetTextColor(list_, ink_);
        }
        if (window_) InvalidateRect(window_, nullptr, TRUE);
    }
    void RebuildFont() {
        NONCLIENTMETRICSW metrics{};
        metrics.cbSize = sizeof(metrics);
        if (!SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(metrics), &metrics, 0)) return;
        const int dpi = static_cast<int>(WindowDpi(window_));
        LOGFONTW base = metrics.lfMessageFont;
        base.lfHeight = -MulDiv(11, dpi, 72);
        base.lfWeight = FW_NORMAL;
        wcscpy_s(base.lfFaceName, L"Segoe UI");
        HFONT next = CreateFontIndirectW(&base);
        LOGFONTW large = base;
        large.lfHeight = -MulDiv(22, dpi, 72);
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
                       retry_, wait_, copy_, elevate_, metrics_})
            SetFont(c);
        SetFont(title_, headingFont_);
        SetFont(section_, emphasisFont_);
        SetFont(mode_, emphasisFont_);
        if (list_) SetFont(ListView_GetHeader(list_), emphasisFont_);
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
        const bool compact = height < u(510);
        const int gap = u(compact ? 16 : 24);
        const int inner = std::max(u(300), width - gap * 2);
        const int modeWidth = u(214);
        const int shift = compact ? 26 : 0;
        MoveWindow(title_, gap, u(compact ? 10 : 17), std::max(u(150), inner - modeWidth), u(39), TRUE);
        MoveWindow(mode_, width - gap - modeWidth, u(compact ? 20 : 28), modeWidth, u(26), TRUE);
        MoveWindow(hint_, gap, u(compact ? 46 : 58), inner, u(24), TRUE);
        MoveWindow(fileLabel_, gap, u(98 - shift), inner, u(23), TRUE);
        const int buttonChoose = u(166);
        MoveWindow(file_, gap, u(124 - shift), inner - buttonChoose - u(10), u(32), TRUE);
        MoveWindow(choose_, width - gap - buttonChoose, u(120 - shift), buttonChoose, u(40), TRUE);
        SendMessageW(file_, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN,
                     MAKELPARAM(u(10), u(10)));
        const int metricWidth = u(280);
        MoveWindow(section_, gap, u(182 - shift), std::max(u(150), inner - metricWidth), u(25), TRUE);
        MoveWindow(metrics_, width - gap - metricWidth, u(182 - shift), metricWidth, u(25), TRUE);

        const int actionsY = height - u(compact ? 12 : 20) - u(38);
        const int textWidth = std::max(u(150), inner - u(36));
        const int summaryHeight = MeasureText(status_, emphasisFont_, textWidth, u(23));
        const int detailHeight = MeasureText(statusDetails_, font_, textWidth, u(22));
        const int statusHeight = std::max(u(compact ? 77 : 90), summaryHeight + detailHeight + u(33));
        const int statusTop = actionsY - u(compact ? 10 : 16) - statusHeight;
        const int listTop = u(211 - shift);
        const int listHeight = std::max(0, statusTop - listTop - u(compact ? 8 : 14));
        MoveWindow(list_, gap, listTop, inner, listHeight, TRUE);
        statusArea_ = RECT{gap, statusTop, width - gap, statusTop + statusHeight};
        MoveWindow(status_, gap + u(18), statusTop + u(12), textWidth, summaryHeight, TRUE);
        MoveWindow(statusDetails_, gap + u(18), statusTop + u(16) + summaryHeight,
                   textWidth, detailHeight + u(2), TRUE);

        const int step = u(8);
        const int admin = u(174);
        const int available = inner - admin - step * 3;
        const int first = std::min(u(156), available / 3);
        const int second = std::min(u(184), (available - first) / 2);
        const int third = std::min(u(166), available - first - second);
        MoveWindow(retry_, gap, actionsY, first, u(38), TRUE);
        MoveWindow(wait_, gap + first + step, actionsY, second, u(38), TRUE);
        MoveWindow(copy_, gap + first + second + step * 2, actionsY, third, u(38), TRUE);
        MoveWindow(elevate_, width - gap - admin, actionsY, admin, u(38), TRUE);

        RECT listClient{};
        GetClientRect(list_, &listClient);
        const int listWidth = static_cast<int>(listClient.right);
        const int firstCol = std::max(u(150), listWidth / 4);
        const int pidCol = u(76);
        const int matchCol = u(130);
        ListView_SetColumnWidth(list_, 0, firstCol);
        ListView_SetColumnWidth(list_, 1, pidCol);
        ListView_SetColumnWidth(list_, 2, matchCol);
        ListView_SetColumnWidth(list_, 3, std::max(u(130), listWidth - firstCol - pidCol - matchCol - u(3)));
        InvalidateRect(window_, nullptr, TRUE);
    }
    void UpdateButtons() {
        EnableWindow(retry_, !selected_.empty() && !busy_);
        EnableWindow(wait_, !selected_.empty());
        EnableWindow(copy_, !selected_.empty() && !busy_);
        EnableWindow(elevate_, !busy_ && !elevated_);
        SetWindowTextW(wait_, waiting_ ? Text(L"Stop waiting", L"Остановить ожидание") :
                                       Text(L"Wait for release", L"Ждать освобождения"));
        std::wstring metrics;
        if (busy_) metrics = result_.hits.empty() ?
            Text(L"Scanning…", L"Проверка…") :
            Text(L"Previous result · scanning…", L"Прежний результат · проверка…");
        else if (!selected_.empty()) {
            if (waiting_) metrics = Text(L"Waiting · ", L"Ожидание · ");
            metrics += std::to_wstring(result_.hits.size()) +
                std::wstring(Text(L" found", L" найдено"));
            if (result_.workersUsed && !result_.win32Error && !result_.timeout && !result_.canceled)
                metrics += L" · " + std::to_wstring(result_.elapsedMs) + Text(L" ms", L" мс");
        }
        SetWindowTextW(metrics_, metrics.c_str());
        InvalidateRect(list_, nullptr, TRUE);
    }
    static bool Elevated() {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
        TOKEN_ELEVATION elevation{};
        DWORD size = 0;
        const bool elevated = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) &&
                              elevation.TokenIsElevated != 0;
        CloseHandle(token);
        return elevated;
    }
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
    void RefreshList() {
        SendMessageW(list_, WM_SETREDRAW, FALSE, 0);
        ListView_DeleteAllItems(list_);
        for (size_t i = 0; i < result_.hits.size(); ++i) {
            const auto& hit = result_.hits[i];
            const auto slash = hit.image.find_last_of(L"\\/");
            std::wstring base = hit.image.empty() ? Text(L"[unavailable]", L"[недоступно]") :
                                (slash == std::wstring::npos ? hit.image : hit.image.substr(slash + 1));
            if (!hit.service.empty()) base += L" [" + hit.service + L"]";
            LVITEMW item{};
            item.mask = LVIF_TEXT;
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
        std::wstring summary;
        std::wstring details = Text(
            L"Open handles do not prove a deletion lock; no matches do not guarantee release.",
            L"Найденные дескрипторы не доказывают блокировку. Пустой список не гарантирует освобождение.");
        if (result_.canceled) summary = Text(L"Scan canceled", L"Проверка отменена");
        else if (result_.timeout) {
            summary = result_.hits.empty() ?
                std::wstring(Text(L"Scan timed out", L"Время проверки истекло")) :
                std::wstring(Text(L"Processes found: ", L"Найдено процессов: ")) +
                    std::to_wstring(result_.hits.size()) +
                    Text(L" (time limit reached)", L" (время проверки истекло)");
        }
        else if (result_.win32Error) {
            summary = Text(L"Windows error: ", L"Ошибка Windows: ") + std::to_wstring(result_.win32Error);
            const auto detail = WindowsMessage(result_.win32Error);
            if (!detail.empty()) details = detail + L". " + details;
            if (result_.ntstatus) {
                wchar_t number[24]{};
                swprintf_s(number, L" (NTSTATUS 0x%08X)", result_.ntstatus);
                summary += number;
            }
        } else if (result_.hits.empty() &&
                   (result_.partial || result_.truncated || result_.inaccessible || result_.uninspectable)) {
            summary = Text(L"Scan incomplete: no confirmed matches",
                           L"Проверка неполная: совпадения не подтверждены");
        } else if (result_.hits.empty()) {
            summary = Text(L"No matching file handles found", L"Совпадающие дескрипторы не найдены");
        } else {
            summary = Text(L"Processes with open handles: ", L"Процессов с открытыми дескрипторами: ") +
                      std::to_wstring(result_.hits.size());
        }
        if (result_.partial || result_.truncated || result_.inaccessible || result_.uninspectable) {
            details = std::wstring(Text(L"Scan incomplete. ", L"Проверка неполная. ")) + details;
        }
        if (result_.inaccessible) {
            details += Text(L" Inaccessible processes: ", L" Нет доступа к процессам: ") +
                       std::to_wstring(result_.inaccessible) + L".";
        }
        if (result_.uninspectable) {
            details += Text(L" Unverified handles: ", L" Непроверенные дескрипторы: ") +
                       std::to_wstring(result_.uninspectable) + L".";
        }
        if (result_.debugPrivilegeStatus == DebugPrivilegeStatus::Enabled) {
            details += L" SeDebugPrivilege: ON.";
        } else if (result_.debugPrivilegeStatus == DebugPrivilegeStatus::NotAssigned ||
                   result_.debugPrivilegeStatus == DebugPrivilegeStatus::Failed) {
            details += L" SeDebugPrivilege: unavailable.";
        }
        if (result_.timeout && result_.eligibleHandles) {
            details += Text(L" Examined handles: ", L" Проверено дескрипторов: ") +
                       std::to_wstring(result_.examinedHandles) + L"/" +
                       std::to_wstring(result_.eligibleHandles) + L".";
        }
        const bool incomplete = result_.partial || result_.truncated || result_.inaccessible || result_.uninspectable;
        ShowStatus(summary, details, result_.win32Error ? Tone::Error :
                   (result_.timeout || incomplete) ? Tone::Caution : Tone::Neutral);
    }
    void Finish() {
        if (thread_.joinable()) thread_.join();
        busy_ = false;
        if (pending_) {
            pending_ = false;
            Start();
            return;
        }
        RefreshList();
        if (waiting_ && waitIdentityPinned_ && result_.targetIdentityAvailable &&
            (waitVolume_ != result_.targetVolume || waitFileId_ != result_.targetFileId)) {
            waiting_ = false;
            KillTimer(window_, kWaitTimer);
            ShowStatus(Text(L"Waiting stopped: file changed", L"Ожидание остановлено: файл заменён"),
                       Text(L"The selected path now refers to a different file. No release is implied.",
                            L"По выбранному пути находится другой файл. Освобождение исходного файла не подтверждено."));
            UpdateButtons();
            return;
        }
        if (waiting_ && !waitIdentityPinned_ && result_.targetIdentityAvailable &&
            !result_.hits.empty()) {
            waitVolume_ = result_.targetVolume;
            waitFileId_ = result_.targetFileId;
            waitIdentityPinned_ = true;
        }
        // A previously unopenable file can become inspectable after its owner
        // closes an exclusive handle. Do not wait forever just because we could
        // not pin its ID in the initial scan. The weaker conclusion is explicitly
        // labelled as path-based and never asserts release of the original file.
        if (waiting_ && hadMatches_ && NoMatchingHandlesObserved(result_)) {
            waiting_ = false;
            KillTimer(window_, kWaitTimer);
            if (result_.partial || result_.inaccessible || result_.uninspectable) {
                ShowStatus(Text(L"Previously found handles are no longer visible",
                                L"Ранее найденные дескрипторы больше не видны"),
                           waitIdentityPinned_ ?
                           Text(L"Scan incomplete; the file may still be held. Deletion is not guaranteed.",
                                L"Проверка неполная. Файл может всё ещё удерживаться. Удаление не гарантировано.") :
                           Text(L"Scan incomplete and original file identity unknown. It may still be held or replaced.",
                                L"Проверка неполная, исходный файл не опознан. Он мог измениться или всё ещё удерживаться."));
            } else if (waitIdentityPinned_) {
                ShowStatus(Text(L"Previously found handles are no longer visible",
                                L"Ранее найденные дескрипторы больше не видны"),
                           Text(L"Release cannot be guaranteed; deletion may still be blocked.",
                                L"Освобождение не гарантировано, удаление всё ещё может быть заблокировано."));
            } else {
                ShowStatus(Text(L"No matching handles visible at this path",
                                L"По этому пути совпадающих дескрипторов не видно"),
                           Text(L"The original file identity could not be verified; it may have changed.",
                                L"Исходная идентичность файла не подтверждена. Он мог измениться."));
            }
        }
        if (!result_.hits.empty()) hadMatches_ = true;
        UpdateButtons();
    }
    void Start() {
        if (selected_.empty()) return;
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
        const auto path = selected_;
        HWND destination = window_;
        ShowStatus(Text(L"Scanning handles…", L"Проверка дескрипторов…"),
                   Text(L"Checking file handles. You can choose a different file.",
                        L"Проверяются файловые дескрипторы. Можно выбрать другой файл."), Tone::Active);
        UpdateButtons();
        try {
            thread_ = std::thread([this, destination, path, currentGeneration]() {
                std::unique_ptr<ScanResult> scan;
                try {
                    scan = std::make_unique<ScanResult>(RunIsolatedScan(path, &stop_));
                } catch (const std::bad_alloc&) {
                    scan.reset(new (std::nothrow) ScanResult{});
                    if (scan) { scan->win32Error = ERROR_NOT_ENOUGH_MEMORY; scan->partial = true; }
                } catch (...) {
                    scan.reset(new (std::nothrow) ScanResult{});
                    if (scan) { scan->win32Error = ERROR_GEN_FAILURE; scan->partial = true; }
                }
                {
                    std::lock_guard<std::mutex> lock(resultMutex_);
                    pendingGeneration_ = currentGeneration;
                    pendingResult_ = std::move(scan);
                }
                // Only a wakeup token is posted, never a heap pointer.
                PostMessageW(destination, kResultMessage,
                             static_cast<WPARAM>(currentGeneration), 0);
            });
        } catch (...) {
            busy_ = false;
            result_.win32Error = ERROR_NOT_ENOUGH_MEMORY;
            UpdateButtons();
            RefreshList();
        }
    }
    void Select(const std::wstring& path) {
        if (path.empty()) return;
        waiting_ = false;
        KillTimer(window_, kWaitTimer);
        selected_ = path;
        result_ = {};
        hadMatches_ = false;
        waitIdentityPinned_ = false;
        SetWindowTextW(file_, selected_.c_str());
        ListView_DeleteAllItems(list_);
        Start();
    }
    void Choose() {
        std::wstring name(32768, L'\0');
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = window_;
        ofn.lpstrFile = name.data();
        ofn.nMaxFile = static_cast<DWORD>(name.size());
        ofn.lpstrFilter = Text(L"All files\0*.*\0\0", L"Все файлы\0*.*\0\0");
        ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if (GetOpenFileNameW(&ofn)) Select(name.c_str());
    }
    void ToggleWait() {
        if (waiting_) {
            waiting_ = false;
            KillTimer(window_, kWaitTimer);
            if (busy_) InterlockedExchange(&stop_, 1);
            ShowStatus(Text(L"Waiting stopped.", L"Ожидание остановлено."));
        } else if (!selected_.empty()) {
            waiting_ = true;
            hadMatches_ = !result_.hits.empty();
            waitIdentityPinned_ = result_.targetIdentityAvailable;
            if (waitIdentityPinned_) {
                waitVolume_ = result_.targetVolume;
                waitFileId_ = result_.targetFileId;
            }
            SetTimer(window_, kWaitTimer, 2000, nullptr);
            if (!busy_) Start();
        }
        UpdateButtons();
    }
    std::wstring Report() const {
        std::wstring report = L"LockPeek\r\n";
        report += Text(L"File: ", L"Файл: ") + selected_ + L"\r\n";
        report += Text(L"Matching processes: ", L"Совпадающих процессов: ") +
                  std::to_wstring(result_.hits.size()) + L"\r\n";
        for (const auto& hit : result_.hits) {
            const std::wstring image = hit.image.empty() ?
                Text(L"[unavailable]", L"[недоступно]") : hit.image;
            report += L"PID " + std::to_wstring(hit.pid) + L" | " + image + L" | " +
                      (hit.match == Match::FileId ? L"File ID" :
                       Text(L"Path (heuristic)", L"Путь (эвристика)")) +
                      (hit.service.empty() ? L"" :
                       std::wstring(Text(L" | Service: ", L" | Служба: ")) + hit.service) + L"\r\n";
        }
        if (result_.timeout) {
            report += Text(L"Scan timed out. Results incomplete.\r\n",
                           L"Время проверки истекло. Результат неполный.\r\n");
        }
        report += Text(L"Scan diagnostics: examined ", L"Диагностика сканирования: проверено ") +
                  std::to_wstring(result_.examinedHandles) + L"/" +
                  std::to_wstring(result_.eligibleHandles) +
                  Text(L" eligible handles; cached skips ", L" подходящих дескрипторов; пропущено по кэшу ") +
                  std::to_wstring(result_.cachedNegativeHandles) +
                  Text(L"; elapsed ms ", L"; длительность, мс ") +
                  std::to_wstring(result_.elapsedMs) + L"\r\n";
        report += Text(L"Skipped path lookups for unverified candidate File IDs: ",
                       L"Пропущено запросов пути при неизвестном File ID дескриптора: ") +
                  std::to_wstring(result_.skippedPathQueries) + L"\r\n";
        report += Text(L"Concurrent scanner workers: ", L"Параллельных потоков сканирования: ") +
                  std::to_wstring(result_.workersUsed) + L"\r\n";
        const wchar_t* debugState = L"not elevated";
        switch (result_.debugPrivilegeStatus) {
        case DebugPrivilegeStatus::Enabled: debugState = L"enabled and verified"; break;
        case DebugPrivilegeStatus::NotAssigned: debugState = L"not assigned to token"; break;
        case DebugPrivilegeStatus::Failed: debugState = L"verification/activation failed"; break;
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
        report += (result_.partial || result_.timeout || result_.win32Error) ?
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
    void Copy() {
        if (selected_.empty() || busy_) return;
        const auto report = Report();
        const size_t bytes = (report.size() + 1) * sizeof(wchar_t);
        HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if (!mem) { CopyFeedback(false); return; }
        void* ptr = GlobalLock(mem);
        if (!ptr) { GlobalFree(mem); CopyFeedback(false); return; }
        std::memcpy(ptr, report.c_str(), bytes);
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
        CopyFeedback(copied);
    }
    void Elevate() {
        if (busy_ || elevated_ || Elevated()) return;
        std::wstring exe(32768, L'\0');
        DWORD n = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
        if (!n || n >= exe.size()) return;
        exe.resize(n);
        const auto quoted = QuoteArgument(selected_);
        SHELLEXECUTEINFOW info{};
        info.cbSize = sizeof(info);
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.hwnd = window_;
        info.lpVerb = L"runas";
        info.lpFile = exe.c_str();
        info.lpParameters = selected_.empty() ? nullptr : quoted.c_str();
        info.nShow = SW_SHOWNORMAL;
        if (ShellExecuteExW(&info)) {
            if (info.hProcess) CloseHandle(info.hProcess);
        } else {
            const DWORD err = GetLastError();
            if (err != ERROR_CANCELLED) ShowStatus(Text(L"Elevation failed: ", L"Не удалось повысить права: ") + std::to_wstring(err));
        }
    }

public:
    explicit App(HINSTANCE instance) : instance_(instance) {
        english_ = PRIMARYLANGID(GetUserDefaultUILanguage()) != LANG_RUSSIAN;
        elevated_ = Elevated();
    }
    ~App() {
        InterlockedExchange(&stop_, 1);
        if (thread_.joinable()) thread_.join();
        if (font_) DeleteObject(font_);
        if (headingFont_) DeleteObject(headingFont_);
        if (emphasisFont_) DeleteObject(emphasisFont_);
        if (backgroundBrush_) DeleteObject(backgroundBrush_);
        if (surfaceBrush_) DeleteObject(surfaceBrush_);
    }
    int Run(const std::wstring& initialFile, int show) {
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
        const auto systemDpi = reinterpret_cast<DpiFn>(GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForSystem"));
        const int dpi = systemDpi ? static_cast<int>(systemDpi()) : 96;
        RECT work{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
        const int initialWidth = MulDiv(1000, dpi, 96);
        const int initialHeight = MulDiv(640, dpi, 96);
        const int workWidth = static_cast<int>(work.right - work.left);
        const int workHeight = static_cast<int>(work.bottom - work.top);
        window_ = CreateWindowExW(WS_EX_CONTROLPARENT, wc.lpszClassName, L"LockPeek",
                                 WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT,
                                 CW_USEDEFAULT, workWidth > 0 ? std::min(initialWidth, workWidth) : initialWidth,
                                 workHeight > 0 ? std::min(initialHeight, workHeight) : initialHeight,
                                 nullptr, nullptr, instance_, this);
        if (!window_) return 2;
        ShowWindow(window_, show);
        UpdateWindow(window_);
        SetFocus(choose_);
        if (!initialFile.empty()) Select(initialFile);
        MSG msg{};
        BOOL received = 0;
        while ((received = GetMessageW(&msg, nullptr, 0, 0)) > 0) {
            if (msg.message == WM_KEYDOWN && (msg.hwnd == window_ || IsChild(window_, msg.hwnd))) {
                const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
                const bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
                if (ctrl && msg.wParam == 'O') { Choose(); continue; }
                if (msg.wParam == VK_F5 && IsWindowEnabled(retry_)) { Start(); continue; }
                if (ctrl && shift && msg.wParam == 'C' && IsWindowEnabled(copy_)) { Copy(); continue; }
            }
            if (!IsDialogMessageW(window_, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        return received < 0 ? 3 : static_cast<int>(msg.wParam);
    }
private:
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
        switch (m) {
        case WM_CREATE: {
            RebuildPalette();
            title_ = Make(L"STATIC", L"LockPeek", SS_LEFT | SS_NOPREFIX);
            mode_ = Make(L"STATIC", elevated_ ? Text(L"Administrator mode", L"Режим администратора") :
                                                Text(L"Standard mode", L"Обычный режим"), SS_RIGHT | SS_NOPREFIX);
            hint_ = Make(L"STATIC", Text(L"Find processes that have a file open",
                                          L"Найдите процессы, открывшие выбранный файл"), SS_LEFT);
            fileLabel_ = Make(L"STATIC", Text(L"Selected file", L"Выбранный файл"), SS_LEFT);
            file_ = Make(L"EDIT", L"", WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL | ES_READONLY);
            SendMessageW(file_, EM_SETCUEBANNER, TRUE,
                         reinterpret_cast<LPARAM>(Text(L"Choose or drop a file", L"Выберите или перетащите файл")));
            choose_ = Make(L"BUTTON", Text(L"Choose file", L"Выбрать файл"), WS_TABSTOP | BS_OWNERDRAW, kChoose);
            section_ = Make(L"STATIC", Text(L"Detected processes", L"Обнаруженные процессы"), SS_LEFT);
            metrics_ = Make(L"STATIC", L"", SS_RIGHT | SS_NOPREFIX);
            list_ = Make(WC_LISTVIEWW, L"", WS_TABSTOP | WS_BORDER | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS, kProcessList);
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
            retry_ = Make(L"BUTTON", Text(L"Scan again", L"Проверить снова"), WS_TABSTOP | BS_PUSHBUTTON, kRetry);
            wait_ = Make(L"BUTTON", Text(L"Wait for release", L"Ждать освобождения"), WS_TABSTOP | BS_PUSHBUTTON, kWait);
            copy_ = Make(L"BUTTON", Text(L"Copy report", L"Копировать отчёт"), WS_TABSTOP | BS_PUSHBUTTON, kCopy);
            elevate_ = Make(L"BUTTON", elevated_ ? Text(L"Elevated", L"Повышенные права") :
                            Text(L"Run as admin", L"Повысить права"), WS_TABSTOP | BS_PUSHBUTTON, kElevate);
            if (!elevated_) SendMessageW(elevate_, BCM_SETSHIELD, 0, TRUE);
            RebuildFont();
            RebuildPalette();
            DragAcceptFiles(h, TRUE);
            Resize();
            UpdateButtons();
            return 0;
        }
        case WM_SIZE: Resize(); return 0;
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
            info->ptMinTrackSize.x = MulDiv(770, scale, 96);
            info->ptMinTrackSize.y = MulDiv(510, scale, 96);
            return 0;
        }
        case WM_DROPFILES: {
            const auto drop = reinterpret_cast<HDROP>(w);
            const UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
            if (count) {
                const UINT length = DragQueryFileW(drop, 0, nullptr, 0);
                if (length && length < 32767) {
                    std::wstring name(length + 1, L'\0');
                    DragQueryFileW(drop, 0, name.data(), static_cast<UINT>(name.size()));
                    name.resize(length);
                    Select(name);
                }
            }
            DragFinish(drop);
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
            if (statusArea_.bottom > statusArea_.top) {
                FillRect(dc, &statusArea_, surfaceBrush_ ? surfaceBrush_ : GetSysColorBrush(COLOR_WINDOW));
                HBRUSH frame = CreateSolidBrush(border_);
                if (frame) { FrameRect(dc, &statusArea_, frame); DeleteObject(frame); }
                RECT rail = statusArea_;
                rail.right = rail.left + MulDiv(4, static_cast<int>(WindowDpi(h)), 96);
                HBRUSH brush = CreateSolidBrush(ToneColor());
                if (brush) { FillRect(dc, &rail, brush); DeleteObject(brush); }
            }
            return 1;
        }
        case WM_CTLCOLORSTATIC: {
            const auto dc = reinterpret_cast<HDC>(w);
            const auto control = reinterpret_cast<HWND>(l);
            const bool panel = control == file_ || control == status_ || control == statusDetails_;
            const bool muted = control == hint_ || control == fileLabel_ || control == statusDetails_ || control == metrics_;
            SetBkMode(dc, OPAQUE);
            SetBkColor(dc, panel ? surface_ : background_);
            SetTextColor(dc, control == mode_ && !highContrast_ && elevated_ ? accent_ : muted ? muted_ : ink_);
            return reinterpret_cast<LRESULT>(panel ?
                (surfaceBrush_ ? surfaceBrush_ : GetSysColorBrush(COLOR_WINDOW)) :
                (backgroundBrush_ ? backgroundBrush_ : GetSysColorBrush(COLOR_WINDOW)));
        }
        case WM_DRAWITEM: {
            const auto* draw = reinterpret_cast<const DRAWITEMSTRUCT*>(l);
            if (!draw || draw->hwndItem != choose_) break;
            const bool disabled = (draw->itemState & ODS_DISABLED) != 0;
            const bool pressed = (draw->itemState & ODS_SELECTED) != 0;
            RECT rect = draw->rcItem;
            FillRect(draw->hDC, &rect, backgroundBrush_ ? backgroundBrush_ : GetSysColorBrush(COLOR_WINDOW));
            const COLORREF fill = highContrast_ ? GetSysColor(disabled ? COLOR_BTNFACE : COLOR_HIGHLIGHT) :
                disabled ? RGB(225, 230, 236) : pressed ? RGB(20, 69, 125) : accent_;
            const COLORREF foreground = highContrast_ ? GetSysColor(disabled ? COLOR_GRAYTEXT : COLOR_HIGHLIGHTTEXT) :
                disabled ? muted_ : RGB(255, 255, 255);
            HGDIOBJ oldBrush = SelectObject(draw->hDC, GetStockObject(DC_BRUSH));
            HGDIOBJ oldPen = SelectObject(draw->hDC, GetStockObject(DC_PEN));
            SetDCBrushColor(draw->hDC, fill);
            SetDCPenColor(draw->hDC, highContrast_ ? foreground : fill);
            const int radius = MulDiv(8, static_cast<int>(WindowDpi(h)), 96);
            RoundRect(draw->hDC, rect.left, rect.top, rect.right, rect.bottom, radius, radius);
            SelectObject(draw->hDC, oldPen);
            SelectObject(draw->hDC, oldBrush);
            wchar_t label[128]{};
            GetWindowTextW(choose_, label, static_cast<int>(std::size(label)));
            HGDIOBJ oldFont = emphasisFont_ ? SelectObject(draw->hDC, emphasisFont_) : nullptr;
            SetBkMode(draw->hDC, TRANSPARENT);
            SetTextColor(draw->hDC, foreground);
            DrawTextW(draw->hDC, label, -1, &rect, DT_SINGLELINE | DT_CENTER | DT_VCENTER | DT_NOPREFIX);
            if (oldFont) SelectObject(draw->hDC, oldFont);
            if ((draw->itemState & ODS_FOCUS) && !(draw->itemState & ODS_NOFOCUSRECT)) {
                InflateRect(&rect, -4, -4);
                DrawFocusRect(draw->hDC, &rect);
            }
            return TRUE;
        }
        case WM_NOTIFY: {
            const auto* nm = reinterpret_cast<const NMHDR*>(l);
            if (!nm || nm->hwndFrom != list_) break;
            if (nm->code == LVN_GETEMPTYMARKUP) {
                auto* empty = reinterpret_cast<NMLVEMPTYMARKUP*>(l);
                empty->dwFlags = EMF_CENTERED;
                const wchar_t* message = busy_ ? Text(L"Scanning…", L"Выполняется проверка…") :
                    selected_.empty() ? Text(L"Drop a file here or choose one above", L"Перетащите файл сюда или выберите его выше") :
                    (result_.win32Error || result_.timeout || result_.canceled) ?
                        Text(L"Scan did not complete", L"Проверка не завершена") :
                        Text(L"No confirmed matches", L"Подтверждённых совпадений нет");
                wcscpy_s(empty->szMarkup, message);
                return TRUE;
            }
            if (nm->code == NM_CUSTOMDRAW && !highContrast_) {
                auto* draw = reinterpret_cast<NMLVCUSTOMDRAW*>(l);
                if (draw->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                if (draw->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                    const auto item = static_cast<int>(draw->nmcd.dwItemSpec);
                    if (!(ListView_GetItemState(list_, item, LVIS_SELECTED) & LVIS_SELECTED)) {
                        draw->clrText = ink_;
                        draw->clrTextBk = item % 2 ? RGB(243, 246, 250) : surface_;
                    }
                    return CDRF_NEWFONT;
                }
            }
            break;
        }
        case WM_COMMAND:
            if (HIWORD(w) != BN_CLICKED) return 0;
            switch (LOWORD(w)) {
            case kChoose: if (reinterpret_cast<HWND>(l) == choose_ && IsWindowEnabled(choose_)) Choose(); break;
            case kRetry: if (reinterpret_cast<HWND>(l) == retry_ && IsWindowEnabled(retry_)) Start(); break;
            case kWait: if (reinterpret_cast<HWND>(l) == wait_ && IsWindowEnabled(wait_)) ToggleWait(); break;
            case kCopy: if (reinterpret_cast<HWND>(l) == copy_ && IsWindowEnabled(copy_)) Copy(); break;
            case kElevate: if (reinterpret_cast<HWND>(l) == elevate_ && IsWindowEnabled(elevate_)) Elevate(); break;
            default: break;
            }
            return 0;
        case WM_TIMER:
            if (w == kWaitTimer && waiting_ && !busy_) Start();
            if (w == kCopyFeedbackTimer) {
                KillTimer(h, kCopyFeedbackTimer);
                SetWindowTextW(copy_, Text(L"Copy report", L"Копировать отчёт"));
            }
            return 0;
        case kResultMessage: {
            if (l != 0 || static_cast<uint64_t>(w) != generation_) return 0;
            std::unique_ptr<ScanResult> incoming;
            {
                std::lock_guard<std::mutex> lock(resultMutex_);
                if (pendingGeneration_ != generation_ || !pendingResult_) return 0;
                incoming = std::move(pendingResult_);
            }
            result_ = std::move(*incoming);
            Finish();
            return 0;
        }
        case WM_CLOSE:
            InterlockedExchange(&stop_, 1);
            waiting_ = false;
            KillTimer(h, kWaitTimer);
            DestroyWindow(h);
            return 0;
        case WM_DESTROY: {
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

int RunApplication(HINSTANCE instance, const std::wstring& initialFile, int show) {
    App app(instance);
    return app.Run(initialFile, show);
}
} // namespace lockpeek
