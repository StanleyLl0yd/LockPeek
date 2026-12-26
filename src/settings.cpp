#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "settings.h"
#include "shell_integration.h"
#include "integration_lock.h"
#include "scanner.h"
#include "batch_ui.h"
#include "folder_diagnostics.h"
#include "diagnostics.h"
#include <mutex>
#include <thread>
#include "version.h"
#include <commctrl.h>
#include <algorithm>
#include <iterator>
#include <string>

namespace lockpeek {
namespace {
constexpr wchar_t kSettings[] = L"Software\\StanleyLl0yd\\LockPeek";
constexpr wchar_t kPreferences[] = L"UiPreferencesV3";
constexpr wchar_t kPreviousPreferences[] = L"UiPreferencesV2";
constexpr wchar_t kOriginalPreferences[] = L"UiPreferencesV1";
constexpr wchar_t kRunKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kRunValue[] = L"StanleyLl0yd.LockPeek";
constexpr int kDialog = 301, kLanguageLabel = 310, kLanguage = 311,
              kThemeLabel = 312, kTheme = 313, kPreferenceNote = 314,
              kMenuLabel = 315, kMenuAdd = 316, kMenuRemove = 317,
              kStartupLabel = 318, kStartupToggle = 319, kIntegrationNote = 320,
              kAbout = 321, kWaitNotifications = 322, kHelp = 323, kForceClose = 325,
              kHandleClose = 331;
constexpr int kAboutDialog = 302, kAboutText = 324, kBatchText = 326,
              kBatchFile = 327, kBatchInspect = 328, kBatchCopy = 329, kBatchFileLabel = 330;

class Key {
public:
    HKEY value = nullptr;
    ~Key() { if (value) RegCloseKey(value); }
    Key() = default;
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
};

DWORD StartupCommand(std::wstring& command) {
    std::wstring path(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (!length || length >= path.size()) return ERROR_BAD_PATHNAME;
    path.resize(length);
    // Run commands have a documented 260-character limit. Use a quoted
    // absolute executable path, never a shell or a search-path command.
    command = QuoteArgument(path) + L" --startup";
    if (command.size() >= 260 || path.find(L'%') != std::wstring::npos)
        return ERROR_INVALID_NAME;
    return ERROR_SUCCESS;
}

DWORD QueryRunValue(HKEY key, const std::wstring& command, bool& enabled) {
    enabled = false;
    wchar_t current[260]{};
    DWORD bytes = sizeof(current);
    const LSTATUS status = RegGetValueW(key, nullptr, kRunValue,
        RRF_RT_REG_SZ | RRF_NOEXPAND, nullptr, current, &bytes);
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return ERROR_SUCCESS;
    if (status != ERROR_SUCCESS) return static_cast<DWORD>(status);
    // Never adopt, overwrite or delete a different command, even if the
    // name collides or the program has been relocated.
    if (bytes != (command.size() + 1) * sizeof(wchar_t) || command != current)
        return ERROR_ALREADY_EXISTS;
    enabled = true;
    return ERROR_SUCCESS;
}

struct DialogPalette {
    bool dark = false;
    HBRUSH background = nullptr, surface = nullptr;
    COLORREF ink = RGB(237, 241, 247), muted = RGB(136, 150, 169);
    COLORREF accent = RGB(138, 190, 250), border = RGB(70, 83, 101);
    COLORREF bg = RGB(25, 30, 38), panel = RGB(34, 41, 52);
    ~DialogPalette() {
        if (background) DeleteObject(background);
        if (surface) DeleteObject(surface);
    }
    void Refresh(HWND dialog, Theme theme) {
        HIGHCONTRASTW hc{};
        hc.cbSize = sizeof(hc);
        const bool highContrast = SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(hc), &hc, 0) &&
            (hc.dwFlags & HCF_HIGHCONTRASTON) != 0;
        DWORD light = 1, bytes = sizeof(light);
        const bool systemDark = RegGetValueW(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &light, &bytes) == ERROR_SUCCESS && light == 0;
        dark = UseDark(theme, systemDark, highContrast);
        if (dark && !background) background = CreateSolidBrush(bg);
        if (dark && !surface) surface = CreateSolidBrush(panel);
        if (!background || !surface) dark = false;
        const HMODULE module = LoadLibraryExW(L"dwmapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (module) {
            using SetAttribute = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
            const auto fn = reinterpret_cast<SetAttribute>(GetProcAddress(module, "DwmSetWindowAttribute"));
            const BOOL enabled = dark;
            if (fn) fn(dialog, 20, &enabled, sizeof(enabled));
            FreeLibrary(module);
        }
        RedrawWindow(dialog, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
    }
    INT_PTR Color(UINT message, WPARAM w, LPARAM l) const {
        if (!dark) return FALSE;
        const HDC dc = reinterpret_cast<HDC>(w);
        const HWND child = reinterpret_cast<HWND>(l);
        const bool field = message == WM_CTLCOLOREDIT || message == WM_CTLCOLORLISTBOX ||
            (message == WM_CTLCOLORSTATIC && child &&
             (GetDlgCtrlID(child) == kAboutText || GetDlgCtrlID(child) == kBatchText));
        SetTextColor(dc, child && message != WM_CTLCOLORDLG && !IsWindowEnabled(child) ? muted : ink);
        SetBkColor(dc, field ? panel : bg);
        return reinterpret_cast<INT_PTR>(field ? surface : background);
    }
};

void PaintFill(HDC dc, const RECT& rect, COLORREF color) {
    SetDCBrushColor(dc, color);
    FillRect(dc, &rect, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}
void PaintFrame(HDC dc, const RECT& rect, COLORREF color) {
    SetDCBrushColor(dc, color);
    FrameRect(dc, &rect, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}
void PaintDarkControl(HWND child, HDC dc, const DialogPalette& palette) {
    const int saved = SaveDC(dc);
    if (!saved) return;
    RECT rect{};
    GetClientRect(child, &rect);
    const int id = GetDlgCtrlID(child);
    const bool combo = id == kLanguage || id == kTheme || id == kBatchFile;
    const bool checkbox = id == kWaitNotifications || id == kForceClose || id == kHandleClose;
    const bool enabled = IsWindowEnabled(child) != FALSE;
    const LRESULT state = combo ? 0 : SendMessageW(child, BM_GETSTATE, 0, 0);
    const bool pressed = (state & BST_PUSHED) != 0;
    const bool focused = GetFocus() == child;
    const auto uiState = SendMessageW(child, WM_QUERYUISTATE, 0, 0);
    PaintFill(dc, rect, checkbox ? palette.bg : pressed ? RGB(62, 75, 93) : palette.panel);
    if (!checkbox) PaintFrame(dc, rect, focused && enabled ? palette.accent : palette.border);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, enabled ? palette.ink : palette.muted);
    const auto font = reinterpret_cast<HFONT>(SendMessageW(child, WM_GETFONT, 0, 0));
    if (font) SelectObject(dc, font);
    wchar_t text[512]{};
    GetWindowTextW(child, text, static_cast<int>(std::size(text)));
    RECT label = rect;
    InflateRect(&label, -5, -2);
    if (checkbox) {
        const LONG side = std::min<LONG>(rect.bottom - 4, std::max<LONG>(12, rect.bottom / 2));
        RECT mark{2, (rect.bottom - side) / 2, 2 + side, (rect.bottom + side) / 2};
        PaintFill(dc, mark, palette.panel);
        PaintFrame(dc, mark, enabled ? palette.accent : palette.border);
        if (SendMessageW(child, BM_GETCHECK, 0, 0) == BST_CHECKED) {
            SetTextColor(dc, enabled ? palette.accent : palette.muted);
            DrawTextW(dc, L"✓", -1, &mark, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            SetTextColor(dc, enabled ? palette.ink : palette.muted);
        }
        label.left = mark.right + 6;
        DrawTextW(dc, text, -1, &label, DT_LEFT | DT_WORDBREAK | DT_NOPREFIX);
    } else if (combo) {
        COMBOBOXINFO info{};
        info.cbSize = sizeof(info);
        if (GetComboBoxInfo(child, &info)) {
            label.right = info.rcButton.left - 2;
            RECT arrow = info.rcButton;
            SetTextColor(dc, enabled ? palette.ink : palette.muted);
            DrawTextW(dc, L"▾", -1, &arrow, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
        DrawTextW(dc, text, -1, &label, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    } else {
        DrawTextW(dc, text, -1, &label, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS |
            ((uiState & UISF_HIDEACCEL) ? DT_HIDEPREFIX : 0));
    }
    if (focused && enabled && !(uiState & UISF_HIDEFOCUS)) {
        InflateRect(&label, -1, -1);
        DrawFocusRect(dc, &label);
    }
    RestoreDC(dc, saved);
}

LRESULT CALLBACK DarkControlProc(HWND child, UINT message, WPARAM w, LPARAM l,
                                 UINT_PTR id, DWORD_PTR data) {
    auto& palette = *reinterpret_cast<DialogPalette*>(data);
    if (message == WM_NCDESTROY) {
        RemoveWindowSubclass(child, DarkControlProc, id);
        return DefSubclassProc(child, message, w, l);
    }
    if (palette.dark && message == WM_PAINT) {
        PAINTSTRUCT ps{};
        const HDC dc = BeginPaint(child, &ps);
        if (dc) PaintDarkControl(child, dc, palette);
        EndPaint(child, &ps);
        return 0;
    }
    if (palette.dark && message == WM_PRINTCLIENT && w) {
        PaintDarkControl(child, reinterpret_cast<HDC>(w), palette);
        return 0;
    }
    if (palette.dark && message == WM_ERASEBKGND) return 1;
    const LRESULT result = DefSubclassProc(child, message, w, l);
    switch (message) {
    case WM_SETTEXT: case WM_ENABLE: case WM_SETFOCUS: case WM_KILLFOCUS:
    case BM_SETSTATE: case BM_SETCHECK: case BM_SETSTYLE: case WM_UPDATEUISTATE:
    case WM_KEYDOWN: case WM_KEYUP: case WM_LBUTTONDOWN: case WM_LBUTTONUP:
    case WM_CAPTURECHANGED: case CB_SETCURSEL: case CB_SHOWDROPDOWN:
        if (palette.dark) InvalidateRect(child, nullptr, FALSE);
        break;
    }
    return result;
}
void InstallDarkControl(HWND dialog, int id, DialogPalette& palette) {
    if (const HWND child = GetDlgItem(dialog, id))
        SetWindowSubclass(child, DarkControlProc, 1, reinterpret_cast<DWORD_PTR>(&palette));
}

struct DialogState {
    bool english;
    bool readOnly;
    bool startupEnabled = false;
    DWORD startupError = ERROR_SUCCESS;
    Preferences initial;
    bool helpOpen = false;
    Preferences preview;
    AppearancePreview callback = nullptr;
    void* context = nullptr;
    DialogPalette palette;
    bool sessionHandleClose = false;
    const wchar_t* Text(const wchar_t* en, const wchar_t* ru) const { return english ? en : ru; }
};

void ErrorBox(HWND dialog, const DialogState& state, DWORD error) {
    const std::wstring message = state.Text(L"Operation failed. Windows error: ", L"Операция не выполнена. Ошибка Windows: ") +
        std::to_wstring(error);
    MessageBoxW(dialog, message.c_str(), L"LockPeek", MB_OK | MB_ICONWARNING);
}

void RefreshIntegration(HWND dialog, DialogState& state) {
    bool registered = false, complete = false;
    const DWORD menuError = QueryExplorerMenu(registered, &complete);
    std::wstring menu = state.Text(L"Explorer menu: ", L"Меню Проводника: ");
    menu += menuError ? state.Text(L"unavailable", L"недоступно") :
        complete ? state.Text(L"files and folders", L"файлы и папки") :
        registered ? state.Text(L"partly registered", L"частично добавлено") : state.Text(L"not registered", L"не зарегистрировано");
    if (menuError) menu += L" (" + std::to_wstring(menuError) + L")";
    SetDlgItemTextW(dialog, kMenuLabel, menu.c_str());
    EnableWindow(GetDlgItem(dialog, kMenuAdd), !state.readOnly && !menuError);
    EnableWindow(GetDlgItem(dialog, kMenuRemove), !state.readOnly && registered);

    state.startupError = QueryAutostart(state.startupEnabled);
    std::wstring startup = state.Text(L"Windows startup: ", L"Автозапуск Windows: ");
    startup += state.startupError ? state.Text(L"unavailable", L"недоступен") :
        state.startupEnabled ? state.Text(L"registered", L"зарегистрирован") : state.Text(L"off", L"выключен");
    if (state.startupError) startup += L" (" + std::to_wstring(state.startupError) + L")";
    SetDlgItemTextW(dialog, kStartupLabel, startup.c_str());
    SetDlgItemTextW(dialog, kStartupToggle, state.startupEnabled ?
        state.Text(L"Disable", L"Отключить") : state.Text(L"Enable", L"Включить"));
    EnableWindow(GetDlgItem(dialog, kStartupToggle), !state.readOnly && !state.startupError);
}

void AddChoice(HWND dialog, int id, const wchar_t* text) {
    SendDlgItemMessageW(dialog, id, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text));
}

void LocalizeSettings(HWND dialog, DialogState& state) {
    SetWindowTextW(dialog, state.Text(L"LockPeek settings", L"Настройки LockPeek"));
    SetDlgItemTextW(dialog, kLanguageLabel, state.Text(L"Language:", L"Язык:"));
    SetDlgItemTextW(dialog, kThemeLabel, state.Text(L"Theme:", L"Тема:"));
    SendDlgItemMessageW(dialog, kLanguage, CB_RESETCONTENT, 0, 0);
    SendDlgItemMessageW(dialog, kTheme, CB_RESETCONTENT, 0, 0);
    AddChoice(dialog, kLanguage, state.Text(L"System (Auto)", L"Системный (Auto)"));
    AddChoice(dialog, kTheme, state.Text(L"System (Auto)", L"Системная (Auto)"));
    AddChoice(dialog, kLanguage, L"Русский");
    AddChoice(dialog, kLanguage, L"English");
    AddChoice(dialog, kTheme, state.Text(L"Light", L"Светлая"));
    AddChoice(dialog, kTheme, state.Text(L"Dark", L"Тёмная"));
    SendDlgItemMessageW(dialog, kLanguage, CB_SETCURSEL, static_cast<WPARAM>(state.preview.language), 0);
    SendDlgItemMessageW(dialog, kTheme, CB_SETCURSEL, static_cast<WPARAM>(state.preview.theme), 0);
    SetDlgItemTextW(dialog, kPreferenceNote, state.readOnly ?
        state.Text(L"Read-only outside verified standard mode. Change settings in a normal window.",
                    L"Без подтверждённого обычного режима доступен только просмотр. Измените настройки в обычном окне.") :
        state.Text(L"Language and theme preview immediately. Save keeps changes; Cancel restores them.",
                    L"Язык и тема меняются сразу. Сохраните изменения или отмените их."));
    SetDlgItemTextW(dialog, kWaitNotifications,
        state.Text(L"Notify when previously found handles are no longer visible",
                    L"Уведомлять, если ранее найденные дескрипторы больше не видны"));
    EnableWindow(GetDlgItem(dialog, kWaitNotifications), !state.readOnly);
    SetDlgItemTextW(dialog, kForceClose, kD3ForceUiAvailable ?
        state.Text(L"Allow forced application close after confirmation (risk of data loss)",
                   L"Разрешить принудительное завершение после подтверждения (риск потери данных)") :
        state.Text(L"Forced application close (not available)", L"Принудительное завершение приложения (недоступно)"));
    EnableWindow(GetDlgItem(dialog, kForceClose), !state.readOnly && kD3ForceUiAvailable);
    SetDlgItemTextW(dialog, kHandleClose, kD4HandleCloseUiAvailable ?
        state.Text(L"Allow expert foreign file-handle close for this session only (slot-reuse risk; not atomic; resets on restart)",
                   L"Разрешить экспертное закрытие чужого дескриптора только в этом сеансе (риск повторного использования слота; не атомарно; сбрасывается при перезапуске)") :
        state.Text(L"Foreign file-handle close (not available)", L"Закрытие чужого дескриптора (недоступно)"));
    EnableWindow(GetDlgItem(dialog, kHandleClose), !state.readOnly && kD4HandleCloseUiAvailable);
    SetDlgItemTextW(dialog, kMenuAdd, state.Text(L"Add / refresh", L"Добавить / обновить"));
    SetDlgItemTextW(dialog, kMenuRemove, state.Text(L"Remove", L"Удалить"));
    SetDlgItemTextW(dialog, kIntegrationNote,
        state.Text(L"Integration actions apply immediately. Windows may disable startup in its own settings.",
                    L"Интеграция меняется сразу. Windows может отдельно отключить автозапуск."));
    SetDlgItemTextW(dialog, kAbout, L"LockPeek " LOCKPEEK_VERSION_WIDE L" · Windows x64 · Win32 / C++23");
    SetDlgItemTextW(dialog, kHelp, state.Text(L"About / help", L"О программе / справка"));
    SetDlgItemTextW(dialog, IDOK, state.Text(L"Save", L"Сохранить"));
    SetDlgItemTextW(dialog, IDCANCEL, state.readOnly ? state.Text(L"Close", L"Закрыть") :
        state.Text(L"Cancel", L"Отмена"));
    EnableWindow(GetDlgItem(dialog, kLanguage), !state.readOnly);
    EnableWindow(GetDlgItem(dialog, kTheme), !state.readOnly);
    EnableWindow(GetDlgItem(dialog, IDOK), !state.readOnly);
    RefreshIntegration(dialog, state);
}
INT_PTR CALLBACK SettingsProc(HWND dialog, UINT message, WPARAM w, LPARAM l) {
    if (message == WM_INITDIALOG) {
        auto* state = reinterpret_cast<DialogState*>(l);
        SetWindowLongPtrW(dialog, DWLP_USER, reinterpret_cast<LONG_PTR>(state));
        LocalizeSettings(dialog, *state);
        CheckDlgButton(dialog, kWaitNotifications, state->initial.waitNotifications ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(dialog, kForceClose, kD3ForceUiAvailable && state->initial.forceClose ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(dialog, kHandleClose, kD4HandleCloseUiAvailable && state->initial.handleClose ? BST_CHECKED : BST_UNCHECKED);
        for (const int id : {kLanguage, kTheme, kWaitNotifications, kForceClose, kHandleClose, kMenuAdd, kMenuRemove, kStartupToggle, kHelp, IDOK, IDCANCEL})
            InstallDarkControl(dialog, id, state->palette);
        state->palette.Refresh(dialog, state->preview.theme);
        return TRUE;
    }
    auto* state = reinterpret_cast<DialogState*>(GetWindowLongPtrW(dialog, DWLP_USER));
    if (!state) return FALSE;
    if (message == WM_CTLCOLORDLG || message == WM_CTLCOLORSTATIC || message == WM_CTLCOLOREDIT ||
        message == WM_CTLCOLORLISTBOX || message == WM_CTLCOLORBTN) return state->palette.Color(message, w, l);
    if (message == WM_SETTINGCHANGE || message == WM_SYSCOLORCHANGE || message == WM_THEMECHANGED) {
        state->palette.Refresh(dialog, state->preview.theme);
        return FALSE;
    }
    if (message == WM_CLOSE) { if (!state->helpOpen) EndDialog(dialog, IDCANCEL); return TRUE; }
    if (message == WM_COMMAND && HIWORD(w) == CBN_SELCHANGE && !state->readOnly && !state->helpOpen) {
        const int id = LOWORD(w);
        if ((id != kLanguage && id != kTheme) || reinterpret_cast<HWND>(l) != GetDlgItem(dialog, id) ||
            !IsWindowEnabled(GetDlgItem(dialog, id))) return FALSE;
        const LRESULT language = SendDlgItemMessageW(dialog, kLanguage, CB_GETCURSEL, 0, 0);
        const LRESULT theme = SendDlgItemMessageW(dialog, kTheme, CB_GETCURSEL, 0, 0);
        if (language < 0 || language > 2 || theme < 0 || theme > 2) return TRUE;
        state->preview.language = static_cast<Language>(language);
        state->preview.theme = static_cast<Theme>(theme);
        const bool english = PreferencesEnglish(state->preview);
        if (english != state->english) {
            SendDlgItemMessageW(dialog, kLanguage, CB_SHOWDROPDOWN, FALSE, 0);
            SendDlgItemMessageW(dialog, kTheme, CB_SHOWDROPDOWN, FALSE, 0);
            state->english = english;
            LocalizeSettings(dialog, *state);
        }
        if (state->callback) state->callback(state->context, state->preview);
        state->palette.Refresh(dialog, state->preview.theme);
        return TRUE;
    }
    if (message != WM_COMMAND || HIWORD(w) != BN_CLICKED) return FALSE;
    if (state->helpOpen) return TRUE;
    const int id = LOWORD(w);
    if (id == IDCANCEL) { EndDialog(dialog, IDCANCEL); return TRUE; }
    if (id == kHelp) {
        const HWND button = GetDlgItem(dialog, kHelp);
        if (button && reinterpret_cast<HWND>(l) == button && IsWindowEnabled(button)) {
            state->helpOpen = true;
            ShowAboutDialog(dialog, state->english, state->preview.theme);
            state->helpOpen = false;
        }
        return TRUE;
    }
    if (state->readOnly) return FALSE;
    if (id == IDOK) {
        const LRESULT language = SendDlgItemMessageW(dialog, kLanguage, CB_GETCURSEL, 0, 0);
        const LRESULT theme = SendDlgItemMessageW(dialog, kTheme, CB_GETCURSEL, 0, 0);
        if (language < 0 || language > 2 || theme < 0 || theme > 2) {
            ErrorBox(dialog, *state, ERROR_INVALID_DATA);
            return TRUE;
        }
        const Preferences next{static_cast<Language>(language), static_cast<Theme>(theme),
            IsDlgButtonChecked(dialog, kWaitNotifications) == BST_CHECKED,
             kD3ForceUiAvailable && IsDlgButtonChecked(dialog, kForceClose) == BST_CHECKED,
             kD4HandleCloseUiAvailable && IsDlgButtonChecked(dialog, kHandleClose) == BST_CHECKED};
        // D4 opt-in is session-only and never written to the registry.
        const Preferences persisted{next.language, next.theme, next.waitNotifications,
                                    next.forceClose, false};
        const Preferences previousPersisted{state->initial.language, state->initial.theme,
            state->initial.waitNotifications, state->initial.forceClose, false};
        const DWORD error = persisted == previousPersisted ? ERROR_SUCCESS : SavePreferences(persisted);
        state->sessionHandleClose = next.handleClose;
        if (error) ErrorBox(dialog, *state, error);
        else EndDialog(dialog, IDOK);
        return TRUE;
    }
    DWORD error = ERROR_SUCCESS;
    switch (id) {
    case kMenuAdd: error = SetExplorerMenu(true); break;
    case kMenuRemove: error = SetExplorerMenu(false); break;
    case kStartupToggle:
        if (state->startupError) return TRUE;
        error = SetAutostart(!state->startupEnabled);
        break;
    default: return FALSE;
    }
    if (error) ErrorBox(dialog, *state, error);
    RefreshIntegration(dialog, *state);
    return TRUE;
}
} // namespace

TokenModeResult QueryTokenMode() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        const DWORD error = GetLastError();
        return {TokenMode::Unknown, error ? error : ERROR_GEN_FAILURE};
    }
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    const BOOL ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size);
    const DWORD error = ok ? ERROR_INVALID_DATA : GetLastError();
    CloseHandle(token);
    const auto mode = ClassifyTokenElevation(ok != FALSE, size, elevation.TokenIsElevated);
    return {mode, mode == TokenMode::Unknown ? (error ? error : ERROR_GEN_FAILURE) : ERROR_SUCCESS};
}

DWORD RequireOrdinaryToken() {
    const auto token = QueryTokenMode();
    if (token.mode == TokenMode::Ordinary) return ERROR_SUCCESS;
    return token.mode == TokenMode::Elevated ? ERROR_ACCESS_DENIED : token.error;
}

Preferences LoadPreferences() {
    DWORD value = 0, bytes = sizeof(value);
    LSTATUS status = RegGetValueW(HKEY_CURRENT_USER, kSettings, kPreferences,
        RRF_RT_REG_DWORD, nullptr, &value, &bytes);
    if (status == ERROR_SUCCESS && bytes == sizeof(value)) {
        auto preferences = DecodePreferences(value);
        if (!kD3ForceUiAvailable) preferences.forceClose = false;
        preferences.handleClose = false;
        return preferences;
    }
    if (status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND) return {};
    bytes = sizeof(value);
    status = RegGetValueW(HKEY_CURRENT_USER, kSettings, kPreviousPreferences,
        RRF_RT_REG_DWORD, nullptr, &value, &bytes);
    if (status == ERROR_SUCCESS && bytes == sizeof(value)) return DecodeLegacyPreferences(value, true);
    if (status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND) return {};
    bytes = sizeof(value);
    status = RegGetValueW(HKEY_CURRENT_USER, kSettings, kOriginalPreferences,
        RRF_RT_REG_DWORD, nullptr, &value, &bytes);
    return status == ERROR_SUCCESS && bytes == sizeof(value) ? DecodeLegacyPreferences(value, false) : Preferences{};
}

DWORD SavePreferences(Preferences preferences) {
    const DWORD token = RequireOrdinaryToken();
    if (token) return token;
    if (preferences.forceClose && !kD3ForceUiAvailable) return ERROR_NOT_SUPPORTED;
    // Never persist the session-only D4 opt-in.
    Preferences stored = preferences;
    stored.handleClose = false;
    const DWORD value = EncodePreferences(stored);
    if (DecodePreferences(value) != stored) return ERROR_INVALID_DATA;
    Key settings;
    const LSTATUS status = RegCreateKeyExW(HKEY_CURRENT_USER, kSettings, 0, nullptr, 0,
        KEY_SET_VALUE, nullptr, &settings.value, nullptr);
    if (status != ERROR_SUCCESS) return static_cast<DWORD>(status);
    return static_cast<DWORD>(RegSetValueExW(settings.value, kPreferences, 0, REG_DWORD,
        reinterpret_cast<const BYTE*>(&value), sizeof(value)));
}

bool PreferencesEnglish(Preferences preferences) {
    return UseEnglish(preferences.language, PRIMARYLANGID(GetUserDefaultUILanguage()) != LANG_RUSSIAN);
}

DWORD QueryAutostart(bool& enabled) {
    enabled = false;
    std::wstring command;
    const DWORD error = StartupCommand(command);
    if (error) return error;
    Key key;
    const LSTATUS status = RegOpenKeyExW(HKEY_CURRENT_USER, kRunKey, 0, KEY_QUERY_VALUE, &key.value);
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return ERROR_SUCCESS;
    if (status != ERROR_SUCCESS) return static_cast<DWORD>(status);
    return QueryRunValue(key.value, command, enabled);
}

DWORD SetAutostart(bool enabled) {
    const DWORD token = RequireOrdinaryToken();
    if (token) return token;
    const IntegrationLock lock;
    if (lock.error()) return lock.error();
    std::wstring command;
    const DWORD error = StartupCommand(command);
    if (error) return error;
    Key key;
    const LSTATUS status = enabled ?
        RegCreateKeyExW(HKEY_CURRENT_USER, kRunKey, 0, nullptr, 0, KEY_QUERY_VALUE | KEY_SET_VALUE,
            nullptr, &key.value, nullptr) :
        RegOpenKeyExW(HKEY_CURRENT_USER, kRunKey, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &key.value);
    if (!enabled && (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND)) return ERROR_SUCCESS;
    if (status != ERROR_SUCCESS) return static_cast<DWORD>(status);
    bool current = false;
    const DWORD query = QueryRunValue(key.value, command, current);
    if (query || current == enabled) return query;
    if (!enabled) return static_cast<DWORD>(RegDeleteValueW(key.value, kRunValue));
    return static_cast<DWORD>(RegSetValueExW(key.value, kRunValue, 0, REG_SZ,
        reinterpret_cast<const BYTE*>(command.c_str()), static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t))));
}

namespace {
struct TextDialogState {
    bool english;
    Theme theme;
    const wchar_t* caption;
    const std::wstring& text;
    DialogPalette palette;
};
INT_PTR CALLBACK TextDialogProc(HWND dialog, UINT message, WPARAM w, LPARAM l) {
    if (message == WM_INITDIALOG) {
        auto& state = *reinterpret_cast<TextDialogState*>(l);
        SetWindowLongPtrW(dialog, DWLP_USER, reinterpret_cast<LONG_PTR>(&state));
        SetWindowTextW(dialog, state.caption);
        SetDlgItemTextW(dialog, kAboutText, state.text.c_str());
        SetDlgItemTextW(dialog, IDOK, state.english ? L"Close" : L"Закрыть");
        InstallDarkControl(dialog, IDOK, state.palette);
        state.palette.Refresh(dialog, state.theme);
        SetFocus(GetDlgItem(dialog, IDOK));
        SendDlgItemMessageW(dialog, kAboutText, EM_SETSEL, 0, 0);
        return FALSE;
    }
    auto* state = reinterpret_cast<TextDialogState*>(GetWindowLongPtrW(dialog, DWLP_USER));
    if (state && (message == WM_CTLCOLORDLG || message == WM_CTLCOLORSTATIC || message == WM_CTLCOLOREDIT ||
                  message == WM_CTLCOLORBTN)) return state->palette.Color(message, w, l);
    if (state && (message == WM_SETTINGCHANGE || message == WM_SYSCOLORCHANGE || message == WM_THEMECHANGED)) {
        state->palette.Refresh(dialog, state->theme);
        return FALSE;
    }
    if (message == WM_CLOSE || (message == WM_COMMAND && HIWORD(w) == BN_CLICKED &&
        (LOWORD(w) == IDOK || LOWORD(w) == IDCANCEL))) {
        EndDialog(dialog, IDOK);
        return TRUE;
    }
    return FALSE;
}
} // namespace

void ShowReadOnlyTextDialog(HWND owner, bool english, Theme theme, const wchar_t* caption, const std::wstring& text) {
    TextDialogState state{english, theme, caption, text, {}};
    DialogBoxParamW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(kAboutDialog), owner,
        TextDialogProc, reinterpret_cast<LPARAM>(&state));
}
namespace {
constexpr int kBatchDialog = 303;
constexpr UINT_PTR kBatchTimer = 1;
std::wstring SafeBatchText(std::wstring_view value) {
    std::wstring text(value.substr(0, 512));
    for (auto& c : text) {
        if (c < 32 || (c >= 0x7f && c <= 0x9f) || c == 0x061c ||
            c == 0x200e || c == 0x200f || c == 0x2028 || c == 0x2029 ||
            (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069))
            c = L'\ufffd';
    }
    if (value.size() > text.size()) text += L"…";
    return text;
}
struct BatchState {
    std::span<const std::wstring> paths;
    const std::wstring folder;
    bool english;
    Theme theme;
    DialogPalette palette;
    volatile LONG cancel = 0, budgetExpired = 0, userCanceled = 0;
    std::thread worker;
    std::mutex mutex;
    std::wstring report;
    std::vector<std::wstring> inspectionPaths;
    ULONGLONG started = 0;
    size_t completed = 0, total = 0, revision = 0, shown = static_cast<size_t>(-1);
    bool done = false, failed = false, allComplete = true, stopping = false;
    BatchState(std::span<const std::wstring> input, const std::wstring& directory, Preferences p)
        : paths(input), folder(directory), english(PreferencesEnglish(p)), theme(p.theme),
          total(input.size()), enumerating(!directory.empty()) {}
    bool enumerating = false;
    ~BatchState() {
        InterlockedExchange(&cancel, 1);
        if (worker.joinable()) worker.join();
    }
    const wchar_t* Text(const wchar_t* en, const wchar_t* ru) const noexcept {
        return english ? en : ru;
    }
    bool Canceled() noexcept { return InterlockedCompareExchange(&cancel, 0, 0) != 0; }
    void CheckBudget() noexcept {
        if (GetTickCount64() - started >= kDiagnosticBudgetMs) {
            InterlockedExchange(&budgetExpired, 1);
            InterlockedExchange(&cancel, 1);
        }
    }
    void Run() noexcept {
        try {
            FolderResult enumeration{};
            std::vector<std::wstring> children;
            auto active = paths;
            if (!folder.empty()) {
                CheckBudget();
                enumeration = RunIsolatedFolder(folder, &cancel);
                CheckBudget();
                if (Canceled()) enumeration.canceled = true;
                if (enumeration.canceled && InterlockedCompareExchange(&budgetExpired, 0, 0))
                    enumeration.timeout = true;
                const auto& wire = enumeration.wire;
                const bool usable = !wire.error && !enumeration.canceled && !enumeration.timeout;
                const bool complete = usable && !wire.flags && !wire.skipped;
                std::wstring summary = Text(L"\r\nFolder: ", L"\r\nПапка: ") + SafeBatchText(folder) + L"\r\n";
                summary += Text(L"Direct files: ", L"Файлов в папке: ") + std::to_wstring(usable ? wire.count : 0u) +
                    Text(L"\r\nSubdirectories excluded: ", L"\r\nИсключено подпапок: ") + std::to_wstring(wire.subdirectories) +
                    Text(L"\r\nUnsupported entries skipped: ", L"\r\nПропущено неподдерживаемых записей: ") + std::to_wstring(wire.skipped) +
                    Text(L"\r\nEntries visited: ", L"\r\nПросмотрено записей: ") + std::to_wstring(wire.visited) + L"\r\n";
                summary += Text(L"Direct files only; directory handles and subdirectories are outside this scope.\r\n",
                                L"Только файлы непосредственно в папке; дескрипторы каталога и подпапки не проверяются.\r\n");
                if (!complete) summary += Text(L"Enumeration incomplete.\r\n", L"Перечисление неполное.\r\n");
                if (wire.flags) summary += Text(L"Enumeration limit reached.\r\n", L"Достигнут лимит перечисления.\r\n");
                if (enumeration.timeout) summary += Text(L"Enumeration timed out.\r\n", L"Лимит времени перечисления.\r\n");
                else if (enumeration.canceled) summary += Text(L"Enumeration canceled.\r\n", L"Перечисление отменено.\r\n");
                if (wire.error) summary += L"Win32 " + std::to_wstring(wire.error) + L"\r\n";
                if (usable) {
                    children.reserve(wire.count);
                    for (size_t i = 0; i < wire.count; ++i)
                        children.push_back(folder + L"\\" + wire.entries[i].name);
                }
                active = std::span<const std::wstring>(children);
                {
                    std::lock_guard lock(mutex);
                    report += summary;
                    total = active.size();
                    enumerating = false;
                    allComplete = complete;
                    ++revision;
                }
            }
            std::vector<TargetIdentity> seen;
            std::vector<std::wstring> inspected;
            std::vector<ScanResult> group;
            for (size_t i = 0; i < active.size(); ++i) {
                CheckBudget();
                const size_t offset = i % kScanGroupSize;
                if (!offset) group = RunIsolatedDiagnosticGroup(active.subspan(i,
                    std::min(kScanGroupSize, active.size() - i)), &cancel);
                ScanResult result{};
                if (offset < group.size()) result = std::move(group[offset]);
                else { result.win32Error = ERROR_INVALID_DATA; result.partial = true; }
                CheckBudget();
                if (Canceled()) { result.canceled = true; result.partial = true; }
                if (result.canceled && InterlockedCompareExchange(&budgetExpired, 0, 0)) result.timeout = true;
                const bool explicitCancel = result.canceled && InterlockedCompareExchange(&userCanceled, 0, 0);
                if (DiagnosticHoldersOmitted(result)) result.hits.clear();
                if (!folder.empty()) ReconcileFolderObservation(result, enumeration.wire, i);
                std::wstring line = L"\r\n" + std::to_wstring(i + 1) + L". " + SafeBatchText(active[i]) + L"\r\n";
                const bool complete = DiagnosticComplete(result);
                if (explicitCancel || (result.canceled && !result.timeout)) {
                    line += Text(L"Canceled; result incomplete.", L"Отменено; результат неполный.");
                    if (result.timeout) line += Text(L" Time limit also reached.", L" Также достигнут лимит времени.");
                } else if (result.timeout) line += Text(L"Timed out; result incomplete.", L"Лимит времени; результат неполный.");
                else if (result.win32Error || result.ntstatus) {
                    line += Text(L"Scan error; result incomplete.", L"Ошибка проверки; результат неполный.");
                    line += L" (Win32 " + std::to_wstring(result.win32Error) +
                            L", NTSTATUS " + std::to_wstring(result.ntstatus) + L")";
                } else {
                    line += complete ? Text(L"Observation complete", L"Наблюдение завершено") :
                        Text(L"Incomplete observation", L"Неполное наблюдение");
                    const auto reasons = DiagnosticReasons(result, english);
                    if (!reasons.empty()) line += L": " + reasons;
                    if (!DiagnosticIdentityKnown(result)) line += Text(L"; file identity unknown", L"; идентификатор файла неизвестен");
                }
                line += L"\r\n";
                if (result.groupTargetCount > 1 && result.groupSnapshotCount)
                    line += Text(L"Shared handle observation with other files in this group.\r\n",
                                 L"Общее наблюдение дескрипторов для файлов этой группы.\r\n");
                if (DiagnosticIdentityKnown(result) && !result.win32Error && !result.ntstatus &&
                    !result.canceled && !result.timeout) {
                    const TargetIdentity id{result.targetVolume, result.targetFileId};
                    if (std::find(seen.begin(), seen.end(), id) != seen.end())
                        line += Text(L"Same file identity as an earlier entry.\r\n", L"Тот же идентификатор файла, что у предыдущей записи.\r\n");
                    else seen.push_back(id);
                }
                // The new window receives only a path, not this observation
                // or any authority to act on an observed process.
                if (RevealPathEligible(active[i]) && SafeBatchText(active[i]) == active[i] &&
                    DiagnosticIdentityKnown(result) && !result.win32Error && !result.ntstatus &&
                    !result.canceled && !result.timeout)
                    inspected.push_back(active[i]);
                line += BatchHolderSummary(result, complete, english);
                for (const auto& hit : result.hits) {
                    line += L"  PID " + std::to_wstring(hit.pid);
                    if (!hit.creation) line += Text(L" (unverified process identity)", L" (идентичность процесса не подтверждена)");
                    line += hit.match == Match::FileId ? Text(L" [File ID] ", L" [File ID] ") :
                        Text(L" [heuristic path] ", L" [путь, эвристика] ");
                    line += hit.image.empty() ? Text(L"Image unavailable", L"Путь недоступен") : SafeBatchText(hit.image);
                    if (!hit.service.empty()) line += L" | " + SafeBatchText(hit.service);
                    if (hit.serviceMetadataUnavailable) line += Text(L" [service information unavailable]", L" [сведения о службах недоступны]");
                    line += L"\r\n";
                }
                line += ProvisionalReport(result, english);
                std::lock_guard lock(mutex);
                report += line;
                allComplete = allComplete && complete;
                ++completed;
                ++revision;
            }
            std::lock_guard lock(mutex);
            inspectionPaths = std::move(inspected);
            done = true;
            ++revision;
        } catch (...) {
            std::lock_guard lock(mutex);
            failed = done = true;
            allComplete = false;
            ++revision;
        }
    }
};
bool LaunchFreshFileScan(const std::wstring& path) {
    if (!RevealPathEligible(path) || RequireOrdinaryToken() != ERROR_SUCCESS) return false;
    std::wstring exe(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
    if (!length || length >= exe.size()) return false;
    exe.resize(length);
    std::wstring command = QuoteArgument(exe) + L" --file " + QuoteArgument(path);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE, 0,
                        nullptr, nullptr, &si, &pi)) return false;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}
void EnableBatchInspection(HWND dialog, BatchState& state) {
    const auto selected = SendDlgItemMessageW(dialog, kBatchFile, CB_GETCURSEL, 0, 0);
    bool allowed = false;
    {
        std::lock_guard lock(state.mutex);
        allowed = state.done && !state.failed && selected >= 0 &&
            static_cast<size_t>(selected) < state.inspectionPaths.size();
    }
    EnableWindow(GetDlgItem(dialog, kBatchInspect), allowed);
}
INT_PTR CALLBACK BatchDialogProc(HWND dialog, UINT message, WPARAM w, LPARAM l) {
    if (message == WM_INITDIALOG) {
        auto& state = *reinterpret_cast<BatchState*>(l);
        SetWindowLongPtrW(dialog, DWLP_USER, reinterpret_cast<LONG_PTR>(&state));
        SetWindowTextW(dialog, state.folder.empty() ?
            state.Text(L"LockPeek - Multi-file diagnostics", L"LockPeek - Диагностика нескольких файлов") :
            state.Text(L"LockPeek - Folder diagnostics", L"LockPeek - Диагностика папки"));
        SetDlgItemTextW(dialog, IDOK, state.Text(L"Cancel", L"Отмена"));
        SetDlgItemTextW(dialog, kBatchFileLabel, state.Text(L"File for a new scan:", L"Файл для новой проверки:"));
        SetDlgItemTextW(dialog, kBatchInspect, state.Text(L"Inspect file", L"Проверить файл"));
        SetDlgItemTextW(dialog, kBatchCopy, state.Text(L"Copy report", L"Копировать отчёт"));
        for (int id : {IDOK, kBatchFile, kBatchInspect, kBatchCopy})
            InstallDarkControl(dialog, id, state.palette);
        for (int id : {kBatchFile, kBatchInspect, kBatchCopy})
            EnableWindow(GetDlgItem(dialog, id), FALSE);
        state.palette.Refresh(dialog, state.theme);
        SendDlgItemMessageW(dialog, kBatchText, EM_SETLIMITTEXT, 2000000, 0);
        SetDlgItemTextW(dialog, kBatchText, state.folder.empty() ?
            state.Text(L"Scanning selected files…", L"Проверка выбранных файлов…") :
            state.Text(L"Enumerating folder…", L"Перечисление файлов папки…"));
        if (!SetTimer(dialog, kBatchTimer, 200, nullptr)) { EndDialog(dialog, 5); return TRUE; }
        try {
            state.started = GetTickCount64();
            state.worker = std::thread([&state] { state.Run(); });
        } catch (...) { KillTimer(dialog, kBatchTimer); EndDialog(dialog, 5); }
        return TRUE;
    }
    auto* state = reinterpret_cast<BatchState*>(GetWindowLongPtrW(dialog, DWLP_USER));
    if (!state) return FALSE;
    if (message == WM_CTLCOLORDLG || message == WM_CTLCOLORSTATIC ||
        message == WM_CTLCOLOREDIT || message == WM_CTLCOLORBTN || message == WM_CTLCOLORLISTBOX)
        return state->palette.Color(message, w, l);
    if (message == WM_SETTINGCHANGE || message == WM_SYSCOLORCHANGE || message == WM_THEMECHANGED) {
        state->palette.Refresh(dialog, state->theme);
        return FALSE;
    }
    if (message == WM_COMMAND) {
        const int id = LOWORD(w);
        const HWND control = GetDlgItem(dialog, id);
        if (control && reinterpret_cast<HWND>(l) == control && IsWindowEnabled(control)) {
            if (id == kBatchFile && HIWORD(w) == CBN_SELCHANGE) {
                EnableBatchInspection(dialog, *state);
                return TRUE;
            }
            if (id == kBatchInspect && HIWORD(w) == BN_CLICKED) {
                bool launched = false;
                try {
                    const auto selected = SendDlgItemMessageW(dialog, kBatchFile, CB_GETCURSEL, 0, 0);
                    std::wstring path;
                    {
                        std::lock_guard lock(state->mutex);
                        if (!state->done || state->failed || selected < 0 ||
                            static_cast<size_t>(selected) >= state->inspectionPaths.size()) return TRUE;
                        path = state->inspectionPaths[static_cast<size_t>(selected)];
                    }
                    launched = LaunchFreshFileScan(path);
                } catch (...) {}
                if (!launched) MessageBoxW(dialog,
                    state->Text(L"Could not open a new file scan.", L"Не удалось открыть новую проверку файла."),
                    L"LockPeek", MB_OK | MB_ICONWARNING);
                return TRUE;
            }
            if (id == kBatchCopy && HIWORD(w) == BN_CLICKED) {
                const HWND edit = GetDlgItem(dialog, kBatchText);
                DWORD first = 0, last = 0;
                SendMessageW(edit, EM_GETSEL, reinterpret_cast<WPARAM>(&first), reinterpret_cast<LPARAM>(&last));
                SendMessageW(edit, EM_SETSEL, 0, -1);
                SendMessageW(edit, WM_COPY, 0, 0);
                SendMessageW(edit, EM_SETSEL, first, last);
                return TRUE;
            }
        }
    }
    if (message == WM_TIMER && w == kBatchTimer) {
        try {
            state->CheckBudget();
            std::wstring report;
            bool done = false, failed = false;
            {
                std::lock_guard lock(state->mutex);
                if (state->shown == state->revision) return TRUE;
                state->shown = state->revision;
                done = state->done; failed = state->failed;
                if (state->enumerating && !done) report = state->Text(L"Enumerating folder…", L"Перечисление файлов папки…");
                else {
                    report = done ? state->Text(L"Finished: ", L"Завершено: ") :
                        state->Text(L"Processed: ", L"Обработано: ");
                    report += std::to_wstring(state->completed) + L" / " + std::to_wstring(state->total);
                }
                if (done && !state->allComplete) report += state->Text(L" · Incomplete evidence", L" · Неполные данные");
                report += state->Text(L"\r\nRead-only observations. Open handles do not prove a deletion lock; no matches do not guarantee release.\r\n",
                                      L"\r\nНаблюдения без изменений. Дескрипторы не доказывают блокировку удаления; отсутствие совпадений не гарантирует освобождение.\r\n");
                report += state->Text(L"Handle-only scan: mapped EXE/DLL/data not checked. For eligible files, Inspect file starts a fresh single-file scan with mapped-path diagnostics.\r\n",
                                      L"Только дескрипторы: отображённые EXE/DLL и данные не проверяются. Для доступных файлов кнопка «Проверить файл» запускает новую одиночную проверку с диагностикой отображённых путей.\r\n");
                report += state->report;
            }
            if (failed) report += state->Text(L"\r\nInternal failure; remaining files not observed.", L"\r\nВнутренняя ошибка; оставшиеся файлы не проверены.");
            if (!SetDlgItemTextW(dialog, kBatchText, report.c_str())) {
                InterlockedExchange(&state->cancel, 1);
                EndDialog(dialog, 5);
                return TRUE;
            }
            if (done) {
                KillTimer(dialog, kBatchTimer);
                SetDlgItemTextW(dialog, IDOK, state->Text(L"Close", L"Закрыть"));
                EnableWindow(GetDlgItem(dialog, IDOK), TRUE);
                EnableWindow(GetDlgItem(dialog, kBatchCopy), TRUE);
                if (!failed) {
                    const HWND combo = GetDlgItem(dialog, kBatchFile);
                    std::vector<std::wstring> entries;
                    {
                        std::lock_guard lock(state->mutex);
                        entries = state->inspectionPaths;
                    }
                    bool populated = !entries.empty();
                    for (size_t i = 0; populated && i < entries.size(); ++i) {
                        const auto label = std::to_wstring(i + 1) + L". " + SafeBatchText(entries[i]);
                        const auto row = SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
                        populated = row == static_cast<LRESULT>(i);
                    }
                    if (!populated) SendMessageW(combo, CB_RESETCONTENT, 0, 0);
                    SendMessageW(combo, CB_SETCURSEL, static_cast<WPARAM>(-1), 0);
                    EnableWindow(combo, populated);
                }
            }
        } catch (...) { InterlockedExchange(&state->cancel, 1); EndDialog(dialog, 5); }
        return TRUE;
    }
    if (message == WM_CLOSE || (message == WM_COMMAND && HIWORD(w) == BN_CLICKED &&
        (LOWORD(w) == IDOK || LOWORD(w) == IDCANCEL))) {
        bool done = false, complete = false, failed = false;
        {
            std::lock_guard lock(state->mutex);
            done = state->done; complete = state->allComplete; failed = state->failed;
        }
        if (done) { EndDialog(dialog, failed ? 5 : (complete ? 0 : 1)); return TRUE; }
        InterlockedExchange(&state->userCanceled, 1);
        InterlockedExchange(&state->cancel, 1);
        if (!state->stopping) {
            state->stopping = true;
            SetDlgItemTextW(dialog, IDOK, state->Text(L"Canceling…", L"Отмена…"));
        }
        return TRUE;
    }
    if (message == WM_ENDSESSION && w) {
        InterlockedExchange(&state->cancel, 1);
        EndDialog(dialog, 1);
        return TRUE;
    }
    if (message == WM_DESTROY) InterlockedExchange(&state->cancel, 1);
    return FALSE;
}
} // namespace

namespace {
int RunDiagnosticDialog(std::span<const std::wstring> paths, const std::wstring& folder) {
    if (folder.empty() ? (paths.size() < 2 || !ValidDiagnosticPaths(paths)) :
        (!paths.empty() || !RevealPathEligible(folder))) return 2;
    if (RequireOrdinaryToken() != ERROR_SUCCESS) return 3;
    try {
        INITCOMMONCONTROLSEX cc{sizeof(cc), ICC_STANDARD_CLASSES};
        InitCommonControlsEx(&cc);
        BatchState state(paths, folder, LoadPreferences());
        const auto result = DialogBoxParamW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(kBatchDialog),
            nullptr, BatchDialogProc, reinterpret_cast<LPARAM>(&state));
        return result == -1 ? 5 : static_cast<int>(result);
    } catch (...) { return 5; }
}
} // namespace

int RunBatchDialog(std::span<const std::wstring> paths) {
    return RunDiagnosticDialog(paths, {});
}
int RunFolderDialog(const std::wstring& folder) {
    return RunDiagnosticDialog({}, folder);
}

void ShowAboutDialog(HWND owner, bool english, Theme theme) {
    constexpr wchar_t en[] =
        L"LockPeek " LOCKPEEK_VERSION_WIDE L"\r\n"
        L"Windows 10/11 x64 · Native Win32 / C++23\r\n"
        L"Portable, unsigned EXE; system DLLs only.\r\n"
        L"Copyright (C) 2026 LockPeek contributors. GPL-3.0-or-later; no warranty.\r\n"
        L"Source and license: https://github.com/StanleyLl0yd/LockPeek/releases\r\n\r\n"
        L"Choose or drop files, or choose a folder. Multi-file and folder diagnostics open a separate read-only report. For one file, scan again or explicitly start waiting. "
        L"Matching handles do not prove a deletion lock. Incomplete results may miss holders; "
        L"wait notifications never prove deletion is safe.\r\n\r\n"
        L"Before moving or deleting the EXE, use ordinary Settings to disable Windows startup "
        L"and remove the Explorer menu entries. Close separate windows and Exit from the tray. "
        L"After moving, explicitly enable integrations again if wanted. Preferences may remain.\r\n\r\n"
        L"No application telemetry, dedicated network client, service or driver. Windows may access remote files "
        L"or authenticate when resolving selected UNC or redirected paths. No forced foreign-handle closure. "
        L"Optional forced termination is off by default, ordinary mode only, and requires one recognized "
        L"eligible application, a separate confirmation and fresh checks. Save work and try normal closure first; "
        L"forced termination risks data loss and does not guarantee deletion.";
    constexpr wchar_t ru[] =
        L"LockPeek " LOCKPEEK_VERSION_WIDE L"\r\n"
        L"Windows 10/11 x64 · Win32 / C++23\r\n"
        L"Портативный EXE без подписи; только системные DLL.\r\n"
        L"Copyright (C) 2026 LockPeek contributors. GPL-3.0-or-later; без гарантий.\r\n"
        L"Исходники и лицензия: https://github.com/StanleyLl0yd/LockPeek/releases\r\n\r\n"
        L"Выберите или перетащите файлы либо выберите папку. Для нескольких файлов и папки откроется отдельный отчёт без действий. Для одного файла повторите проверку или явно запустите ожидание. "
        L"Найденные дескрипторы не доказывают блокировку удаления. Неполная проверка может пропустить "
        L"процессы; уведомление не гарантирует безопасное удаление.\r\n\r\n"
        L"Перед переносом или удалением EXE в обычных настройках отключите автозапуск Windows "
        L"и удалите пункты меню Проводника. Закройте отдельные окна и выберите «Выход» в трее. "
        L"После переноса включите интеграции снова, если нужны. Настройки могут сохраниться.\r\n\r\n"
        L"Без телеметрии приложения, отдельного сетевого клиента, служб и драйверов. Windows может обращаться "
        L"к удалённым файлам или выполнять аутентификацию для выбранных UNC или перенаправленных путей. "
        L"Нет принудительного закрытия чужих дескрипторов. Принудительное завершение отключено по умолчанию, "
        L"доступно только в обычном режиме для одного распознанного допустимого приложения после отдельного "
        L"подтверждения и повторных проверок. Сохраните данные и сначала попробуйте штатное закрытие; "
        L"принудительное завершение грозит потерей данных и не гарантирует удаление файла.";
    std::wstring about = english ? en : ru;
    const auto module = GetModuleHandleW(nullptr);
    const auto resource = FindResourceW(module, MAKEINTRESOURCEW(401), RT_RCDATA);
    const DWORD bytes = resource ? SizeofResource(module, resource) : 0;
    const auto loaded = resource ? LoadResource(module, resource) : nullptr;
    const auto data = loaded ? static_cast<const char*>(LockResource(loaded)) : nullptr;
    if (data && bytes && bytes <= 65536) {
        const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data,
            static_cast<int>(bytes), nullptr, 0);
        if (length > 0) {
            std::wstring license(static_cast<size_t>(length), L'\0');
            if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data,
                static_cast<int>(bytes), license.data(), length) == length) {
                about += L"\r\n\r\n";
                for (const auto ch : license) {
                    if (ch == L'\n' && about.back() != L'\r') about += L'\r';
                    about += ch;
                }
            }
        }
    }
    ShowReadOnlyTextDialog(owner, english, theme, english ? L"LockPeek - About / help" : L"LockPeek - О программе / справка", about);
}

bool ShowSettingsDialog(HINSTANCE instance, HWND owner, Preferences& current, bool readOnly,
                        AppearancePreview preview, void* context) {
    DialogState state{PreferencesEnglish(current), readOnly, false, ERROR_SUCCESS, current, false, current, preview, context, {}, current.handleClose};
    const INT_PTR result = DialogBoxParamW(instance, MAKEINTRESOURCEW(kDialog), owner,
        SettingsProc, reinterpret_cast<LPARAM>(&state));
    if (result == -1) ErrorBox(owner, state, GetLastError());
    if (result == IDOK) current.handleClose = state.sessionHandleClose;
    return result == IDOK;
}
} // namespace lockpeek
