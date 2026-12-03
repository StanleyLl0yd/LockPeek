#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "settings.h"
#include "shell_integration.h"
#include "integration_lock.h"
#include "scanner.h"
#include "version.h"
#include <string>

namespace lockpeek {
namespace {
constexpr wchar_t kSettings[] = L"Software\\StanleyLl0yd\\LockPeek";
constexpr wchar_t kPreferences[] = L"UiPreferencesV2";
constexpr wchar_t kPreviousPreferences[] = L"UiPreferencesV1";
constexpr wchar_t kRunKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kRunValue[] = L"StanleyLl0yd.LockPeek";
constexpr int kDialog = 301, kLanguageLabel = 310, kLanguage = 311,
              kThemeLabel = 312, kTheme = 313, kPreferenceNote = 314,
              kMenuLabel = 315, kMenuAdd = 316, kMenuRemove = 317,
              kStartupLabel = 318, kStartupToggle = 319, kIntegrationNote = 320,
              kAbout = 321, kWaitNotifications = 322, kHelp = 323;
constexpr int kAboutDialog = 302, kAboutText = 324;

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

struct DialogState {
    bool english;
    bool readOnly;
    bool startupEnabled = false;
    DWORD startupError = ERROR_SUCCESS;
    Preferences initial;
    bool helpOpen = false;
    const wchar_t* Text(const wchar_t* en, const wchar_t* ru) const { return english ? en : ru; }
};

void ErrorBox(HWND dialog, const DialogState& state, DWORD error) {
    const std::wstring message = state.Text(L"Operation failed. Windows error: ", L"Операция не выполнена. Ошибка Windows: ") +
        std::to_wstring(error);
    MessageBoxW(dialog, message.c_str(), L"LockPeek", MB_OK | MB_ICONWARNING);
}

void RefreshIntegration(HWND dialog, DialogState& state) {
    bool registered = false;
    const DWORD menuError = QueryExplorerMenu(registered);
    std::wstring menu = state.Text(L"Explorer menu: ", L"Меню Проводника: ");
    menu += menuError ? state.Text(L"unavailable", L"недоступно") :
        registered ? state.Text(L"registered", L"зарегистрировано") : state.Text(L"not registered", L"не зарегистрировано");
    if (menuError) menu += L" (" + std::to_wstring(menuError) + L")";
    SetDlgItemTextW(dialog, kMenuLabel, menu.c_str());
    EnableWindow(GetDlgItem(dialog, kMenuAdd), !state.readOnly && !menuError);
    EnableWindow(GetDlgItem(dialog, kMenuRemove), !state.readOnly && !menuError && registered);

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

INT_PTR CALLBACK SettingsProc(HWND dialog, UINT message, WPARAM w, LPARAM l) {
    if (message == WM_INITDIALOG) {
        auto* state = reinterpret_cast<DialogState*>(l);
        SetWindowLongPtrW(dialog, DWLP_USER, reinterpret_cast<LONG_PTR>(state));
        SetWindowTextW(dialog, state->Text(L"LockPeek settings", L"Настройки LockPeek"));
        SetDlgItemTextW(dialog, kLanguageLabel, state->Text(L"Language:", L"Язык:"));
        SetDlgItemTextW(dialog, kThemeLabel, state->Text(L"Theme:", L"Тема:"));
        AddChoice(dialog, kLanguage, state->Text(L"System (Auto)", L"Системный (Auto)"));
        AddChoice(dialog, kTheme, state->Text(L"System (Auto)", L"Системная (Auto)"));
        AddChoice(dialog, kLanguage, L"Русский");
        AddChoice(dialog, kLanguage, L"English");
        AddChoice(dialog, kTheme, state->Text(L"Light", L"Светлая"));
        AddChoice(dialog, kTheme, state->Text(L"Dark", L"Тёмная"));
        SendDlgItemMessageW(dialog, kLanguage, CB_SETCURSEL, static_cast<WPARAM>(state->initial.language), 0);
        SendDlgItemMessageW(dialog, kTheme, CB_SETCURSEL, static_cast<WPARAM>(state->initial.theme), 0);
        SetDlgItemTextW(dialog, kPreferenceNote, state->readOnly ?
            state->Text(L"Read-only outside verified standard mode. Change settings in a normal window.",
                        L"Без подтверждённого обычного режима доступен только просмотр. Измените настройки в обычном окне.") :
            state->Text(L"Theme applies to this window after Save. Language applies to new processes; restart the tray.",
                        L"Тема применяется к этому окну после сохранения. Язык — при новом запуске; перезапустите трей."));
        SetDlgItemTextW(dialog, kWaitNotifications,
            state->Text(L"Notify when previously found handles are no longer visible",
                        L"Уведомлять, если ранее найденные дескрипторы больше не видны"));
        CheckDlgButton(dialog, kWaitNotifications, state->initial.waitNotifications ? BST_CHECKED : BST_UNCHECKED);
        EnableWindow(GetDlgItem(dialog, kWaitNotifications), !state->readOnly);
        SetDlgItemTextW(dialog, kMenuAdd, state->Text(L"Add / refresh", L"Добавить / обновить"));
        SetDlgItemTextW(dialog, kMenuRemove, state->Text(L"Remove", L"Удалить"));
        SetDlgItemTextW(dialog, kIntegrationNote,
            state->Text(L"Integration actions apply immediately. Windows may disable startup in its own settings.",
                        L"Интеграция меняется сразу. Windows может отдельно отключить автозапуск."));
        SetDlgItemTextW(dialog, kAbout, L"LockPeek " LOCKPEEK_VERSION_WIDE L" · Windows x64 · Win32 / C++23");
        SetDlgItemTextW(dialog, kHelp, state->Text(L"About / help", L"О программе / справка"));
        SetDlgItemTextW(dialog, IDOK, state->Text(L"Save", L"Сохранить"));
        SetDlgItemTextW(dialog, IDCANCEL, state->readOnly ? state->Text(L"Close", L"Закрыть") :
            state->Text(L"Cancel", L"Отмена"));
        EnableWindow(GetDlgItem(dialog, kLanguage), !state->readOnly);
        EnableWindow(GetDlgItem(dialog, kTheme), !state->readOnly);
        EnableWindow(GetDlgItem(dialog, IDOK), !state->readOnly);
        RefreshIntegration(dialog, *state);
        return TRUE;
    }
    auto* state = reinterpret_cast<DialogState*>(GetWindowLongPtrW(dialog, DWLP_USER));
    if (!state) return FALSE;
    if (message == WM_CLOSE) { if (!state->helpOpen) EndDialog(dialog, IDCANCEL); return TRUE; }
    if (message != WM_COMMAND || HIWORD(w) != BN_CLICKED) return FALSE;
    if (state->helpOpen) return TRUE;
    const int id = LOWORD(w);
    if (id == IDCANCEL) { EndDialog(dialog, IDCANCEL); return TRUE; }
    if (id == kHelp) {
        const HWND button = GetDlgItem(dialog, kHelp);
        if (button && reinterpret_cast<HWND>(l) == button && IsWindowEnabled(button)) {
            state->helpOpen = true;
            ShowAboutDialog(dialog, state->english);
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
            IsDlgButtonChecked(dialog, kWaitNotifications) == BST_CHECKED};
        const DWORD error = next == state->initial ? ERROR_SUCCESS : SavePreferences(next);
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
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) {
        bytes = sizeof(value);
        status = RegGetValueW(HKEY_CURRENT_USER, kSettings, kPreviousPreferences,
            RRF_RT_REG_DWORD, nullptr, &value, &bytes);
        if (status == ERROR_SUCCESS && (value & 0xFFFF0000u)) return {};
    }
    return status == ERROR_SUCCESS ? DecodePreferences(value) : Preferences{};
}

DWORD SavePreferences(Preferences preferences) {
    const DWORD token = RequireOrdinaryToken();
    if (token) return token;
    const DWORD value = EncodePreferences(preferences);
    if (DecodePreferences(value) != preferences) return ERROR_INVALID_DATA;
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
    const wchar_t* caption;
    const std::wstring& text;
};
INT_PTR CALLBACK TextDialogProc(HWND dialog, UINT message, WPARAM w, LPARAM l) {
    if (message == WM_INITDIALOG) {
        const auto& state = *reinterpret_cast<const TextDialogState*>(l);
        SetWindowTextW(dialog, state.caption);
        SetDlgItemTextW(dialog, kAboutText, state.text.c_str());
        SendDlgItemMessageW(dialog, kAboutText, EM_SETSEL, 0, 0);
        SetDlgItemTextW(dialog, IDOK, state.english ? L"Close" : L"Закрыть");
        return TRUE;
    }
    if (message == WM_CLOSE || (message == WM_COMMAND && HIWORD(w) == BN_CLICKED &&
        (LOWORD(w) == IDOK || LOWORD(w) == IDCANCEL))) {
        EndDialog(dialog, IDOK);
        return TRUE;
    }
    return FALSE;
}
} // namespace

void ShowReadOnlyTextDialog(HWND owner, bool english, const wchar_t* caption, const std::wstring& text) {
    const TextDialogState state{english, caption, text};
    DialogBoxParamW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(kAboutDialog), owner,
        TextDialogProc, reinterpret_cast<LPARAM>(&state));
}
void ShowAboutDialog(HWND owner, bool english) {
    constexpr wchar_t en[] =
        L"LockPeek " LOCKPEEK_VERSION_WIDE L"\r\n"
        L"Windows 10/11 x64 · Native Win32 / C++23\r\n"
        L"Portable, unsigned EXE; system DLLs only.\r\n\r\n"
        L"Choose a file or drop it onto the window. Scan again or explicitly start waiting. "
        L"Matching handles do not prove a deletion lock. Incomplete results may miss holders; "
        L"wait notifications never prove deletion is safe.\r\n\r\n"
        L"Before moving or deleting the EXE, use ordinary Settings to disable Windows startup "
        L"and remove the Explorer menu. Close separate windows and Exit from the tray. "
        L"After moving, explicitly enable integrations again if wanted. Preferences may remain.\r\n\r\n"
        L"No application telemetry, dedicated network client, service or driver. Windows may access remote files "
        L"or authenticate when resolving selected UNC or redirected paths. No forced handle closure or termination of other programs.";
    constexpr wchar_t ru[] =
        L"LockPeek " LOCKPEEK_VERSION_WIDE L"\r\n"
        L"Windows 10/11 x64 · Win32 / C++23\r\n"
        L"Портативный EXE без подписи; только системные DLL.\r\n\r\n"
        L"Выберите файл или перетащите его в окно. Повторите проверку или явно запустите ожидание. "
        L"Найденные дескрипторы не доказывают блокировку удаления. Неполная проверка может пропустить "
        L"процессы; уведомление не гарантирует безопасное удаление.\r\n\r\n"
        L"Перед переносом или удалением EXE в обычных настройках отключите автозапуск Windows "
        L"и удалите пункт Проводника. Закройте отдельные окна и выберите «Выход» в трее. "
        L"После переноса включите интеграции снова, если нужны. Настройки могут сохраниться.\r\n\r\n"
        L"Без телеметрии приложения, отдельного сетевого клиента, служб и драйверов. Windows может обращаться "
        L"к удалённым файлам или выполнять аутентификацию для выбранных UNC или перенаправленных путей. "
        L"Нет принудительного закрытия чужих дескрипторов или завершения чужих процессов.";
    ShowReadOnlyTextDialog(owner, english, english ? L"LockPeek - About / help" : L"LockPeek - О программе / справка",
        english ? en : ru);
}

bool ShowSettingsDialog(HINSTANCE instance, HWND owner, bool english, bool readOnly) {
    DialogState state{english, readOnly, false, ERROR_SUCCESS, LoadPreferences()};
    const INT_PTR result = DialogBoxParamW(instance, MAKEINTRESOURCEW(kDialog), owner,
        SettingsProc, reinterpret_cast<LPARAM>(&state));
    if (result == -1) ErrorBox(owner, state, GetLastError());
    return result == IDOK;
}
} // namespace lockpeek
