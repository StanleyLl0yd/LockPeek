#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "shell_integration.h"
#include "scanner.h"
#include "settings.h"
#include "integration_lock.h"
#include "diagnostics.h"
#include <shellapi.h>
#include <shlobj.h>
#include <objbase.h>
#pragma comment(lib, "ole32.lib")
#include <string>
#include <cwchar>

namespace lockpeek {
namespace {
constexpr wchar_t kFileVerb[] = L"Software\\Classes\\*\\shell\\StanleyLl0yd.LockPeek.CheckFile";
constexpr wchar_t kFolderVerb[] = L"Software\\Classes\\Directory\\shell\\StanleyLl0yd.LockPeek.CheckFolder";
constexpr wchar_t kSettings[] = L"Software\\StanleyLl0yd\\LockPeek";
constexpr wchar_t kDisabled[] = L"ExplorerMenuDisabled";
constexpr wchar_t kOwnerName[] = L"LockPeekOwner";
constexpr wchar_t kOwner[] = L"StanleyLl0yd/LockPeek";

class Key {
public:
    HKEY value = nullptr;
    ~Key() { if (value) RegCloseKey(value); }
    Key() = default;
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
};

DWORD WriteString(HKEY key, const wchar_t* name, const std::wstring& value) {
    return static_cast<DWORD>(RegSetValueExW(key, name, 0, REG_SZ,
        reinterpret_cast<const BYTE*>(value.c_str()),
        static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t))));
}

DWORD VerifyOwner(HKEY key) {
    wchar_t owner[64]{};
    DWORD bytes = sizeof(owner);
    const LSTATUS status = RegGetValueW(key, nullptr, kOwnerName, RRF_RT_REG_SZ,
                                       nullptr, owner, &bytes);
    if (status != ERROR_SUCCESS || bytes != sizeof(kOwner) || std::wcscmp(owner, kOwner) != 0)
        return ERROR_ACCESS_DENIED;
    return ERROR_SUCCESS;
}

DWORD RememberDisabled(bool disabled) {
    Key settings;
    const LSTATUS status = RegCreateKeyExW(HKEY_CURRENT_USER, kSettings, 0, nullptr, 0,
                                         KEY_SET_VALUE, nullptr, &settings.value, nullptr);
    if (status != ERROR_SUCCESS) return static_cast<DWORD>(status);
    const DWORD value = disabled ? 1u : 0u;
    return static_cast<DWORD>(RegSetValueExW(settings.value, kDisabled, 0, REG_DWORD,
        reinterpret_cast<const BYTE*>(&value), sizeof(value)));
}

DWORD QueryVerb(const wchar_t* path, bool& owned, bool* ready = nullptr) {
    owned = false;
    if (ready) *ready = false;
    Key verb;
    const LSTATUS status = RegOpenKeyExW(HKEY_CURRENT_USER, path, 0, KEY_QUERY_VALUE, &verb.value);
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return ERROR_SUCCESS;
    if (status != ERROR_SUCCESS) return static_cast<DWORD>(status);
    const DWORD owner = VerifyOwner(verb.value);
    owned = !owner;
    if (owner || !ready) return owner;
    // Ownership allows repair/removal, not a claim that the command
    // survived an interrupted registration. Check the actual static
    // command and single-selection model independently.
    wchar_t model[16]{};
    DWORD bytes = sizeof(model);
    if (RegGetValueW(verb.value, nullptr, L"MultiSelectModel", RRF_RT_REG_SZ,
                    nullptr, model, &bytes) != ERROR_SUCCESS ||
        bytes != sizeof(L"Single") || std::wcscmp(model, L"Single") != 0)
        return ERROR_SUCCESS;
    Key commandKey;
    if (RegOpenKeyExW(verb.value, L"command", 0, KEY_QUERY_VALUE, &commandKey.value) != ERROR_SUCCESS)
        return ERROR_SUCCESS;
    DWORD commandBytes = 0, type = 0;
    if (RegQueryValueExW(commandKey.value, nullptr, nullptr, &type,
                        nullptr, &commandBytes) != ERROR_SUCCESS ||
        type != REG_SZ || commandBytes < sizeof(wchar_t) * 2 ||
        commandBytes > 32768 * sizeof(wchar_t) || commandBytes % sizeof(wchar_t))
        return ERROR_SUCCESS;
    std::wstring command(commandBytes / sizeof(wchar_t), L'\0');
    DWORD used = commandBytes;
    if (RegQueryValueExW(commandKey.value, nullptr, nullptr, &type,
                        reinterpret_cast<BYTE*>(command.data()), &used) != ERROR_SUCCESS ||
        type != REG_SZ || used != commandBytes || command.back() != L'\0') return ERROR_SUCCESS;
    command.pop_back();
    if (command.find(L'\0') != std::wstring::npos || command.empty() || command.front() != L'"')
        return ERROR_SUCCESS;
    const auto quote = command.find(L'"', 1);
    if (quote == std::wstring::npos || quote == 1) return ERROR_SUCCESS;
    const auto executable = command.substr(1, quote - 1);
    const auto arguments = std::wstring_view(command).substr(quote + 1);
    *ready = RevealPathEligible(executable) && executable.find(L'%') == std::wstring::npos &&
        arguments == (std::wcscmp(path, kFolderVerb) == 0 ? L" --folder \"%1\"" : L" --file \"%1\"");
    return ERROR_SUCCESS;
}

DWORD InstallVerb(const wchar_t* path, bool folder) {
    std::wstring exe(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
    if (!length || length >= exe.size()) return ERROR_BAD_PATHNAME;
    exe.resize(length);
    // Percent placeholders belong to the shell verb template, not the EXE path.
    if (exe.find(L'%') != std::wstring::npos) return ERROR_INVALID_NAME;
    Key verb;
    DWORD disposition = 0;
    LSTATUS status = RegCreateKeyExW(HKEY_CURRENT_USER, path, 0, nullptr, 0,
        KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_CREATE_SUB_KEY, nullptr, &verb.value, &disposition);
    if (status != ERROR_SUCCESS) return static_cast<DWORD>(status);
    const bool created = disposition == REG_CREATED_NEW_KEY;
    DWORD error = created ? WriteString(verb.value, kOwnerName, kOwner) : VerifyOwner(verb.value);
    const bool russian = !PreferencesEnglish(LoadPreferences());
    if (!error) error = WriteString(verb.value, L"MUIVerb", folder ?
        (russian ? L"Проверить файлы в папке (LockPeek)" : L"Check files in this folder (LockPeek)") :
        (russian ? L"Проверить, кем занят файл (LockPeek)" : L"Check what is using this file (LockPeek)"));
    if (!error) error = WriteString(verb.value, L"Icon", QuoteArgument(exe) + L",0");
    if (!error) error = WriteString(verb.value, L"MultiSelectModel", L"Single");
    if (!error) {
        Key command;
        status = RegCreateKeyExW(verb.value, L"command", 0, nullptr, 0, KEY_SET_VALUE,
                                 nullptr, &command.value, nullptr);
        error = static_cast<DWORD>(status);
        if (!error) error = WriteString(command.value, nullptr, QuoteArgument(exe) +
            (folder ? L" --folder \"%1\"" : L" --file \"%1\""));
    }
    // A failed installation may leave partial state. Do not recursively
    // delete a path that an external writer could have replaced.
    if (!error) SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    return error;
}

DWORD RemoveVerb(const wchar_t* path) {
    Key verb;
    const LSTATUS status = RegOpenKeyExW(HKEY_CURRENT_USER, path, 0, KEY_QUERY_VALUE, &verb.value);
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return ERROR_SUCCESS;
    if (status != ERROR_SUCCESS) return static_cast<DWORD>(status);
    const DWORD owner = VerifyOwner(verb.value);
    if (owner) return owner;
    RegCloseKey(verb.value);
    verb.value = nullptr;
    const DWORD error = static_cast<DWORD>(RegDeleteTreeW(HKEY_CURRENT_USER, path));
    if (!error) SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    return error;
}

DWORD InstallVerbs() {
    // Refuse a known collision before modifying either entry. Installation
    // remains non-atomic against external same-user registry writers.
    bool file = false, folder = false;
    const DWORD fileError = QueryVerb(kFileVerb, file);
    const DWORD folderError = QueryVerb(kFolderVerb, folder);
    if (fileError || folderError) return fileError ? fileError : folderError;
    const DWORD error = InstallVerb(kFileVerb, false);
    return error ? error : InstallVerb(kFolderVerb, true);
}
} // namespace

DWORD QueryExplorerMenu(bool& registered, bool* complete) {
    bool file = false, folder = false, fileReady = false, folderReady = false;
    const DWORD fileError = QueryVerb(kFileVerb, file, &fileReady);
    const DWORD folderError = QueryVerb(kFolderVerb, folder, &folderReady);
    registered = file || folder;
    if (complete) *complete = fileReady && folderReady;
    return fileError ? fileError : folderError;
}

DWORD EnsureExplorerMenu() {
    const DWORD token = RequireOrdinaryToken();
    if (token) return token;
    const IntegrationLock lock;
    if (lock.error()) return lock.error();
    DWORD disabled = 0, bytes = sizeof(disabled);
    const LSTATUS status = RegGetValueW(HKEY_CURRENT_USER, kSettings, kDisabled,
                                       RRF_RT_REG_DWORD, nullptr, &disabled, &bytes);
    if (status == ERROR_SUCCESS && disabled) return ERROR_SUCCESS;
    if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND)
        return static_cast<DWORD>(status);
    return InstallVerbs();
}

DWORD SetExplorerMenu(bool enabled) {
    const DWORD token = RequireOrdinaryToken();
    if (token) return token;
    const IntegrationLock lock;
    if (lock.error()) return lock.error();
    if (enabled) {
        const DWORD error = InstallVerbs();
        return error ? error : RememberDisabled(false);
    }
    // Preserve explicit opt-out even if one entry cannot be removed.
    // Each owned entry can be removed independently of a conflicting one.
    const DWORD disabled = RememberDisabled(true);
    if (disabled) return disabled;
    const DWORD file = RemoveVerb(kFileVerb);
    const DWORD folder = RemoveVerb(kFolderVerb);
    return file ? file : folder;
}
HRESULT RevealRecordedExecutable(const std::wstring& path) {
    const DWORD token = RequireOrdinaryToken();
    if (token) return HRESULT_FROM_WIN32(token);
    if (!RevealPathEligible(path)) return HRESULT_FROM_WIN32(ERROR_INVALID_NAME);
    const auto root = path.substr(0, 3);
    if (GetDriveTypeW(root.c_str()) != DRIVE_FIXED)
        return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
    // Inspect each component before proceeding to the next; fail closed on
    // observed reparse points, missing entries, or a non-file leaf.
    // These are point-in-time checks, not a guarantee against replacement.
    for (size_t first = 3; first < path.size();) {
        const auto slash = path.find(L'\\', first);
        const bool leaf = slash == std::wstring::npos;
        const auto prefix = leaf ? path : path.substr(0, slash);
        const DWORD attr = GetFileAttributesW(prefix.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES) {
            const DWORD error = GetLastError();
            return HRESULT_FROM_WIN32(error ? error : ERROR_GEN_FAILURE);
        }
        if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) ||
            (leaf && (attr & FILE_ATTRIBUTE_DIRECTORY)) ||
            (!leaf && !(attr & FILE_ATTRIBUTE_DIRECTORY)))
            return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
        if (leaf) break;
        first = slash + 1;
    }
    const HRESULT init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    if (FAILED(init)) return init;
    // Pass an item identifier, not a command line or executable verb.
    const auto pidl = ILCreateFromPathW(path.c_str());
    const HRESULT result = pidl ? SHOpenFolderAndSelectItems(pidl, 0, nullptr, 0) : E_FAIL;
    if (pidl) ILFree(pidl);
    CoUninitialize();
    return result;
}
} // namespace lockpeek
