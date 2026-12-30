#pragma once
#include <windows.h>
#include <sddl.h>
#include <cwchar>

namespace lockpeek {
inline constexpr wchar_t kSettings[] = L"Software\\StanleyLl0yd\\LockPeek";

class RegistryKey {
public:
    HKEY value = nullptr;
    ~RegistryKey() { if (value) RegCloseKey(value); }
    RegistryKey() = default;
    RegistryKey(const RegistryKey&) = delete;
    RegistryKey& operator=(const RegistryKey&) = delete;
};

// Serializes cooperating versions across sessions, not arbitrary HKCU writers.
class IntegrationLock {
    HANDLE mutex_ = nullptr;
    DWORD error_ = ERROR_GEN_FAILURE;
    static DWORD LastErrorOrFailure() noexcept {
        const DWORD error = GetLastError();
        return error ? error : ERROR_GEN_FAILURE;
    }
public:
    IntegrationLock() noexcept {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            error_ = LastErrorOrFailure();
            return;
        }
        alignas(TOKEN_USER) BYTE storage[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
        DWORD bytes = 0;
        const BOOL ok = GetTokenInformation(token, TokenUser, storage, sizeof(storage), &bytes);
        const DWORD tokenError = ok ? ERROR_INVALID_DATA : LastErrorOrFailure();
        CloseHandle(token);
        if (!ok || bytes < sizeof(TOKEN_USER) || bytes > sizeof(storage)) {
            error_ = tokenError;
            return;
        }
        const auto* user = reinterpret_cast<const TOKEN_USER*>(storage);
        LPWSTR sid = nullptr;
        if (!ConvertSidToStringSidW(user->User.Sid, &sid)) {
            error_ = LastErrorOrFailure();
            return;
        }
        wchar_t name[256]{};
        const int length = swprintf_s(name, _countof(name),
            L"Global\\StanleyLl0yd.LockPeek.Integration.%ls", sid);
        LocalFree(sid);
        if (length <= 0) { error_ = ERROR_INVALID_NAME; return; }
        mutex_ = CreateMutexExW(nullptr, name, 0, SYNCHRONIZE | MUTEX_MODIFY_STATE);
        if (!mutex_) { error_ = LastErrorOrFailure(); return; }
        const DWORD wait = WaitForSingleObject(mutex_, 0);
        if (wait == WAIT_OBJECT_0) {
            error_ = ERROR_SUCCESS;
            return;
        }
        if (wait == WAIT_ABANDONED) {
            ReleaseMutex(mutex_);
            error_ = ERROR_ABANDONED_WAIT_0;
        } else {
            error_ = wait == WAIT_TIMEOUT ? ERROR_BUSY : LastErrorOrFailure();
        }
        CloseHandle(mutex_);
        mutex_ = nullptr;
    }
    ~IntegrationLock() {
        if (mutex_) {
            ReleaseMutex(mutex_);
            CloseHandle(mutex_);
        }
    }
    IntegrationLock(const IntegrationLock&) = delete;
    IntegrationLock& operator=(const IntegrationLock&) = delete;
    DWORD error() const noexcept { return error_; }
};
} // namespace lockpeek
