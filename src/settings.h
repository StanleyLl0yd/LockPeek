#pragma once
#include <windows.h>
#include <cstdint>
#include <string>

namespace lockpeek {
enum class Language : uint32_t { Auto = 0, Russian = 1, English = 2 };
enum class Theme : uint32_t { Auto = 0, Light = 1, Dark = 2 };
// v0.4.0 candidate: the normal CI qualification must pass real owned D3
// backend and native UI tests in ordinary context. Availability is not authority.
inline constexpr bool kD3ForceUiAvailable = true;
// Ordinary-context D4 candidate. Availability is not technical qualification,
// authority, or elevated-mode support; the default opt-in remains off.
inline constexpr bool kD4HandleCloseUiAvailable = true;
struct Preferences {
    Language language = Language::Auto;
    Theme theme = Theme::Auto;
    bool waitNotifications = false;
    bool forceClose = false;
    // Runtime-only session choice; never encoded or persisted.
    bool handleClose = false;
    bool operator==(const Preferences&) const = default;
};

// Versioned, single DWORD: one coherent update, no file paths or credentials.
constexpr DWORD EncodePreferences(Preferences p) noexcept {
    return static_cast<DWORD>(p.language) | (static_cast<DWORD>(p.theme) << 8) |
           (p.waitNotifications ? 0x10000u : 0u) | (p.forceClose ? 0x20000u : 0u);
}
constexpr Preferences DecodePreferences(DWORD value) noexcept {
    if ((value & 0xFFFC0000u) || (value & 0xFFu) > 2 || ((value >> 8) & 0xFFu) > 2)
        return {};
    return {static_cast<Language>(value & 0xFFu), static_cast<Theme>((value >> 8) & 0xFFu),
        (value & 0x10000u) != 0, (value & 0x20000u) != 0, false};
}
constexpr Preferences DecodeLegacyPreferences(DWORD value, bool notifications) noexcept {
    if (value & (notifications ? 0xFFFE0000u : 0xFFFF0000u)) return {};
    return DecodePreferences(value);
}
constexpr bool UseEnglish(Language language, bool systemEnglish) noexcept {
    return language == Language::Auto ? systemEnglish : language == Language::English;
}
constexpr bool UseDark(Theme theme, bool systemDark, bool highContrast) noexcept {
    return !highContrast && (theme == Theme::Auto ? systemDark : theme == Theme::Dark);
}
Preferences LoadPreferences();
DWORD SavePreferences(Preferences preferences);
enum class TokenMode { Unknown, Ordinary, Elevated };
constexpr TokenMode ClassifyTokenElevation(bool ok, DWORD bytes, DWORD elevated) noexcept {
    if (!ok || bytes != sizeof(TOKEN_ELEVATION)) return TokenMode::Unknown;
    return elevated ? TokenMode::Elevated : TokenMode::Ordinary;
}
struct TokenModeResult {
    TokenMode mode = TokenMode::Unknown;
    DWORD error = ERROR_GEN_FAILURE;
};
TokenModeResult QueryTokenMode();
DWORD RequireOrdinaryToken();
bool PreferencesEnglish(Preferences preferences);
DWORD QueryAutostart(bool& enabled);
DWORD SetAutostart(bool enabled);
using AppearancePreview = void (*)(void*, Preferences);
void ShowReadOnlyTextDialog(HWND owner, bool english, Theme theme, const wchar_t* caption, const std::wstring& text);
void ShowAboutDialog(HWND owner, bool english, Theme theme);
bool ShowSettingsDialog(HINSTANCE instance, HWND owner, Preferences& current, bool readOnly,
                        AppearancePreview preview, void* context);
}
