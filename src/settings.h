#pragma once
#include <windows.h>
#include <cstdint>

namespace lockpeek {
enum class Language : uint32_t { Auto = 0, Russian = 1, English = 2 };
enum class Theme : uint32_t { Auto = 0, Light = 1, Dark = 2 };
struct Preferences {
    Language language = Language::Auto;
    Theme theme = Theme::Auto;
    bool operator==(const Preferences&) const = default;
};

// Versioned, single DWORD: one coherent update, no file paths or credentials.
constexpr DWORD EncodePreferences(Preferences p) noexcept {
    return static_cast<DWORD>(p.language) | (static_cast<DWORD>(p.theme) << 8);
}
constexpr Preferences DecodePreferences(DWORD value) noexcept {
    if ((value & 0xFFFF0000u) || (value & 0xFFu) > 2 || ((value >> 8) & 0xFFu) > 2)
        return {};
    return {static_cast<Language>(value & 0xFFu), static_cast<Theme>((value >> 8) & 0xFFu)};
}
constexpr bool UseEnglish(Language language, bool systemEnglish) noexcept {
    return language == Language::Auto ? systemEnglish : language == Language::English;
}
constexpr bool UseDark(Theme theme, bool systemDark, bool highContrast) noexcept {
    return !highContrast && (theme == Theme::Auto ? systemDark : theme == Theme::Dark);
}
Preferences LoadPreferences();
DWORD SavePreferences(Preferences preferences);
DWORD RequireOrdinaryToken();
bool PreferencesEnglish(Preferences preferences);
DWORD QueryAutostart(bool& enabled);
DWORD SetAutostart(bool enabled);
bool ShowSettingsDialog(HINSTANCE instance, HWND owner, bool english, bool elevated);
}
