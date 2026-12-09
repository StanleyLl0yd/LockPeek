#pragma once
#include "scanner.h"

namespace lockpeek {
inline constexpr size_t kDiagnosticMaxFiles = 8;
inline constexpr DWORD kDiagnosticBudgetMs = 120000;
bool ValidDiagnosticPaths(std::span<const std::wstring> paths) noexcept;
bool DiagnosticIdentityKnown(const ScanResult& result) noexcept;
bool DiagnosticComplete(const ScanResult& result) noexcept;
// JSON Lines schema 1. Identity and creation values use strings to preserve
// full precision; duplicateOf is an earlier input index or -1.
std::string DiagnosticJsonLine(size_t index, std::wstring_view path,
                               const ScanResult& result, int duplicateOf = -1);
int RunDiagnosticCli(std::span<const std::wstring> paths, const std::wstring& folder = {});
}
