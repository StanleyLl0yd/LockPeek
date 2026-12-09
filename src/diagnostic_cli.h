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
// Zero means invalid; the explicit waiting budget is 1–120 seconds.
DWORD ParseDiagnosticWaitMs(std::wstring_view seconds) noexcept;
enum class DiagnosticWaitObservation { Continue, NoMatches, Changed, Unavailable };
DiagnosticWaitObservation EvaluateDiagnosticWait(const TargetIdentity* expected,
                                                  const ScanResult& result) noexcept;
int RunDiagnosticCli(std::span<const std::wstring> paths, const std::wstring& folder = {},
                     DWORD waitMs = 0);
}
