#pragma once
#include "diagnostic_cli.h"
#include <algorithm>
#include <cstddef>
#include <utility>

namespace lockpeek {
// OPENFILENAMEW/OFN_ALLOWMULTISELECT returns a single full path, or a
// directory followed by individual leaf names and a final empty string.
inline std::vector<std::wstring> DecodeFileSelection(std::span<const wchar_t> buffer) {
    const auto firstEnd = std::find(buffer.begin(), buffer.end(), L'\0');
    if (firstEnd == buffer.begin() || firstEnd == buffer.end()) return {};
    std::wstring first(buffer.begin(), firstEnd);
    size_t pos = static_cast<size_t>(firstEnd - buffer.begin()) + 1;
    if (pos == buffer.size()) return {};
    if (!buffer[pos]) return {std::move(first)};
    if (first.back() != L'\\') first += L'\\';
    std::vector<std::wstring> paths;
    while (pos < buffer.size() && buffer[pos]) {
        const auto start = buffer.begin() + static_cast<std::ptrdiff_t>(pos);
        const auto end = std::find(start, buffer.end(), L'\0');
        if (end == buffer.end() || paths.size() == kDiagnosticMaxFiles) return {};
        const std::wstring_view name(&*start, static_cast<size_t>(end - start));
        if (name.find_first_of(L"\\/") != std::wstring_view::npos) return {};
        paths.push_back(first + std::wstring(name));
        pos = static_cast<size_t>(end - buffer.begin()) + 1;
    }
    if (pos == buffer.size() || paths.size() < 2 || !ValidDiagnosticPaths(paths)) return {};
    return paths;
}
bool LaunchDiagnosticProcess(const std::wstring& arguments);
int RunBatchDialog(std::span<const std::wstring> paths);
int RunFolderDialog(const std::wstring& folder);
}
