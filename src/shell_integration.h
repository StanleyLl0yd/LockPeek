#pragma once
#include <windows.h>
#include <string>
namespace lockpeek {
// Only ordinary user launches may write the per-user Explorer registration.
// registered means at least one owned entry; complete means both have the expected static command shape.
DWORD QueryExplorerMenu(bool& registered, bool* complete = nullptr);
DWORD EnsureExplorerMenu();
DWORD SetExplorerMenu(bool enabled);
// Ordinary-token, explicit Shell selection of a recorded filesystem item.
HRESULT RevealRecordedExecutable(const std::wstring& path);
}
