#pragma once
#include <windows.h>
#include <string>
namespace lockpeek {
// Only ordinary user launches may write the per-user Explorer registration.
DWORD QueryExplorerMenu(bool& registered);
DWORD EnsureExplorerMenu();
DWORD SetExplorerMenu(bool enabled);
// Ordinary-token, explicit Shell selection of a recorded filesystem item.
HRESULT RevealRecordedExecutable(const std::wstring& path);
}
