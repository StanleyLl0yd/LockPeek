#pragma once
#include <windows.h>
namespace lockpeek {
// Only ordinary user launches may write the per-user Explorer registration.
DWORD QueryExplorerMenu(bool& registered);
DWORD EnsureExplorerMenu();
DWORD SetExplorerMenu(bool enabled);
}
