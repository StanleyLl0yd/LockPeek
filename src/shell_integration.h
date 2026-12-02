#pragma once
#include <windows.h>
namespace lockpeek {
// Only ordinary user launches may write the per-user Explorer registration.
DWORD EnsureExplorerMenu();
DWORD SetExplorerMenu(bool enabled);
}
