#pragma once
#include <windows.h>
#include <string>
namespace lockpeek {
int RunApplication(HINSTANCE instance, const std::wstring& initialFile, int show, bool resident, const std::wstring& d4Origin = {});
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
int RunUiCompletionRegression(HINSTANCE instance, void (*check)(bool, const char*));
int RunUiMappingRegression(HINSTANCE instance, const std::wstring& path, HANDLE owned, void (*check)(bool, const char*));
int RunUiD3Regression(HINSTANCE instance, const std::wstring& path, HANDLE owned, void (*check)(bool, const char*), bool d4Only = false);
#endif
}
