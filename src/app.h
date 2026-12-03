#pragma once
#include <windows.h>
#include <string>
namespace lockpeek {
int RunApplication(HINSTANCE instance, const std::wstring& initialFile, int show, bool resident);
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
int RunUiCompletionRegression(HINSTANCE instance, void (*check)(bool, const char*));
#endif
}
