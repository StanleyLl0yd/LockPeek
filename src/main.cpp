#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "app.h"
#include "scanner.h"
#include "diagnostic_cli.h"
#include "batch_ui.h"
#include "folder_diagnostics.h"
#include "shell_integration.h"
#include <shellapi.h>
#include <string>
#pragma comment(lib, "shell32.lib")

int WINAPI wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE, _In_ PWSTR, _In_ int show) {
    using SetDpiContext = BOOL(WINAPI*)(DPI_AWARENESS_CONTEXT);
    const auto user32 = GetModuleHandleW(L"user32.dll");
    auto* setDpi = user32 ? reinterpret_cast<SetDpiContext>(
        GetProcAddress(user32, "SetProcessDpiAwarenessContext")) : nullptr;
    if (!setDpi || !setDpi(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))
        SetProcessDPIAware();
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 2;
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--group-worker") {
        if (argc < 4 || argc > static_cast<int>(lockpeek::kScanGroupSize) + 2) {
            LocalFree(argv); return 2;
        }
        std::vector<std::wstring> paths;
        try { paths.assign(argv + 2, argv + argc); }
        catch (...) { LocalFree(argv); return 5; }
        LocalFree(argv);
        return lockpeek::RunDiagnosticGroupWorker(paths);
    }
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--wait-file") {
        const DWORD waitMs = argc == 4 ? lockpeek::ParseDiagnosticWaitMs(argv[2]) : 0;
        if (!waitMs || !argv[3][0]) { LocalFree(argv); return 2; }
        std::vector<std::wstring> paths;
        try { paths.emplace_back(argv[3]); }
        catch (...) { LocalFree(argv); return 5; }
        LocalFree(argv);
        return lockpeek::RunDiagnosticCli(paths, {}, waitMs);
    }
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--diagnose-folder") {
        if (argc != 3 || !argv[2][0]) { LocalFree(argv); return 2; }
        std::wstring folder;
        try { folder = argv[2]; }
        catch (...) { LocalFree(argv); return 5; }
        LocalFree(argv);
        return lockpeek::RunDiagnosticCli({}, folder);
    }
    if (argc == 3 && std::wstring_view(argv[1]) == L"--folder-worker") {
        std::wstring folder;
        try { folder = argv[2]; }
        catch (...) { LocalFree(argv); return 5; }
        LocalFree(argv);
        return lockpeek::RunFolderWorker(folder);
    }
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--folder") {
        if (argc != 3 || !argv[2][0]) { LocalFree(argv); return 2; }
        std::wstring folder;
        try { folder = argv[2]; }
        catch (...) { LocalFree(argv); return 5; }
        LocalFree(argv);
        return lockpeek::RunFolderDialog(folder);
    }
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--files") {
        if (argc < 4 || argc > static_cast<int>(lockpeek::kDiagnosticMaxFiles) + 2) {
            LocalFree(argv); return 2;
        }
        std::vector<std::wstring> paths;
        try { paths.assign(argv + 2, argv + argc); }
        catch (...) { LocalFree(argv); return 5; }
        LocalFree(argv);
        return lockpeek::RunBatchDialog(paths);
    }
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--diagnose") {
        if (argc < 3 || argc > static_cast<int>(lockpeek::kDiagnosticMaxFiles) + 2) {
            LocalFree(argv); return 2;
        }
        std::vector<std::wstring> paths;
        try { paths.assign(argv + 2, argv + argc); }
        catch (...) { LocalFree(argv); return 5; }
        LocalFree(argv);
        return lockpeek::RunDiagnosticCli(paths);
    }
    std::wstring path;
    bool noDebug = false;
    enum class Mode { Tray, Window, Worker, Register, Unregister, Invalid };
    Mode mode = Mode::Invalid;
    if (argc == 1) mode = Mode::Tray;
    else if (argc == 2) {
        const std::wstring arg = argv[1];
        if (arg == L"--startup") mode = Mode::Tray;
        else if (arg == L"--show") mode = Mode::Window;
        else if (arg == L"--register-menu") mode = Mode::Register;
        else if (arg == L"--unregister-menu") mode = Mode::Unregister;
        else if (!arg.empty() && !arg.starts_with(L"--")) { path = arg; mode = Mode::Window; }
    } else if (argc == 3) {
        const std::wstring arg = argv[1];
        if (arg == L"--scan-worker" || arg == L"--scan-worker-no-debug") {
            mode = Mode::Worker; path = argv[2]; noDebug = arg == L"--scan-worker-no-debug";
        }
        else if (arg == L"--d4-elevated") {
            const std::wstring origin = argv[2];
            LocalFree(argv);
            if (origin.size() != 24) return 2;
            return lockpeek::RunApplication(instance, {}, show, false, origin);
        }
        else if (arg == L"--service-worker") {
            const std::wstring encoded = argv[2];
            LocalFree(argv);
            return lockpeek::RunServiceWorker(encoded);
        }
        else if (arg == L"--file" && argv[2][0]) { mode = Mode::Window; path = argv[2]; }
    }
    if (argc == 6 && std::wstring_view(argv[1]) == L"--d3-preflight-worker" && argv[5][0]) {
        const std::wstring filename = argv[2], identity = argv[3], process = argv[4], image = argv[5];
        LocalFree(argv);
        return lockpeek::RunD3ReviewWorker(filename, identity, process, image);
    }
    if (argc == 5 && std::wstring_view(argv[1]) == L"--d3-review-worker") {
        const std::wstring filename = argv[2], identity = argv[3], process = argv[4];
        LocalFree(argv);
        return lockpeek::RunD3ReviewWorker(filename, identity, process);
    }
    if (argc == 3 && (std::wstring_view(argv[1]) == L"--d4-retained-file-worker" ||
        std::wstring_view(argv[1]) == L"--d4-elevated-retained-file-worker")) {
        const std::wstring identity = argv[2];
        const bool elevated = std::wstring_view(argv[1]) == L"--d4-elevated-retained-file-worker";
        LocalFree(argv);
        return lockpeek::RunD4RetainedFileWorker(identity, elevated);
    }
    if (argc == 6 && (std::wstring_view(argv[1]) == L"--d4-preflight-worker" ||
        std::wstring_view(argv[1]) == L"--d4-elevated-preflight-worker") && argv[5][0]) {
        const std::wstring filename = argv[2], identity = argv[3], process = argv[4], image = argv[5];
        const bool elevated = std::wstring_view(argv[1]) == L"--d4-elevated-preflight-worker";
        LocalFree(argv);
        return lockpeek::RunD4PreflightWorker(filename, identity, process, image, {}, false, elevated);
    }
    if (argc == 7 && (std::wstring_view(argv[1]) == L"--d4-pinned-preflight-worker" ||
        std::wstring_view(argv[1]) == L"--d4-elevated-pinned-preflight-worker") &&
        argv[5][0] && argv[6][0]) {
        const std::wstring filename = argv[2], identity = argv[3], process = argv[4], image = argv[5], slot = argv[6];
        const bool elevated = std::wstring_view(argv[1]) == L"--d4-elevated-pinned-preflight-worker";
        LocalFree(argv);
        return lockpeek::RunD4PreflightWorker(filename, identity, process, image, slot, true, elevated);
    }
    if (argc == 4 && (std::wstring_view(argv[1]) == L"--d3-final-file-worker" ||
        std::wstring_view(argv[1]) == L"--d4-elevated-final-file-worker")) {
        const std::wstring filename = argv[2], identity = argv[3];
        const bool elevated = std::wstring_view(argv[1]) == L"--d4-elevated-final-file-worker";
        LocalFree(argv);
        return lockpeek::RunD3FinalFileWorker(filename, identity, elevated);
    }
    if (argc == 3 && std::wstring_view(argv[1]) == L"--mapping-names-worker") {
        std::wstring encoded;
        try { encoded = argv[2]; }
        catch (...) { LocalFree(argv); return 5; }
        LocalFree(argv);
        return lockpeek::RunMappingNamesWorker(encoded);
    }
    if (argc == 5 && std::wstring_view(argv[1]) == L"--mapping-worker") {
        const std::wstring filename = argv[2], identity = argv[3], deadline = argv[4];
        LocalFree(argv);
        return lockpeek::RunMappingWorker(filename, identity, deadline);
    }
    if (argc == 4 && std::wstring(argv[1]) == L"--delete-probe-worker") {
        const std::wstring filename = argv[2], identity = argv[3];
        LocalFree(argv);
        return lockpeek::RunDeleteProbeWorker(filename, identity);
    }
    LocalFree(argv);
    if (mode == Mode::Invalid) return 2;
    if (mode == Mode::Worker) return lockpeek::RunScanWorker(path, noDebug);
    if (mode == Mode::Register || mode == Mode::Unregister)
        return static_cast<int>(lockpeek::SetExplorerMenu(mode == Mode::Register));
    return lockpeek::RunApplication(instance, path, show, mode == Mode::Tray);
}
