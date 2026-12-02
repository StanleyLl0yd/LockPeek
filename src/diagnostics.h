#pragma once
#include "scanner.h"

namespace lockpeek {
// Report the same uncertainty for every presentation, including counter-only
// partial observations and cancellation. Target identity is reported separately.
constexpr bool DiagnosticIncomplete(const ScanResult& r) noexcept {
    return r.partial || r.truncated || r.timeout || r.canceled ||
           r.win32Error || r.ntstatus || r.inaccessible || r.uninspectable ||
           r.skippedPathQueries;
}
inline std::wstring DiagnosticReasons(const ScanResult& r, bool english) {
    std::wstring reasons;
    const auto add = [&](const wchar_t* en, const wchar_t* ru) {
        if (!reasons.empty()) reasons += L"; ";
        reasons += english ? en : ru;
    };
    if (r.canceled) add(L"canceled", L"отменена");
    if (r.timeout) add(L"time limit reached", L"достигнут лимит времени");
    if (r.win32Error || r.ntstatus) add(L"scan error", L"ошибка проверки");
    if (r.truncated) add(L"match limit reached", L"достигнут лимит совпадений");
    if (r.inaccessible) add(L"inaccessible processes", L"недоступные процессы");
    if (r.uninspectable) add(L"unverified handles", L"непроверенные дескрипторы");
    if (r.skippedPathQueries) add(L"path lookups skipped", L"запросы пути пропущены");
    if (r.partial && reasons.empty()) add(L"other incomplete evidence", L"другие неполные данные");
    return reasons;
}
inline bool RecordedImageAvailable(const Hit& hit) noexcept {
    return hit.pid != 0 && hit.creation != 0 && !hit.image.empty();
}
inline std::wstring ProcessDetails(const Hit& hit, bool english) {
    const auto text = [english](const wchar_t* en, const wchar_t* ru) { return english ? en : ru; };
    std::wstring detail = text(L"Recorded scan evidence (not a live process query)\r\n\r\n",
                               L"Данные проверки (не текущий запрос к процессу)\r\n\r\n");
    detail += L"PID " + std::to_wstring(hit.pid) + L"\r\n";
    detail += text(L"Match: ", L"Совпадение: ");
    detail += hit.match == Match::FileId ? text(L"File ID (volume + file identity)", L"File ID (том + идентичность файла)") :
        text(L"Path (heuristic)", L"Путь (эвристика)");
    detail += L"\r\n";
    detail += text(L"Process creation identity: ", L"Идентичность по времени создания процесса: ");
    detail += hit.creation ? text(L"recorded", L"зафиксирована") : text(L"unavailable", L"недоступна");
    detail += L"\r\n";
    detail += text(L"Recorded executable path: ", L"Зафиксированный путь программы: ");
    detail += RecordedImageAvailable(hit) ? hit.image : text(L"[unavailable]", L"[недоступно]");
    detail += L"\r\n";
    if (RecordedImageAvailable(hit) && !hit.service.empty()) {
        detail += text(L"Reported service name(s): ", L"Полученные имена служб: ");
        detail += hit.service + L"\r\n";
    }
    detail += text(L"\r\nThe process may have exited or changed since inspection. An open handle does not prove a deletion lock.",
                   L"\r\nПосле проверки процесс мог завершиться или измениться. Открытый дескриптор не доказывает блокировку удаления.");
    return detail;
}
} // namespace lockpeek
